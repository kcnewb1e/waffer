package agent

import (
	"bytes"
	"encoding/json"
	"html"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/waffer/waffer/internal/shared"
)

type compiledRule struct {
	Rule  shared.WAFRule
	Regex *regexp.Regexp
}

// RuleEngine compiles and evaluates WAF rules and allowlists in-memory with zero external I/O.
type RuleEngine struct {
	mu           sync.RWMutex
	hash         string
	rules        []compiledRule
	allowNets    []*net.IPNet
	allowIPs     map[string]bool
	allowPaths   []string
}

func NewRuleEngine() *RuleEngine {
	return &RuleEngine{
		allowIPs: make(map[string]bool),
	}
}

func (e *RuleEngine) SetAllowlist(cfg shared.AllowlistConfig) {
	var nets []*net.IPNet
	ips := map[string]bool{}
	for _, raw := range cfg.CIDRs {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		if strings.Contains(raw, "/") {
			if _, ipnet, err := net.ParseCIDR(raw); err == nil {
				nets = append(nets, ipnet)
			}
		} else if ip := net.ParseIP(raw); ip != nil {
			ips[ip.String()] = true
		}
	}
	var paths []string
	for _, p := range cfg.PathPrefixes {
		p = strings.TrimSpace(p)
		if p != "" {
			paths = append(paths, p)
		}
	}
	e.mu.Lock()
	e.allowNets = nets
	e.allowIPs = ips
	e.allowPaths = paths
	e.mu.Unlock()
}

func (e *RuleEngine) IsAllowlisted(ipStr, reqPath string) bool {
	e.mu.RLock()
	nets := e.allowNets
	ips := e.allowIPs
	paths := e.allowPaths
	e.mu.RUnlock()

	if ip := net.ParseIP(strings.TrimSpace(ipStr)); ip != nil {
		if ips[ip.String()] {
			return true
		}
		for _, n := range nets {
			if n.Contains(ip) {
				return true
			}
		}
	}
	for _, p := range paths {
		if strings.HasPrefix(reqPath, p) {
			return true
		}
	}
	return false
}

func (e *RuleEngine) DemoteRuleLocal(id string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for i := range e.rules {
		if e.rules[i].Rule.ID == id {
			e.rules[i].Rule.Action = "shadow"
		}
	}
}

func isBlockingAction(action string) bool {
	return action != "shadow" && action != "monitor"
}

func (e *RuleEngine) UpdateRules(hash string, list []shared.WAFRule) {
	var compiled []compiledRule
	for _, r := range list {
		if !r.Enabled {
			continue
		}
		var rx *regexp.Regexp
		if r.IsRegex {
			c, err := regexp.Compile(r.Pattern)
			if err == nil {
				rx = c
			}
		}
		compiled = append(compiled, compiledRule{Rule: r, Regex: rx})
	}
	// Evaluate enforcing block rules before monitor/shadow rules so shadow experiments never weaken active blocks.
	sort.SliceStable(compiled, func(i, j int) bool {
		return isBlockingAction(compiled[i].Rule.Action) && !isBlockingAction(compiled[j].Rule.Action)
	})
	e.mu.Lock()
	e.hash = hash
	e.rules = compiled
	e.mu.Unlock()
}

func (e *RuleEngine) AddRuleImmediate(r shared.WAFRule) {
	if !r.Enabled {
		return
	}
	var rx *regexp.Regexp
	if r.IsRegex {
		if c, err := regexp.Compile(r.Pattern); err == nil {
			rx = c
		}
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, existing := range e.rules {
		if existing.Rule.ID == r.ID {
			return
		}
	}
	entry := compiledRule{Rule: r, Regex: rx}
	if isBlockingAction(r.Action) {
		e.rules = append([]compiledRule{entry}, e.rules...)
		return
	}
	e.rules = append(e.rules, entry)
}

func (e *RuleEngine) Hash() string {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.hash
}

func (e *RuleEngine) Match(reqPath, rawQuery, body, headersStr, userAgent, sourceIP string) (shared.WAFRule, bool) {
	r, _, _, ok := e.MatchDetailed(reqPath, rawQuery, body, headersStr, userAgent, sourceIP)
	return r, ok
}

var (
	rxSQLInlineComment = regexp.MustCompile(`/\*[\s\S]*?\*/`)
	rxMySQLCondComment = regexp.MustCompile(`/\*!\d*([\s\S]*?)\*/`)
	rxXSSTagDot        = regexp.MustCompile(`<(/?)([a-zA-Z]{1,12})[.\x00]+([a-zA-Z]{1,12})`)
)

func collapseXSSTagDots(s string) string {
	out := s
	for i := 0; i < 3; i++ {
		next := rxXSSTagDot.ReplaceAllString(out, "<$1$2$3")
		if next == out {
			break
		}
		out = next
	}
	return out
}

func decodeHTMLAndUTF7ForWAF(s string) string {
	out := s
	if strings.Contains(out, "&") {
		out = html.UnescapeString(out)
	}
	if strings.Contains(out, "+AD") || strings.Contains(out, "+AC") {
		repl := strings.NewReplacer(
			"+ADw-", "<",
			"+AD4-", ">",
			"+AD0-", "=",
			"+AC0-", "-",
			"+ACI-", `"`,
			"+ACc-", "'",
		)
		out = repl.Replace(out)
	}
	return out
}

func normalizeFullwidthAndZeroWidth(s string) string {
	hasNonASCII := false
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			hasNonASCII = true
			break
		}
	}
	if !hasNonASCII {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch r {
		case '\u200B', '\u200C', '\u200D', '\u200E', '\u200F', '\u202A', '\u202B', '\u202C', '\u202D', '\u202E', '\u2060', '\uFEFF', '\u00AD':
			continue
		}
		if r >= 0xFF01 && r <= 0xFF5E {
			b.WriteByte(byte(r - 0xFEE0))
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func (e *RuleEngine) MatchDetailed(reqPath, rawQuery, body, headersStr, userAgent, sourceIP string) (shared.WAFRule, string, string, bool) {
	e.mu.RLock()
	rules := e.rules
	e.mu.RUnlock()

	combined := reqPath + " " + rawQuery + " " + body + " " + userAgent + " " + headersStr
	normFWCache := make(map[string]string, 4)
	decodedCache := make(map[string]string, 4)
	judolNormCache := make(map[string]string, 4)

	var fallbackRule shared.WAFRule
	var fallbackField, fallbackSample string
	hasFallback := false

	for _, cr := range rules {
		r := cr.Rule
		if r.PathPrefix != "" && !strings.HasPrefix(reqPath, r.PathPrefix) {
			continue
		}
		field := r.TargetField
		if field == "" {
			field = "any"
		}
		var hay string
		switch field {
		case "path":
			hay = reqPath
		case "query":
			hay = rawQuery
		case "body":
			hay = body
		case "headers":
			hay = headersStr
		case "user_agent":
			hay = userAgent
		case "ip":
			hay = sourceIP
		default:
			hay = combined
		}

		matchedSample := ""
		if cr.Regex != nil {
			if m := cr.Regex.FindString(hay); m != "" {
				matchedSample = m
			}
			if matchedSample == "" {
				normFW, ok := normFWCache[field]
				if !ok {
					normFW = normalizeFullwidthAndZeroWidth(hay)
					normFWCache[field] = normFW
				}
				if normFW != hay {
					if m := cr.Regex.FindString(normFW); m != "" {
						matchedSample = m
					}
				}
			}
			if matchedSample == "" {
				decoded, ok := decodedCache[field]
				if !ok {
					decoded = decodeHTMLAndUTF7ForWAF(hay)
					decodedCache[field] = decoded
				}
				if decoded != hay {
					if m := cr.Regex.FindString(decoded); m != "" {
						matchedSample = m
					}
				}
			}
			if matchedSample == "" && r.Category == "sqli" && strings.Contains(hay, "/*") {
				unwrapped := rxMySQLCondComment.ReplaceAllString(hay, " $1 ")
				collapsedSQL := rxSQLInlineComment.ReplaceAllString(unwrapped, " ")
				if m := cr.Regex.FindString(collapsedSQL); m != "" {
					matchedSample = m
				}
				if matchedSample == "" {
					unwrappedTight := rxMySQLCondComment.ReplaceAllString(hay, "$1")
					tightSQL := rxSQLInlineComment.ReplaceAllString(unwrappedTight, "")
					if m := cr.Regex.FindString(tightSQL); m != "" {
						matchedSample = m
					}
				}
			}
			if matchedSample == "" && r.Category == "xss" && strings.Contains(hay, "<") {
				if collapsedTag := collapseXSSTagDots(hay); collapsedTag != hay {
					if m := cr.Regex.FindString(collapsedTag); m != "" {
						matchedSample = m
					}
				}
			}
			if matchedSample == "" && r.Category == "judol" {
				normHay, ok := judolNormCache[field]
				if !ok {
					normHay = NormalizeJudolText(hay)
					judolNormCache[field] = normHay
				}
				if normHay != "" {
					if m := cr.Regex.FindString(normHay); m != "" {
						matchedSample = m
					}
				}
			}
		} else if r.Pattern != "" && strings.Contains(strings.ToLower(hay), strings.ToLower(r.Pattern)) {
			matchedSample = r.Pattern
		}

		if matchedSample != "" {
			if isBlockingAction(r.Action) {
				return r, field, trunc(matchedSample, 120), true
			}
			if !hasFallback {
				fallbackRule = r
				fallbackField = field
				fallbackSample = trunc(matchedSample, 120)
				hasFallback = true
			}
		}
	}
	if hasFallback {
		return fallbackRule, fallbackField, fallbackSample, true
	}
	return shared.WAFRule{}, "", "", false
}

type ProxyWAF struct {
	inspector *Inspector
	proxy     *httputil.ReverseProxy
}

func NewProxyWAF(agentID, mode, upstreamRaw string, engine *RuleEngine, onTraffic func(shared.TrafficEvent), onIncident func(shared.BypassIncident), onEndpoint func(string, string)) (*ProxyWAF, error) {
	ins := NewInspector(agentID, mode, engine, onTraffic, onIncident, onEndpoint)
	return NewProxyWAFWithInspector(ins, upstreamRaw)
}

func NewProxyWAFWithInspector(ins *Inspector, upstreamRaw string) (*ProxyWAF, error) {
	u, err := url.Parse(upstreamRaw)
	if err != nil {
		return nil, err
	}
	pw := &ProxyWAF{
		inspector: ins,
		proxy:     httputil.NewSingleHostReverseProxy(u),
	}
	pw.proxy.ErrorHandler = func(w http.ResponseWriter, r *http.Request, err error) {
		http.Error(w, "Waffer Upstream Unavailable", http.StatusBadGateway)
	}
	return pw, nil
}

func (p *ProxyWAF) SetMode(m string) {
	p.inspector.SetMode(m)
}

func decodeQueryString(raw string) string {
	cur := raw
	for i := 0; i < 3; i++ {
		next, err := url.QueryUnescape(cur)
		if err != nil || next == "" || next == cur {
			break
		}
		cur = next
		if !strings.Contains(cur, "%") {
			break
		}
	}
	return cur
}

var rxHexEsc = regexp.MustCompile(`(?i)\\(?:u00|x)([0-9a-f]{2})`)

func decodeJSONUnicodeEscapes(raw string) string {
	low := strings.ToLower(raw)
	if !strings.Contains(low, `\u00`) && !strings.Contains(low, `\x`) {
		return raw
	}
	return rxHexEsc.ReplaceAllStringFunc(raw, func(m string) string {
		if len(m) < 4 {
			return m
		}
		hexPart := m[len(m)-2:]
		if b, err := strconv.ParseUint(hexPart, 16, 8); err == nil {
			return string(rune(b))
		}
		return m
	})
}

func normalizeInspectionBody(raw, contentType string, forceForm bool) string {
	if raw == "" {
		return ""
	}
	trimmed := strings.TrimSpace(raw)
	isJSON := strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") || strings.Contains(strings.ToLower(contentType), "application/json")
	ct := strings.ToLower(contentType)
	var out string
	if (forceForm && !isJSON) || strings.Contains(ct, "x-www-form-urlencoded") {
		dec := decodeQueryString(raw)
		if dec != raw {
			out = dec
		} else {
			out = raw
		}
	} else if strings.Contains(raw, "%") {
		if dec, err := url.PathUnescape(raw); err == nil && dec != "" && dec != raw {
			out = dec
		} else {
			out = raw
		}
	} else {
		out = raw
	}
	if strings.Contains(out, `\u00`) || strings.Contains(out, `\x`) || strings.Contains(out, `\X`) {
		out = decodeJSONUnicodeEscapes(out)
	}
	return out
}

func (p *ProxyWAF) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var bodyBytes []byte
	if r.Body != nil {
		origBody := r.Body
		bodyBytes, _ = io.ReadAll(io.LimitReader(origBody, 512*1024))
		r.Body = struct {
			io.Reader
			io.Closer
		}{
			Reader: io.MultiReader(bytes.NewReader(bodyBytes), origBody),
			Closer: origBody,
		}
	}
	bodyStr := normalizeInspectionBody(string(bodyBytes), r.Header.Get("Content-Type"), false)
	rawQuery := decodeQueryString(r.URL.RawQuery)
	headersStr := flattenHeaders(r.Header)
	srcIP := extractIP(r)
	ua := r.UserAgent()

	rr := RecentRequest{
		Timestamp:     time.Now().UTC(),
		SourceIP:      srcIP,
		Method:        r.Method,
		Path:          r.URL.Path,
		Query:         trunc(rawQuery, 1024),
		UserAgent:     trunc(ua, 300),
		HeadersSample: trunc(headersStr, 4096),
		BodySample:    trunc(bodyStr, 4096),
		InspectBody:   trunc(bodyStr, 65536),
	}

	if blocked, _ := p.inspector.InspectPre(rr, false); blocked {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"blocked": true,
			"status":  http.StatusForbidden,
			"message": "Request blocked by security policy.",
		})
		return
	}

	rec := &responseRecorder{ResponseWriter: w, status: http.StatusOK}
	p.proxy.ServeHTTP(rec, r)

	p.inspector.EvaluatePostResponseDetailed(rr, rec.status, flattenHeaders(rec.Header()), rec.Header().Get("Content-Type"), rec.buf.String())
}

func (p *ProxyWAF) CorrelateFileDrop(filePath string) {
	p.inspector.CorrelateFileDrop(filePath)
}

type responseRecorder struct {
	http.ResponseWriter
	status int
	buf    bytes.Buffer
}

func (r *responseRecorder) WriteHeader(code int) {
	r.status = code
	r.ResponseWriter.WriteHeader(code)
}

func (r *responseRecorder) Write(b []byte) (int, error) {
	if r.buf.Len() < 32*1024 {
		remain := 32*1024 - r.buf.Len()
		if len(b) < remain {
			r.buf.Write(b)
		} else {
			r.buf.Write(b[:remain])
		}
	}
	return r.ResponseWriter.Write(b)
}

func flattenHeaders(h http.Header) string {
	keys := make([]string, 0, len(h))
	for k := range h {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	for _, k := range keys {
		vals := h[k]
		lk := strings.ToLower(k)
		b.WriteString(k)
		b.WriteString(": ")
		if lk == "cookie" || lk == "authorization" || lk == "set-cookie" {
			b.WriteString("[REDACTED]")
		} else {
			b.WriteString(strings.Join(vals, ", "))
		}
		b.WriteString("\n")
		if b.Len() >= 4096 {
			break
		}
	}
	return strings.TrimRight(b.String(), "\n")
}

func extractIP(r *http.Request) string {
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		return strings.TrimSpace(strings.Split(xff, ",")[0])
	}
	if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" {
		return xri
	}
	host := r.RemoteAddr
	if idx := strings.LastIndex(host, ":"); idx > 0 {
		return host[:idx]
	}
	return host
}

func trunc(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + "..."
}
