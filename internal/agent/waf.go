package agent

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httputil"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/waffer/waffer/internal/shared"
)

type compiledRule struct {
	Rule  shared.WAFRule
	Regex *regexp.Regexp
}

// RuleEngine compiles and evaluates WAF rules in-memory with zero external I/O.
type RuleEngine struct {
	mu    sync.RWMutex
	hash  string
	rules []compiledRule
}

func NewRuleEngine() *RuleEngine {
	return &RuleEngine{}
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
	e.rules = append([]compiledRule{{Rule: r, Regex: rx}}, e.rules...)
}

func (e *RuleEngine) Hash() string {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.hash
}

func (e *RuleEngine) Match(reqPath, rawQuery, body, headersStr, userAgent, sourceIP string) (shared.WAFRule, bool) {
	e.mu.RLock()
	rules := e.rules
	e.mu.RUnlock()

	combined := reqPath + " " + rawQuery + " " + body + " " + userAgent + " " + headersStr

	for _, cr := range rules {
		r := cr.Rule
		if r.PathPrefix != "" && !strings.HasPrefix(reqPath, r.PathPrefix) {
			continue
		}
		var hay string
		switch r.TargetField {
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
		if cr.Regex != nil {
			if cr.Regex.MatchString(hay) {
				return r, true
			}
		} else if r.Pattern != "" && strings.Contains(strings.ToLower(hay), strings.ToLower(r.Pattern)) {
			return r, true
		}
	}
	return shared.WAFRule{}, false
}

// RecentRequest is kept in a small ring buffer to correlate post-request file drops.
type RecentRequest struct {
	Timestamp     time.Time
	SourceIP      string
	Method        string
	Path          string
	Query         string
	UserAgent     string
	HeadersSample string
	BodySample    string
	Status        int
}

type ProxyWAF struct {
	agentID string
	mode    string
	engine  *RuleEngine
	proxy   *httputil.ReverseProxy

	onTraffic  func(shared.TrafficEvent)
	onIncident func(shared.BypassIncident)
	onEndpoint func(method, path string)

	mu     sync.Mutex
	recent []RecentRequest
}

var rxResponseLeak = regexp.MustCompile(`(?i)(error in your SQL syntax|SQL syntax.*MySQL|Warning.*mysql_|pg_query\(\)|SQLiteException|ORA-\d{5}|DB_PASSWORD=|AWS_SECRET_ACCESS_KEY|root:x:0:0:|Fatal error:.*Uncaught|Traceback \(most recent call last\))`)
var rxSuspiciousInput = regexp.MustCompile(`(?i)('|"\s*or\s|\.\./|<\s*/?\s*script|\$\{|\{\{|;\s*(id|cat|whoami|curl|wget)|eval\s*\(|<\?php)`)

func NewProxyWAF(agentID, mode, upstreamRaw string, engine *RuleEngine, onTraffic func(shared.TrafficEvent), onIncident func(shared.BypassIncident), onEndpoint func(string, string)) (*ProxyWAF, error) {
	u, err := url.Parse(upstreamRaw)
	if err != nil {
		return nil, err
	}
	pw := &ProxyWAF{
		agentID:    agentID,
		mode:       mode,
		engine:     engine,
		proxy:      httputil.NewSingleHostReverseProxy(u),
		onTraffic:  onTraffic,
		onIncident: onIncident,
		onEndpoint: onEndpoint,
	}
	pw.proxy.ErrorHandler = func(w http.ResponseWriter, r *http.Request, err error) {
		http.Error(w, "Waffer Upstream Unavailable", http.StatusBadGateway)
	}
	return pw, nil
}

func (p *ProxyWAF) SetMode(m string) {
	p.mu.Lock()
	p.mode = m
	p.mu.Unlock()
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
	bodyStr := string(bodyBytes)
	rawQuery, _ := url.QueryUnescape(r.URL.RawQuery)
	if rawQuery == "" {
		rawQuery = r.URL.RawQuery
	}
	headersStr := flattenHeaders(r.Header)
	srcIP := extractIP(r)
	ua := r.UserAgent()

	if p.onEndpoint != nil {
		p.onEndpoint(r.Method, r.URL.Path)
	}

	if matchedRule, ok := p.engine.Match(r.URL.Path, rawQuery, bodyStr, headersStr, ua, srcIP); ok {
		p.mu.Lock()
		mode := p.mode
		p.mu.Unlock()

		action := "blocked"
		status := http.StatusForbidden
		if mode == "monitor" || matchedRule.Action == "monitor" {
			action = "monitored"
		}
		if matchedRule.Source == "ai_self_hardening" && action == "blocked" {
			action = "hardened"
		}

		if p.onTraffic != nil {
			p.onTraffic(shared.TrafficEvent{
				AgentID:       p.agentID,
				SourceIP:      srcIP,
				Method:        r.Method,
				Path:          r.URL.Path,
				Query:         trunc(rawQuery, 400),
				UserAgent:     trunc(ua, 200),
				HeadersSample: trunc(headersStr, 400),
				BodySample:    trunc(bodyStr, 600),
				Category:      matchedRule.Category,
				Severity:      matchedRule.Severity,
				Action:        action,
				RuleID:        matchedRule.ID,
				RuleName:      matchedRule.Name,
				StatusCode:    status,
				CreatedAt:     time.Now().UTC(),
			})
		}

		if action != "monitored" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"blocked_by": "Waffer Agentic WAF",
				"rule":       matchedRule.Name,
				"category":   matchedRule.Category,
			})
			return
		}
	}

	// Capture upstream response cleanly for self-harness anomaly detection
	rec := &responseRecorder{ResponseWriter: w, status: http.StatusOK}
	p.proxy.ServeHTTP(rec, r)

	rr := RecentRequest{
		Timestamp:     time.Now().UTC(),
		SourceIP:      srcIP,
		Method:        r.Method,
		Path:          r.URL.Path,
		Query:         trunc(rawQuery, 500),
		UserAgent:     trunc(ua, 200),
		HeadersSample: trunc(headersStr, 500),
		BodySample:    trunc(bodyStr, 1000),
		Status:        rec.status,
	}
	p.recordRecent(rr)

	// Self-Harness Trigger 1: Response leak or HTTP 500 caused by suspicious payload that bypassed WAF
	respStr := rec.buf.String()
	triggerType := ""
	if rxResponseLeak.MatchString(respStr) {
		triggerType = "response_leak"
	} else if rec.status >= 500 && (rxSuspiciousInput.MatchString(rawQuery) || rxSuspiciousInput.MatchString(bodyStr) || rxSuspiciousInput.MatchString(r.URL.Path)) {
		triggerType = "server_error"
	}

	if triggerType != "" && p.onIncident != nil {
		p.onIncident(shared.BypassIncident{
			AgentID:        p.agentID,
			TriggerType:    triggerType,
			SourceIP:       rr.SourceIP,
			Method:         rr.Method,
			Path:           rr.Path,
			Query:          rr.Query,
			UserAgent:      rr.UserAgent,
			HeadersSample:  rr.HeadersSample,
			BodySample:     rr.BodySample,
			ResponseStatus: rec.status,
			ResponseSample: trunc(respStr, 600),
			DetectedAt:     time.Now().UTC(),
		})
	}
}

// CorrelateFileDrop checks if any recent HTTP request happened just before a suspicious file appeared on disk.
func (p *ProxyWAF) CorrelateFileDrop(filePath string) {
	if p.onIncident == nil {
		return
	}
	now := time.Now().UTC()
	p.mu.Lock()
	var match *RecentRequest
	for i := len(p.recent) - 1; i >= 0; i-- {
		cand := p.recent[i]
		if now.Sub(cand.Timestamp) <= 10*time.Second {
			if cand.Method == "POST" || cand.Method == "PUT" || cand.Query != "" || cand.BodySample != "" {
				c := cand
				match = &c
				break
			}
		}
	}
	p.mu.Unlock()

	if match != nil {
		p.onIncident(shared.BypassIncident{
			AgentID:        p.agentID,
			TriggerType:    "post_request_file_drop",
			SourceIP:       match.SourceIP,
			Method:         match.Method,
			Path:           match.Path,
			Query:          match.Query,
			UserAgent:      match.UserAgent,
			HeadersSample:  match.HeadersSample,
			BodySample:     match.BodySample,
			ResponseStatus: match.Status,
			CorrelatedFile: filePath,
			DetectedAt:     now,
		})
	}
}

func (p *ProxyWAF) recordRecent(rr RecentRequest) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.recent = append(p.recent, rr)
	if len(p.recent) > 40 {
		p.recent = p.recent[len(p.recent)-40:]
	}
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
	if r.buf.Len() < 16*1024 {
		remain := 16*1024 - r.buf.Len()
		if len(b) < remain {
			r.buf.Write(b)
		} else {
			r.buf.Write(b[:remain])
		}
	}
	return r.ResponseWriter.Write(b)
}

func flattenHeaders(h http.Header) string {
	var b strings.Builder
	for k, vals := range h {
		lk := strings.ToLower(k)
		if lk == "cookie" || lk == "authorization" {
			continue
		}
		b.WriteString(k)
		b.WriteString(": ")
		b.WriteString(strings.Join(vals, ","))
		b.WriteString("\n")
		if b.Len() > 600 {
			break
		}
	}
	return b.String()
}

func extractIP(r *http.Request) string {
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		return strings.TrimSpace(strings.Split(xff, ",")[0])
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
