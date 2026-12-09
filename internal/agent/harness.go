package agent

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/waffer/waffer/internal/shared"
)

var (
	rxResponseLeak      = regexp.MustCompile(`(?i)(error in your SQL syntax|SQL syntax.*MySQL|Warning.*mysql_|pg_query\(\)|SQLiteException|ORA-\d{5}|DB_PASSWORD=|AWS_SECRET_ACCESS_KEY|root:x:0:0:|Fatal error:.*Uncaught|Traceback \(most recent call last\))`)
	rxSuspiciousInput   = regexp.MustCompile(`(?i)('|"\s*or\s|\.\./|<\s*/?\s*script|\$\{|\{\{|;\s*(id|cat|whoami|curl|wget)|eval\s*\(|<\?php)`)
	rxDangerousXSS      = regexp.MustCompile(`(?i)(<\s*/?\s*script[^>]*>|<\s*svg\b[^>]*>|on(error|load|toggle|focus|mouseover|click)\s*=|javascript\s*:|(?:alert|confirm|prompt)\s*\([^)]*\))`)
	rxDangerousCSTI     = regexp.MustCompile(`(?i)\{\{[^}]{0,120}(?:constructor|\$on|alert|confirm|prompt|eval|Function|process|_self|7\s*\*\s*7|document\.|window\.)[^}]{0,120}\}\}`)
	rxEvasionSuspect    = regexp.MustCompile(`(?i)(<\s*/?\s*script\b|on(error|load|toggle|focus|click)\s*=|<\s*svg\b|\$\{jndi:|\{\{[^}]{0,120}(?:constructor|\$on|alert|eval|Function|7\s*\*\s*7)[^}]{0,120}\}\}|union\s+(all\s+)?select|\.\./\.\./|<\?php)`)
	rxResponseJudol     = regexp.MustCompile(`(?i)\b(?:judi\s*bola|taruhan\s*bola|mix\s*parlay|sbobet\w*|ibcbet\w*|slot\s*gacor|gacor\s*hari\s*ini|rtp\s*live\s*slot|maxwin\s*(?:slot|hari\s*ini)|scatter\s*hitam|anti\s*rungkad|auto\s*jp|bonus\s*(?:new\s*member|rollingan)|bocoran\s*pola|server\s*thailand|modal\s*receh|freebet|min\s*wd|pragmatic\s*play\s*gacor|depo\s*pulsa\s*tanpa\s*potongan|bandar\s*(?:togel|bola)|situs\s*judi|agen\s*(?:bola|sbobet|slot|togel)|link\s*alternatif\s*(?:slot|togel|sbobet|judi)|togel\s*(?:hk|sgp|sdy|online))\b`)
	rxResponseStoredXSS = regexp.MustCompile(`(?i)(<\s*script[^>]*>\s*(?:alert|confirm|prompt|eval\s*\(\s*atob|eval\s*\(\s*String\.fromCharCode)|<[a-z]{1,16}\b[^>]{0,160}\bon(?:error|load|toggle|focus|begin)\s*=\s*["']?\s*(?:alert|confirm|prompt|eval)\s*\()`)
)

// RecentRequest is kept in a small ring buffer to correlate post-request file drops and deduplicate logs.
type RecentRequest struct {
	ReqID         string
	Timestamp     time.Time
	SourceIP      string
	Method        string
	Path          string
	Query         string
	UserAgent     string
	HeadersSample string
	BodySample    string
	InspectBody   string
	Status        int
}

type ipBehaviorWindow struct {
	paths     map[string]time.Time
	errPaths  map[string]time.Time
	uas       map[string]time.Time
	lastAlert time.Time
}

// Inspector is shared by ProxyWAF, PHP Sensor, and LogWatcher.
type Inspector struct {
	agentID string
	engine  *RuleEngine

	mu             sync.Mutex
	mode           string
	recent         []RecentRequest
	byReqID        map[string]RecentRequest
	dedupSeen      map[string]time.Time
	evasionCD      map[string]time.Time
	ruleHits       map[string][]time.Time
	ipBehavior     map[string]*ipBehaviorWindow
	onTraffic      func(shared.TrafficEvent)
	onIncident     func(shared.BypassIncident)
	onEndpoint     func(method, path string)
	onOffense      func(ip, severity string)
	onCircuitBreak func(ruleID, reason string)
	onFinding      func(shared.Finding)
}

func NewInspector(agentID, mode string, engine *RuleEngine, onTraffic func(shared.TrafficEvent), onIncident func(shared.BypassIncident), onEndpoint func(string, string)) *Inspector {
	if mode == "" {
		mode = "auto"
	}
	return &Inspector{
		agentID:    agentID,
		mode:       mode,
		engine:     engine,
		byReqID:    make(map[string]RecentRequest),
		dedupSeen:  make(map[string]time.Time),
		evasionCD:  make(map[string]time.Time),
		ruleHits:   make(map[string][]time.Time),
		ipBehavior: make(map[string]*ipBehaviorWindow),
		onTraffic:  onTraffic,
		onIncident: onIncident,
		onEndpoint: onEndpoint,
	}
}

func (ins *Inspector) SetMode(m string) {
	if m == "" {
		return
	}
	ins.mu.Lock()
	ins.mode = m
	ins.mu.Unlock()
}

func (ins *Inspector) Mode() string {
	ins.mu.Lock()
	defer ins.mu.Unlock()
	return ins.mode
}

func (ins *Inspector) SetOffenseHook(fn func(ip, severity string)) {
	ins.mu.Lock()
	ins.onOffense = fn
	ins.mu.Unlock()
}

func (ins *Inspector) SetCircuitBreakHook(fn func(ruleID, reason string)) {
	ins.mu.Lock()
	ins.onCircuitBreak = fn
	ins.mu.Unlock()
}

func (ins *Inspector) SetFindingHook(fn func(shared.Finding)) {
	ins.mu.Lock()
	ins.onFinding = fn
	ins.mu.Unlock()
}

// InspectPre evaluates allowlist first, then compiled WAF rules with Decision Record capture.
func (ins *Inspector) InspectPre(req RecentRequest, fromLog bool) (blocked bool, matchedRule shared.WAFRule) {
	if ins.onEndpoint != nil && req.Path != "" {
		ins.onEndpoint(req.Method, req.Path)
	}

	// Highest priority: Allowlist Gate (trusted CIDRs, internal/webhook paths)
	if ins.engine.IsAllowlisted(req.SourceIP, req.Path) {
		return false, shared.WAFRule{}
	}

	// Dedup same request seen by both PHP Sensor and Nginx Access Log within 2 seconds
	if fromLog && ins.seenRecently(req.SourceIP, req.Method, req.Path, req.Query) {
		return false, shared.WAFRule{}
	}

	bodyForMatch := req.InspectBody
	if bodyForMatch == "" {
		bodyForMatch = req.BodySample
	}
	if rule, mField, mSample, ok := ins.engine.MatchDetailed(req.Path, req.Query, bodyForMatch, req.HeadersSample, req.UserAgent, req.SourceIP); ok {
		mode := ins.Mode()
		action := "blocked"
		status := http.StatusForbidden
		if fromLog {
			status = req.Status
			action = "monitored"
		} else if rule.Action == "shadow" {
			action = "shadow"
			status = 200
		} else if mode == "monitor" || rule.Action == "monitor" {
			action = "monitored"
		}
		if rule.Source == "ai_self_hardening" && action == "blocked" {
			action = "hardened"
		}

		ins.markSeen(req.SourceIP, req.Method, req.Path, req.Query)

		if ins.onTraffic != nil {
			var respHdrs, respBody string
			if action == "blocked" || action == "hardened" {
				respHdrs = "HTTP/1.1 403 Forbidden\nContent-Type: application/json"
				respBody = fmt.Sprintf("{\n  \"blocked_by\": \"Waffer Agentic WAF\",\n  \"rule\": %q,\n  \"category\": %q\n}", rule.Name, rule.Category)
			}
			ins.onTraffic(shared.TrafficEvent{
				AgentID:         ins.agentID,
				SourceIP:        req.SourceIP,
				Method:          req.Method,
				Path:            req.Path,
				Query:           trunc(req.Query, 1024),
				UserAgent:       trunc(req.UserAgent, 300),
				HeadersSample:   trunc(req.HeadersSample, 4096),
				BodySample:      trunc(req.BodySample, 4096),
				Category:        rule.Category,
				Severity:        rule.Severity,
				Action:          action,
				RuleID:          rule.ID,
				RuleName:        rule.Name,
				RuleVersion:     rule.Version,
				MatchedField:    mField,
				MatchedSample:   mSample,
				StatusCode:      status,
				ResponseHeaders: respHdrs,
				ResponseSample:  respBody,
				CreatedAt:       time.Now().UTC(),
			})
		}

		// Circuit breaker for enforced AI rules (demote to shadow if abnormal block spike)
		if !fromLog && (action == "hardened" || (rule.Source == "ai_self_hardening" && action == "blocked")) {
			if tripped, reason := ins.checkRuleCircuitBreaker(rule.ID); tripped {
				ins.engine.DemoteRuleLocal(rule.ID)
				ins.mu.Lock()
				cb := ins.onCircuitBreak
				ins.mu.Unlock()
				if cb != nil {
					go cb(rule.ID, reason)
				}
			}
		}

		ins.mu.Lock()
		offenseHook := ins.onOffense
		ins.mu.Unlock()
		if offenseHook != nil && action != "shadow" && (rule.Severity == "high" || rule.Severity == "critical") {
			offenseHook(req.SourceIP, rule.Severity)
		}

		return action != "monitored" && action != "shadow" && !fromLog, rule
	}

	if !fromLog {
		if jRule, jBlocked := ins.evaluateJudolHeuristic(req, bodyForMatch); jRule.ID != "" {
			return jBlocked, jRule
		}
	}

	if !fromLog && req.SourceIP != "" {
		if bRule, bBlocked := ins.recordPreBehavior(req); bRule.ID != "" {
			return bBlocked, bRule
		}
	}

	ins.RecordRecent(req)
	return false, shared.WAFRule{}
}

func (ins *Inspector) evaluateJudolHeuristic(req RecentRequest, bodyForMatch string) (shared.WAFRule, bool) {
	sampleText := strings.TrimSpace(req.Query + " " + bodyForMatch)
	if sampleText == "" {
		return shared.WAFRule{}, false
	}
	res := EvaluateJudolScore(sampleText)
	if res.Verdict == "clean" {
		return shared.WAFRule{}, false
	}

	rule := shared.WAFRule{
		ID:       "heuristic_judol_ml",
		Name:     "Judol Conversational / Obfuscated Spam",
		Category: "judol",
		Severity: "medium",
	}
	mode := ins.Mode()
	action := "monitored"
	status := http.StatusOK
	if res.Verdict == "block" && mode != "monitor" {
		action = "blocked"
		status = http.StatusForbidden
	}

	ins.markSeen(req.SourceIP, req.Method, req.Path, req.Query)
	if ins.onTraffic != nil {
		var respHdrs, respBody string
		if action == "blocked" {
			respHdrs = "HTTP/1.1 403 Forbidden\nContent-Type: application/json"
			respBody = fmt.Sprintf("{\n  \"blocked_by\": \"Waffer Agentic WAF\",\n  \"rule\": %q,\n  \"category\": \"judol\"\n}", rule.Name)
		}
		ins.onTraffic(shared.TrafficEvent{
			AgentID:         ins.agentID,
			SourceIP:        req.SourceIP,
			Method:          req.Method,
			Path:            req.Path,
			Query:           trunc(req.Query, 1024),
			UserAgent:       trunc(req.UserAgent, 300),
			HeadersSample:   trunc(req.HeadersSample, 4096),
			BodySample:      trunc(req.BodySample, 4096),
			Category:        "judol",
			Severity:        "medium",
			Action:          action,
			RuleID:          rule.ID,
			RuleName:        rule.Name,
			MatchedField:    "payload",
			MatchedSample:   trunc(fmt.Sprintf("score=%.2f [%s]", res.Score, strings.Join(res.Signals, ", ")), 200),
			StatusCode:      status,
			ResponseHeaders: respHdrs,
			ResponseSample:  respBody,
			CreatedAt:       time.Now().UTC(),
		})
	}
	return rule, action == "blocked"
}

func (ins *Inspector) checkRuleCircuitBreaker(ruleID string) (bool, string) {
	now := time.Now()
	cutoff := now.Add(-60 * time.Second)
	ins.mu.Lock()
	defer ins.mu.Unlock()
	var kept []time.Time
	for _, t := range ins.ruleHits[ruleID] {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	kept = append(kept, now)
	if len(kept) >= 25 {
		delete(ins.ruleHits, ruleID)
		return true, "exceeded 25 blocks within 60s"
	}
	ins.ruleHits[ruleID] = kept
	return false, ""
}

// RecordRecent saves a request in the tracker for post-response analysis and file-drop correlation.
func (ins *Inspector) RecordRecent(rr RecentRequest) {
	if rr.Timestamp.IsZero() {
		rr.Timestamp = time.Now().UTC()
	}
	ins.mu.Lock()
	defer ins.mu.Unlock()
	ins.recent = append(ins.recent, rr)
	if len(ins.recent) > 60 {
		old := ins.recent[0]
		if old.ReqID != "" {
			delete(ins.byReqID, old.ReqID)
		}
		ins.recent = ins.recent[1:]
	}
	if rr.ReqID != "" {
		ins.byReqID[rr.ReqID] = rr
	}
}

// EvaluatePostResponse checks an allowed request's response for leaks, 500 errors, reflected XSS, or evasion payloads.
func (ins *Inspector) EvaluatePostResponse(rr RecentRequest, status int, contentType, respBody string) {
	ins.EvaluatePostResponseDetailed(rr, status, "", contentType, respBody)
}

// EvaluatePostResponseDetailed is like EvaluatePostResponse and preserves captured response headers when available.
func (ins *Inspector) EvaluatePostResponseDetailed(rr RecentRequest, status int, respHeaders, contentType, respBody string) {
	rr.Status = status
	ins.RecordRecent(rr)

	if respHeaders == "" && contentType != "" {
		respHeaders = "Content-Type: " + contentType
	}
	if status > 0 && respHeaders != "" && !strings.HasPrefix(strings.ToUpper(respHeaders), "HTTP/") {
		respHeaders = fmt.Sprintf("HTTP/1.1 %d %s\n%s", status, http.StatusText(status), respHeaders)
	}

	if status == 401 || status == 403 || status == 404 {
		ins.recordPostErrorBurst(rr, status, respHeaders, respBody)
	}

	triggerType := ""
	if rxResponseLeak.MatchString(respBody) {
		triggerType = "response_leak"
	} else if status >= 500 && (rxSuspiciousInput.MatchString(rr.Query) || rxSuspiciousInput.MatchString(rr.BodySample) || rxSuspiciousInput.MatchString(rr.Path)) {
		triggerType = "server_error"
	} else if status < 400 && isHTMLResponse(contentType, respBody) {
		if tok := findReflectedToken(rr.Query+" "+rr.BodySample, respBody); tok != "" {
			triggerType = "reflected_payload"
		}
	}

	// Fallback: check if an obvious exploit syntax slipped past active WAF rules with 200/404
	if triggerType == "" {
		if m := rxEvasionSuspect.FindString(rr.Path + " " + rr.Query + " " + rr.BodySample); m != "" {
			cdKey := rr.Method + "|" + rr.Path + "|" + strings.ToLower(m)
			if ins.allowEvasionTrigger(cdKey) {
				triggerType = "evasion_suspect"
				if ins.onTraffic != nil {
					ins.onTraffic(shared.TrafficEvent{
						AgentID:         ins.agentID,
						SourceIP:        rr.SourceIP,
						Method:          rr.Method,
						Path:            rr.Path,
						Query:           trunc(rr.Query, 1024),
						UserAgent:       trunc(rr.UserAgent, 300),
						HeadersSample:   trunc(rr.HeadersSample, 4096),
						BodySample:      trunc(rr.BodySample, 4096),
						Category:        "evasion_suspect",
						Severity:        "high",
						Action:          "monitored",
						RuleID:          "heuristic_evasion",
						RuleName:        "Heuristic Evasion / Bypass Suspect",
						MatchedField:    "payload",
						MatchedSample:   trunc(m, 200),
						StatusCode:      status,
						ResponseHeaders: trunc(respHeaders, 4096),
						ResponseSample:  trunc(respBody, 4096),
						CreatedAt:       time.Now().UTC(),
					})
				}
			}
		}
	}

	// Monitor rendered HTML & JSON responses for stored judol/gambling or active XSS injections across the site
	isJSONResp := strings.Contains(strings.ToLower(contentType), "application/json")
	isHTMLResp := isHTMLResponse(contentType, respBody)
	if status > 0 && status < 500 && (isHTMLResp || isJSONResp) {
		var foundCat, foundRuleID, foundRuleName, foundMatch string
		if m := rxResponseJudol.FindString(respBody); m != "" {
			foundCat = "judol"
			foundRuleID = "response_judol_content"
			foundRuleName = "Rendered Web Content Judol / Gambling Injection"
			foundMatch = m
		} else if normBody := NormalizeJudolText(respBody); normBody != "" {
			if m := rxResponseJudol.FindString(normBody); m != "" {
				foundCat = "judol"
				foundRuleID = "response_judol_content"
				foundRuleName = "Rendered Web Content Judol / Gambling Injection"
				foundMatch = m
			}
		}
		if foundCat == "" && triggerType == "" && isHTMLResp {
			if m := rxResponseStoredXSS.FindString(respBody); m != "" {
				foundCat = "xss"
				foundRuleID = "response_stored_xss"
				foundRuleName = "Rendered Web Content Stored XSS"
				foundMatch = m
			}
		}
		if foundCat != "" && ins.allowEvasionTrigger(foundRuleID+"|"+rr.Path) {
			sum := sha256.Sum256([]byte(rr.Path + "|" + strings.ToLower(foundMatch)))
			hashHex := hex.EncodeToString(sum[:8])
			ins.mu.Lock()
			findingHook := ins.onFinding
			ins.mu.Unlock()
			if findingHook != nil {
				findingHook(shared.Finding{
					AgentID:     ins.agentID,
					Category:    foundCat,
					Severity:    "high",
					FilePath:    "http:" + rr.Path,
					FileHash:    hashHex,
					LineNumber:  1,
					RuleMatched: foundRuleName,
					Snippet:     trunc(foundMatch, 220),
					Status:      "open",
					DetectedAt:  time.Now().UTC(),
				})
			}
			if ins.onTraffic != nil {
				ins.onTraffic(shared.TrafficEvent{
					AgentID:         ins.agentID,
					SourceIP:        rr.SourceIP,
					Method:          rr.Method,
					Path:            rr.Path,
					Query:           trunc(rr.Query, 1024),
					UserAgent:       trunc(rr.UserAgent, 300),
					HeadersSample:   trunc(rr.HeadersSample, 4096),
					BodySample:      trunc(rr.BodySample, 4096),
					Category:        foundCat,
					Severity:        "high",
					Action:          "monitored",
					RuleID:          foundRuleID,
					RuleName:        foundRuleName,
					MatchedField:    "response_html",
					MatchedSample:   trunc(foundMatch, 200),
					StatusCode:      status,
					ResponseHeaders: trunc(respHeaders, 4096),
					ResponseSample:  trunc(respBody, 4096),
					CreatedAt:       time.Now().UTC(),
				})
			}
		}
	}

	if triggerType == "" || ins.onIncident == nil {
		return
	}

	ins.onIncident(shared.BypassIncident{
		AgentID:        ins.agentID,
		TriggerType:    triggerType,
		SourceIP:       rr.SourceIP,
		Method:         rr.Method,
		Path:           rr.Path,
		Query:          rr.Query,
		UserAgent:      rr.UserAgent,
		HeadersSample:  rr.HeadersSample,
		BodySample:     rr.BodySample,
		ResponseStatus: status,
		ResponseSample: trunc(respBody, 600),
		DetectedAt:     time.Now().UTC(),
	})
}

// CorrelateFileDrop checks if any recent HTTP request happened just before a suspicious file appeared on disk.
func (ins *Inspector) CorrelateFileDrop(filePath string) {
	if ins.onIncident == nil {
		return
	}
	now := time.Now().UTC()
	ins.mu.Lock()
	var match *RecentRequest
	for i := len(ins.recent) - 1; i >= 0; i-- {
		cand := ins.recent[i]
		if now.Sub(cand.Timestamp) <= 12*time.Second {
			if cand.Method == "POST" || cand.Method == "PUT" || cand.Query != "" || cand.BodySample != "" {
				c := cand
				match = &c
				break
			}
		}
	}
	ins.mu.Unlock()

	if match != nil {
		ins.onIncident(shared.BypassIncident{
			AgentID:        ins.agentID,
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

func (ins *Inspector) seenRecently(ip, method, path, query string) bool {
	key := ip + "|" + method + "|" + path + "|" + query
	now := time.Now()
	ins.mu.Lock()
	defer ins.mu.Unlock()
	if t, ok := ins.dedupSeen[key]; ok && now.Sub(t) < 2*time.Second {
		return true
	}
	return false
}

func (ins *Inspector) markSeen(ip, method, path, query string) {
	key := ip + "|" + method + "|" + path + "|" + query
	now := time.Now()
	ins.mu.Lock()
	defer ins.mu.Unlock()
	if len(ins.dedupSeen) > 500 {
		for k, t := range ins.dedupSeen {
			if now.Sub(t) > 5*time.Second {
				delete(ins.dedupSeen, k)
			}
		}
	}
	ins.dedupSeen[key] = now
}

func (ins *Inspector) allowEvasionTrigger(cdKey string) bool {
	now := time.Now()
	ins.mu.Lock()
	defer ins.mu.Unlock()
	if t, ok := ins.evasionCD[cdKey]; ok && now.Sub(t) < 5*time.Minute {
		return false
	}
	if len(ins.evasionCD) > 300 {
		for k, t := range ins.evasionCD {
			if now.Sub(t) > 5*time.Minute {
				delete(ins.evasionCD, k)
			}
		}
	}
	ins.evasionCD[cdKey] = now
	return true
}

func isHTMLResponse(contentType, body string) bool {
	if strings.Contains(strings.ToLower(contentType), "text/html") {
		return true
	}
	low := strings.ToLower(trunc(body, 512))
	return strings.Contains(low, "<html") || strings.Contains(low, "<body") || strings.Contains(low, "<!doctype")
}

func findReflectedToken(input, respBody string) string {
	var matches []string
	matches = append(matches, rxDangerousXSS.FindAllString(input, 5)...)
	matches = append(matches, rxDangerousCSTI.FindAllString(input, 5)...)
	if len(matches) == 0 {
		return ""
	}
	lowResp := strings.ToLower(respBody)
	for _, m := range matches {
		mTrim := strings.TrimSpace(m)
		if len(mTrim) >= 4 && strings.Contains(lowResp, strings.ToLower(mTrim)) {
			return mTrim
		}
	}
	return ""
}

func isBenignStaticAsset(p string) bool {
	low := strings.ToLower(p)
	if strings.HasSuffix(low, ".js.map") {
		return false
	}
	for _, ext := range []string{".css", ".js", ".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".woff", ".woff2", ".ttf", ".ico", ".eot"} {
		if strings.HasSuffix(low, ext) {
			return true
		}
	}
	return false
}

func (ins *Inspector) getOrInitBehaviorLocked(ip string, now time.Time) *ipBehaviorWindow {
	if len(ins.ipBehavior) > 1000 {
		for k, w := range ins.ipBehavior {
			if len(w.paths) == 0 && len(w.errPaths) == 0 && len(w.uas) == 0 && now.Sub(w.lastAlert) > 5*time.Minute {
				delete(ins.ipBehavior, k)
			}
		}
	}
	w, ok := ins.ipBehavior[ip]
	if !ok {
		w = &ipBehaviorWindow{
			paths:    make(map[string]time.Time),
			errPaths: make(map[string]time.Time),
			uas:      make(map[string]time.Time),
		}
		ins.ipBehavior[ip] = w
	}
	return w
}

// recordPreBehavior detects machine-speed enumeration bursts and rapid User-Agent rotation used by ARTEX-like agentic tools.
func (ins *Inspector) recordPreBehavior(req RecentRequest) (shared.WAFRule, bool) {
	now := time.Now()
	isAsset := isBenignStaticAsset(req.Path)
	ua := strings.TrimSpace(req.UserAgent)

	ins.mu.Lock()
	w := ins.getOrInitBehaviorLocked(req.SourceIP, now)
	pathCutoff := now.Add(-20 * time.Second)
	for p, ts := range w.paths {
		if ts.Before(pathCutoff) {
			delete(w.paths, p)
		}
	}
	uaCutoff := now.Add(-60 * time.Second)
	for u, ts := range w.uas {
		if ts.Before(uaCutoff) {
			delete(w.uas, u)
		}
	}
	if !isAsset && req.Path != "" {
		w.paths[req.Path] = now
	}
	if ua != "" {
		w.uas[ua] = now
	}

	var ruleID, ruleName, field, sample string
	if len(w.uas) >= 5 {
		ruleID = "behavior_ua_rotation"
		ruleName = "Agentic User-Agent Rotation Burst"
		field = "user_agent"
		sample = fmt.Sprintf("%d distinct UAs in 60s", len(w.uas))
	} else if len(w.paths) >= 20 {
		ruleID = "behavior_recon_burst"
		ruleName = "Agentic Enumeration Burst"
		field = "path"
		sample = fmt.Sprintf("%d distinct routes in 20s", len(w.paths))
	}
	if ruleID == "" || now.Sub(w.lastAlert) < 3*time.Minute {
		ins.mu.Unlock()
		return shared.WAFRule{}, false
	}
	w.lastAlert = now
	blockIt := ins.mode == "block"
	offenseHook := ins.onOffense
	trafficHook := ins.onTraffic
	ins.mu.Unlock()

	action := "monitored"
	status := http.StatusOK
	if blockIt {
		action = "blocked"
		status = http.StatusForbidden
	}
	if trafficHook != nil {
		trafficHook(shared.TrafficEvent{
			AgentID:       ins.agentID,
			SourceIP:      req.SourceIP,
			Method:        req.Method,
			Path:          req.Path,
			Query:         trunc(req.Query, 1024),
			UserAgent:     trunc(req.UserAgent, 300),
			HeadersSample: trunc(req.HeadersSample, 4096),
			BodySample:    trunc(req.BodySample, 4096),
			Category:      "agentic_attack",
			Severity:      "medium",
			Action:        action,
			RuleID:        ruleID,
			RuleName:      ruleName,
			MatchedField:  field,
			MatchedSample: sample,
			StatusCode:    status,
			CreatedAt:     now.UTC(),
		})
	}
	if offenseHook != nil {
		offenseHook(req.SourceIP, "medium")
	}
	if blockIt {
		return shared.WAFRule{ID: ruleID, Name: ruleName, Category: "agentic_attack", Severity: "medium"}, true
	}
	return shared.WAFRule{}, false
}

// recordPostErrorBurst detects rapid 401/403/404 directory & OAuth probing storms characteristic of ARTEX reconnaissance.
func (ins *Inspector) recordPostErrorBurst(rr RecentRequest, status int, respHeaders, respBody string) {
	if rr.SourceIP == "" || isBenignStaticAsset(rr.Path) {
		return
	}
	now := time.Now()
	ins.mu.Lock()
	w := ins.getOrInitBehaviorLocked(rr.SourceIP, now)
	cutoff := now.Add(-25 * time.Second)
	for p, ts := range w.errPaths {
		if ts.Before(cutoff) {
			delete(w.errPaths, p)
		}
	}
	w.errPaths[rr.Path] = now
	if len(w.errPaths) < 12 || now.Sub(w.lastAlert) < 3*time.Minute {
		ins.mu.Unlock()
		return
	}
	errCount := len(w.errPaths)
	w.lastAlert = now
	trafficHook := ins.onTraffic
	offenseHook := ins.onOffense
	ins.mu.Unlock()

	if trafficHook != nil {
		trafficHook(shared.TrafficEvent{
			AgentID:         ins.agentID,
			SourceIP:        rr.SourceIP,
			Method:          rr.Method,
			Path:            rr.Path,
			Query:           trunc(rr.Query, 1024),
			UserAgent:       trunc(rr.UserAgent, 300),
			HeadersSample:   trunc(rr.HeadersSample, 4096),
			BodySample:      trunc(rr.BodySample, 4096),
			Category:        "agentic_attack",
			Severity:        "medium",
			Action:          "monitored",
			RuleID:          "behavior_404_probe_storm",
			RuleName:        "Agentic 404/Auth Probe Storm",
			MatchedField:    "path",
			MatchedSample:   fmt.Sprintf("%d 4xx responses across distinct paths in 25s", errCount),
			StatusCode:      status,
			ResponseHeaders: trunc(respHeaders, 4096),
			ResponseSample:  trunc(respBody, 4096),
			CreatedAt:       now.UTC(),
		})
	}
	if offenseHook != nil {
		offenseHook(rr.SourceIP, "high")
	}
}
