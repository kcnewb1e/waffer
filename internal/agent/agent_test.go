package agent

import (
	"bufio"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/waffer/waffer/internal/shared"
)

func TestScannerDetectsWebshellJudolAndRoutes(t *testing.T) {
	tmp := t.TempDir()
	// Infected PHP webshell
	shellFile := filepath.Join(tmp, "cache.php")
	if err := os.WriteFile(shellFile, []byte(`<?php eval(base64_decode($_POST['cmd'])); ?>`), 0644); err != nil {
		t.Fatal(err)
	}
	// Judi online injection
	judolFile := filepath.Join(tmp, "index.html")
	if err := os.WriteFile(judolFile, []byte(`<div style="display:none"><a href="https://slot.example">Slot Gacor Hari Ini Maxwin</a></div>`), 0644); err != nil {
		t.Fatal(err)
	}
	// Clean API route file
	apiFile := filepath.Join(tmp, "server.js")
	if err := os.WriteFile(apiFile, []byte(`const app = express(); app.get('/api/v1/products', fn); app.post('/api/v1/checkout', fn);`), 0644); err != nil {
		t.Fatal(err)
	}

	sc := NewScanner(1024, 2)
	rep, findings := sc.EnumerateAndScan("agt_test", []string{tmp}, nil)

	if rep.TotalFiles != 3 {
		t.Fatalf("expected 3 files, got %d", rep.TotalFiles)
	}
	if len(rep.APIEndpoints) < 2 {
		t.Fatalf("expected at least 2 extracted API endpoints, got %d", len(rep.APIEndpoints))
	}

	hasShell, hasJudol := false, false
	for _, f := range findings {
		if f.Category == "webshell" {
			hasShell = true
		}
		if f.Category == "judol" {
			hasJudol = true
		}
	}
	if !hasShell || !hasJudol {
		t.Fatalf("expected both webshell and judol findings, got: %+v", findings)
	}
}

func TestScannerReducesMinifiedJSNoiseButCatchesSink(t *testing.T) {
	tmp := t.TempDir()
	// Benign standard minified JS with String.fromCharCode table
	benignMin := filepath.Join(tmp, "jquery.min.js")
	if err := os.WriteFile(benignMin, []byte(`/*! jQuery */ function helper(){return String.fromCharCode(65,66,67,68,69,70,71,72,73,74,75,76,77,78);}`), 0644); err != nil {
		t.Fatal(err)
	}
	// Malicious minified JS with eval() sink near String.fromCharCode on a long single line
	prefix := strings.Repeat("var a=1;", 80)
	evilMin := filepath.Join(tmp, "theme.min.js")
	if err := os.WriteFile(evilMin, []byte(prefix+`eval(String.fromCharCode(97,108,101,114,116,40,49,41,59,49,50,51,52));`), 0644); err != nil {
		t.Fatal(err)
	}

	sc := NewScanner(1024, 2)
	_, findings := sc.EnumerateAndScan("agt_min", []string{tmp}, nil)

	if len(findings) != 1 {
		t.Fatalf("expected exactly 1 finding (evilMin only), got %d: %+v", len(findings), findings)
	}
	if findings[0].FilePath != evilMin || !strings.Contains(findings[0].Snippet, "eval(String.fromCharCode") {
		t.Fatalf("expected centered snippet on eval sink in evilMin, got: %+v", findings[0])
	}
}

func TestWAFSelfHardeningEndToEnd(t *testing.T) {
	// Vulnerable upstream app that leaks DB error on custom bypass payload "MAGIC_EXPLOIT_XYZ"
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.RawQuery, "MAGIC_EXPLOIT_XYZ") {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte("You have an error in your SQL syntax; check the manual near MAGIC_EXPLOIT_XYZ"))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer upstream.Close()

	engine := NewRuleEngine()
	var incidentsCount int32
	var blockedCount int32

	var pw *ProxyWAF
	var err error
	pw, err = NewProxyWAF(
		"agt_1",
		"auto",
		upstream.URL,
		engine,
		func(ev shared.TrafficEvent) {
			if ev.Action == "blocked" || ev.Action == "hardened" {
				atomic.AddInt32(&blockedCount, 1)
			}
		},
		func(inc shared.BypassIncident) {
			atomic.AddInt32(&incidentsCount, 1)
			// Simulate Master AI generating rule & pushing immediately to agent engine
			engine.AddRuleImmediate(shared.WAFRule{
				ID:          "rule_ai_test",
				AgentID:     "agt_1",
				Name:        "Block MAGIC_EXPLOIT_XYZ",
				Category:    "self_hardened",
				Severity:    "high",
				Source:      "ai_self_hardening",
				TargetField: "query",
				PathPrefix:  "/api/search",
				Pattern:     "MAGIC_EXPLOIT_XYZ",
				IsRegex:     false,
				Action:      "block",
				Enabled:     true,
			})
		},
		nil,
	)
	if err != nil {
		t.Fatal(err)
	}

	wafSrv := httptest.NewServer(pw)
	defer wafSrv.Close()

	// 1st attempt: bypasses initial empty rules, triggers response_leak self-hardening
	resp1, err := http.Get(wafSrv.URL + "/api/search?q=MAGIC_EXPLOIT_XYZ")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp1.Body.Close()
	if resp1.StatusCode != http.StatusInternalServerError {
		t.Fatalf("expected 1st attempt to pass to upstream (500), got %d", resp1.StatusCode)
	}
	if atomic.LoadInt32(&incidentsCount) != 1 {
		t.Fatalf("expected self-hardening incident to fire, got %d", incidentsCount)
	}

	// 2nd attempt: identical payload MUST be blocked (403)
	time.Sleep(10 * time.Millisecond)
	resp2, err := http.Get(wafSrv.URL + "/api/search?q=MAGIC_EXPLOIT_XYZ")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp2.Body.Close()
	if resp2.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 2nd attempt to be blocked (403) after self-hardening, got %d", resp2.StatusCode)
	}
	if atomic.LoadInt32(&blockedCount) < 1 {
		t.Fatalf("expected blockedCount >= 1, got %d", blockedCount)
	}

	// Verify XSS closing tag vector like </script>alert(1)</script> matches updated XSS regex
	engine.AddRuleImmediate(shared.WAFRule{
		ID:          "rule_builtin_xss",
		AgentID:     "*",
		Name:        "XSS Script & Event Injection",
		Category:    "xss",
		Severity:    "medium",
		Source:      "builtin",
		TargetField: "any",
		Pattern:     `(?i)(<\s*/?\s*script\b|javascript\s*:|on(error|load|mouseover|focus|click|toggle|animationstart)\s*=|<\s*/?\s*(iframe|svg|object|embed)\b[^>]*>)`,
		IsRegex:     true,
		Action:      "block",
		Enabled:     true,
	})
	resp3, err := http.Get(wafSrv.URL + "/?s=%3C%2Fscript%3Ealert%281%29%3C%2Fscript%3E")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp3.Body.Close()
	if resp3.StatusCode != http.StatusForbidden {
		t.Fatalf("expected closing-script XSS payload to be blocked (403), got %d", resp3.StatusCode)
	}
}

func TestSensorBlocksMaliciousPOSTAndWebshellUpload(t *testing.T) {
	engine := NewRuleEngine()
	engine.UpdateRules("h1", []shared.WAFRule{
		{
			ID: "r_sqli", Name: "SQLi", Category: "sqli", Severity: "high",
			TargetField: "any", Pattern: `(?i)union\s+select`, IsRegex: true, Action: "block", Enabled: true,
		},
		{
			ID: "r_rce", Name: "PHP Eval", Category: "rce", Severity: "critical",
			TargetField: "any", Pattern: `(?i)eval\s*\(\s*base64_decode`, IsRegex: true, Action: "block", Enabled: true,
		},
	})

	var trafficCount int32
	ins := NewInspector("agt_s", "auto", engine, func(ev shared.TrafficEvent) {
		atomic.AddInt32(&trafficCount, 1)
	}, nil, nil)

	endpoint := "127.0.0.1:0"
	srv := NewSensorServer(endpoint, ins)
	stopCh := make(chan struct{})
	defer close(stopCh)

	if err := srv.Start(stopCh); err != nil {
		t.Fatal(err)
	}

	sendMsg := func(msg sensorMessage) sensorReply {
		network := "unix"
		if strings.Contains(srv.Endpoint(), ":") && !strings.HasPrefix(srv.Endpoint(), "/") {
			network = "tcp"
		}
		conn, err := net.DialTimeout(network, srv.Endpoint(), time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		b, _ := json.Marshal(msg)
		_, _ = conn.Write(append(b, '\n'))
		sc := bufio.NewScanner(conn)
		if !sc.Scan() {
			t.Fatal("no reply from sensor server")
		}
		var rep sensorReply
		if err := json.Unmarshal(sc.Bytes(), &rep); err != nil {
			t.Fatal(err)
		}
		return rep
	}

	// 1. Clean GET -> allow
	repClean := sendMsg(sensorMessage{Phase: "pre", ReqID: "r1", IP: "198.51.100.1", Method: "GET", URI: "/hello-world/"})
	if repClean.Action != "allow" {
		t.Fatalf("expected clean GET allowed, got %+v", repClean)
	}

	// 2. Malicious POST body -> block on first attempt!
	repPOST := sendMsg(sensorMessage{Phase: "pre", ReqID: "r2", IP: "198.51.100.2", Method: "POST", URI: "/wp-login.php", Body: "user=admin' UNION SELECT 1,2--"})
	if repPOST.Action != "block" || repPOST.Category != "sqli" {
		t.Fatalf("expected SQLi POST blocked, got %+v", repPOST)
	}

	// 3. Malicious webshell upload -> block on first attempt!
	repUpload := sendMsg(sensorMessage{
		Phase: "pre", ReqID: "r3", IP: "198.51.100.3", Method: "POST", URI: "/wp-admin/async-upload.php",
		Files: "file=avatar.php;head=<?php eval(base64_decode($_POST['cmd'])); ?>",
	})
	if repUpload.Action != "block" || repUpload.Category != "rce" {
		t.Fatalf("expected webshell upload blocked, got %+v", repUpload)
	}
	if atomic.LoadInt32(&trafficCount) != 2 {
		t.Fatalf("expected 2 blocked traffic events, got %d", trafficCount)
	}
}

func TestInspectorReflectedXSSSelfHardeningAndLogWatcher(t *testing.T) {
	engine := NewRuleEngine()
	var reflectedTriggered int32
	var logTraffic int32

	ins := NewInspector("agt_r", "auto", engine,
		func(ev shared.TrafficEvent) {
			atomic.AddInt32(&logTraffic, 1)
		},
		func(inc shared.BypassIncident) {
			if inc.TriggerType == "reflected_payload" {
				atomic.AddInt32(&reflectedTriggered, 1)
			}
		},
		nil,
	)

	// Simulate an unblocked novel XSS vector reflected unescaped in HTML 200 OK
	rr := RecentRequest{
		ReqID:    "xss_1",
		SourceIP: "203.0.113.9",
		Method:   "GET",
		Path:     "/",
		Query:    "s=<svg onload=alert(1)>",
	}
	ins.EvaluatePostResponse(rr, 200, "text/html; charset=utf-8", `<html><body>Search: <svg onload=alert(1)></body></html>`)
	if atomic.LoadInt32(&reflectedTriggered) != 1 {
		t.Fatalf("expected reflected_payload incident to fire, got %d", reflectedTriggered)
	}

	// Test LogWatcher tailing an access log line matching a rule
	engine.AddRuleImmediate(shared.WAFRule{
		ID: "r_lfi", Name: "LFI", Category: "lfi", Severity: "high",
		TargetField: "any", Pattern: `/etc/passwd`, IsRegex: false, Action: "block", Enabled: true,
	})
	logFile := filepath.Join(t.TempDir(), "access.log")
	_ = os.WriteFile(logFile, []byte(""), 0644)

	lw := NewLogWatcher([]string{logFile}, ins)
	stopCh := make(chan struct{})
	defer close(stopCh)
	lw.Start(stopCh)

	time.Sleep(100 * time.Millisecond)
	f, err := os.OpenFile(logFile, os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString(`203.0.113.55 - - [08/Dec/2026:20:00:00 +0700] "GET /?file=../../etc/passwd HTTP/1.1" 200 1234 "-" "curl/8.0"` + "\n")
	_ = f.Close()

	for i := 0; i < 20; i++ {
		if atomic.LoadInt32(&logTraffic) >= 1 {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if atomic.LoadInt32(&logTraffic) < 1 {
		t.Fatalf("expected LogWatcher to detect LFI line, got %d events", logTraffic)
	}

	// Verify FirewallBlocker safety rules
	fb := NewFirewallBlocker(true)
	if fb.isSafeBanTarget("127.0.0.1") || fb.isSafeBanTarget("192.168.1.10") || !fb.isSafeBanTarget("203.0.113.55") {
		t.Fatal("unexpected FirewallBlocker IP safety result")
	}
}

func TestOpenBasedirSelectsSafeSensorPath(t *testing.T) {
	lists := [][]string{{"/var/www/cawantua.net/public", "/tmp"}}
	if isPathAllowedByAllBasedirs("/usr/local/share/waffer/waffer-sensor.php", lists) {
		t.Fatal("expected /usr/local/share/waffer to be rejected by open_basedir")
	}
	chosen := chooseSensorScriptPath("/var/www/cawantua.net/public", lists)
	if !strings.HasPrefix(chosen, "/var/www/cawantua.net/public") && !strings.HasPrefix(chosen, "/usr/share/php") {
		t.Fatalf("expected sensor path inside allowed open_basedir, got %s", chosen)
	}
}

func TestCSTIAndEvasionSuspectSelfHardening(t *testing.T) {
	engine := NewRuleEngine()
	var reflectedCount int32
	var evasionCount int32
	var monitoredTraffic int32

	ins := NewInspector("agt_csti", "auto", engine,
		func(ev shared.TrafficEvent) {
			if ev.Action == "monitored" && ev.Category == "evasion_suspect" {
				atomic.AddInt32(&monitoredTraffic, 1)
			}
		},
		func(inc shared.BypassIncident) {
			if inc.TriggerType == "reflected_payload" {
				atomic.AddInt32(&reflectedCount, 1)
			}
			if inc.TriggerType == "evasion_suspect" {
				atomic.AddInt32(&evasionCount, 1)
			}
		},
		nil,
	)

	// 1. Reflected CSTI in HTML 200 OK -> triggers reflected_payload
	ins.EvaluatePostResponse(
		RecentRequest{ReqID: "c1", SourceIP: "198.51.100.10", Method: "GET", Path: "/", Query: "q={{constructor.constructor('alert(1)')()}}"},
		200, "text/html", `<html><body>Result: {{constructor.constructor('alert(1)')()}}</body></html>`,
	)
	if atomic.LoadInt32(&reflectedCount) != 1 {
		t.Fatalf("expected reflected_payload for CSTI, got %d", reflectedCount)
	}

	// 2. Unreflected CSTI evasion payload in 200 OK -> triggers evasion_suspect + monitored traffic log
	ins.EvaluatePostResponse(
		RecentRequest{ReqID: "c2", SourceIP: "198.51.100.11", Method: "GET", Path: "/api/test", Query: "q={{7*7}}"},
		200, "application/json", `{"ok":true}`,
	)
	if atomic.LoadInt32(&evasionCount) != 1 || atomic.LoadInt32(&monitoredTraffic) != 1 {
		t.Fatalf("expected evasion_suspect=1 and monitoredTraffic=1, got %d / %d", evasionCount, monitoredTraffic)
	}
}

func TestAllowlistGateShadowModeAndCircuitBreaker(t *testing.T) {
	engine := NewRuleEngine()
	engine.SetAllowlist(shared.AllowlistConfig{
		CIDRs:        []string{"10.50.0.0/16"},
		PathPrefixes: []string{"/api/webhooks/"},
	})
	engine.UpdateRules("h1", []shared.WAFRule{
		{
			ID: "r_shadow", Name: "Shadow AI Rule", Category: "self_hardened", Severity: "high",
			Source: "ai_self_hardening", TargetField: "query", Pattern: "SHADOW_TEST",
			IsRegex: false, Action: "shadow", Enabled: true, Version: 1,
		},
		{
			ID: "r_ai_block", Name: "Enforced AI Rule", Category: "self_hardened", Severity: "high",
			Source: "ai_self_hardening", TargetField: "query", Pattern: "TRIP_CB",
			IsRegex: false, Action: "block", Enabled: true, Version: 2,
		},
	})

	var shadowLogged int32
	var cbTripped int32
	var lastField string

	ins := NewInspector("agt_guard", "auto", engine,
		func(ev shared.TrafficEvent) {
			if ev.Action == "shadow" {
				atomic.AddInt32(&shadowLogged, 1)
				lastField = ev.MatchedField
			}
		}, nil, nil,
	)
	ins.SetCircuitBreakHook(func(ruleID, reason string) {
		if ruleID == "r_ai_block" {
			atomic.AddInt32(&cbTripped, 1)
		}
	})

	// 1. Allowlist Gate bypasses all WAF rules
	if blocked, _ := ins.InspectPre(RecentRequest{SourceIP: "10.50.1.9", Method: "POST", Path: "/login", Query: "q=TRIP_CB"}, false); blocked {
		t.Fatal("expected allowlisted CIDR to bypass WAF")
	}
	if blocked, _ := ins.InspectPre(RecentRequest{SourceIP: "198.51.100.8", Method: "POST", Path: "/api/webhooks/stripe", Query: "q=TRIP_CB"}, false); blocked {
		t.Fatal("expected allowlisted webhook path to bypass WAF")
	}

	// 2. Shadow rule logs 'shadow' with decision record, does NOT block
	if blocked, _ := ins.InspectPre(RecentRequest{SourceIP: "198.51.100.9", Method: "GET", Path: "/search", Query: "q=SHADOW_TEST"}, false); blocked {
		t.Fatal("shadow rule must not block live request")
	}
	if atomic.LoadInt32(&shadowLogged) != 1 || lastField != "query" {
		t.Fatalf("expected shadow event logged with matched_field=query, got count=%d field=%s", shadowLogged, lastField)
	}

	// 3. Circuit Breaker trips after 25 blocks in 60s and demotes rule locally to shadow
	for i := 0; i < 25; i++ {
		blocked, _ := ins.InspectPre(RecentRequest{SourceIP: "198.51.100.20", Method: "GET", Path: "/search", Query: "q=TRIP_CB"}, false)
		if !blocked {
			t.Fatalf("expected block on hit #%d before circuit breaker trips", i+1)
		}
	}
	time.Sleep(25 * time.Millisecond)
	if atomic.LoadInt32(&cbTripped) != 1 {
		t.Fatalf("expected circuit breaker to trip once, got %d", cbTripped)
	}
	if blocked, _ := ins.InspectPre(RecentRequest{SourceIP: "198.51.100.20", Method: "GET", Path: "/search", Query: "q=TRIP_CB"}, false); blocked {
		t.Fatal("expected demoted rule to act as shadow after circuit breaker tripped")
	}
}

func TestTrafficCaptureFullHeadersAndResponse(t *testing.T) {
	hdrs := make(http.Header)
	hdrs.Set("Host", "example.com")
	hdrs.Set("Authorization", "Bearer secret-token-123")
	hdrs.Set("Cookie", "session=topsecret")
	hdrs.Set("X-Long-Header", strings.Repeat("A", 800))

	flat := flattenHeaders(hdrs)
	if !strings.Contains(flat, "Authorization: [REDACTED]") || !strings.Contains(flat, "Cookie: [REDACTED]") {
		t.Fatalf("expected sensitive headers redacted cleanly, got: %s", flat)
	}
	if !strings.Contains(flat, strings.Repeat("A", 750)) {
		t.Fatalf("expected full header length > 600 chars preserved, got len=%d", len(flat))
	}

	engine := NewRuleEngine()
	engine.UpdateRules("h1", []shared.WAFRule{
		{
			ID: "r_blk", Name: "Block SQLi", Category: "sqli", Severity: "high",
			TargetField: "query", Pattern: "UNION SELECT", IsRegex: false, Action: "block", Enabled: true,
		},
	})

	var captured []shared.TrafficEvent
	ins := NewInspector("agt_hdr", "auto", engine, func(ev shared.TrafficEvent) {
		captured = append(captured, ev)
	}, func(shared.BypassIncident) {}, nil)

	blocked, _ := ins.InspectPre(RecentRequest{
		SourceIP:      "203.0.113.5",
		Method:        "GET",
		Path:          "/items",
		Query:         "id=1 UNION SELECT 2",
		HeadersSample: flat,
	}, false)
	if !blocked || len(captured) != 1 {
		t.Fatalf("expected blocked traffic event captured, blocked=%v count=%d", blocked, len(captured))
	}
	if !strings.Contains(captured[0].ResponseHeaders, "403 Forbidden") || !strings.Contains(captured[0].ResponseSample, "Waffer Agentic WAF") {
		t.Fatalf("expected block response headers & body captured, got hdrs=%q body=%q", captured[0].ResponseHeaders, captured[0].ResponseSample)
	}

	ins.EvaluatePostResponseDetailed(RecentRequest{
		SourceIP:      "203.0.113.6",
		Method:        "POST",
		Path:          "/calc",
		BodySample:    "expr={{constructor.constructor('alert(1)')()}}",
		HeadersSample: flat,
	}, 200, "Content-Type: text/html\nX-App: test", "text/html", "<html>49</html>")

	if len(captured) != 2 || !strings.Contains(captured[1].ResponseHeaders, "X-App: test") || captured[1].ResponseSample != "<html>49</html>" {
		t.Fatalf("expected post-response headers and body captured on evasion traffic event, got %+v", captured)
	}
}

func TestBehavioralAgenticReconAndUARotation(t *testing.T) {
	eng := NewRuleEngine()
	var events []shared.TrafficEvent
	var offenses int32

	ins := NewInspector("agt_beh", "auto", eng,
		func(ev shared.TrafficEvent) { events = append(events, ev) },
		func(shared.BypassIncident) {},
		nil,
	)
	ins.SetOffenseHook(func(ip, sev string) {
		atomic.AddInt32(&offenses, 1)
	})

	// 1. 25 static assets should NEVER trigger behavioral recon alerts
	for i := 0; i < 25; i++ {
		if blocked, _ := ins.InspectPre(RecentRequest{
			SourceIP:  "198.51.100.1",
			Method:    "GET",
			Path:      fmt.Sprintf("/assets/app-%d.js", i),
			UserAgent: "Mozilla/5.0",
		}, false); blocked {
			t.Fatal("static assets must not trigger recon burst")
		}
	}
	if len(events) != 0 {
		t.Fatalf("expected 0 events for static asset loads, got %+v", events)
	}

	// 2. Rapid UA rotation (5 distinct UAs from one IP) -> behavior_ua_rotation
	for i := 0; i < 5; i++ {
		ins.InspectPre(RecentRequest{
			SourceIP:  "198.51.100.2",
			Method:    "GET",
			Path:      "/",
			UserAgent: fmt.Sprintf("CustomAgent/%d.0", i),
		}, false)
	}
	if len(events) != 1 || events[0].RuleID != "behavior_ua_rotation" || atomic.LoadInt32(&offenses) < 1 {
		t.Fatalf("expected behavior_ua_rotation + offense hook, got events=%+v offenses=%d", events, offenses)
	}

	// 3. Machine-speed dynamic path enumeration burst (20 distinct paths in <20s) -> behavior_recon_burst
	for i := 0; i < 20; i++ {
		ins.InspectPre(RecentRequest{
			SourceIP:  "198.51.100.3",
			Method:    "GET",
			Path:      fmt.Sprintf("/api/v1/probe-%d", i),
			UserAgent: "Mozilla/5.0",
		}, false)
	}
	if len(events) != 2 || events[1].RuleID != "behavior_recon_burst" {
		t.Fatalf("expected behavior_recon_burst, got events=%+v", events)
	}

	// 4. Rapid 404/401 probe storm (12 distinct 404 paths in <25s) -> behavior_404_probe_storm
	for i := 0; i < 12; i++ {
		ins.EvaluatePostResponseDetailed(RecentRequest{
			SourceIP:  "198.51.100.4",
			Method:    "GET",
			Path:      fmt.Sprintf("/hidden-%d", i),
			UserAgent: "Mozilla/5.0",
		}, 404, "Content-Type: text/html", "text/html", "404 Not Found")
	}
	if len(events) != 3 || events[2].RuleID != "behavior_404_probe_storm" {
		t.Fatalf("expected behavior_404_probe_storm, got events=%+v", events)
	}
}

func TestSensorServerFallbackWhenDefaultPortBusy(t *testing.T) {
	busy, err := net.Listen("tcp", "127.0.0.1:19876")
	if err == nil {
		defer busy.Close()
	}

	stopCh := make(chan struct{})
	defer close(stopCh)

	srv := NewSensorServer("", nil)
	if err := srv.Start(stopCh); err != nil {
		t.Fatalf("expected sensor fallback bind to succeed, got %v", err)
	}
	if srv.Endpoint() == "" {
		t.Fatalf("expected non-empty sensor endpoint")
	}
}

func TestFormURLEncodedStoredXSSBlockedInProxyAndSensor(t *testing.T) {
	eng := NewRuleEngine()
	eng.UpdateRules("h1", []shared.WAFRule{
		{
			ID:          "rule_builtin_xss",
			Name:        "XSS Script, Event & URI Injection",
			Category:    "xss",
			Severity:    "medium",
			TargetField: "any",
			Pattern:     `(?i)(<\s*/?\s*(?:script|iframe|object|embed|applet)\b|<[a-z]{1,16}(?:\s|/|%2f)[^>]{0,220}\bon(?:abort|animation\w*|begin|error|focus\w*|load\w*|start|toggle)\s*=)`,
			IsRegex:     true,
			Action:      "block",
			Enabled:     true,
		},
	})

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusFound)
	}))
	defer upstream.Close()

	pw, err := NewProxyWAF("agt_wp", "auto", upstream.URL, eng, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}

	formPayloads := []string{
		"author=tester&comment=%3Cscript%3Ealert%281%29%3C%2Fscript%3E&comment_post_ID=2",
		"author=tester&comment=%3Cimg+src%3Dx+onerror%3Dalert%281%29%3E&comment_post_ID=2",
		"author=tester&comment=%25253Cscript%25253Ealert%281%29%25253C%25252Fscript%25253E&comment_post_ID=2",
	}
	for _, fp := range formPayloads {
		req := httptest.NewRequest(http.MethodPost, "/wp-comments-post.php", strings.NewReader(fp))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.RemoteAddr = "203.0.113.77:51234"
		rec := httptest.NewRecorder()
		pw.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("expected ProxyWAF to block URL-encoded WordPress comment XSS (%s), got status %d", fp, rec.Code)
		}
	}

	// Verify PHP SensorServer path (http_build_query($_POST)) blocks the same encoded payload
	ins := NewInspector("agt_wp", "auto", eng, nil, nil, nil)
	srv := NewSensorServer("127.0.0.1:0", ins)
	stopCh := make(chan struct{})
	defer close(stopCh)
	if err := srv.Start(stopCh); err != nil {
		t.Fatal(err)
	}

	conn, err := net.Dial("tcp", srv.Endpoint())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	msg := sensorMessage{
		Phase:  "pre",
		ReqID:  "req_wp_1",
		IP:     "203.0.113.77",
		Method: "POST",
		URI:    "/wp-comments-post.php",
		Body:   formPayloads[1],
	}
	b, _ := json.Marshal(msg)
	_, _ = conn.Write(append(b, '\n'))

	var rep sensorReply
	if err := json.NewDecoder(conn).Decode(&rep); err != nil {
		t.Fatalf("decode sensor reply: %v", err)
	}
	if rep.Action != "block" {
		t.Fatalf("expected PHP SensorServer to block URL-encoded POST XSS, got %+v", rep)
	}
}

func TestRenderedWebContentMonitorsStoredJudolAndXSS(t *testing.T) {
	eng := NewRuleEngine()
	var findings []shared.Finding
	var traffics []shared.TrafficEvent
	var incidents int32

	ins := NewInspector("agt_web", "auto", eng,
		func(ev shared.TrafficEvent) { traffics = append(traffics, ev) },
		func(shared.BypassIncident) { atomic.AddInt32(&incidents, 1) },
		nil,
	)
	ins.SetFindingHook(func(f shared.Finding) {
		findings = append(findings, f)
	})

	// 1. Clean GET article page with benign gaming terms must produce zero findings
	ins.EvaluatePostResponseDetailed(RecentRequest{
		SourceIP: "198.51.100.20",
		Method:   "GET",
		Path:     "/review-protocol-zero/",
	}, 200, "Content-Type: text/html", "text/html", "<html><body><p>Game seru dengan mekanik bola dan slot inventori yang rapi.</p><script src=\"/app.js\"></script></body></html>")
	if len(findings) != 0 || len(traffics) != 0 {
		t.Fatalf("expected zero alerts for clean HTML page, got findings=%+v traffics=%+v", findings, traffics)
	}

	// 2. Stored judi bola spam rendered from DB on any page must raise Finding + monitored Traffic, without blocking GET visitors
	ins.EvaluatePostResponseDetailed(RecentRequest{
		SourceIP: "198.51.100.21",
		Method:   "GET",
		Path:     "/review-protocol-zero/",
	}, 200, "Content-Type: text/html", "text/html", "<html><body><div class='comment'>Daftar situs judi bola resmi mix parlay terpercaya</div></body></html>")

	// 3. Stored XSS already saved in DB rendered on another page
	ins.EvaluatePostResponseDetailed(RecentRequest{
		SourceIP: "198.51.100.22",
		Method:   "GET",
		Path:     "/rekap-final/",
	}, 200, "Content-Type: text/html", "text/html", "<html><body><div class='comment'><img src=x onerror=alert(1)></div></body></html>")

	if len(findings) != 2 {
		t.Fatalf("expected 2 findings for stored judol + XSS rendered content, got %+v", findings)
	}
	if findings[0].Category != "judol" || findings[1].Category != "xss" {
		t.Fatalf("unexpected finding categories: %+v", findings)
	}
	if len(traffics) != 2 || traffics[0].RuleID != "response_judol_content" || traffics[1].RuleID != "response_stored_xss" {
		t.Fatalf("expected 2 monitored response content traffic events, got %+v", traffics)
	}
	if atomic.LoadInt32(&incidents) != 0 {
		t.Fatalf("expected 0 bypass incidents (do not auto-block public GET routes for stored defacement), got %d", incidents)
	}
}

func TestFrameworkAgnosticJSONEscapesAndLaravelSubdirPHP(t *testing.T) {
	// 1. JSON API payload using Unicode escapes (\u003cscript\u003e) must be caught regardless of framework
	eng := NewRuleEngine()
	eng.UpdateRules("h_json", []shared.WAFRule{
		{
			ID: "rule_builtin_xss", Name: "XSS Script, Event & URI Injection", Category: "xss",
			Severity: "high", TargetField: "any", Pattern: `(?i)<\s*/?\s*script\b`, IsRegex: true, Action: "block", Enabled: true,
		},
	})
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"comments":["Daftar situs judi bola resmi"]}`))
	}))
	defer upstream.Close()

	pw, err := NewProxyWAF("agt_api", "auto", upstream.URL, eng, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/comments", strings.NewReader(`{"text":"\u003cscript\u003ealert(1)\u003c/script\u003e"}`))
	req.Header.Set("Content-Type", "application/json")
	req.RemoteAddr = "203.0.113.99:4411"
	rec := httptest.NewRecorder()
	pw.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected JSON unicode-escaped XSS to be blocked with 403, got %d", rec.Code)
	}

	// 2. Headless JSON API GET response carrying stored judol must also trigger finding + monitored event
	var jsonFindings []shared.Finding
	pw.inspector.SetFindingHook(func(f shared.Finding) { jsonFindings = append(jsonFindings, f) })
	getReq := httptest.NewRequest(http.MethodGet, "/api/v1/comments", nil)
	getReq.RemoteAddr = "198.51.100.30:4422"
	getRec := httptest.NewRecorder()
	pw.ServeHTTP(getRec, getReq)
	if getRec.Code != http.StatusOK || len(jsonFindings) != 1 || jsonFindings[0].Category != "judol" {
		t.Fatalf("expected JSON API stored judol response to emit 1 judol finding with 200 OK, got status=%d findings=%+v", getRec.Code, jsonFindings)
	}

	// 3. Nested framework directory (e.g. Laravel public/index.php) must expand to provision public/.user.ini
	appRoot := t.TempDir()
	pubDir := filepath.Join(appRoot, "public")
	if err := os.MkdirAll(pubDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pubDir, "index.php"), []byte("<?php echo 'ok';"), 0644); err != nil {
		t.Fatal(err)
	}
	expanded := expandPHPWebroots([]string{appRoot})
	foundPub := false
	for _, dir := range expanded {
		if filepath.Clean(dir) == filepath.Clean(pubDir) && looksLikePHPWebroot(dir) {
			foundPub = true
		}
	}
	if !foundPub {
		t.Fatalf("expected expandPHPWebroots + looksLikePHPWebroot to detect nested public/index.php in %v", expanded)
	}
}

func TestJudolNormalizerAndHybridClassifier(t *testing.T) {
	eng := NewRuleEngine()
	eng.UpdateRules("h_judol", []shared.WAFRule{
		{
			ID:          "rule_builtin_judol_spam",
			Name:        "Online Gambling (Judol / Judi Bola) Spam Injection",
			Category:    "judol",
			Severity:    "medium",
			TargetField: "any",
			Pattern:     `(?i)\b(?:judi\s*bola|slot\s*gacor|anti\s*rungkad|scatter\s*hitam)\b`,
			IsRegex:     true,
			Action:      "block",
			Enabled:     true,
		},
	})
	var events []shared.TrafficEvent
	ins := NewInspector("agt_judol", "auto", eng, func(ev shared.TrafficEvent) {
		events = append(events, ev)
	}, nil, nil)

	// 1. Unicode homoglyph + zero-width + leetspeak obfuscated spam must be caught via rule normalization
	if blocked, _ := ins.InspectPre(RecentRequest{
		SourceIP:   "203.0.113.10",
		Method:     "POST",
		Path:       "/wp-comments-post.php",
		BodySample: "comment=𝐆𝐀\u200b𝐂𝐎𝐑𝟕𝟕 b0nu5 n3w m3mb3r 150% 4nt1 rungk4d",
	}, false); !blocked {
		t.Fatal("expected Unicode homoglyph + leetspeak obfuscated judol comment to be blocked")
	}

	// 1b. Pentest G-03 leetspeak, G-04 single/double-spaced obfuscation, and fullwidth Unicode judol
	for _, obf := range []string{
		"comment=G4C0R77 b0nus new m3mb3r 150% k1ik b10",
		"comment=G4C0R77 b0nus n3w m3mb3r",
		"comment=G A C O R 7 7  b o n u s  n e w  m e m b e r  k l i k  b i o",
		"comment=G A C O R 7 7 b o n u s n e w m e m b e r",
		"comment=ＧＡＣＯＲ７７ ｂｏｎｕｓ",
		"comment=d4ft4r s3k4r4ng",
	} {
		if blocked, rule := ins.InspectPre(RecentRequest{
			SourceIP:   "203.0.113.12",
			Method:     "POST",
			Path:       "/wp-comments-post.php",
			BodySample: obf,
		}, false); !blocked || rule.Category != "judol" {
			t.Fatalf("expected obfuscated judol %q to be blocked, got blocked=%v rule=%+v", obf, blocked, rule)
		}
	}

	// 2. Sneaky conversational dataset-style brand spam without explicit 'slot'/'judi' keywords
	sneakyPayloads := []string{
		"comment=berani coba procuan178 jawabannya modal tipis tapi bisa dapat hasil manis",
		"comment=semoga rejekinya nular boss main di petir94",
		"comment=ZEUS29 gacor parah min wd 5jt langsung cair",
	}
	for _, p := range sneakyPayloads {
		if blocked, rule := ins.InspectPre(RecentRequest{
			SourceIP:   "203.0.113.11",
			Method:     "POST",
			Path:       "/api/comments",
			BodySample: p,
		}, false); !blocked || rule.Category != "judol" {
			t.Fatalf("expected hybrid classifier to block sneaky judol %q, got blocked=%v rule=%+v", p, blocked, rule)
		}
	}

	// 2b. Modern brand-name + fancy Unicode + emoji spam (search & comment form)
	modernSpamPayloads := []string{
		"𝐈𝐍𝐓€𝐑𝐖𝐈𝐍_✭❤️ kehadiranmu selalu ada",
		"dikaasi JP paus @YAYAWIN38 ⚡",
		"veryy_good bestiee💕💕WAWAWIN68🙄🙄",
		"ꜱᴀɴɢʀᴀᴊᴏ tetap pilihan",
		"Kumis5l0t Meledak terus",
		"@MACANPLAY Gasskeun lagih",
		"Gara gw main di Medeᔰᗱ, sekarang terwujud juga impian gw",
	}
	for _, p := range modernSpamPayloads {
		if blocked, rule := ins.InspectPre(RecentRequest{
			SourceIP:   "203.0.113.15",
			Method:     "POST",
			Path:       "/wp-comments-post.php",
			BodySample: "comment=" + p + "&author=user1&email=user1@example.com&comment_post_ID=1",
		}, false); !blocked || rule.Category != "judol" {
			t.Fatalf("expected modern brand spam %q in comment form to be blocked, got blocked=%v rule=%+v", p, blocked, rule)
		}
	}

	// 3. Clean business/tech/gaming/social traffic must NEVER be blocked
	cleanPayloads := []string{
		"comment=deposit minimal 50rb untuk member baru toko online kami",
		"comment=Review Protocol Zero bagus, mekanik bola dan slot inventori mantap!",
		"comment=Pakai php82, nginx, dan docker compose port8080 di server linux",
		"comment=Silakan daftar sekarang untuk mengikuti webinar <user@example.com>",
		"comment=Mantap banget artikelnya kak! 🔥👍 sangat membantu untuk belajar golang&author=Budi&email=budi@example.com&comment_post_ID=12",
		"comment=Terima kasih @admin sudah balas tiket support #1234 dengan cepat&author=Siti&email=siti@example.com",
		"comment=Update v2026 rilis hari ini, perbaikan bug pada modul autentikasi oauth2&author=Dev",
	}
	for _, p := range cleanPayloads {
		if blocked, rule := ins.InspectPre(RecentRequest{
			SourceIP:   "198.51.100.40",
			Method:     "POST",
			Path:       "/wp-comments-post.php",
			BodySample: p,
		}, false); blocked {
			t.Fatalf("clean web comment %q was falsely blocked by %+v", p, rule)
		}
	}
}

func TestJudolDatasetCoverage(t *testing.T) {
	f, err := os.Open("../../data/judol-dataset.csv")
	if err != nil {
		t.Skipf("dataset not present: %v", err)
	}
	defer f.Close()
	r := csv.NewReader(f)
	records, err := r.ReadAll()
	if err != nil {
		t.Fatalf("read csv: %v", err)
	}
	var spamTotal, spamBlocked, cleanTotal, cleanBlocked int
	for _, row := range records[1:] {
		if len(row) < 2 {
			continue
		}
		res := EvaluateJudolScore(row[0])
		if strings.TrimSpace(row[1]) == "1" {
			spamTotal++
			if res.Verdict == "block" {
				spamBlocked++
			}
		} else {
			cleanTotal++
			if res.Verdict == "block" {
				cleanBlocked++
			}
		}
	}
	recall := float64(spamBlocked) / float64(spamTotal)
	fpr := float64(cleanBlocked) / float64(cleanTotal)
	t.Logf("Go EvaluateJudolScore on dataset: spam_blocked=%d/%d (%.1f%%), clean_fp=%d/%d (%.1f%%)",
		spamBlocked, spamTotal, recall*100, cleanBlocked, cleanTotal, fpr*100)
	if recall < 0.90 {
		t.Fatalf("expected spam recall >= 90%%, got %.1f%% (%d/%d)", recall*100, spamBlocked, spamTotal)
	}
	if fpr > 0.03 {
		t.Fatalf("expected clean FPR <= 3%%, got %.1f%% (%d/%d)", fpr*100, cleanBlocked, cleanTotal)
	}
}

func TestShadowRuleNeverShadowsBlockRule(t *testing.T) {
	eng := NewRuleEngine()
	// Put a newer shadow rule BEFORE active block rules (as ORDER BY created_at DESC sends)
	eng.UpdateRules("h_shadow_order", []shared.WAFRule{
		{
			ID: "rule_ai_shadow_xss", Name: "Shadow XSS Probe", Category: "xss",
			Severity: "high", Source: "ai_self_hardening", TargetField: "query",
			Pattern: `(?i)<\s*script\b[^>]*>`, IsRegex: true, Action: "shadow", Enabled: true,
		},
		{
			ID: "rule_builtin_xss", Name: "XSS Script, Event & URI Injection", Category: "xss",
			Severity: "high", Source: "builtin", TargetField: "any",
			Pattern: `(?i)<\s*/?\s*script\b`, IsRegex: true, Action: "block", Enabled: true,
		},
		{
			ID: "rule_builtin_scanner_ua", Name: "Automated Scanner UA", Category: "scanner",
			Severity: "medium", Source: "builtin", TargetField: "user_agent",
			Pattern: `(?i)\bsqlmap\b`, IsRegex: true, Action: "block", Enabled: true,
		},
	})

	// Also add an immediate shadow rule matching the same query
	eng.AddRuleImmediate(shared.WAFRule{
		ID: "rule_ai_immediate_shadow", Name: "Immediate Shadow", Category: "xss",
		Severity: "high", Source: "ai_self_hardening", TargetField: "query",
		Pattern: `(?i)alert\(1\)`, IsRegex: true, Action: "shadow", Enabled: true,
	})

	ins := NewInspector("agt_shadow", "auto", eng, nil, nil, nil)
	blocked, rule := ins.InspectPre(RecentRequest{
		SourceIP:  "1.2.3.4",
		Method:    "GET",
		Path:      "/",
		Query:     "s=<script>alert(1)</script>",
		UserAgent: "sqlmap/1.8",
	}, false)
	if !blocked || rule.Action != "block" {
		t.Fatalf("expected active block rule to win over shadow rules, got blocked=%v rule=%+v", blocked, rule)
	}
}

func TestScannerPerformanceAndCacheAccuracy(t *testing.T) {
	dir := t.TempDir()
	cleanPHP := strings.Repeat("<?php // wordpress benign helper line\n$x = 1 + 2;\n", 40)
	for i := 0; i < 200; i++ {
		name := filepath.Join(dir, fmt.Sprintf("module_%03d.php", i))
		if err := os.WriteFile(name, []byte(cleanPHP), 0644); err != nil {
			t.Fatal(err)
		}
	}
	// Large minified JS bundle must skip heavy normalization without blocking
	minJS := strings.Repeat("var a=1;function f(){return 42;}", 500)
	if err := os.WriteFile(filepath.Join(dir, "vendor.min.js"), []byte(minJS), 0644); err != nil {
		t.Fatal(err)
	}
	// Obfuscated judol on line 3
	judolFile := filepath.Join(dir, "promo.php")
	if err := os.WriteFile(judolFile, []byte("<?php\n$ok = true;\necho 'S10t G4c0r H4r1 1n1';\n"), 0644); err != nil {
		t.Fatal(err)
	}

	sc := NewScanner(2048, 2)
	t0 := time.Now()
	_, findings1 := sc.EnumerateAndScan("agt_perf", []string{dir}, nil)
	d1 := time.Since(t0)
	if len(findings1) != 1 || findings1[0].Category != "judol" || findings1[0].LineNumber != 3 {
		t.Fatalf("expected 1 judol finding on line 3, got %+v", findings1)
	}
	if d1 > 5*time.Second {
		t.Fatalf("expected fast initial scan (<5s for 202 files), took %v", d1)
	}

	// Second run on unchanged files should hit cache in sub-second
	t1 := time.Now()
	_, findings2 := sc.EnumerateAndScan("agt_perf", []string{dir}, nil)
	d2 := time.Since(t1)
	if len(findings2) != 1 || d2 > 2*time.Second {
		t.Fatalf("expected fast cached rescan preserving finding, took %v findings=%+v", d2, findings2)
	}
}
