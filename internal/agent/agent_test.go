package agent

import (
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
		"proxy",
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
