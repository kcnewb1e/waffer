package master

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/waffer/waffer"
	"github.com/waffer/waffer/internal/shared"
)

func TestMasterAgentLifecycleInstallersAndSelfHardening(t *testing.T) {
	tmp := t.TempDir()
	store, err := NewStore(filepath.Join(tmp, "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	_ = store.SetSetting("admin_pass_hash", HashString("secret123"))
	_ = store.SetSetting("public_url", "https://waf.example.com")

	srv, err := NewServer(store, NewAIEngine(), waffer.WebFS, tmp, "testsecret", "https://waf.example.com")
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Router())
	defer ts.Close()

	// 1. Login admin
	loginRes, err := http.Post(ts.URL+"/api/auth/login", "application/json", strings.NewReader(`{"password":"secret123"}`))
	if err != nil || loginRes.StatusCode != 200 {
		t.Fatalf("login failed: %v status=%v", err, loginRes)
	}
	cookies := loginRes.Cookies()
	_ = loginRes.Body.Close()

	// 2. Create unique Agent
	reqCreate, _ := http.NewRequest("POST", ts.URL+"/api/agents", strings.NewReader(`{"name":"web-prod","mode":"proxy","listen_addr":":8080","upstream_url":"http://127.0.0.1:80","watch_paths":["/var/www/html"]}`))
	reqCreate.Header.Set("Content-Type", "application/json")
	for _, c := range cookies {
		reqCreate.AddCookie(c)
	}
	resCreate, err := http.DefaultClient.Do(reqCreate)
	if err != nil || resCreate.StatusCode != 201 {
		t.Fatalf("create agent failed: %v", err)
	}
	var created struct {
		Agent      shared.AgentRecord `json:"agent"`
		Installers map[string]string  `json:"installers"`
	}
	_ = json.NewDecoder(resCreate.Body).Decode(&created)
	_ = resCreate.Body.Close()

	if !strings.Contains(created.Installers["linux_cmd"], "https://waf.example.com/install/") {
		t.Fatalf("unexpected linux installer cmd: %v", created.Installers["linux_cmd"])
	}
	if !strings.Contains(created.Installers["windows_cmd"], ".ps1") {
		t.Fatalf("unexpected windows installer cmd: %v", created.Installers["windows_cmd"])
	}

	// 3. Verify installer script downloads (Linux .sh, Windows .ps1, Windows .bat)
	tok := created.Installers["install_token"]
	for _, suffix := range []string{".sh", ".ps1", ".bat"} {
		r, err := http.Get(ts.URL + "/install/" + tok + suffix)
		if err != nil || r.StatusCode != 200 {
			t.Fatalf("installer %s failed: %v", suffix, err)
		}
		_ = r.Body.Close()
	}

	// 4. Trigger Self-Hardening Incident from Agent -> verify rule created & analytics populated
	_, agentToken, err := store.GetAgentByInstallToken(tok)
	if err != nil {
		t.Fatal(err)
	}

	incBody, _ := json.Marshal(shared.BypassIncident{
		AgentID:        created.Agent.ID,
		TriggerType:    "response_leak",
		SourceIP:       "1.2.3.4",
		Method:         "POST",
		Path:           "/api/login",
		BodySample:     `{"user":"' OR 1=1 --"}`,
		ResponseStatus: 500,
		ResponseSample: "SQL syntax error",
	})
	reqInc, _ := http.NewRequest("POST", ts.URL+"/api/agent/incidents", bytes.NewReader(incBody))
	reqInc.Header.Set("Authorization", "Bearer "+agentToken)
	reqInc.Header.Set("Content-Type", "application/json")
	resInc, err := http.DefaultClient.Do(reqInc)
	if err != nil || resInc.StatusCode != 200 {
		t.Fatalf("incident post failed: %v", err)
	}
	_ = resInc.Body.Close()

	// Check analytics across granularities
	for _, gran := range []string{"hour", "day", "month", "year"} {
		reqA, _ := http.NewRequest("GET", ts.URL+"/api/analytics?granularity="+gran, nil)
		for _, c := range cookies {
			reqA.AddCookie(c)
		}
		resA, err := http.DefaultClient.Do(reqA)
		if err != nil || resA.StatusCode != 200 {
			t.Fatalf("analytics %s failed: %v", gran, err)
		}
		var ar AnalyticsResponse
		_ = json.NewDecoder(resA.Body).Decode(&ar)
		_ = resA.Body.Close()
		if ar.KPI.TotalAgents != 1 || ar.KPI.HardeningRules < 1 || len(ar.TimeSeries) == 0 {
			t.Fatalf("unexpected analytics for %s: %+v", gran, ar.KPI)
		}
	}
}

func TestMasterBulkFindingsAnalyzeAndStatus(t *testing.T) {
	tmp := t.TempDir()
	store, err := NewStore(filepath.Join(tmp, "bulk.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	_ = store.SetSetting("admin_pass_hash", HashString("secret123"))

	// Mock OpenAI-compatible AI endpoint
	aiCalls := 0
	mockAI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		aiCalls++
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"False positive: library JS minified standar."}}]}`))
	}))
	defer mockAI.Close()

	_ = store.SaveAISettings(shared.AISettings{
		Provider: "custom",
		APIKey:   "test-key",
		BaseURL:  mockAI.URL,
		Model:    "gpt-4o-mini",
	})

	ag, err := store.CreateAgent(CreateAgentParams{Name: "blog"})
	if err != nil {
		t.Fatal(err)
	}

	// Two findings with identical (rule + snippet) should deduplicate to 1 AI call
	_ = store.SaveFinding(shared.Finding{
		ID: "fnd_1", AgentID: ag.Agent.ID, Category: "obfuscation", Severity: "high",
		FilePath: "/var/www/a.min.js", RuleMatched: "Hex Blob", Snippet: "String.fromCharCode(1,2,3)", Status: "open",
	})
	_ = store.SaveFinding(shared.Finding{
		ID: "fnd_2", AgentID: ag.Agent.ID, Category: "obfuscation", Severity: "high",
		FilePath: "/var/www/b.min.js", RuleMatched: "Hex Blob", Snippet: "String.fromCharCode(1,2,3)", Status: "open",
	})

	srv, err := NewServer(store, NewAIEngine(), waffer.WebFS, tmp, "sec", "http://localhost:9090")
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Router())
	defer ts.Close()

	loginRes, err := http.Post(ts.URL+"/api/auth/login", "application/json", strings.NewReader(`{"password":"secret123"}`))
	if err != nil {
		t.Fatal(err)
	}
	cookies := loginRes.Cookies()
	_ = loginRes.Body.Close()

	// Bulk AI analyze
	reqAI, _ := http.NewRequest("POST", ts.URL+"/api/findings/bulk-analyze", strings.NewReader(`{"ids":["fnd_1","fnd_2"]}`))
	reqAI.Header.Set("Content-Type", "application/json")
	for _, c := range cookies {
		reqAI.AddCookie(c)
	}
	resAI, err := http.DefaultClient.Do(reqAI)
	if err != nil || resAI.StatusCode != 200 {
		t.Fatalf("bulk-analyze failed: %v %v", err, resAI)
	}
	var aiOut struct {
		OK       bool `json:"ok"`
		Analyzed int  `json:"analyzed"`
		Failed   int  `json:"failed"`
	}
	_ = json.NewDecoder(resAI.Body).Decode(&aiOut)
	_ = resAI.Body.Close()
	if !aiOut.OK || aiOut.Analyzed != 2 || aiOut.Failed != 0 || aiCalls != 1 {
		t.Fatalf("unexpected bulk-analyze result: %+v aiCalls=%d", aiOut, aiCalls)
	}

	// Bulk resolve
	reqSt, _ := http.NewRequest("POST", ts.URL+"/api/findings/bulk-status", strings.NewReader(`{"ids":["fnd_1","fnd_2"],"status":"false_positive"}`))
	reqSt.Header.Set("Content-Type", "application/json")
	for _, c := range cookies {
		reqSt.AddCookie(c)
	}
	resSt, err := http.DefaultClient.Do(reqSt)
	if err != nil || resSt.StatusCode != 200 {
		t.Fatalf("bulk-status failed: %v", err)
	}
	_ = resSt.Body.Close()

	items, _ := store.GetFindingsByIDs([]string{"fnd_1", "fnd_2"})
	for _, it := range items {
		if it.Status != "false_positive" || !strings.Contains(it.AIAnalysis, "False positive") {
			t.Fatalf("expected updated status and AI analysis, got: %+v", it)
		}
	}
}

func TestMasterAutoTriageCacheAndHashReAlert(t *testing.T) {
	tmp := t.TempDir()
	store, err := NewStore(filepath.Join(tmp, "triage.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	_ = store.SetSetting("admin_pass_hash", HashString("secret123"))

	var aiCalls int32
	var aiMode int32 // 0 = benign, 1 = malicious
	mockAI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&aiCalls, 1)
		w.Header().Set("Content-Type", "application/json")
		if atomic.LoadInt32(&aiMode) == 1 {
			_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"{\"verdict\":\"malicious\",\"confidence\":96,\"summary\":\"Skimmer eval disisipkan di file JS.\"}"}}]}`))
			return
		}
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"{\"verdict\":\"benign\",\"confidence\":94,\"summary\":\"Library JS standar tanpa payload berbahaya.\"}"}}]}`))
	}))
	defer mockAI.Close()

	_ = store.SaveAISettings(shared.AISettings{
		Provider:    "custom",
		APIKey:      "test-key",
		BaseURL:     mockAI.URL,
		Model:       "gpt-4o-mini",
		AutoAnalyze: true,
	})

	bundle, err := store.CreateAgent(CreateAgentParams{Name: "blog-auto"})
	if err != nil {
		t.Fatal(err)
	}

	srv, err := NewServer(store, NewAIEngine(), waffer.WebFS, tmp, "sec", "http://localhost:9090")
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Router())
	defer ts.Close()

	postFindings := func(list []shared.Finding) {
		b, _ := json.Marshal(list)
		req, _ := http.NewRequest("POST", ts.URL+"/api/agent/findings", bytes.NewReader(b))
		req.Header.Set("Authorization", "Bearer "+bundle.AgentToken)
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil || resp.StatusCode != 200 {
			t.Fatalf("post findings failed: %v %v", err, resp)
		}
		_ = resp.Body.Close()
	}

	// 1. Ambiguous obfuscation finding with hash_v1 -> auto-triaged to ai_safe
	postFindings([]shared.Finding{
		{
			ID: "fnd_auto_1", AgentID: bundle.Agent.ID, Category: "obfuscation", Severity: "high",
			FilePath: "/var/www/app.min.js", FileHash: "hash_v1", LineNumber: 1,
			RuleMatched: "Hex / CharCode Obfuscated Blob", Snippet: "String.fromCharCode(1,2,3)",
		},
		// Explicit webshell -> must NEVER auto-hide, always stay open!
		{
			ID: "fnd_shell_1", AgentID: bundle.Agent.ID, Category: "webshell", Severity: "critical",
			FilePath: "/var/www/shell.php", FileHash: "shell_h1", LineNumber: 1,
			RuleMatched: "PHP Eval Base64/Inflate Webshell", Snippet: "eval(base64_decode($_POST['x']))",
		},
	})

	// Wait for async autoTriageFinding
	var items []shared.Finding
	for i := 0; i < 60; i++ {
		items, _ = store.GetFindingsByIDs([]string{"fnd_auto_1", "fnd_shell_1"})
		if len(items) == 2 && items[0].Status == "ai_safe" {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if len(items) != 2 || items[0].Status != "ai_safe" || !strings.Contains(items[0].AIAnalysis, "[BENIGN 94%]") {
		t.Fatalf("expected fnd_auto_1 to be ai_safe with BENIGN verdict, got: %+v", items)
	}
	if items[1].Status != "open" {
		t.Fatalf("expected explicit webshell fnd_shell_1 to stay open, got: %s", items[1].Status)
	}

	// 2. Re-scan same file with SAME hash -> must stay ai_safe and NOT trigger extra AI call
	postFindings([]shared.Finding{
		{
			AgentID: bundle.Agent.ID, Category: "obfuscation", Severity: "high",
			FilePath: "/var/www/app.min.js", FileHash: "hash_v1", LineNumber: 1,
			RuleMatched: "Hex / CharCode Obfuscated Blob", Snippet: "String.fromCharCode(1,2,3)",
		},
	})
	time.Sleep(30 * time.Millisecond)
	if atomic.LoadInt32(&aiCalls) != 1 {
		t.Fatalf("expected 1 total AI call after unchanged re-scan, got %d", aiCalls)
	}

	// 3. File tampered (hash_v2) -> must re-open and re-verify via AI!
	atomic.StoreInt32(&aiMode, 1)
	postFindings([]shared.Finding{
		{
			AgentID: bundle.Agent.ID, Category: "obfuscation", Severity: "high",
			FilePath: "/var/www/app.min.js", FileHash: "hash_v2", LineNumber: 1,
			RuleMatched: "Hex / CharCode Obfuscated Blob", Snippet: "eval(String.fromCharCode(1,2,3))",
		},
	})
	for i := 0; i < 60; i++ {
		items, _ = store.GetFindingsByIDs([]string{"fnd_auto_1"})
		if len(items) == 1 && strings.Contains(items[0].AIAnalysis, "[MALICIOUS 96%]") {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if len(items) != 1 || items[0].Status != "open" || !strings.Contains(items[0].AIAnalysis, "[MALICIOUS 96%]") {
		t.Fatalf("expected tampered hash_v2 to re-open with MALICIOUS verdict, got: %+v", items)
	}
}

func TestProductionGuardrailsBudgetKillSwitchAndAuditChain(t *testing.T) {
	// 1. ValidateGeneratedRule rejects overbroad or clean-corpus-matching rules
	inc := shared.BypassIncident{
		AgentID: "agt_1", TriggerType: "response_leak", Method: "POST",
		Path: "/api/comment", Query: "", BodySample: "msg=EXPLOIT_PAYLOAD_99",
	}
	badOverbroad := shared.WAFRule{Pattern: "heartbeat", TargetField: "any", IsRegex: false}
	if ok, _ := ValidateGeneratedRule(badOverbroad, inc); ok {
		t.Fatal("expected rule matching clean corpus 'heartbeat' to be rejected")
	}
	goodRule := shared.WAFRule{Pattern: "EXPLOIT_PAYLOAD_99", TargetField: "body", PathPrefix: "/api/comment", IsRegex: false}
	if ok, reason := ValidateGeneratedRule(goodRule, inc); !ok {
		t.Fatalf("expected valid scoped rule to pass guardrail, got rejection: %s", reason)
	}

	// 2. Budget + Semantic Cache + Shadow Default + Kill Switch + Audit Log Chain
	tmp := t.TempDir()
	store, err := NewStore(filepath.Join(tmp, "prod.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	_ = store.SetSetting("admin_pass_hash", HashString("secret123"))

	var aiCalls int32
	mockAI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&aiCalls, 1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"{\"summary\":\"Patch bypass\",\"rule_name\":\"Block Bypass\",\"category\":\"xss\",\"severity\":\"high\",\"target_field\":\"query\",\"path_prefix\":\"/search\",\"pattern\":\"BYPASS_TOK_1\",\"is_regex\":false,\"reason\":\"blocks payload\"}"}}]}`))
	}))
	defer mockAI.Close()

	_ = store.SaveAISettings(shared.AISettings{
		Provider:       "custom",
		APIKey:         "test-key",
		BaseURL:        mockAI.URL,
		Model:          "gpt-4o-mini",
		AutoHarden:     true,
		AutoEnforceAI:  false, // Shadow mode by default!
		DailyCallLimit: 1,
	})

	bundle, _ := store.CreateAgent(CreateAgentParams{Name: "prod-web", Mode: "auto"})
	srv, err := NewServer(store, NewAIEngine(), waffer.WebFS, tmp, "sec", "http://localhost:9090")
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Router())
	defer ts.Close()

	postInc := func(path, query string) map[string]any {
		b, _ := json.Marshal(shared.BypassIncident{
			AgentID: bundle.Agent.ID, TriggerType: "reflected_payload",
			SourceIP: "203.0.113.10", Method: "GET", Path: path, Query: query, ResponseStatus: 200,
		})
		req, _ := http.NewRequest("POST", ts.URL+"/api/agent/incidents", bytes.NewReader(b))
		req.Header.Set("Authorization", "Bearer "+bundle.AgentToken)
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil || resp.StatusCode != 200 {
			t.Fatalf("post incident failed: %v %v", err, resp)
		}
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		_ = resp.Body.Close()
		return out
	}

	// Incident 1 consumes the 1/1 daily budget and produces a SHADOW rule
	r1 := postInc("/search", "q=BYPASS_TOK_1")
	ruleObj := r1["rule"].(map[string]any)
	if ruleObj["action"] != "shadow" {
		t.Fatalf("expected AI rule to start in shadow mode, got %v", ruleObj["action"])
	}

	// Incident 2 (same signature) hits semantic_cache -> 0 extra LLM calls
	r2 := postInc("/search", "q=BYPASS_TOK_1")
	if r2["engine_used"] != "semantic_cache" {
		t.Fatalf("expected semantic_cache, got %v", r2["engine_used"])
	}

	// Incident 3 (new path) hits daily budget limit -> deterministic fallback
	r3 := postInc("/other", "q=BYPASS_TOK_2")
	if r3["engine_used"] != "fallback:daily_budget_exhausted" || atomic.LoadInt32(&aiCalls) != 1 {
		t.Fatalf("expected fallback:daily_budget_exhausted with 1 total AI call, got engine=%v calls=%d", r3["engine_used"], aiCalls)
	}

	// Promote rule -> verify Kill Switch forces it back to shadow in RulesHashForAgent
	ruleID := ruleObj["id"].(string)
	_ = store.PromoteRule(ruleID)
	store.RecordAudit("admin", "PROMOTE_RULE", ruleID, "test")

	loginRes, _ := http.Post(ts.URL+"/api/auth/login", "application/json", strings.NewReader(`{"password":"secret123"}`))
	cookies := loginRes.Cookies()
	_ = loginRes.Body.Close()

	reqKS, _ := http.NewRequest("POST", ts.URL+"/api/hardening/kill-switch", strings.NewReader(`{"paused":true}`))
	reqKS.Header.Set("Content-Type", "application/json")
	for _, c := range cookies {
		reqKS.AddCookie(c)
	}
	resKS, err := http.DefaultClient.Do(reqKS)
	if err != nil || resKS.StatusCode != 200 {
		t.Fatalf("kill-switch failed: %v %v", err, resKS)
	}
	_ = resKS.Body.Close()

	_, syncedRules, _, _ := store.RulesHashForAgent(bundle.Agent.ID)
	for _, sr := range syncedRules {
		if sr.ID == ruleID && sr.Action != "shadow" {
			t.Fatalf("expected kill-switch to downgrade %s to shadow, got %s", ruleID, sr.Action)
		}
	}

	// Verify append-only hash-chained audit log integrity
	logs, valid, err := store.ListAuditLogs(50)
	if err != nil || !valid || len(logs) < 2 {
		t.Fatalf("expected valid audit chain with >=2 entries, got valid=%v len=%d err=%v", valid, len(logs), err)
	}
}
