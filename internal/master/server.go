package master

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/waffer/waffer/internal/shared"
)

type Server struct {
	store        *Store
	ai           *AIEngine
	webFS        fs.FS
	downloadsDir string
	sessionKey   string
	defaultPub   string

	sseMu      sync.Mutex
	sseClients map[chan shared.NotificationEvent]struct{}
	aiSem      chan struct{}

	guardMu  sync.Mutex
	ipIncLog map[string][]time.Time
	incCache map[string]cachedRuleResult
}

type cachedRuleResult struct {
	Rule      shared.WAFRule
	Summary   string
	ExpiresAt time.Time
}

func NewServer(store *Store, ai *AIEngine, webEmbed embed.FS, downloadsDir, sessionKey, defaultPublicURL string) (*Server, error) {
	sub, err := fs.Sub(webEmbed, "web")
	if err != nil {
		return nil, err
	}
	if sessionKey == "" {
		saved, _ := store.GetSetting("session_secret")
		if saved == "" {
			saved = RandomHex(32)
			_ = store.SetSetting("session_secret", saved)
		}
		sessionKey = saved
	}
	return &Server{
		store:        store,
		ai:           ai,
		webFS:        sub,
		downloadsDir: downloadsDir,
		sessionKey:   sessionKey,
		defaultPub:   strings.TrimRight(defaultPublicURL, "/"),
		sseClients:   make(map[chan shared.NotificationEvent]struct{}),
		aiSem:        make(chan struct{}, 2),
		ipIncLog:     make(map[string][]time.Time),
		incCache:     make(map[string]cachedRuleResult),
	}, nil
}

func (s *Server) Router() http.Handler {
	mux := http.NewServeMux()

	// Auth
	mux.HandleFunc("GET /api/health", s.handleHealth)
	mux.HandleFunc("GET /api/auth/status", s.handleAuthStatus)
	mux.HandleFunc("POST /api/auth/setup", s.handleAuthSetup)
	mux.HandleFunc("POST /api/auth/login", s.handleAuthLogin)
	mux.HandleFunc("POST /api/auth/logout", s.handleAuthLogout)

	// Agent protocol endpoints (Bearer agent_token)
	mux.HandleFunc("POST /api/agent/heartbeat", s.withAgentAuth(s.handleAgentHeartbeat))
	mux.HandleFunc("POST /api/agent/enumeration", s.withAgentAuth(s.handleAgentEnumeration))
	mux.HandleFunc("POST /api/agent/findings", s.withAgentAuth(s.handleAgentFindings))
	mux.HandleFunc("POST /api/agent/traffic", s.withAgentAuth(s.handleAgentTraffic))
	mux.HandleFunc("POST /api/agent/incidents", s.withAgentAuth(s.handleAgentIncident))
	mux.HandleFunc("POST /api/agent/circuit-break", s.withAgentAuth(s.handleAgentCircuitBreak))

	// Public one-click installer scripts & agent binaries
	mux.HandleFunc("GET /install/{file}", s.handleInstallScript)
	mux.HandleFunc("GET /downloads/{file}", s.handleDownloadBinary)

	// Dashboard API endpoints (Session Cookie)
	mux.HandleFunc("GET /api/analytics", s.withAdminAuth(s.handleAnalytics))
	mux.HandleFunc("GET /api/agents", s.withAdminAuth(s.handleListAgents))
	mux.HandleFunc("POST /api/agents", s.withAdminAuth(s.handleCreateAgent))
	mux.HandleFunc("GET /api/agents/{id}", s.withAdminAuth(s.handleGetAgent))
	mux.HandleFunc("PUT /api/agents/{id}", s.withAdminAuth(s.handleUpdateAgent))
	mux.HandleFunc("POST /api/agents/{id}/scan", s.withAdminAuth(s.handleTriggerScan))
	mux.HandleFunc("DELETE /api/agents/{id}", s.withAdminAuth(s.handleDeleteAgent))

	mux.HandleFunc("GET /api/findings", s.withAdminAuth(s.handleListFindings))
	mux.HandleFunc("POST /api/findings/bulk-status", s.withAdminAuth(s.handleBulkFindingStatus))
	mux.HandleFunc("POST /api/findings/bulk-analyze", s.withAdminAuth(s.handleBulkAnalyzeFindings))
	mux.HandleFunc("POST /api/findings/{id}/status", s.withAdminAuth(s.handleUpdateFindingStatus))
	mux.HandleFunc("POST /api/findings/{id}/analyze", s.withAdminAuth(s.handleAnalyzeFinding))

	mux.HandleFunc("GET /api/traffic", s.withAdminAuth(s.handleListTraffic))
	mux.HandleFunc("POST /api/traffic/{id}/harden", s.withAdminAuth(s.handleManualHardenTraffic))

	mux.HandleFunc("GET /api/rules", s.withAdminAuth(s.handleListRules))
	mux.HandleFunc("POST /api/rules", s.withAdminAuth(s.handleCreateRule))
	mux.HandleFunc("POST /api/rules/{id}/toggle", s.withAdminAuth(s.handleToggleRule))
	mux.HandleFunc("POST /api/rules/{id}/promote", s.withAdminAuth(s.handlePromoteRule))
	mux.HandleFunc("POST /api/rules/{id}/demote", s.withAdminAuth(s.handleDemoteRule))
	mux.HandleFunc("DELETE /api/rules/{id}", s.withAdminAuth(s.handleDeleteRule))
	mux.HandleFunc("POST /api/hardening/kill-switch", s.withAdminAuth(s.handleKillSwitch))
	mux.HandleFunc("GET /api/audit", s.withAdminAuth(s.handleListAudit))

	mux.HandleFunc("GET /api/incidents", s.withAdminAuth(s.handleListIncidents))
	mux.HandleFunc("GET /api/notifications", s.withAdminAuth(s.handleListNotifications))
	mux.HandleFunc("GET /api/events/stream", s.withAdminAuth(s.handleSSE))

	mux.HandleFunc("GET /api/settings", s.withAdminAuth(s.handleGetSettings))
	mux.HandleFunc("PUT /api/settings", s.withAdminAuth(s.handleSaveSettings))
	mux.HandleFunc("POST /api/settings/test-ai", s.withAdminAuth(s.handleTestAI))

	// Embedded Web Dashboard
	fileServer := http.FileServer(http.FS(s.webFS))
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
			return
		}
		path := strings.TrimPrefix(r.URL.Path, "/")
		if path == "" {
			path = "index.html"
		}
		if _, err := fs.Stat(s.webFS, path); err != nil {
			r.URL.Path = "/"
		}
		fileServer.ServeHTTP(w, r)
	})

	return mux
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "time": time.Now().UTC()})
}

// Auth helpers
func (s *Server) isInitialized() bool {
	h, _ := s.store.GetSetting("admin_pass_hash")
	return h != ""
}

func (s *Server) signSession(exp int64) string {
	payload := fmt.Sprintf("admin:%d", exp)
	mac := hmac.New(sha256.New, []byte(s.sessionKey))
	mac.Write([]byte(payload))
	return payload + "." + hex.EncodeToString(mac.Sum(nil))
}

func (s *Server) verifySession(cookieVal string) bool {
	parts := strings.Split(cookieVal, ".")
	if len(parts) != 2 {
		return false
	}
	payload, sig := parts[0], parts[1]
	mac := hmac.New(sha256.New, []byte(s.sessionKey))
	mac.Write([]byte(payload))
	expected := hex.EncodeToString(mac.Sum(nil))
	if !hmac.Equal([]byte(sig), []byte(expected)) {
		return false
	}
	sub := strings.Split(payload, ":")
	if len(sub) != 2 {
		return false
	}
	exp, err := strconv.ParseInt(sub[1], 10, 64)
	if err != nil {
		return false
	}
	return time.Now().Unix() < exp
}

func (s *Server) setSessionCookie(w http.ResponseWriter, r *http.Request) {
	exp := time.Now().Add(7 * 24 * time.Hour).Unix()
	http.SetCookie(w, &http.Cookie{
		Name:     "waffer_session",
		Value:    s.signSession(exp),
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   r.TLS != nil || r.Header.Get("X-Forwarded-Proto") == "https",
		MaxAge:   7 * 86400,
	})
}

func (s *Server) isAdminRequest(r *http.Request) bool {
	c, err := r.Cookie("waffer_session")
	if err != nil {
		return false
	}
	return s.verifySession(c.Value)
}

func (s *Server) withAdminAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.isAdminRequest(r) {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}
		next(w, r)
	}
}

func (s *Server) withAgentAuth(next func(http.ResponseWriter, *http.Request, *shared.AgentRecord)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		tok := strings.TrimPrefix(auth, "Bearer ")
		if tok == "" || tok == auth {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "missing agent token"})
			return
		}
		ag, err := s.store.GetAgentByToken(tok)
		if err != nil {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid agent token"})
			return
		}
		next(w, r, ag)
	}
}

func (s *Server) resolvePublicURL(r *http.Request) string {
	saved, _ := s.store.GetSetting("public_url")
	if strings.TrimSpace(saved) != "" {
		return strings.TrimRight(saved, "/")
	}
	if s.defaultPub != "" {
		return s.defaultPub
	}
	scheme := "http"
	if r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") {
		scheme = "https"
	}
	host := r.Header.Get("X-Forwarded-Host")
	if host == "" {
		host = r.Host
	}
	return scheme + "://" + host
}

// Auth handlers
func (s *Server) handleAuthStatus(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"initialized":   s.isInitialized(),
		"authenticated": s.isAdminRequest(r),
		"public_url":    s.resolvePublicURL(r),
	})
}

func (s *Server) handleAuthSetup(w http.ResponseWriter, r *http.Request) {
	if s.isInitialized() {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "already initialized"})
		return
	}
	var body struct {
		Password  string `json:"password"`
		PublicURL string `json:"public_url"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || len(strings.TrimSpace(body.Password)) < 4 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "password minimal 4 karakter"})
		return
	}
	if err := s.store.SetSetting("admin_pass_hash", HashString(body.Password)); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	if strings.TrimSpace(body.PublicURL) != "" {
		_ = s.store.SetSetting("public_url", strings.TrimRight(strings.TrimSpace(body.PublicURL), "/"))
	}
	s.setSessionCookie(w, r)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleAuthLogin(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Password string `json:"password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid payload"})
		return
	}
	savedHash, _ := s.store.GetSetting("admin_pass_hash")
	if savedHash == "" || HashString(body.Password) != savedHash {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "password salah"})
		return
	}
	s.setSessionCookie(w, r)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleAuthLogout(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name:   "waffer_session",
		Value:  "",
		Path:   "/",
		MaxAge: -1,
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// Notification broadcast
func (s *Server) emitNotification(n shared.NotificationEvent) {
	if n.ID == "" {
		n.ID = "ntf_" + RandomHex(6)
	}
	if n.CreatedAt.IsZero() {
		n.CreatedAt = time.Now().UTC()
	}
	_ = s.store.SaveNotification(n)

	s.sseMu.Lock()
	defer s.sseMu.Unlock()
	for ch := range s.sseClients {
		select {
		case ch <- n:
		default:
		}
	}
}

func (s *Server) handleSSE(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")

	ch := make(chan shared.NotificationEvent, 32)
	s.sseMu.Lock()
	s.sseClients[ch] = struct{}{}
	s.sseMu.Unlock()

	defer func() {
		s.sseMu.Lock()
		delete(s.sseClients, ch)
		s.sseMu.Unlock()
	}()

	_, _ = fmt.Fprintf(w, "event: connected\ndata: {\"ok\":true}\n\n")
	flusher.Flush()

	ticker := time.NewTicker(20 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case <-ticker.C:
			_, _ = fmt.Fprintf(w, ": ping\n\n")
			flusher.Flush()
		case ev := <-ch:
			b, _ := json.Marshal(ev)
			_, _ = fmt.Fprintf(w, "event: notification\ndata: %s\n\n", string(b))
			flusher.Flush()
		}
	}
}

// Agent Protocol Handlers
func (s *Server) handleAgentHeartbeat(w http.ResponseWriter, r *http.Request, ag *shared.AgentRecord) {
	var hb shared.HeartbeatRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 256<<10)).Decode(&hb); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid heartbeat"})
		return
	}
	hb.AgentID = ag.ID
	if hb.IPAddress == "" {
		hb.IPAddress = clientIP(r)
	}
	wasOffline := ag.Status != "online"
	forceScan, err := s.store.RecordHeartbeat(hb)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	if hb.Coverage != nil {
		_ = s.store.UpdateEnumerationCoverage(ag.ID, *hb.Coverage)
	}
	if wasOffline {
		s.emitNotification(shared.NotificationEvent{
			Type:      "agent_status",
			Severity:  "info",
			AgentID:   ag.ID,
			AgentName: ag.Name,
			Title:     "Agent Online",
			Message:   fmt.Sprintf("%s (%s/%s) terhubung dari %s", ag.Name, hb.OS, hb.Arch, hb.IPAddress),
		})
	}

	rulesHash, rules, allow, err := s.store.RulesHashForAgent(ag.ID)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}

	resp := shared.HeartbeatResponse{
		OK:          true,
		RulesHash:   rulesHash,
		ForceScan:   forceScan,
		AgentMode:   ag.Mode,
		WatchPaths:  ag.WatchPaths,
		UpstreamURL: ag.UpstreamURL,
		ListenAddr:  ag.ListenAddr,
		ServerTime:  time.Now().UTC(),
	}
	if hb.RulesHash != rulesHash {
		resp.Rules = rules
		resp.Allowlist = &allow
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleAgentEnumeration(w http.ResponseWriter, r *http.Request, ag *shared.AgentRecord) {
	var rep shared.EnumerationReport
	if err := json.NewDecoder(io.LimitReader(r.Body, 4<<20)).Decode(&rep); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid enumeration"})
		return
	}
	rep.AgentID = ag.ID
	if rep.ScannedAt.IsZero() {
		rep.ScannedAt = time.Now().UTC()
	}
	if err := s.store.SaveEnumeration(rep); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleAgentFindings(w http.ResponseWriter, r *http.Request, ag *shared.AgentRecord) {
	var items []shared.Finding
	if err := json.NewDecoder(io.LimitReader(r.Body, 4<<20)).Decode(&items); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid findings"})
		return
	}
	aiCfg, _ := s.store.GetAISettings()
	canAutoAI := aiCfg.AutoAnalyze && strings.TrimSpace(aiCfg.APIKey) != ""

	for _, f := range items {
		f.AgentID = ag.ID
		f.AgentName = ag.Name
		if f.ID == "" {
			f.ID = "fnd_" + RandomHex(8)
		}
		saved, isNewOrChanged, err := s.store.SaveFindingWithOutcome(f)
		if err != nil || !isNewOrChanged {
			continue
		}

		if canAutoAI && isAmbiguousCategory(saved.Category) {
			if cached, ok := s.store.GetFindingAICache(saved.FileHash, saved.RuleMatched); ok {
				_ = s.store.UpdateFindingAI(saved.ID, cached.Analysis)
				if cached.Verdict == "benign" && cached.Confidence >= 85 {
					_ = s.store.UpdateFindingStatus(saved.ID, "ai_safe")
					continue
				}
			} else {
				go s.autoTriageFinding(aiCfg, saved, ag)
				continue
			}
		}

		s.emitNotification(shared.NotificationEvent{
			Type:      "finding",
			Severity:  saved.Severity,
			AgentID:   ag.ID,
			AgentName: ag.Name,
			Title:     fmt.Sprintf("[%s] %s terdeteksi", strings.ToUpper(saved.Category), ag.Name),
			Message:   fmt.Sprintf("%s (%s)", saved.FilePath, saved.RuleMatched),
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "saved": len(items)})
}

func isAmbiguousCategory(cat string) bool {
	return cat == "obfuscation" || cat == "malware" || cat == "anomaly"
}

func (s *Server) autoTriageFinding(aiCfg shared.AISettings, f shared.Finding, ag *shared.AgentRecord) {
	s.aiSem <- struct{}{}
	defer func() { <-s.aiSem }()

	// Re-check cache after acquiring slot in case sibling goroutine already verified same hash
	if cached, ok := s.store.GetFindingAICache(f.FileHash, f.RuleMatched); ok {
		_ = s.store.UpdateFindingAI(f.ID, cached.Analysis)
		if cached.Verdict == "benign" && cached.Confidence >= 85 {
			_ = s.store.UpdateFindingStatus(f.ID, "ai_safe")
			return
		}
		s.emitNotification(shared.NotificationEvent{
			Type:      "finding",
			Severity:  f.Severity,
			AgentID:   ag.ID,
			AgentName: ag.Name,
			Title:     fmt.Sprintf("[%s] %s terdeteksi", strings.ToUpper(f.Category), ag.Name),
			Message:   fmt.Sprintf("%s (%s)", f.FilePath, f.RuleMatched),
		})
		return
	}

	if allowed, _ := s.store.TryConsumeAIBudget(aiCfg.DailyCallLimit); !allowed {
		s.emitNotification(shared.NotificationEvent{
			Type:      "finding",
			Severity:  f.Severity,
			AgentID:   ag.ID,
			AgentName: ag.Name,
			Title:     fmt.Sprintf("[%s] %s (AI Budget Limit)", strings.ToUpper(f.Category), ag.Name),
			Message:   fmt.Sprintf("%s (%s)", f.FilePath, f.RuleMatched),
		})
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()

	verdict, formatted, err := s.ai.VerifyFinding(ctx, aiCfg, f)
	if err != nil {
		// Fail-open to alert so real malware is never silently dropped if AI errors
		s.emitNotification(shared.NotificationEvent{
			Type:      "finding",
			Severity:  f.Severity,
			AgentID:   ag.ID,
			AgentName: ag.Name,
			Title:     fmt.Sprintf("[%s] %s terdeteksi", strings.ToUpper(f.Category), ag.Name),
			Message:   fmt.Sprintf("%s (%s)", f.FilePath, f.RuleMatched),
		})
		return
	}

	s.store.SaveFindingAICache(f.FileHash, f.RuleMatched, verdict.Verdict, verdict.Confidence, formatted)
	_ = s.store.UpdateFindingAI(f.ID, formatted)

	if verdict.Verdict == "benign" && verdict.Confidence >= 85 {
		_ = s.store.UpdateFindingStatus(f.ID, "ai_safe")
		return
	}

	s.emitNotification(shared.NotificationEvent{
		Type:      "finding",
		Severity:  f.Severity,
		AgentID:   ag.ID,
		AgentName: ag.Name,
		Title:     fmt.Sprintf("[AI %s] %s", strings.ToUpper(verdict.Verdict), ag.Name),
		Message:   fmt.Sprintf("%s (%s)", f.FilePath, f.RuleMatched),
	})
}

func (s *Server) handleAgentTraffic(w http.ResponseWriter, r *http.Request, ag *shared.AgentRecord) {
	var items []shared.TrafficEvent
	if err := json.NewDecoder(io.LimitReader(r.Body, 4<<20)).Decode(&items); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid traffic batch"})
		return
	}
	for _, ev := range items {
		ev.AgentID = ag.ID
		if err := s.store.SaveTrafficEvent(ev); err != nil {
			continue
		}
		if ev.Action == "blocked" || ev.Action == "hardened" || ev.Severity == "critical" || ev.Severity == "high" || ev.Severity == "medium" {
			s.emitNotification(shared.NotificationEvent{
				Type:      "attack",
				Severity:  ev.Severity,
				AgentID:   ag.ID,
				AgentName: ag.Name,
				Title:     fmt.Sprintf("Serangan %s (%s)", strings.ToUpper(ev.Category), ev.Action),
				Message:   fmt.Sprintf("%s -> %s %s dari %s", ag.Name, ev.Method, ev.Path, ev.SourceIP),
			})
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "saved": len(items)})
}

func (s *Server) handleAgentIncident(w http.ResponseWriter, r *http.Request, ag *shared.AgentRecord) {
	var inc shared.BypassIncident
	if err := json.NewDecoder(io.LimitReader(r.Body, 2<<20)).Decode(&inc); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid incident"})
		return
	}
	inc.AgentID = ag.ID
	if inc.ID == "" {
		inc.ID = "inc_" + RandomHex(8)
	}
	if inc.DetectedAt.IsZero() {
		inc.DetectedAt = time.Now().UTC()
	}

	// 1. Semantic incident dedup cache (absorbs repeated anomaly bursts with 0 LLM calls)
	semKey := normalizeIncidentKey(inc)
	if cached, ok := s.getIncidentCache(semKey); ok {
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":          true,
			"rule":        cached.Rule,
			"summary":     cached.Summary + " (cached)",
			"engine_used": "semantic_cache",
		})
		return
	}

	aiCfg, _ := s.store.GetAISettings()

	// 2. Per-IP incident rate limit + Global Daily AI Call Budget
	engineNote := ""
	if aiCfg.KillSwitch {
		aiCfg.AutoHarden = false
		engineNote = "kill_switch_active"
	} else if !s.allowIncidentIP(inc.SourceIP) {
		aiCfg.AutoHarden = false
		engineNote = "ip_rate_limited"
	} else if aiCfg.AutoHarden && strings.TrimSpace(aiCfg.APIKey) != "" {
		if ok, _ := s.store.TryConsumeAIBudget(aiCfg.DailyCallLimit); !ok {
			aiCfg.AutoHarden = false
			engineNote = "daily_budget_exhausted"
		}
	}

	ctx, cancel := context.WithTimeout(r.Context(), 28*time.Second)
	defer cancel()

	rule, summary, engineUsed := s.ai.GenerateSelfHardeningRule(ctx, aiCfg, inc)
	if engineNote != "" && engineUsed == "deterministic_fallback" {
		engineUsed = "fallback:" + engineNote
	}
	if err := s.store.UpsertRule(rule); err != nil {
		log.Printf("failed to save self-hardening rule: %v", err)
	}
	_ = s.store.SaveBypassIncident(inc, summary, rule.ID, engineUsed)
	s.setIncidentCache(semKey, rule, summary)

	s.emitNotification(shared.NotificationEvent{
		Type:      "self_hardening",
		Severity:  "high",
		AgentID:   ag.ID,
		AgentName: ag.Name,
		Title:     fmt.Sprintf("Self-Hardening (%s): %s", strings.ToUpper(rule.Action), ag.Name),
		Message:   fmt.Sprintf("Bypass (%s) di %s %s. Rule '%s' (%s).", inc.TriggerType, inc.Method, inc.Path, rule.Name, engineUsed),
	})

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":          true,
		"rule":        rule,
		"summary":     summary,
		"engine_used": engineUsed,
	})
}

func (s *Server) handleAgentCircuitBreak(w http.ResponseWriter, r *http.Request, ag *shared.AgentRecord) {
	var body struct {
		RuleID string `json:"rule_id"`
		Reason string `json:"reason"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.RuleID == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid payload"})
		return
	}
	_ = s.store.DemoteRuleToShadow(body.RuleID)
	s.store.RecordAudit("agent:"+ag.ID, "CIRCUIT_BREAKER_DEMOTE", body.RuleID, body.Reason)
	s.emitNotification(shared.NotificationEvent{
		Type:      "self_hardening",
		Severity:  "critical",
		AgentID:   ag.ID,
		AgentName: ag.Name,
		Title:     fmt.Sprintf("Circuit Breaker: %s", ag.Name),
		Message:   fmt.Sprintf("Rule %s otomatis diturunkan ke SHADOW: %s", body.RuleID, body.Reason),
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// Installers & Downloads
func (s *Server) handleInstallScript(w http.ResponseWriter, r *http.Request) {
	file := r.PathValue("file")
	var ext, token string
	switch {
	case strings.HasSuffix(file, ".sh"):
		ext = "sh"
		token = strings.TrimSuffix(file, ".sh")
	case strings.HasSuffix(file, ".ps1"):
		ext = "ps1"
		token = strings.TrimSuffix(file, ".ps1")
	case strings.HasSuffix(file, ".bat"):
		ext = "bat"
		token = strings.TrimSuffix(file, ".bat")
	default:
		http.NotFound(w, r)
		return
	}

	ag, agentToken, err := s.store.GetAgentByInstallToken(token)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	pubURL := s.resolvePublicURL(r)

	switch ext {
	case "sh":
		w.Header().Set("Content-Type", "text/x-shellscript; charset=utf-8")
		_, _ = io.WriteString(w, BuildLinuxInstaller(pubURL, ag, agentToken))
	case "ps1":
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = io.WriteString(w, BuildWindowsInstaller(pubURL, ag, agentToken))
	case "bat":
		w.Header().Set("Content-Type", "application/x-bat")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="install-waffer-%s.bat"`, sanitizeFilename(ag.Name)))
		_, _ = io.WriteString(w, BuildWindowsBatchInstaller(pubURL, token))
	}
}

func (s *Server) handleDownloadBinary(w http.ResponseWriter, r *http.Request) {
	name := filepath.Base(r.PathValue("file"))
	allowed := map[string]bool{
		"waffer-agent-linux-amd64":       true,
		"waffer-agent-linux-arm64":       true,
		"waffer-agent-darwin-amd64":      true,
		"waffer-agent-darwin-arm64":      true,
		"waffer-agent-windows-amd64.exe": true,
		"waffer-agent-windows-arm64.exe": true,
	}
	if !allowed[name] {
		http.NotFound(w, r)
		return
	}
	full := filepath.Join(s.downloadsDir, name)
	if _, err := os.Stat(full); err != nil {
		http.Error(w, "binary not built yet: "+name, http.StatusNotFound)
		return
	}
	http.ServeFile(w, r, full)
}

// Dashboard API handlers
func (s *Server) handleAnalytics(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	tzOff, _ := strconv.Atoi(q.Get("tz_offset"))
	res, err := s.store.GetAnalytics(AnalyticsQuery{
		Granularity: q.Get("granularity"),
		AgentID:     q.Get("agent_id"),
		From:        q.Get("from"),
		To:          q.Get("to"),
		TZOffsetMin: tzOff,
	})
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleListAgents(w http.ResponseWriter, r *http.Request) {
	list, err := s.store.ListAgents()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"agents": list})
}

func (s *Server) buildInstallerLinks(r *http.Request, installToken string) map[string]string {
	pub := s.resolvePublicURL(r)
	linuxURL := pub + "/install/" + installToken + ".sh"
	winPS := pub + "/install/" + installToken + ".ps1"
	winBat := pub + "/install/" + installToken + ".bat"
	return map[string]string{
		"install_token":   installToken,
		"linux_cmd":       fmt.Sprintf("curl -sSL %s | sudo bash", linuxURL),
		"windows_cmd":     fmt.Sprintf("irm %s | iex", winPS),
		"linux_url":       linuxURL,
		"windows_ps_url":  winPS,
		"windows_bat_url": winBat,
	}
}

func (s *Server) handleCreateAgent(w http.ResponseWriter, r *http.Request) {
	var p CreateAgentParams
	if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
		return
	}
	bundle, err := s.store.CreateAgent(p)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	s.store.RecordAudit("admin", "CREATE_AGENT", bundle.Agent.ID, fmt.Sprintf("name=%s mode=%s", bundle.Agent.Name, bundle.Agent.Mode))
	writeJSON(w, http.StatusCreated, map[string]any{
		"agent":      bundle.Agent,
		"installers": s.buildInstallerLinks(r, bundle.InstallToken),
	})
}

func (s *Server) handleGetAgent(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	ag, err := s.store.GetAgent(id)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "agent not found"})
		return
	}
	tok, _ := s.store.GetAgentInstallToken(id)
	enum, _ := s.store.GetEnumeration(id)
	findings, _ := s.store.ListFindings(id, "", "", 100)
	traffic, _ := s.store.ListTrafficEvents(id, "", "", 100)
	rules, _ := s.store.ListRules(id, false)

	writeJSON(w, http.StatusOK, map[string]any{
		"agent":       ag,
		"installers":  s.buildInstallerLinks(r, tok),
		"enumeration": enum,
		"findings":    findings,
		"traffic":     traffic,
		"rules":       rules,
	})
}

func (s *Server) handleUpdateAgent(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var body struct {
		Mode        string   `json:"mode"`
		ListenAddr  string   `json:"listen_addr"`
		UpstreamURL string   `json:"upstream_url"`
		WatchPaths  []string `json:"watch_paths"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid payload"})
		return
	}
	if err := s.store.UpdateAgentConfig(id, body.Mode, body.ListenAddr, body.UpstreamURL, body.WatchPaths); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	s.store.RecordAudit("admin", "UPDATE_AGENT", id, fmt.Sprintf("mode=auto paths=%d", len(body.WatchPaths)))
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleTriggerScan(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.store.TriggerAgentScan(id); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleDeleteAgent(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.store.DeleteAgent(id); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	s.store.RecordAudit("admin", "DELETE_AGENT", id, "")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleListFindings(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	list, err := s.store.ListFindings(q.Get("agent_id"), q.Get("category"), q.Get("status"), 200)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"findings": list})
}

func (s *Server) handleUpdateFindingStatus(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var body struct {
		Status string `json:"status"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid payload"})
		return
	}
	if err := s.store.UpdateFindingStatus(id, body.Status); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleAnalyzeFinding(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	all, _ := s.store.ListFindings("", "", "", 500)
	var target *shared.Finding
	for i := range all {
		if all[i].ID == id {
			target = &all[i]
			break
		}
	}
	if target == nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "finding not found"})
		return
	}
	aiCfg, _ := s.store.GetAISettings()
	verdict, analysis, err := s.ai.VerifyFinding(r.Context(), aiCfg, *target)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	s.store.SaveFindingAICache(target.FileHash, target.RuleMatched, verdict.Verdict, verdict.Confidence, analysis)
	_ = s.store.UpdateFindingAI(id, analysis)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "analysis": analysis, "verdict": verdict})
}

func (s *Server) handleBulkFindingStatus(w http.ResponseWriter, r *http.Request) {
	var body struct {
		IDs    []string `json:"ids"`
		Status string   `json:"status"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || len(body.IDs) == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "pilih minimal 1 temuan"})
		return
	}
	affected, err := s.store.BulkUpdateFindingStatus(body.IDs, body.Status)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "updated": affected})
}

func (s *Server) handleBulkAnalyzeFindings(w http.ResponseWriter, r *http.Request) {
	var body struct {
		IDs []string `json:"ids"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || len(body.IDs) == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "pilih minimal 1 temuan"})
		return
	}
	aiCfg, _ := s.store.GetAISettings()
	if strings.TrimSpace(aiCfg.APIKey) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "API Key AI belum dikonfigurasi di Settings"})
		return
	}
	if len(body.IDs) > 30 {
		body.IDs = body.IDs[:30]
	}

	items, err := s.store.GetFindingsByIDs(body.IDs)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
	defer cancel()

	// Deduplicate identical (rule + snippet) to save AI tokens and respond fast
	type sigGroup struct {
		sample shared.Finding
		ids    []string
	}
	groupsMap := map[string]*sigGroup{}
	var groups []*sigGroup
	for _, f := range items {
		key := f.RuleMatched + "::" + f.Snippet
		if g, ok := groupsMap[key]; ok {
			g.ids = append(g.ids, f.ID)
		} else {
			g := &sigGroup{sample: f, ids: []string{f.ID}}
			groupsMap[key] = g
			groups = append(groups, g)
		}
	}

	jobs := make(chan *sigGroup, len(groups))
	for _, g := range groups {
		jobs <- g
	}
	close(jobs)

	var mu sync.Mutex
	analyzed := 0
	failed := 0
	lastErr := ""

	workers := 3
	if len(groups) < workers {
		workers = len(groups)
	}
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for g := range jobs {
				if cached, ok := s.store.GetFindingAICache(g.sample.FileHash, g.sample.RuleMatched); ok {
					mu.Lock()
					for _, id := range g.ids {
						_ = s.store.UpdateFindingAI(id, cached.Analysis)
					}
					analyzed += len(g.ids)
					mu.Unlock()
					continue
				}
				if ok, _ := s.store.TryConsumeAIBudget(aiCfg.DailyCallLimit); !ok {
					mu.Lock()
					failed += len(g.ids)
					lastErr = "daily AI call budget exhausted"
					mu.Unlock()
					continue
				}
				verdict, analysis, err := s.ai.VerifyFinding(ctx, aiCfg, g.sample)
				mu.Lock()
				if err != nil {
					failed += len(g.ids)
					lastErr = err.Error()
				} else {
					s.store.SaveFindingAICache(g.sample.FileHash, g.sample.RuleMatched, verdict.Verdict, verdict.Confidence, analysis)
					for _, id := range g.ids {
						_ = s.store.UpdateFindingAI(id, analysis)
					}
					analyzed += len(g.ids)
				}
				mu.Unlock()
			}
		}()
	}
	wg.Wait()

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":         true,
		"total":      len(items),
		"analyzed":   analyzed,
		"failed":     failed,
		"last_error": lastErr,
	})
}

func (s *Server) handleListTraffic(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	tzOff, _ := strconv.Atoi(q.Get("tz_offset"))
	limit, _ := strconv.Atoi(q.Get("limit"))
	list, err := s.store.ListTrafficEventsFiltered(TrafficFilter{
		AgentID:     q.Get("agent_id"),
		Category:    q.Get("category"),
		Action:      q.Get("action"),
		From:        q.Get("from"),
		To:          q.Get("to"),
		Bucket:      q.Get("bucket"),
		TZOffsetMin: tzOff,
		Limit:       limit,
	})
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"events": list})
}

func (s *Server) handleManualHardenTraffic(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	events, _ := s.store.ListTrafficEvents("", "", "", 500)
	var ev *shared.TrafficEvent
	for i := range events {
		if events[i].ID == id {
			ev = &events[i]
			break
		}
	}
	if ev == nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "event not found"})
		return
	}
	inc := shared.BypassIncident{
		ID:             "inc_" + RandomHex(8),
		AgentID:        ev.AgentID,
		TriggerType:    "manual",
		SourceIP:       ev.SourceIP,
		Method:         ev.Method,
		Path:           ev.Path,
		Query:          ev.Query,
		UserAgent:      ev.UserAgent,
		HeadersSample:  ev.HeadersSample,
		BodySample:     ev.BodySample,
		ResponseStatus: ev.StatusCode,
		ResponseSample: ev.ResponseSample,
		DetectedAt:     time.Now().UTC(),
	}
	aiCfg, _ := s.store.GetAISettings()
	rule, summary, engine := s.ai.GenerateSelfHardeningRule(r.Context(), aiCfg, inc)
	_ = s.store.UpsertRule(rule)
	_ = s.store.SaveBypassIncident(inc, summary, rule.ID, engine)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "rule": rule, "summary": summary, "engine_used": engine})
}

func (s *Server) handleListRules(w http.ResponseWriter, r *http.Request) {
	rules, err := s.store.ListRules(r.URL.Query().Get("agent_id"), false)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"rules": rules})
}

func (s *Server) handleCreateRule(w http.ResponseWriter, r *http.Request) {
	var rule shared.WAFRule
	if err := json.NewDecoder(r.Body).Decode(&rule); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid rule"})
		return
	}
	if rule.Source == "" {
		rule.Source = "manual"
	}
	rule.Enabled = true
	if err := s.store.UpsertRule(rule); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	s.store.RecordAudit("admin", "CREATE_RULE", rule.ID, fmt.Sprintf("name=%s action=%s", rule.Name, rule.Action))
	writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "rule": rule})
}

func (s *Server) handleToggleRule(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var body struct {
		Enabled bool `json:"enabled"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid payload"})
		return
	}
	if err := s.store.ToggleRule(id, body.Enabled); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	s.store.RecordAudit("admin", "TOGGLE_RULE", id, fmt.Sprintf("enabled=%v", body.Enabled))
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handlePromoteRule(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.store.PromoteRule(id); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	s.store.RecordAudit("admin", "PROMOTE_RULE", id, "action=block")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleDemoteRule(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.store.DemoteRuleToShadow(id); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	s.store.RecordAudit("admin", "DEMOTE_RULE", id, "action=shadow")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleDeleteRule(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.store.DeleteRule(id); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	s.store.RecordAudit("admin", "DELETE_RULE", id, "")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleKillSwitch(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Paused bool `json:"paused"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid payload"})
		return
	}
	aiCfg, _ := s.store.GetAISettings()
	aiCfg.KillSwitch = body.Paused
	if err := s.store.SaveAISettings(aiCfg); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	s.store.RecordAudit("admin", "KILL_SWITCH", "ai_self_hardening", fmt.Sprintf("paused=%v", body.Paused))
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "kill_switch": body.Paused})
}

func (s *Server) handleListAudit(w http.ResponseWriter, r *http.Request) {
	logs, valid, err := s.store.ListAuditLogs(100)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"logs": logs, "chain_valid": valid})
}

func (s *Server) handleListIncidents(w http.ResponseWriter, r *http.Request) {
	list, err := s.store.ListIncidents(200)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"incidents": list})
}

func (s *Server) handleListNotifications(w http.ResponseWriter, r *http.Request) {
	list, err := s.store.ListNotifications(40)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"notifications": list})
}

func (s *Server) handleGetSettings(w http.ResponseWriter, r *http.Request) {
	aiCfg, _ := s.store.GetAISettings()
	masked := ""
	if aiCfg.APIKey != "" {
		if len(aiCfg.APIKey) > 8 {
			masked = "***" + aiCfg.APIKey[len(aiCfg.APIKey)-4:]
		} else {
			masked = "****"
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"public_url": s.resolvePublicURL(r),
		"allowlist":  s.store.GetAllowlist(),
		"ai": map[string]any{
			"provider":         aiCfg.Provider,
			"base_url":         aiCfg.BaseURL,
			"model":            aiCfg.Model,
			"auto_harden":      aiCfg.AutoHarden,
			"auto_analyze":     aiCfg.AutoAnalyze,
			"auto_enforce_ai":  aiCfg.AutoEnforceAI,
			"daily_call_limit": aiCfg.DailyCallLimit,
			"kill_switch":      aiCfg.KillSwitch,
			"calls_today":      s.store.GetAIDailyCalls(),
			"has_key":          aiCfg.APIKey != "",
			"masked_key":       masked,
		},
	})
}

func (s *Server) handleSaveSettings(w http.ResponseWriter, r *http.Request) {
	var body struct {
		PublicURL string                  `json:"public_url"`
		AI        shared.AISettings       `json:"ai"`
		Allowlist *shared.AllowlistConfig `json:"allowlist"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid payload"})
		return
	}
	if body.PublicURL != "" {
		_ = s.store.SetSetting("public_url", strings.TrimRight(strings.TrimSpace(body.PublicURL), "/"))
	}
	if err := s.store.SaveAISettings(body.AI); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	if body.Allowlist != nil {
		_ = s.store.SaveAllowlist(*body.Allowlist)
		s.store.RecordAudit("admin", "UPDATE_ALLOWLIST", "global", fmt.Sprintf("cidrs=%d paths=%d", len(body.Allowlist.CIDRs), len(body.Allowlist.PathPrefixes)))
	}
	s.store.RecordAudit("admin", "UPDATE_SETTINGS", "ai_engine", fmt.Sprintf("provider=%s auto_enforce=%v limit=%d", body.AI.Provider, body.AI.AutoEnforceAI, body.AI.DailyCallLimit))
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleTestAI(w http.ResponseWriter, r *http.Request) {
	var body shared.AISettings
	_ = json.NewDecoder(r.Body).Decode(&body)
	saved, _ := s.store.GetAISettings()
	if body.APIKey == "" || strings.HasPrefix(body.APIKey, "***") {
		body.APIKey = saved.APIKey
	}
	if body.Provider == "" {
		body.Provider = saved.Provider
	}
	if body.Model == "" {
		body.Model = saved.Model
	}
	if body.BaseURL == "" {
		body.BaseURL = saved.BaseURL
	}
	reply, err := s.ai.TestConnection(r.Context(), body)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "reply": reply})
}

// Utils
func writeJSON(w http.ResponseWriter, status int, data any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(data)
}

func clientIP(r *http.Request) string {
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		return strings.TrimSpace(strings.Split(xff, ",")[0])
	}
	if xr := r.Header.Get("X-Real-IP"); xr != "" {
		return xr
	}
	host := r.RemoteAddr
	if idx := strings.LastIndex(host, ":"); idx > 0 {
		return host[:idx]
	}
	return host
}

func sanitizeFilename(s string) string {
	var b strings.Builder
	for _, c := range strings.ToLower(s) {
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' {
			b.WriteRune(c)
		}
	}
	if b.Len() == 0 {
		return "agent"
	}
	return b.String()
}

func (s *Server) allowIncidentIP(ip string) bool {
	if ip == "" {
		return true
	}
	now := time.Now()
	cutoff := now.Add(-1 * time.Hour)
	s.guardMu.Lock()
	defer s.guardMu.Unlock()
	var kept []time.Time
	for _, t := range s.ipIncLog[ip] {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	if len(kept) >= 6 {
		s.ipIncLog[ip] = kept
		return false
	}
	s.ipIncLog[ip] = append(kept, now)
	return true
}

func normalizeIncidentKey(inc shared.BypassIncident) string {
	path := strings.ToLower(strings.TrimSpace(inc.Path))
	raw := strings.ToLower(strings.TrimSpace(inc.Query + " " + inc.BodySample))
	if len(raw) > 120 {
		raw = raw[:120]
	}
	return HashString(inc.AgentID + "|" + inc.TriggerType + "|" + inc.Method + "|" + path + "|" + raw)
}

func (s *Server) getIncidentCache(key string) (cachedRuleResult, bool) {
	now := time.Now()
	s.guardMu.Lock()
	defer s.guardMu.Unlock()
	if c, ok := s.incCache[key]; ok && now.Before(c.ExpiresAt) {
		return c, true
	}
	return cachedRuleResult{}, false
}

func (s *Server) setIncidentCache(key string, rule shared.WAFRule, summary string) {
	now := time.Now()
	s.guardMu.Lock()
	defer s.guardMu.Unlock()
	if len(s.incCache) > 300 {
		for k, v := range s.incCache {
			if now.After(v.ExpiresAt) {
				delete(s.incCache, k)
			}
		}
	}
	s.incCache[key] = cachedRuleResult{
		Rule:      rule,
		Summary:   summary,
		ExpiresAt: now.Add(30 * time.Minute),
	}
}
