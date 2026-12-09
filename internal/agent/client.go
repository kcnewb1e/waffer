package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/waffer/waffer/internal/shared"
)

const AgentVersion = "0.2.0"

type Runner struct {
	cfg        shared.AgentConfig
	httpCli    *http.Client
	engine     *RuleEngine
	scanner    *Scanner
	inspector  *Inspector
	firewall   *FirewallBlocker
	proxy      *ProxyWAF
	sensorSrv  *SensorServer
	logWatcher *LogWatcher

	sensorHashes map[string]string
	coverage     shared.CoverageStatus

	mu          sync.Mutex
	trafficBuf  []shared.TrafficEvent
	endpointsMu sync.Mutex
	observedEP  map[string]shared.EndpointInfo
	proxyMu     sync.Mutex
	proxySrv    *http.Server
	proxyKey    string
}

func NewRunner(cfg shared.AgentConfig) (*Runner, error) {
	if cfg.ScanIntervalS <= 0 {
		cfg.ScanIntervalS = 300
	}
	if cfg.Mode == "" {
		cfg.Mode = "auto"
	}

	disc := DiscoverHost(cfg.WatchPaths, cfg.LogPaths)
	if len(disc.Webroots) > 0 {
		cfg.WatchPaths = disc.Webroots
	}
	if len(disc.LogPaths) > 0 {
		cfg.LogPaths = disc.LogPaths
	}

	engine := NewRuleEngine()
	scanner := NewScanner(cfg.MaxScanKB, cfg.ScanWorkers)
	fw := NewFirewallBlocker(cfg.EnableFirewallBan && cfg.Mode != "monitor")

	r := &Runner{
		cfg:        cfg,
		httpCli:    &http.Client{Timeout: 15 * time.Second},
		engine:     engine,
		scanner:    scanner,
		firewall:   fw,
		observedEP: make(map[string]shared.EndpointInfo),
		coverage: shared.CoverageStatus{
			FileScanner: true,
			FirewallBan: cfg.EnableFirewallBan && cfg.Mode != "monitor",
		},
	}

	r.inspector = NewInspector(
		cfg.AgentID,
		cfg.Mode,
		engine,
		r.enqueueTraffic,
		r.reportIncidentAsync,
		r.recordObservedEndpoint,
	)
	r.inspector.SetOffenseHook(fw.RecordOffense)
	r.inspector.SetCircuitBreakHook(func(ruleID, reason string) {
		_ = r.postJSON("/api/agent/circuit-break", map[string]string{
			"rule_id": ruleID,
			"reason":  reason,
		}, nil)
	})
	r.inspector.SetFindingHook(func(f shared.Finding) {
		go func() {
			_ = r.postJSON("/api/agent/findings", []shared.Finding{f}, nil)
		}()
	})

	// Inline Reverse Proxy (for explicit proxy mode or non-PHP apps with UpstreamURL)
	if cfg.Mode == "proxy" && cfg.UpstreamURL != "" {
		pw, err := NewProxyWAFWithInspector(r.inspector, cfg.UpstreamURL)
		if err != nil {
			return nil, fmt.Errorf("init proxy waf: %w", err)
		}
		r.proxy = pw
	}

	// Zero-Config PHP Runtime Sensor (inspects POST body, file uploads, and response leaks/XSS)
	if cfg.EnableSensor || cfg.Mode == "auto" || cfg.Mode == "monitor" {
		r.sensorSrv = NewSensorServer(cfg.SensorSocket, r.inspector)
		if disc.HasPHP {
			r.coverage.PHPPools = disc.PHPPools
		}
	}

	// Zero-Config Access Log Watcher
	if (cfg.EnableLogWatch || cfg.Mode == "auto" || cfg.Mode == "monitor") && len(cfg.LogPaths) > 0 {
		r.logWatcher = NewLogWatcher(cfg.LogPaths, r.inspector)
		r.coverage.LogWatcher = true
		r.coverage.LogPaths = cfg.LogPaths
	}

	return r, nil
}

func formatBoundListenAddr(addr string) string {
	if _, port, err := net.SplitHostPort(addr); err == nil && port != "" {
		return ":" + port
	}
	return addr
}

func isAddrInUse(err error) bool {
	if err == nil {
		return false
	}
	return errors.Is(err, syscall.EADDRINUSE) || strings.Contains(strings.ToLower(err.Error()), "address already in use")
}

func bindProxyListener(requested string) (net.Listener, string, string) {
	req := strings.TrimSpace(requested)
	autoRequested := req == "" || strings.EqualFold(req, "auto")

	tryRange := func() (net.Listener, string) {
		for port := 8880; port <= 8980; port++ {
			addr := ":" + strconv.Itoa(port)
			if ln, err := net.Listen("tcp", addr); err == nil {
				return ln, addr
			}
		}
		if ln, err := net.Listen("tcp", "127.0.0.1:0"); err == nil {
			return ln, formatBoundListenAddr(ln.Addr().String())
		}
		return nil, ""
	}

	if autoRequested {
		if ln, addr := tryRange(); ln != nil {
			return ln, addr, ""
		}
		return nil, "", "failed to allocate free local proxy port"
	}

	// Normalize pure digits like "8088" to ":8088"
	allDigits := true
	for _, ch := range req {
		if ch < '0' || ch > '9' {
			allDigits = false
			break
		}
	}
	if allDigits {
		req = ":" + req
	}

	ln, err := net.Listen("tcp", req)
	if err == nil {
		return ln, formatBoundListenAddr(ln.Addr().String()), ""
	}
	if isAddrInUse(err) {
		if fallbackLn, fallbackAddr := tryRange(); fallbackLn != nil {
			return fallbackLn, fallbackAddr, fmt.Sprintf("port %s already in use, auto-switched to %s", req, fallbackAddr)
		}
	}
	return nil, "", fmt.Sprintf("bind %s failed: %v", req, err)
}

func (r *Runner) coverageSnapshot() shared.CoverageStatus {
	r.proxyMu.Lock()
	cov := r.coverage
	r.proxyMu.Unlock()
	return cov
}

func (r *Runner) reconcileProxy(mode, listenAddr, upstreamURL string) bool {
	reqListen := strings.TrimSpace(listenAddr)
	if reqListen == "" {
		reqListen = "auto"
	}
	upstreamURL = strings.TrimSpace(upstreamURL)
	if mode != "proxy" || upstreamURL == "" {
		r.proxyMu.Lock()
		oldSrv := r.proxySrv
		wasActive := r.coverage.InlineProxy || r.proxyKey != "" || r.coverage.ProxyNote != ""
		r.proxySrv = nil
		r.proxy = nil
		r.proxyKey = ""
		r.coverage.InlineProxy = false
		r.coverage.ProxyListen = ""
		r.coverage.ProxyUpstream = ""
		r.coverage.ProxyNote = ""
		r.proxyMu.Unlock()
		if oldSrv != nil {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			_ = oldSrv.Shutdown(ctx)
			cancel()
		}
		return wasActive
	}
	key := mode + "|" + reqListen + "|" + upstreamURL
	r.proxyMu.Lock()
	if r.proxyKey == key && r.proxySrv != nil {
		r.proxyMu.Unlock()
		return false
	}
	oldSrv := r.proxySrv
	r.proxyMu.Unlock()

	if oldSrv != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = oldSrv.Shutdown(ctx)
		cancel()
	}

	pw, err := NewProxyWAFWithInspector(r.inspector, upstreamURL)
	if err != nil {
		r.proxyMu.Lock()
		r.coverage.InlineProxy = false
		r.coverage.ProxyListen = ""
		r.coverage.ProxyUpstream = upstreamURL
		r.coverage.ProxyNote = fmt.Sprintf("invalid upstream URL: %v", err)
		r.proxyMu.Unlock()
		log.Printf("[agent] init proxy waf failed (%s): %v", upstreamURL, err)
		return true
	}

	ln, boundListen, note := bindProxyListener(reqListen)
	if ln == nil {
		r.proxyMu.Lock()
		r.coverage.InlineProxy = false
		r.coverage.ProxyListen = ""
		r.coverage.ProxyUpstream = upstreamURL
		r.coverage.ProxyNote = note
		r.proxyMu.Unlock()
		log.Printf("[agent] proxy bind failed (%s): %s", reqListen, note)
		return true
	}

	srv := &http.Server{
		Handler:           pw,
		ReadHeaderTimeout: 10 * time.Second,
	}
	r.proxyMu.Lock()
	r.proxy = pw
	r.proxySrv = srv
	r.proxyKey = key
	r.coverage.InlineProxy = true
	r.coverage.ProxyListen = boundListen
	r.coverage.ProxyUpstream = upstreamURL
	r.coverage.ProxyNote = note
	r.proxyMu.Unlock()

	go func() {
		if note != "" {
			log.Printf("[agent] WAF Proxy listening on %s -> %s (mode: %s; %s)", boundListen, upstreamURL, mode, note)
		} else {
			log.Printf("[agent] WAF Proxy listening on %s -> %s (mode: %s)", boundListen, upstreamURL, mode)
		}
		if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
			log.Printf("[agent] proxy server error: %v", err)
			r.proxyMu.Lock()
			r.coverage.InlineProxy = false
			r.coverage.ProxyNote = err.Error()
			r.proxySrv = nil
			r.proxyKey = ""
			r.proxyMu.Unlock()
		}
	}()
	return true
}

func (r *Runner) Start(stopCh <-chan struct{}) {
	// 1. Start Reverse Proxy WAF if configured in proxy mode
	r.reconcileProxy(r.cfg.Mode, r.cfg.ListenAddr, r.cfg.UpstreamURL)

	// 2. Start PHP Runtime Sensor IPC + provision waffer-sensor.php into detected PHP webroots
	if r.sensorSrv != nil {
		if err := r.sensorSrv.Start(stopCh); err != nil {
			log.Printf("[sensor] IPC listen warning: %v", err)
		} else {
			log.Printf("[sensor] IPC listening on %s", r.sensorSrv.Endpoint())
			deployed, activated, err := ProvisionPHPSensor(r.sensorSrv.Endpoint(), r.cfg.WatchPaths)
			if err != nil {
				log.Printf("[sensor] PHP provision warning: %v", err)
			} else if len(deployed) > 0 {
				r.sensorHashes = deployed
				r.coverage.PHPSensor = true
				if activated {
					log.Printf("[sensor] PHP runtime sensor activated (%d script path(s))", len(deployed))
				}
			}
		}
	}

	// 3. Start Access Log Watcher if logs discovered
	if r.logWatcher != nil {
		r.logWatcher.Start(stopCh)
		log.Printf("[logwatch] tailing %d access log(s): %v", len(r.cfg.LogPaths), r.cfg.LogPaths)
	}

	// 4. Initial Heartbeat & Sync Rules
	r.doHeartbeat()

	// 5. Initial Enumerate & Fast Scan
	go r.runFullScan()

	// 6. Real-time File Watcher
	if err := r.scanner.StartWatcher(stopCh, r.cfg.AgentID, r.cfg.WatchPaths, func(filePath string, findings []shared.Finding) {
		log.Printf("[watcher] suspicious file activity: %s (%d findings)", filePath, len(findings))
		_ = r.postJSON("/api/agent/findings", findings, nil)
		r.inspector.CorrelateFileDrop(filePath)
	}); err != nil {
		log.Printf("[agent] watcher warning: %v", err)
	}

	hbTicker := time.NewTicker(4 * time.Second)
	flushTicker := time.NewTicker(3 * time.Second)
	scanTicker := time.NewTicker(time.Duration(r.cfg.ScanIntervalS) * time.Second)
	integrityTicker := time.NewTicker(30 * time.Second)
	defer hbTicker.Stop()
	defer flushTicker.Stop()
	defer scanTicker.Stop()
	defer integrityTicker.Stop()

	for {
		select {
		case <-stopCh:
			r.flushTraffic()
			return
		case <-hbTicker.C:
			if r.doHeartbeat() {
				go r.runFullScan()
			}
		case <-flushTicker.C:
			r.flushTraffic()
		case <-scanTicker.C:
			go r.runFullScan()
		case <-integrityTicker.C:
			if r.coverage.PHPSensor && r.sensorSrv != nil && len(r.sensorHashes) > 0 {
				if f := VerifyPHPSensorIntegrity(r.cfg.AgentID, r.sensorSrv.Endpoint(), r.sensorHashes); f != nil {
					log.Printf("[sensor] tamper detected on %s! Restored.", f.FilePath)
					_ = r.postJSON("/api/agent/findings", []shared.Finding{*f}, nil)
				}
			}
		}
	}
}

func (r *Runner) buildHeartbeatPayload() shared.HeartbeatRequest {
	host, _ := os.Hostname()
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	cov := r.coverageSnapshot()
	return shared.HeartbeatRequest{
		AgentID:   r.cfg.AgentID,
		OS:        runtime.GOOS,
		Arch:      runtime.GOARCH,
		Hostname:  host,
		IPAddress: localIP(),
		Version:   AgentVersion,
		MemoryMB:  float64(ms.Alloc) / (1024 * 1024),
		RulesHash: r.engine.Hash(),
		Coverage:  &cov,
	}
}

func (r *Runner) doHeartbeat() (forceScan bool) {
	req := r.buildHeartbeatPayload()
	var resp shared.HeartbeatResponse
	if err := r.postJSON("/api/agent/heartbeat", req, &resp); err != nil {
		return false
	}
	if len(resp.Rules) > 0 || (resp.RulesHash != "" && resp.RulesHash != r.engine.Hash()) {
		r.engine.UpdateRules(resp.RulesHash, resp.Rules)
		if resp.Allowlist != nil {
			r.engine.SetAllowlist(*resp.Allowlist)
		}
		log.Printf("[agent] synced %d WAF rules (hash: %s)", len(resp.Rules), resp.RulesHash)
	}
	if resp.AgentMode != "" {
		r.proxyMu.Lock()
		r.coverage.FirewallBan = r.cfg.EnableFirewallBan && resp.AgentMode != "monitor"
		r.proxyMu.Unlock()
		r.inspector.SetMode(resp.AgentMode)
		r.firewall.SetEnabled(r.cfg.EnableFirewallBan && resp.AgentMode != "monitor")
		if r.reconcileProxy(resp.AgentMode, resp.ListenAddr, resp.UpstreamURL) {
			_ = r.postJSON("/api/agent/heartbeat", r.buildHeartbeatPayload(), nil)
		}
	}
	if len(resp.WatchPaths) > 0 {
		// Merge explicit watch paths with auto-discovered valid paths
		merged := map[string]bool{}
		var newlyAdded []string
		for _, p := range r.cfg.WatchPaths {
			merged[p] = true
		}
		for _, p := range resp.WatchPaths {
			if !merged[p] {
				if _, err := os.Stat(p); err == nil {
					merged[p] = true
					newlyAdded = append(newlyAdded, p)
				}
			}
		}
		var list []string
		for p := range merged {
			list = append(list, p)
		}
		if len(list) > 0 {
			r.cfg.WatchPaths = list
		}
		if len(newlyAdded) > 0 && r.sensorSrv != nil {
			if deployed, _, err := ProvisionPHPSensor(r.sensorSrv.Endpoint(), newlyAdded); err == nil && len(deployed) > 0 {
				r.proxyMu.Lock()
				if r.sensorHashes == nil {
					r.sensorHashes = map[string]string{}
				}
				for k, v := range deployed {
					r.sensorHashes[k] = v
				}
				r.coverage.PHPSensor = true
				r.proxyMu.Unlock()
				_ = r.postJSON("/api/agent/heartbeat", r.buildHeartbeatPayload(), nil)
			}
		}
	}
	return resp.ForceScan
}

func (r *Runner) runFullScan() {
	r.endpointsMu.Lock()
	var eps []shared.EndpointInfo
	for _, ep := range r.observedEP {
		eps = append(eps, ep)
	}
	r.endpointsMu.Unlock()

	rep, findings := r.scanner.EnumerateAndScan(r.cfg.AgentID, r.cfg.WatchPaths, eps)
	rep.Coverage = r.coverageSnapshot()
	_ = r.postJSON("/api/agent/enumeration", rep, nil)
	if len(findings) > 0 {
		_ = r.postJSON("/api/agent/findings", findings, nil)
	}
	log.Printf("[scanner] scan complete: %d files, %d endpoints, %d findings (php_sensor=%v, log_watch=%v)",
		rep.TotalFiles, len(rep.APIEndpoints), len(findings), r.coverage.PHPSensor, r.coverage.LogWatcher)
}

func (r *Runner) enqueueTraffic(ev shared.TrafficEvent) {
	r.mu.Lock()
	r.trafficBuf = append(r.trafficBuf, ev)
	shouldFlush := len(r.trafficBuf) >= 20
	r.mu.Unlock()
	if shouldFlush {
		go r.flushTraffic()
	}
}

func (r *Runner) flushTraffic() {
	r.mu.Lock()
	if len(r.trafficBuf) == 0 {
		r.mu.Unlock()
		return
	}
	batch := r.trafficBuf
	r.trafficBuf = nil
	r.mu.Unlock()

	_ = r.postJSON("/api/agent/traffic", batch, nil)
}

func (r *Runner) reportIncidentAsync(inc shared.BypassIncident) {
	go func() {
		var resp struct {
			OK         bool           `json:"ok"`
			Rule       shared.WAFRule `json:"rule"`
			Summary    string         `json:"summary"`
			EngineUsed string         `json:"engine_used"`
		}
		if err := r.postJSON("/api/agent/incidents", inc, &resp); err != nil {
			log.Printf("[self-harden] failed to send incident: %v", err)
			return
		}
		if resp.OK && resp.Rule.ID != "" {
			r.engine.AddRuleImmediate(resp.Rule)
			log.Printf("[self-harden] immediately armed new rule '%s' (%s)", resp.Rule.Name, resp.EngineUsed)
		}
	}()
}

func (r *Runner) recordObservedEndpoint(method, path string) {
	r.endpointsMu.Lock()
	defer r.endpointsMu.Unlock()
	if len(r.observedEP) > 300 {
		return
	}
	key := method + " " + path
	if _, ok := r.observedEP[key]; !ok {
		r.observedEP[key] = shared.EndpointInfo{Method: method, Path: path, Source: "traffic"}
	}
}

func (r *Runner) postJSON(path string, payload any, out any) error {
	b, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	url := strings.TrimRight(r.cfg.MasterURL, "/") + path
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+r.cfg.AgentToken)

	resp, err := r.httpCli.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if resp.StatusCode >= 300 {
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, string(body))
	}
	if out != nil && len(body) > 0 {
		return json.Unmarshal(body, out)
	}
	return nil
}

func localIP() string {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return ""
	}
	for _, a := range addrs {
		if ipnet, ok := a.(*net.IPNet); ok && !ipnet.IP.IsLoopback() && ipnet.IP.To4() != nil {
			return ipnet.IP.String()
		}
	}
	return ""
}
