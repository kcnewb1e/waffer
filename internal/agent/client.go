package agent

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/waffer/waffer/internal/shared"
)

const AgentVersion = "0.1.0"

type Runner struct {
	cfg     shared.AgentConfig
	httpCli *http.Client
	engine  *RuleEngine
	scanner *Scanner
	proxy   *ProxyWAF

	mu          sync.Mutex
	trafficBuf  []shared.TrafficEvent
	endpointsMu sync.Mutex
	observedEP  map[string]shared.EndpointInfo
}

func NewRunner(cfg shared.AgentConfig) (*Runner, error) {
	if cfg.ScanIntervalS <= 0 {
		cfg.ScanIntervalS = 300
	}
	engine := NewRuleEngine()
	scanner := NewScanner(cfg.MaxScanKB, cfg.ScanWorkers)

	r := &Runner{
		cfg:        cfg,
		httpCli:    &http.Client{Timeout: 15 * time.Second},
		engine:     engine,
		scanner:    scanner,
		observedEP: make(map[string]shared.EndpointInfo),
	}

	if cfg.UpstreamURL != "" && cfg.ListenAddr != "" {
		pw, err := NewProxyWAF(
			cfg.AgentID,
			cfg.Mode,
			cfg.UpstreamURL,
			engine,
			r.enqueueTraffic,
			r.reportIncidentAsync,
			r.recordObservedEndpoint,
		)
		if err != nil {
			return nil, fmt.Errorf("init proxy waf: %w", err)
		}
		r.proxy = pw
	}

	return r, nil
}

func (r *Runner) Start(stopCh <-chan struct{}) {
	// 1. Start Reverse Proxy WAF if configured
	if r.proxy != nil && r.cfg.ListenAddr != "" {
		srv := &http.Server{
			Addr:              r.cfg.ListenAddr,
			Handler:           r.proxy,
			ReadHeaderTimeout: 10 * time.Second,
		}
		go func() {
			log.Printf("[agent] WAF Proxy listening on %s -> %s (mode: %s)", r.cfg.ListenAddr, r.cfg.UpstreamURL, r.cfg.Mode)
			if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
				log.Printf("[agent] proxy server error: %v", err)
			}
		}()
	}

	// 2. Initial Heartbeat & Sync Rules
	r.doHeartbeat()

	// 3. Initial Enumerate & Fast Scan
	go r.runFullScan()

	// 4. Real-time File Watcher
	if err := r.scanner.StartWatcher(stopCh, r.cfg.AgentID, r.cfg.WatchPaths, func(filePath string, findings []shared.Finding) {
		log.Printf("[watcher] suspicious file activity: %s (%d findings)", filePath, len(findings))
		_ = r.postJSON("/api/agent/findings", findings, nil)
		if r.proxy != nil {
			r.proxy.CorrelateFileDrop(filePath)
		}
	}); err != nil {
		log.Printf("[agent] watcher warning: %v", err)
	}

	hbTicker := time.NewTicker(4 * time.Second)
	flushTicker := time.NewTicker(3 * time.Second)
	scanTicker := time.NewTicker(time.Duration(r.cfg.ScanIntervalS) * time.Second)
	defer hbTicker.Stop()
	defer flushTicker.Stop()
	defer scanTicker.Stop()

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
		}
	}
}

func (r *Runner) doHeartbeat() (forceScan bool) {
	host, _ := os.Hostname()
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)

	req := shared.HeartbeatRequest{
		AgentID:   r.cfg.AgentID,
		OS:        runtime.GOOS,
		Arch:      runtime.GOARCH,
		Hostname:  host,
		IPAddress: localIP(),
		Version:   AgentVersion,
		MemoryMB:  float64(ms.Alloc) / (1024 * 1024),
		RulesHash: r.engine.Hash(),
	}
	var resp shared.HeartbeatResponse
	if err := r.postJSON("/api/agent/heartbeat", req, &resp); err != nil {
		return false
	}
	if len(resp.Rules) > 0 || (resp.RulesHash != "" && resp.RulesHash != r.engine.Hash()) {
		r.engine.UpdateRules(resp.RulesHash, resp.Rules)
		log.Printf("[agent] synced %d WAF rules (hash: %s)", len(resp.Rules), resp.RulesHash)
	}
	if resp.AgentMode != "" && r.proxy != nil {
		r.proxy.SetMode(resp.AgentMode)
	}
	if len(resp.WatchPaths) > 0 {
		r.cfg.WatchPaths = resp.WatchPaths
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
	_ = r.postJSON("/api/agent/enumeration", rep, nil)
	if len(findings) > 0 {
		_ = r.postJSON("/api/agent/findings", findings, nil)
	}
	log.Printf("[scanner] scan complete: %d files, %d endpoints, %d findings", rep.TotalFiles, len(rep.APIEndpoints), len(findings))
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
