package shared

import "time"

// AgentConfig holds runtime configuration synced from Master or local config file.
type AgentConfig struct {
	AgentID           string   `json:"agent_id"`
	AgentToken        string   `json:"agent_token"`
	MasterURL         string   `json:"master_url"`
	Mode              string   `json:"mode"` // Unified protection mode: "auto" (Zero-Config Auto)
	ListenAddr        string   `json:"listen_addr"`
	UpstreamURL       string   `json:"upstream_url"`
	WatchPaths        []string `json:"watch_paths"`
	LogPaths          []string `json:"log_paths"`
	SensorSocket      string   `json:"sensor_socket"`
	EnableSensor      bool     `json:"enable_sensor"`
	EnableLogWatch    bool     `json:"enable_log_watch"`
	EnableFirewallBan bool     `json:"enable_firewall_ban"`
	ScanIntervalS     int      `json:"scan_interval_s"`
	MaxScanKB         int      `json:"max_scan_kb"`
	ScanWorkers       int      `json:"scan_workers"`
}

// CoverageStatus reports which protection layers are active on an Agent.
type CoverageStatus struct {
	LogWatcher  bool     `json:"log_watcher"`
	LogPaths    []string `json:"log_paths,omitempty"`
	PHPSensor   bool     `json:"php_sensor"`
	PHPPools    []string `json:"php_pools,omitempty"`
	FileScanner   bool     `json:"file_scanner"`
	InlineProxy   bool     `json:"inline_proxy"`
	ProxyListen   string   `json:"proxy_listen,omitempty"`
	ProxyUpstream string   `json:"proxy_upstream,omitempty"`
	ProxyNote     string   `json:"proxy_note,omitempty"`
	FirewallBan   bool     `json:"firewall_ban"`
}

// AgentRegistration is returned by Master when creating an agent.
type AgentRecord struct {
	ID             string    `json:"id"`
	Name           string    `json:"name"`
	OS             string    `json:"os"`
	Arch           string    `json:"arch"`
	Hostname       string    `json:"hostname"`
	IPAddress      string    `json:"ip_address"`
	Mode           string    `json:"mode"`
	ListenAddr     string    `json:"listen_addr"`
	UpstreamURL    string    `json:"upstream_url"`
	WatchPaths     []string  `json:"watch_paths"`
	Status         string    `json:"status"` // "online", "offline", "pending", "warning"
	Version        string    `json:"version"`
	CPUPercent     float64   `json:"cpu_percent"`
	MemoryMB       float64   `json:"memory_mb"`
	FilesCount     int       `json:"files_count"`
	EndpointsCount int       `json:"endpoints_count"`
	LastSeen       time.Time `json:"last_seen"`
	CreatedAt      time.Time `json:"created_at"`
}

// HeartbeatRequest is sent periodically from Agent to Master.
type HeartbeatRequest struct {
	AgentID    string  `json:"agent_id"`
	OS         string  `json:"os"`
	Arch       string  `json:"arch"`
	Hostname   string  `json:"hostname"`
	IPAddress  string  `json:"ip_address"`
	Version    string  `json:"version"`
	CPUPercent float64 `json:"cpu_percent"`
	MemoryMB   float64         `json:"memory_mb"`
	RulesHash  string          `json:"rules_hash"`
	Coverage   *CoverageStatus `json:"coverage,omitempty"`
}

// AllowlistConfig holds trusted CIDRs and path prefixes evaluated before WAF rules.
type AllowlistConfig struct {
	CIDRs        []string `json:"cidrs"`
	PathPrefixes []string `json:"path_prefixes"`
}

// HeartbeatResponse returns active rules and commands to the Agent.
type HeartbeatResponse struct {
	OK          bool             `json:"ok"`
	RulesHash   string           `json:"rules_hash"`
	Rules       []WAFRule        `json:"rules,omitempty"`
	Allowlist   *AllowlistConfig `json:"allowlist,omitempty"`
	ForceScan   bool             `json:"force_scan,omitempty"`
	AgentMode   string           `json:"agent_mode,omitempty"`
	WatchPaths  []string         `json:"watch_paths,omitempty"`
	UpstreamURL string           `json:"upstream_url,omitempty"`
	ListenAddr  string           `json:"listen_addr,omitempty"`
	ServerTime  time.Time        `json:"server_time"`
}

// EnumerationReport captures full server/API inventory from an Agent.
type EnumerationReport struct {
	AgentID      string         `json:"agent_id"`
	ScannedAt    time.Time      `json:"scanned_at"`
	Webroots     []string       `json:"webroots"`
	TechStack    []string       `json:"tech_stack"`
	OpenPorts    []PortInfo     `json:"open_ports"`
	APIEndpoints []EndpointInfo `json:"api_endpoints"`
	TotalFiles   int            `json:"total_files"`
	SampleFiles  []string       `json:"sample_files"`
	Coverage     CoverageStatus `json:"coverage"`
}

type PortInfo struct {
	Port     int    `json:"port"`
	Protocol string `json:"protocol"`
	State    string `json:"state"`
	Service  string `json:"service"`
}

type EndpointInfo struct {
	Method string `json:"method"`
	Path   string `json:"path"`
	Source string `json:"source"` // "code" or "traffic"
}

// Finding represents a malware, webshell, judi online, or suspicious file detection.
type Finding struct {
	ID          string    `json:"id"`
	AgentID     string    `json:"agent_id"`
	AgentName   string    `json:"agent_name,omitempty"`
	Category    string    `json:"category"` // "webshell", "judol", "malware", "obfuscation", "backdoor", "anomaly"
	Severity    string    `json:"severity"` // "critical", "high", "medium", "low"
	FilePath    string    `json:"file_path"`
	FileHash    string    `json:"file_hash"`
	LineNumber  int       `json:"line_number"`
	RuleMatched string    `json:"rule_matched"`
	Snippet     string    `json:"snippet"`
	AIAnalysis  string    `json:"ai_analysis,omitempty"`
	Status      string    `json:"status"` // "open", "resolved", "false_positive"
	DetectedAt  time.Time `json:"detected_at"`
}

// TrafficEvent logs a blocked or suspicious HTTP request.
type TrafficEvent struct {
	ID            string    `json:"id"`
	AgentID       string    `json:"agent_id"`
	AgentName     string    `json:"agent_name,omitempty"`
	SourceIP      string    `json:"source_ip"`
	Method        string    `json:"method"`
	Path          string    `json:"path"`
	Query         string    `json:"query"`
	UserAgent     string    `json:"user_agent"`
	HeadersSample string    `json:"headers_sample"`
	BodySample    string    `json:"body_sample"`
	Category      string    `json:"category"` // "sqli", "xss", "rce", "lfi", "ssrf", "webshell_probe", "scanner", "self_hardened"
	Severity      string    `json:"severity"`
	Action        string    `json:"action"` // "blocked", "monitored", "hardened"
	RuleID        string    `json:"rule_id"`
	RuleName      string    `json:"rule_name"`
	RuleVersion   int       `json:"rule_version"`
	MatchedField    string    `json:"matched_field,omitempty"`
	MatchedSample   string    `json:"matched_sample,omitempty"`
	StatusCode      int       `json:"status_code"`
	ResponseHeaders string    `json:"response_headers,omitempty"`
	ResponseSample  string    `json:"response_sample,omitempty"`
	CreatedAt       time.Time `json:"created_at"`
}

// BypassIncident is sent when an attack appeared to slip through (response anomaly or post-request file drop).
type BypassIncident struct {
	ID             string    `json:"id"`
	AgentID        string    `json:"agent_id"`
	TriggerType    string    `json:"trigger_type"` // "response_leak", "server_error", "post_request_file_drop", "manual"
	SourceIP       string    `json:"source_ip"`
	Method         string    `json:"method"`
	Path           string    `json:"path"`
	Query          string    `json:"query"`
	UserAgent      string    `json:"user_agent"`
	HeadersSample  string    `json:"headers_sample"`
	BodySample     string    `json:"body_sample"`
	ResponseStatus int       `json:"response_status"`
	ResponseSample string    `json:"response_sample"`
	CorrelatedFile string    `json:"correlated_file,omitempty"`
	DetectedAt     time.Time `json:"detected_at"`
}

// WAFRule is a detection/blocking rule enforced by Agents.
type WAFRule struct {
	ID          string    `json:"id"`
	AgentID     string    `json:"agent_id"` // empty or "*" means global across all agents
	Name        string    `json:"name"`
	Category    string    `json:"category"`
	Severity    string    `json:"severity"`
	Source      string    `json:"source"`       // "builtin", "ai_self_hardening", "manual"
	TargetField string    `json:"target_field"` // "any", "path", "query", "body", "headers", "user_agent", "ip"
	PathPrefix  string    `json:"path_prefix"`  // optional scope e.g. "/api/upload"
	Pattern     string    `json:"pattern"`      // regex or substring
	IsRegex     bool      `json:"is_regex"`
	Action      string     `json:"action"` // "block", "monitor", "shadow"
	Enabled     bool       `json:"enabled"`
	Version     int        `json:"version"`
	HitCount    int64      `json:"hit_count"`
	Reason      string     `json:"reason,omitempty"`
	ExpiresAt   *time.Time `json:"expires_at,omitempty"`
	CreatedAt   time.Time  `json:"created_at"`
}

// AISettings stores external AI provider config on Master only.
type AISettings struct {
	Provider       string `json:"provider"` // "openai", "gemini", "anthropic", "custom"
	APIKey         string `json:"api_key"`
	BaseURL        string `json:"base_url"`
	Model          string `json:"model"`
	AutoHarden     bool   `json:"auto_harden"`
	AutoAnalyze    bool   `json:"auto_analyze"`
	AutoEnforceAI  bool   `json:"auto_enforce_ai"`  // if false, AI rules start in safe "shadow" mode
	DailyCallLimit int    `json:"daily_call_limit"` // 0 or default 100
	KillSwitch     bool   `json:"kill_switch"`      // emergency pause for all AI rules
}

// AuditLogEntry records tamper-evident hash-chained administrative actions.
type AuditLogEntry struct {
	ID        string    `json:"id"`
	Actor     string    `json:"actor"`
	Action    string    `json:"action"`
	Target    string    `json:"target"`
	Detail    string    `json:"detail"`
	PrevHash  string    `json:"prev_hash"`
	EntryHash string    `json:"entry_hash"`
	CreatedAt time.Time `json:"created_at"`
}

// NotificationEvent is pushed to the Dashboard UI via SSE.
type NotificationEvent struct {
	ID        string    `json:"id"`
	Type      string    `json:"type"`     // "finding", "attack", "self_hardening", "agent_status"
	Severity  string    `json:"severity"` // "critical", "high", "medium", "info"
	AgentID   string    `json:"agent_id"`
	AgentName string    `json:"agent_name"`
	Title     string    `json:"title"`
	Message   string    `json:"message"`
	CreatedAt time.Time `json:"created_at"`
}
