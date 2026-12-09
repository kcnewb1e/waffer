package master

import (
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/waffer/waffer/internal/shared"
	_ "modernc.org/sqlite"
)

// Store wraps SQLite persistence for the Master control plane.
type Store struct {
	db *sql.DB
}

func NewStore(dbPath string) (*Store, error) {
	db, err := sql.Open("sqlite", dbPath+"?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=foreign_keys(ON)")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1) // SQLite single-writer safety
	s := &Store{db: db}
	if err := s.migrate(); err != nil {
		return nil, err
	}
	if err := s.seedBuiltinRules(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Store) Close() error {
	return s.db.Close()
}

func (s *Store) migrate() error {
	schema := `
CREATE TABLE IF NOT EXISTS settings (
	key TEXT PRIMARY KEY,
	value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS agents (
	id TEXT PRIMARY KEY,
	name TEXT NOT NULL,
	token_hash TEXT NOT NULL,
	agent_token TEXT NOT NULL,
	install_token TEXT UNIQUE NOT NULL,
	os TEXT DEFAULT '',
	arch TEXT DEFAULT '',
	hostname TEXT DEFAULT '',
	ip_address TEXT DEFAULT '',
	mode TEXT NOT NULL DEFAULT 'auto',
	listen_addr TEXT NOT NULL DEFAULT '',
	upstream_url TEXT NOT NULL DEFAULT '',
	watch_paths TEXT NOT NULL DEFAULT '[]',
	status TEXT NOT NULL DEFAULT 'pending',
	version TEXT DEFAULT '',
	cpu_percent REAL DEFAULT 0,
	memory_mb REAL DEFAULT 0,
	files_count INTEGER DEFAULT 0,
	endpoints_count INTEGER DEFAULT 0,
	force_scan INTEGER DEFAULT 0,
	last_seen DATETIME,
	created_at DATETIME NOT NULL
);

CREATE TABLE IF NOT EXISTS enumerations (
	agent_id TEXT PRIMARY KEY,
	report_json TEXT NOT NULL,
	updated_at DATETIME NOT NULL,
	FOREIGN KEY(agent_id) REFERENCES agents(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS findings (
	id TEXT PRIMARY KEY,
	agent_id TEXT NOT NULL,
	category TEXT NOT NULL,
	severity TEXT NOT NULL,
	file_path TEXT NOT NULL,
	file_hash TEXT DEFAULT '',
	line_number INTEGER DEFAULT 0,
	rule_matched TEXT NOT NULL,
	snippet TEXT DEFAULT '',
	ai_analysis TEXT DEFAULT '',
	status TEXT NOT NULL DEFAULT 'open',
	detected_at DATETIME NOT NULL,
	FOREIGN KEY(agent_id) REFERENCES agents(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_findings_agent_time ON findings(agent_id, detected_at);
CREATE INDEX IF NOT EXISTS idx_findings_cat ON findings(category, detected_at);

CREATE TABLE IF NOT EXISTS traffic_events (
	id TEXT PRIMARY KEY,
	agent_id TEXT NOT NULL,
	source_ip TEXT NOT NULL,
	method TEXT NOT NULL,
	path TEXT NOT NULL,
	query TEXT DEFAULT '',
	user_agent TEXT DEFAULT '',
	headers_sample TEXT DEFAULT '',
	body_sample TEXT DEFAULT '',
	category TEXT NOT NULL,
	severity TEXT NOT NULL,
	action TEXT NOT NULL,
	rule_id TEXT DEFAULT '',
	rule_name TEXT DEFAULT '',
	status_code INTEGER DEFAULT 403,
	created_at DATETIME NOT NULL,
	FOREIGN KEY(agent_id) REFERENCES agents(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_traffic_agent_time ON traffic_events(agent_id, created_at);
CREATE INDEX IF NOT EXISTS idx_traffic_cat ON traffic_events(category, created_at);

CREATE TABLE IF NOT EXISTS bypass_incidents (
	id TEXT PRIMARY KEY,
	agent_id TEXT NOT NULL,
	trigger_type TEXT NOT NULL,
	source_ip TEXT NOT NULL,
	method TEXT NOT NULL,
	path TEXT NOT NULL,
	query TEXT DEFAULT '',
	user_agent TEXT DEFAULT '',
	headers_sample TEXT DEFAULT '',
	body_sample TEXT DEFAULT '',
	response_status INTEGER DEFAULT 0,
	response_sample TEXT DEFAULT '',
	correlated_file TEXT DEFAULT '',
	ai_summary TEXT DEFAULT '',
	generated_rule_id TEXT DEFAULT '',
	engine_used TEXT DEFAULT '',
	detected_at DATETIME NOT NULL,
	FOREIGN KEY(agent_id) REFERENCES agents(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS waf_rules (
	id TEXT PRIMARY KEY,
	agent_id TEXT NOT NULL DEFAULT '*',
	name TEXT NOT NULL,
	category TEXT NOT NULL,
	severity TEXT NOT NULL,
	source TEXT NOT NULL,
	target_field TEXT NOT NULL,
	path_prefix TEXT DEFAULT '',
	pattern TEXT NOT NULL,
	is_regex INTEGER NOT NULL DEFAULT 1,
	action TEXT NOT NULL DEFAULT 'block',
	enabled INTEGER NOT NULL DEFAULT 1,
	hit_count INTEGER NOT NULL DEFAULT 0,
	reason TEXT DEFAULT '',
	created_at DATETIME NOT NULL
);

CREATE TABLE IF NOT EXISTS notifications (
	id TEXT PRIMARY KEY,
	type TEXT NOT NULL,
	severity TEXT NOT NULL,
	agent_id TEXT DEFAULT '',
	agent_name TEXT DEFAULT '',
	title TEXT NOT NULL,
	message TEXT NOT NULL,
	is_read INTEGER DEFAULT 0,
	created_at DATETIME NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_notif_time ON notifications(created_at DESC);

CREATE TABLE IF NOT EXISTS finding_ai_cache (
	cache_key TEXT PRIMARY KEY,
	verdict TEXT NOT NULL,
	confidence INTEGER NOT NULL,
	analysis TEXT NOT NULL,
	updated_at DATETIME NOT NULL
);

CREATE TABLE IF NOT EXISTS ai_usage (
	day TEXT PRIMARY KEY,
	calls INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS audit_logs (
	id TEXT PRIMARY KEY,
	actor TEXT NOT NULL,
	action TEXT NOT NULL,
	target TEXT NOT NULL,
	detail TEXT DEFAULT '',
	prev_hash TEXT NOT NULL,
	entry_hash TEXT NOT NULL,
	created_at DATETIME NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_audit_time ON audit_logs(created_at DESC);
`
	if _, err := s.db.Exec(schema); err != nil {
		return err
	}
	// Safe additive migrations for existing databases
	alters := []string{
		`ALTER TABLE waf_rules ADD COLUMN version INTEGER NOT NULL DEFAULT 1`,
		`ALTER TABLE waf_rules ADD COLUMN expires_at DATETIME`,
		`ALTER TABLE traffic_events ADD COLUMN matched_field TEXT DEFAULT ''`,
		`ALTER TABLE traffic_events ADD COLUMN matched_sample TEXT DEFAULT ''`,
		`ALTER TABLE traffic_events ADD COLUMN rule_version INTEGER DEFAULT 1`,
		`ALTER TABLE traffic_events ADD COLUMN response_headers TEXT DEFAULT ''`,
		`ALTER TABLE traffic_events ADD COLUMN response_sample TEXT DEFAULT ''`,
	}
	for _, q := range alters {
		_, _ = s.db.Exec(q)
	}
	// Standardize all existing agents onto the unified Zero-Config Auto mode
	_, _ = s.db.Exec(`UPDATE agents SET mode = 'auto', listen_addr = '', upstream_url = '' WHERE mode != 'auto' OR listen_addr != '' OR upstream_url != ''`)
	return nil
}

func (s *Store) seedBuiltinRules() error {
	now := time.Now().UTC()
	builtins := []shared.WAFRule{
		{
			ID: "rule_builtin_sqli", AgentID: "*", Name: "SQL Injection Core",
			Category: "sqli", Severity: "critical", Source: "builtin", TargetField: "any",
			Pattern: `(?i)(union(?:\s|/\*[^*]*\*/)+\s*(?:all\s+)?select\b|sleep\(\s*\d+\s*\)|pg_sleep\(\s*\d+\s*\)|benchmark\(\s*\d+\s*,|waitfor\s+delay\s+['"]?\d|dbms_pipe\.receive_message|information_schema\.(tables|columns|schemata)|(?:extractvalue|updatexml|load_file)\s*\(|into\s+(?:out|dump)file\b|xp_cmdshell|@@version\b|\bhaving\s+1\s*=\s*1\b|['"]\s*(?:\)|/\*[^*]*\*/)*\s*(?:(?:(?:or|and)(?:(?:\s+|/\*[^*]*\*/)+|\s*\(+)|\|\|\s*\(*\s*)(?:\(*\s*['"\w]+\s*=\s*['"\w]+|\(*\s*true\b|\(*\s*not\s+false\b|\(*\s*0x[0-9a-f]{2,}\s*(?:--|\+|#|/\*|$)|sleep\()|(?:or|and)\s*['"][^'"\s=]{1,24}['"]?\s*=\s*['"\w]+)|\b(?:or|and)(?:\s+|/\*[^*]*\*/)+\(*\s*\d{1,5}\s*=\s*\d{1,5}\s*(?:--|\+|#|/\*|$)|^['"]\s*(?:--|#)$|['"];\s*(?:drop|select|insert|update|delete|exec)\b)`,
			IsRegex: true, Action: "block", Enabled: true, Reason: "Detects union, time/error-based, stacked, versioned/inline-comment, pipe OR, hex, and auth-bypass SQLi patterns", CreatedAt: now,
		},
		{
			ID: "rule_builtin_xss", AgentID: "*", Name: "XSS Script, Event & URI Injection",
			Category: "xss", Severity: "high", Source: "builtin", TargetField: "any",
			Pattern: `(?i)(<\s*/?\s*(?:script|iframe|object|embed|applet)\b|<[a-z]{1,16}(?:\s|/|%2f)[^>]{0,220}\bon(?:abort|animation\w*|auxclick|before\w*|begin|blur|bounce|canplay\w*|change|click|contextmenu|copy|cut|dblclick|drag\w*|durationchange|ended|error|finish|focus\w*|formdata|hashchange|input|invalid|key\w*|load\w*|message|mouse\w*|pageshow|paste|play\w*|pointer\w*|popstate|progress|ratechange|reset|resize|scroll|search|seek\w*|select|show|start|submit|timeupdate|toggle|touch\w*|transitionend|unload|volumechange|waiting|wheel)\s*=|(?:javascript|vbscript)\s*:|data\s*:\s*text/html|String\.fromCharCode\s*\(|\bdocument\.(?:cookie|domain)\b)`,
			IsRegex: true, Action: "block", Enabled: true, Reason: "Detects tag, obfuscated attribute event handler, and dangerous URI XSS vectors", CreatedAt: now,
		},
		{
			ID: "rule_builtin_lfi", AgentID: "*", Name: "Path Traversal, Wrapper & LFI",
			Category: "lfi", Severity: "critical", Source: "builtin", TargetField: "any",
			Pattern: `(?i)((?:\.\.|%2e%2e|%252e%252e|\.\.%c0%af|%c0%ae%c0%ae)(?:/|\\|%2f|%5c|%252f|%255c){2,}|\.\.(?:/|\\|%2f|%5c)(?:etc/|proc/|windows/|win\.ini|boot\.ini)|/etc/(?:passwd|shadow|issue|group|nginx/|apache2/)|/proc/(?:self|\d+)/(?:environ|cmdline|fd/|maps)|(?:[a-z]:)?\\windows\\(?:win\.ini|system\.ini|system32)|(?:php|expect|phar|zip|compress\.zlib|glob)://(?:filter|input|fd|memory|temp|\.|/)|\.php%00)`,
			IsRegex: true, Action: "block", Enabled: true, Reason: "Blocks plain/encoded directory traversal, OS sensitive reads, and PHP stream wrappers", CreatedAt: now,
		},
		{
			ID: "rule_builtin_rce", AgentID: "*", Name: "OS Command Injection & Code Execution",
			Category: "rce", Severity: "critical", Source: "builtin", TargetField: "any",
			Pattern: `(?i)((?:[;|]|\|\||&&|\n)\s*(?:/usr/bin/|/bin/)?(?:cat|head|tail|id|whoami|uname|pwd|netstat|printenv|wget|curl|nc|ncat|socat|powershell|cmd\.exe|python[23]?|perl|ruby|mkfifo|(?:ba|z|da)?sh(?:\s+-[ci]|\s*/|[;|&]|$))(?:\s|[;|&` + "`" + `]|$|\$\{)|\$\((?:curl|wget|id|whoami|bash|sh|cat|python|perl)[^)\n]{0,120}\)|` + "`" + `(?:id|whoami|uname|cat|wget|curl)[^` + "`" + `\n]{0,80}` + "`" + `|\$\{IFS\}|/dev/(?:tcp|udp)/\d{1,3}\.|(?:eval|assert|system|passthru|shell_exec)\s*\(\s*(?:base64_decode|gzinflate|\$_(?:GET|POST|REQUEST|COOKIE)))`,
			IsRegex: true, Action: "block", Enabled: true, Reason: "Blocks OS command injection, IFS/subshell bypasses, reverse shells, and PHP eval probes", CreatedAt: now,
		},
		{
			ID: "rule_builtin_ssti", AgentID: "*", Name: "Server-Side Template Injection (SSTI)",
			Category: "ssti", Severity: "critical", Source: "builtin", TargetField: "any",
			Pattern: `(?i)(\{\{[^}\n]{0,160}(?:__class__|__mro__|__subclasses__|__globals__|__builtins__|__import__|lipsum|cycler|joiner|namespace|_self\.env|range\.constructor|constructor\.constructor|os\.popen|subprocess|7\s*\*\s*7|7\s*\*\s*'7')[^}\n]{0,160}\}\}|\$\{[^}\n]{0,160}(?:T\s*\(\s*java\.|java\.lang\.Runtime|ProcessBuilder|getRuntime\(\)|new\s+java\.)[^}\n]{0,160}\}|<%=?\s*(?:system|eval|exec|IO\.popen|File\.read|7\s*\*\s*7)\b|<#assign\b[^>\n]{0,140}freemarker\.template\.utility\.Execute|\$class\.inspect\b|\$\{\{<%\[%'"]\}\})`,
			IsRegex: true, Action: "block", Enabled: true, Reason: "Detects Jinja2, Twig, Nunjucks, Spring SpEL, ERB, Freemarker, and Velocity template RCE", CreatedAt: now,
		},
		{
			ID: "rule_builtin_ssrf", AgentID: "*", Name: "SSRF & Cloud Metadata Access",
			Category: "ssrf", Severity: "high", Source: "builtin", TargetField: "any",
			Pattern: `(?i)(169\.254\.169\.254|169\.254\.170\.2|metadata\.google\.internal|100\.100\.100\.200|\b(?:gopher|dict|sftp|tftp|netdoc|jar)://|file:///|(?:[?&\s{,"']|^)(?:url|uri|target|dest|destination|callback|webhook|proxy|fetch|feed|redirect_uri)(?:["']?\s*[:=]\s*["']?)https?://(?:127\.0\.0\.1|0\.0\.0\.0|localhost|\[::1?\]|0x7f[0-9a-f]+|2130706433|10\.\d+\.\d+\.\d+|172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+|192\.168\.\d+\.\d+)(?:[:/?#]|$))`,
			IsRegex: true, Action: "block", Enabled: true, Reason: "Blocks cloud metadata SSRF, gopher/dict/file schemes, and private/loopback URL injection", CreatedAt: now,
		},
		{
			ID: "rule_builtin_xxe", AgentID: "*", Name: "XML External Entity (XXE), XSLT & SSI",
			Category: "xxe", Severity: "critical", Source: "builtin", TargetField: "any",
			Pattern: `(?i)(<!\s*(?:DOCTYPE|ENTITY)\b[^>\n]{0,240}(?:\bSYSTEM\b|\bPUBLIC\b|\[<!ENTITY|%[a-z0-9_.-]+;)|<xi:include\b|<xsl:(?:stylesheet|transform|value-of|copy-of)\b[^>\n]{0,200}(?:system-property|document\(|php:function|xsl:version)|<!--\s*#(?:exec|include|config|printenv|echo)\b)`,
			IsRegex: true, Action: "block", Enabled: true, Reason: "Blocks XML external entity expansion, XSLT code execution, and SSI directives", CreatedAt: now,
		},
		{
			ID: "rule_builtin_nosql", AgentID: "*", Name: "NoSQL Operator & Expression Injection",
			Category: "nosql", Severity: "high", Source: "builtin", TargetField: "any",
			Pattern: `(?i)(["']?\$(?:ne|gt|gte|lt|lte|eq|in|nin|regex|where|exists|elemMatch|expr)["']?\s*:|\[\s*\$(?:ne|gt|gte|lt|lte|eq|in|nin|regex|where|exists)\s*\]\s*=|\bthis\.password\s*\.match\s*\(|db\.[a-z_]+\.(?:find|insert|drop|mapReduce)\s*\()`,
			IsRegex: true, Action: "block", Enabled: true, Reason: "Detects MongoDB JSON/bracket operator injection and server-side JS expressions", CreatedAt: now,
		},
		{
			ID: "rule_builtin_proto", AgentID: "*", Name: "Prototype Pollution & Deserialization Gadget",
			Category: "prototype_pollution", Severity: "high", Source: "builtin", TargetField: "any",
			Pattern: `(?i)(__proto__|constructor\s*(?:\[|\.)\s*prototype|Object\.prototype|\["constructor"\]\["prototype"\]|\brO0ABX[A-Za-z0-9+/=]{8,}|\bO:\d+:"[a-zA-Z0-9_\\]+":\d+:\{)`,
			IsRegex: true, Action: "block", Enabled: true, Reason: "Blocks JavaScript prototype pollution and PHP/Java serialized gadget payloads", CreatedAt: now,
		},
		{
			ID: "rule_builtin_crlf_ldap", AgentID: "*", Name: "CRLF Splitting, Log4Shell (JNDI) & LDAP/XPath",
			Category: "crlf_ldap", Severity: "high", Source: "builtin", TargetField: "any",
			Pattern: `(?i)((?:%0d|%0a|%250d|%250a|%u000a|%u000d|%e5%98%8a|%e5%98%8d|\\r\\n)+\s*(?:set-cookie|location|content-type|content-length|x-[a-z0-9-]+|http/1\.)\s*:|\$\{(?:jndi|lower|upper|base64|sys|env|java):[^\n}]*(?:ldap|ldaps|rmi|dns|iiop|http|\$\{)|(?:\)\(\|\([a-z0-9_-]+=|\*\)\(&|\)\)\(%00|\*\)\(\|\()|(?:substring\s*\(\s*//[a-z*]|count\s*\(\s*/\*\s*\)|'\s*or\s+name\s*\(\s*\)\s*=))`,
			IsRegex: true, Action: "block", Enabled: true, Reason: "Blocks CRLF HTTP response splitting, Log4Shell JNDI lookups, and LDAP/XPath filters", CreatedAt: now,
		},
		{
			ID: "rule_builtin_sensitive", AgentID: "*", Name: "Sensitive File, SCM & Source-Map Probe",
			Category: "scanner", Severity: "high", Source: "builtin", TargetField: "path",
			Pattern: `(?i)(^/(\.env(?:\.[a-z0-9._-]+)?|\.git(?:/|$)|\.svn(?:/|$)|\.hg(?:/|$)|\.bzr(?:/|$)|\.htaccess|\.htpasswd|\.ds_store|\.aws/|\.kube/|\.ssh/|id_rsa|id_ed25519|wp-config\.php(?:\.bak|\.old|\.save|~|_bak)|phpinfo\.php|composer\.(?:json|lock)|package-lock\.json|yarn\.lock|docker-compose\.ya?ml|dockerfile$|web\.config(?:\.bak)?|server-status|server-info|env\.js$|assets/config\.json$|actuator/(?:env|heapdump|threaddump|beans|mappings|configprops)|(?:backup|dump|db|database)\.(?:sql|zip|tar\.gz|tgz)$)|\.js\.map$|/\.(?:git|env|svn)/)`,
			IsRegex: true, Action: "block", Enabled: true, Reason: "Blocks automated probing for secrets, SCM repos, source maps, dumps, and exposed management endpoints", CreatedAt: now,
		},
		{
			ID: "rule_builtin_webshell_probe", AgentID: "*", Name: "Upload Bypass & Webshell Execution Probe",
			Category: "webshell_probe", Severity: "critical", Source: "builtin", TargetField: "path",
			Pattern: `(?i)(/(?:uploads|wp-content/uploads|wp-content/cache|images|files|media|assets|tmp|temp)/.*\.(?:php[0-9]?|phtml|phar|pht|inc|aspx?|jspx?|cfm|cgi)(?:\.[a-z0-9]+)?$|/(?:c99|r57|wso|b374k|alfa|FilesMan|shell|cmd|zzartx0000)\.(?:php[0-9]?|phtml|phar)$|/(?:cl1217|f1219a|z1219)\.jsp$|artex-probe-)`,
			IsRegex: true, Action: "block", Enabled: true, Reason: "Blocks execution attempts against uploaded scripts, double extensions, and known/ARTEX webshells", CreatedAt: now,
		},
		{
			ID: "rule_builtin_scanner_ua", AgentID: "*", Name: "Automated Scanner & Agentic Framework UA",
			Category: "scanner", Severity: "medium", Source: "builtin", TargetField: "user_agent",
			Pattern: `(?i)(\b(?:sqlmap|nikto|acunetix|netsparker|appscan|nessus|openvas|masscan|nuclei|wpscan|gobuster|feroxbuster|ffuf|dirsearch|dirbuster|commix|xsstrike|dalfox|tplmap|sstimap|ssrfmap|hydra|medusa|havij|w3af|zgrab|arachni|skipfish|wapiti|scopeweaver|antifox|spa-api-recon)\b|artex-(?:readonly|pentest|audit|verify|spawn|worker|enrich|agent|judge-|auth-pentest|authorized-pentest|i\d+-canary)|artex(?:verify)?/1\.0|mozilla/5\.0\s+\(?artex\)?|^norma/0\.4)`,
			IsRegex: true, Action: "block", Enabled: true, Reason: "Blocks offensive scanners, ARTEX/ScopeWeaver/AntiFox agentic frameworks, and Norma WebFetch UAs", CreatedAt: now,
		},
		{
			ID: "rule_builtin_agentic_probe", AgentID: "*", Name: "Agentic Probe Markers, Headers & Forged OAuth/JWT",
			Category: "agentic_attack", Severity: "critical", Source: "builtin", TargetField: "any",
			Pattern: `(?i)((?:^|\n|\s)x-artx-key\s*:|artex_write_probe|artx_persist_ok|artex_control_marker|artex-probe-|/zzz-nonexistent-xyz123|zzz_nonexistent_abc\.txt|\bnotexist-xyz\b|code=aaaa&state=notvalidb64|write-output\s+bb\s+aaaa|\bokquoted\b|\bokenc\b)|(?:eyJhbGciOiJub25lI|eyJ0eXAiOiJKV1QiLCJhbGciOiJub25lI|eyJhbGciOiJOb25lI|eyJhbGciOiJOT05FI)`,
			IsRegex: true, Action: "block", Enabled: true, Reason: "Blocks ARTEX canary probes, custom headers, unsigned alg=none JWT/OAuth probes, and LLM verification commands", CreatedAt: now,
		},
		{
			ID: "rule_builtin_judol_spam", AgentID: "*", Name: "Online Gambling (Judol / Judi Bola) Spam Injection",
			Category: "judol", Severity: "medium", Source: "builtin", TargetField: "any",
			Pattern: `(?i)(\b(?:judi\s*(?:bola|online|slot|togel)|taruhan\s*bola|mix\s*parlay|sbobet\w*|ibcbet\w*|nova88|cmd368|judol|gacor\d*|maxwin\d*|slot\s*(?:77|88|99|138|303|777|888)|slot\d{2,4}|rungkad|freebet|bonus\s+new\s+member|slot\s*gacor|slot\s*online|gacor\s*hari\s*ini|rtp\s*live\s*slot|maxwin\s*(?:slot|hari\s*ini)|scatter\s*hitam|anti\s*rungkad|auto\s*jp|bonus\s*rollingan|bocoran\s*pola\s*(?:gacor|slot)|server\s*thailand|modal\s*receh\s*cuan|min\s*wd|pragmatic\s*play\s*gacor|depo\s*pulsa\s*tanpa\s*potongan|bandar\s*(?:togel|bola)|situs\s*judi|agen\s*(?:bola|sbobet|slot|togel)|link\s*alternatif\s*(?:slot|togel|sbobet|judi|resmi)|bocoran\s*(?:slot|rtp|togel)|togel\s*(?:hk|sgp|sdy|hongkong|singapore|sidney|online))\b|(?:^|\W)j\s+u\s+d\s+i(?:\W|$))`,
			IsRegex: true, Action: "block", Enabled: true, Reason: "Blocks Indonesian gambling (judol, judi bola, slot88/gacor, maxwin, togel, sbobet, anti rungkad, scatter hitam) spam injections", CreatedAt: now,
		},
	}

	for _, r := range builtins {
		var exists int
		_ = s.db.QueryRow(`SELECT COUNT(*) FROM waf_rules WHERE id = ?`, r.ID).Scan(&exists)
		if exists == 0 {
			if err := s.UpsertRule(r); err != nil {
				return err
			}
		} else {
			// Refresh builtin signature safely while preserving user's enabled/action/hit_count state
			_, _ = s.db.Exec(`UPDATE waf_rules SET pattern = ?, name = ?, reason = ?, target_field = ?, category = ?, severity = ? WHERE id = ? AND source = 'builtin'`,
				r.Pattern, r.Name, r.Reason, r.TargetField, r.Category, r.Severity, r.ID)
		}
	}
	return nil
}

// Helpers
func RandomHex(nBytes int) string {
	b := make([]byte, nBytes)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func HashString(val string) string {
	h := sha256.Sum256([]byte(val))
	return hex.EncodeToString(h[:])
}

// Settings methods
func (s *Store) GetSetting(key string) (string, error) {
	var val string
	err := s.db.QueryRow(`SELECT value FROM settings WHERE key = ?`, key).Scan(&val)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return val, err
}

func (s *Store) SetSetting(key, val string) error {
	_, err := s.db.Exec(`INSERT INTO settings(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`, key, val)
	return err
}

func (s *Store) GetAISettings() (shared.AISettings, error) {
	raw, err := s.GetSetting("ai_settings")
	if err != nil || raw == "" {
		return shared.AISettings{
			Provider:       "gemini",
			Model:          "gemini-2.5-flash",
			AutoHarden:     true,
			AutoAnalyze:    true,
			AutoEnforceAI:  false,
			DailyCallLimit: 100,
		}, err
	}
	var cfg shared.AISettings
	_ = json.Unmarshal([]byte(raw), &cfg)
	if cfg.Provider == "" {
		cfg.Provider = "gemini"
	}
	if cfg.DailyCallLimit <= 0 {
		cfg.DailyCallLimit = 100
	}
	return cfg, nil
}

func (s *Store) SaveAISettings(cfg shared.AISettings) error {
	existing, _ := s.GetAISettings()
	if cfg.APIKey == "" || strings.HasPrefix(cfg.APIKey, "***") {
		cfg.APIKey = existing.APIKey
	}
	if cfg.DailyCallLimit <= 0 {
		cfg.DailyCallLimit = 100
	}
	b, _ := json.Marshal(cfg)
	return s.SetSetting("ai_settings", string(b))
}

func (s *Store) GetAllowlist() shared.AllowlistConfig {
	raw, err := s.GetSetting("allowlist")
	if err != nil || raw == "" {
		return shared.AllowlistConfig{
			CIDRs:        []string{},
			PathPrefixes: []string{"/.well-known/acme-challenge/", "/wp-cron.php", "/healthz"},
		}
	}
	var cfg shared.AllowlistConfig
	_ = json.Unmarshal([]byte(raw), &cfg)
	return cfg
}

func (s *Store) SaveAllowlist(cfg shared.AllowlistConfig) error {
	b, _ := json.Marshal(cfg)
	return s.SetSetting("allowlist", string(b))
}

func (s *Store) GetAIDailyCalls() int {
	day := time.Now().UTC().Format("2006-01-02")
	var calls int
	_ = s.db.QueryRow(`SELECT calls FROM ai_usage WHERE day = ?`, day).Scan(&calls)
	return calls
}

func (s *Store) TryConsumeAIBudget(limit int) (allowed bool, used int) {
	if limit <= 0 {
		limit = 100
	}
	day := time.Now().UTC().Format("2006-01-02")
	_, _ = s.db.Exec(`INSERT OR IGNORE INTO ai_usage(day, calls) VALUES(?, 0)`, day)
	_ = s.db.QueryRow(`SELECT calls FROM ai_usage WHERE day = ?`, day).Scan(&used)
	if used >= limit {
		return false, used
	}
	_, _ = s.db.Exec(`UPDATE ai_usage SET calls = calls + 1 WHERE day = ?`, day)
	return true, used + 1
}

// Append-only hash-chained audit log
func (s *Store) RecordAudit(actor, action, target, detail string) {
	if actor == "" {
		actor = "admin"
	}
	var prevHash string
	err := s.db.QueryRow(`SELECT entry_hash FROM audit_logs ORDER BY rowid DESC LIMIT 1`).Scan(&prevHash)
	if err != nil || prevHash == "" {
		prevHash = strings.Repeat("0", 64)
	}
	id := "aud_" + RandomHex(6)
	now := time.Now().UTC()
	entryHash := HashString(fmt.Sprintf("%s|%s|%s|%s|%s|%s|%s", id, actor, action, target, detail, prevHash, now.Format(time.RFC3339Nano)))
	_, _ = s.db.Exec(`
		INSERT INTO audit_logs(id, actor, action, target, detail, prev_hash, entry_hash, created_at)
		VALUES(?, ?, ?, ?, ?, ?, ?, ?)`,
		id, actor, action, target, detail, prevHash, entryHash, now,
	)
}

func (s *Store) ListAuditLogs(limit int) ([]shared.AuditLogEntry, bool, error) {
	if limit <= 0 || limit > 200 {
		limit = 80
	}
	// Verify full chain integrity ascending
	allRows, err := s.db.Query(`SELECT id, actor, action, target, detail, prev_hash, entry_hash, created_at FROM audit_logs ORDER BY rowid ASC`)
	if err != nil {
		return nil, false, err
	}
	defer allRows.Close()
	expectedPrev := strings.Repeat("0", 64)
	chainValid := true
	var all []shared.AuditLogEntry
	for allRows.Next() {
		var e shared.AuditLogEntry
		if err := allRows.Scan(&e.ID, &e.Actor, &e.Action, &e.Target, &e.Detail, &e.PrevHash, &e.EntryHash, &e.CreatedAt); err == nil {
			expectedHash := HashString(fmt.Sprintf("%s|%s|%s|%s|%s|%s|%s", e.ID, e.Actor, e.Action, e.Target, e.Detail, expectedPrev, e.CreatedAt.UTC().Format(time.RFC3339Nano)))
			if e.PrevHash != expectedPrev || e.EntryHash != expectedHash {
				chainValid = false
			}
			expectedPrev = e.EntryHash
			all = append(all, e)
		}
	}
	// Return newest first up to limit
	var out []shared.AuditLogEntry
	for i := len(all) - 1; i >= 0 && len(out) < limit; i-- {
		out = append(out, all[i])
	}
	return out, chainValid, nil
}

// Agent methods
type CreateAgentParams struct {
	Name        string   `json:"name"`
	Mode        string   `json:"mode"`
	ListenAddr  string   `json:"listen_addr"`
	UpstreamURL string   `json:"upstream_url"`
	WatchPaths  []string `json:"watch_paths"`
}

type CreatedAgentBundle struct {
	Agent        shared.AgentRecord `json:"agent"`
	AgentToken   string             `json:"agent_token"`
	InstallToken string             `json:"install_token"`
}

func (s *Store) CreateAgent(p CreateAgentParams) (*CreatedAgentBundle, error) {
	if strings.TrimSpace(p.Name) == "" {
		return nil, errors.New("agent name is required")
	}
	p.Mode = "auto"
	p.ListenAddr = ""
	p.UpstreamURL = ""
	if len(p.WatchPaths) == 0 {
		p.WatchPaths = []string{"/var/www"}
	}

	id := "agt_" + RandomHex(6)
	agentToken := "wfr_" + RandomHex(24)
	installToken := "ins_" + RandomHex(16)
	now := time.Now().UTC()
	wpJSON, _ := json.Marshal(p.WatchPaths)

	_, err := s.db.Exec(`
		INSERT INTO agents (id, name, token_hash, agent_token, install_token, mode, listen_addr, upstream_url, watch_paths, status, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?)`,
		id, p.Name, HashString(agentToken), agentToken, installToken, p.Mode, p.ListenAddr, p.UpstreamURL, string(wpJSON), now,
	)
	if err != nil {
		return nil, err
	}
	ag, err := s.GetAgent(id)
	if err != nil {
		return nil, err
	}
	return &CreatedAgentBundle{
		Agent:        *ag,
		AgentToken:   agentToken,
		InstallToken: installToken,
	}, nil
}

func (s *Store) GetAgentByToken(token string) (*shared.AgentRecord, error) {
	row := s.db.QueryRow(`SELECT id, name, os, arch, hostname, ip_address, mode, listen_addr, upstream_url, watch_paths, status, version, cpu_percent, memory_mb, files_count, endpoints_count, last_seen, created_at FROM agents WHERE token_hash = ?`, HashString(token))
	return scanAgentRow(row)
}

func (s *Store) GetAgentByInstallToken(installToken string) (agent *shared.AgentRecord, agentToken string, err error) {
	var wpJSON string
	var lastSeen sql.NullTime
	var ag shared.AgentRecord
	err = s.db.QueryRow(`
		SELECT id, name, agent_token, os, arch, hostname, ip_address, mode, listen_addr, upstream_url, watch_paths, status, version, cpu_percent, memory_mb, files_count, endpoints_count, last_seen, created_at
		FROM agents WHERE install_token = ?`, installToken).
		Scan(&ag.ID, &ag.Name, &agentToken, &ag.OS, &ag.Arch, &ag.Hostname, &ag.IPAddress, &ag.Mode, &ag.ListenAddr, &ag.UpstreamURL, &wpJSON, &ag.Status, &ag.Version, &ag.CPUPercent, &ag.MemoryMB, &ag.FilesCount, &ag.EndpointsCount, &lastSeen, &ag.CreatedAt)
	if err != nil {
		return nil, "", err
	}
	_ = json.Unmarshal([]byte(wpJSON), &ag.WatchPaths)
	if lastSeen.Valid {
		ag.LastSeen = lastSeen.Time
	}
	ag.Mode = "auto"
	return &ag, agentToken, nil
}

func (s *Store) GetAgent(id string) (*shared.AgentRecord, error) {
	row := s.db.QueryRow(`SELECT id, name, os, arch, hostname, ip_address, mode, listen_addr, upstream_url, watch_paths, status, version, cpu_percent, memory_mb, files_count, endpoints_count, last_seen, created_at FROM agents WHERE id = ?`, id)
	return scanAgentRow(row)
}

func (s *Store) GetAgentInstallToken(id string) (string, error) {
	var tok string
	err := s.db.QueryRow(`SELECT install_token FROM agents WHERE id = ?`, id).Scan(&tok)
	return tok, err
}

func scanAgentRow(row interface{ Scan(...any) error }) (*shared.AgentRecord, error) {
	var ag shared.AgentRecord
	var wpJSON string
	var lastSeen sql.NullTime
	err := row.Scan(&ag.ID, &ag.Name, &ag.OS, &ag.Arch, &ag.Hostname, &ag.IPAddress, &ag.Mode, &ag.ListenAddr, &ag.UpstreamURL, &wpJSON, &ag.Status, &ag.Version, &ag.CPUPercent, &ag.MemoryMB, &ag.FilesCount, &ag.EndpointsCount, &lastSeen, &ag.CreatedAt)
	if err != nil {
		return nil, err
	}
	_ = json.Unmarshal([]byte(wpJSON), &ag.WatchPaths)
	if lastSeen.Valid {
		ag.LastSeen = lastSeen.Time
		if ag.Status != "pending" && time.Since(ag.LastSeen) > 45*time.Second {
			ag.Status = "offline"
		}
	}
	ag.Mode = "auto"
	return &ag, nil
}

func (s *Store) ListAgents() ([]shared.AgentRecord, error) {
	rows, err := s.db.Query(`SELECT id, name, os, arch, hostname, ip_address, mode, listen_addr, upstream_url, watch_paths, status, version, cpu_percent, memory_mb, files_count, endpoints_count, last_seen, created_at FROM agents ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var list []shared.AgentRecord
	for rows.Next() {
		ag, err := scanAgentRow(rows)
		if err == nil {
			list = append(list, *ag)
		}
	}
	return list, nil
}

func (s *Store) DeleteAgent(id string) error {
	_, err := s.db.Exec(`DELETE FROM agents WHERE id = ?`, id)
	return err
}

func (s *Store) UpdateAgentConfig(id, mode, listenAddr, upstreamURL string, watchPaths []string) error {
	mode = "auto"
	listenAddr = ""
	upstreamURL = ""
	wpJSON, _ := json.Marshal(watchPaths)
	_, err := s.db.Exec(`UPDATE agents SET mode=?, listen_addr=?, upstream_url=?, watch_paths=? WHERE id=?`,
		mode, listenAddr, upstreamURL, string(wpJSON), id)
	return err
}

func (s *Store) UpdateEnumerationCoverage(agentID string, cov shared.CoverageStatus) error {
	var raw string
	err := s.db.QueryRow(`SELECT report_json FROM enumerations WHERE agent_id = ?`, agentID).Scan(&raw)
	var rep shared.EnumerationReport
	if err == nil {
		_ = json.Unmarshal([]byte(raw), &rep)
	}
	rep.AgentID = agentID
	rep.Coverage = cov
	b, _ := json.Marshal(rep)
	now := time.Now().UTC()
	_, err = s.db.Exec(`
		INSERT INTO enumerations(agent_id, report_json, updated_at) VALUES(?, ?, ?)
		ON CONFLICT(agent_id) DO UPDATE SET report_json=excluded.report_json, updated_at=excluded.updated_at`,
		agentID, string(b), now,
	)
	return err
}

func (s *Store) TriggerAgentScan(id string) error {
	_, err := s.db.Exec(`UPDATE agents SET force_scan = 1 WHERE id = ?`, id)
	return err
}

func (s *Store) RecordHeartbeat(hb shared.HeartbeatRequest) (forceScan bool, err error) {
	var fs int
	_ = s.db.QueryRow(`SELECT force_scan FROM agents WHERE id = ?`, hb.AgentID).Scan(&fs)
	_, err = s.db.Exec(`
		UPDATE agents
		SET os=?, arch=?, hostname=?, ip_address=?, version=?, cpu_percent=?, memory_mb=?, status='online', force_scan=0, last_seen=?
		WHERE id=?`,
		hb.OS, hb.Arch, hb.Hostname, hb.IPAddress, hb.Version, hb.CPUPercent, hb.MemoryMB, time.Now().UTC(), hb.AgentID,
	)
	return fs == 1, err
}

// Enumeration
func (s *Store) SaveEnumeration(rep shared.EnumerationReport) error {
	b, _ := json.Marshal(rep)
	now := time.Now().UTC()
	_, err := s.db.Exec(`
		INSERT INTO enumerations(agent_id, report_json, updated_at) VALUES(?, ?, ?)
		ON CONFLICT(agent_id) DO UPDATE SET report_json=excluded.report_json, updated_at=excluded.updated_at`,
		rep.AgentID, string(b), now,
	)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(`UPDATE agents SET files_count=?, endpoints_count=? WHERE id=?`,
		rep.TotalFiles, len(rep.APIEndpoints), rep.AgentID)
	return err
}

func (s *Store) GetEnumeration(agentID string) (*shared.EnumerationReport, error) {
	var raw string
	err := s.db.QueryRow(`SELECT report_json FROM enumerations WHERE agent_id = ?`, agentID).Scan(&raw)
	if err != nil {
		return nil, err
	}
	var rep shared.EnumerationReport
	if err := json.Unmarshal([]byte(raw), &rep); err != nil {
		return nil, err
	}
	return &rep, nil
}

// Findings
func (s *Store) SaveFinding(f shared.Finding) error {
	_, _, err := s.SaveFindingWithOutcome(f)
	return err
}

// SaveFindingWithOutcome deduplicates findings and automatically re-alerts if an ai_safe/resolved file changes hash.
func (s *Store) SaveFindingWithOutcome(f shared.Finding) (saved shared.Finding, isNewOrChanged bool, err error) {
	if f.ID == "" {
		f.ID = "fnd_" + RandomHex(8)
	}
	if f.DetectedAt.IsZero() {
		f.DetectedAt = time.Now().UTC()
	}
	if f.Status == "" {
		f.Status = "open"
	}

	var existingID, existingHash, existingStatus, existingAI string
	err = s.db.QueryRow(`SELECT id, file_hash, status, ai_analysis FROM findings WHERE agent_id=? AND file_path=? AND rule_matched=? ORDER BY detected_at DESC LIMIT 1`,
		f.AgentID, f.FilePath, f.RuleMatched).Scan(&existingID, &existingHash, &existingStatus, &existingAI)
	if err == nil && existingID != "" {
		f.ID = existingID
		if existingHash == f.FileHash && f.FileHash != "" {
			if existingStatus != "open" {
				// File has not changed since marked ai_safe / false_positive / resolved: keep suppressed
				f.Status = existingStatus
				f.AIAnalysis = existingAI
				return f, false, nil
			}
			// Already open with same hash: refresh timestamp/snippet silently
			_, err = s.db.Exec(`UPDATE findings SET line_number=?, snippet=?, detected_at=? WHERE id=?`,
				f.LineNumber, f.Snippet, f.DetectedAt, existingID)
			f.Status = existingStatus
			f.AIAnalysis = existingAI
			return f, false, err
		}
		// File hash changed! Re-open and clear stale AI analysis so it gets re-verified and re-alerted
		_, err = s.db.Exec(`UPDATE findings SET file_hash=?, line_number=?, snippet=?, ai_analysis='', status='open', detected_at=? WHERE id=?`,
			f.FileHash, f.LineNumber, f.Snippet, f.DetectedAt, existingID)
		f.Status = "open"
		f.AIAnalysis = ""
		return f, true, err
	}

	_, err = s.db.Exec(`
		INSERT INTO findings(id, agent_id, category, severity, file_path, file_hash, line_number, rule_matched, snippet, ai_analysis, status, detected_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		f.ID, f.AgentID, f.Category, f.Severity, f.FilePath, f.FileHash, f.LineNumber, f.RuleMatched, f.Snippet, f.AIAnalysis, f.Status, f.DetectedAt,
	)
	return f, true, err
}

type FindingAICacheEntry struct {
	Verdict    string
	Confidence int
	Analysis   string
}

func (s *Store) GetFindingAICache(fileHash, ruleMatched string) (*FindingAICacheEntry, bool) {
	if strings.TrimSpace(fileHash) == "" {
		return nil, false
	}
	key := HashString(fileHash + "::" + ruleMatched)
	var e FindingAICacheEntry
	err := s.db.QueryRow(`SELECT verdict, confidence, analysis FROM finding_ai_cache WHERE cache_key = ?`, key).
		Scan(&e.Verdict, &e.Confidence, &e.Analysis)
	if err != nil {
		return nil, false
	}
	return &e, true
}

func (s *Store) SaveFindingAICache(fileHash, ruleMatched, verdict string, confidence int, analysis string) {
	if strings.TrimSpace(fileHash) == "" {
		return
	}
	key := HashString(fileHash + "::" + ruleMatched)
	_, _ = s.db.Exec(`
		INSERT INTO finding_ai_cache(cache_key, verdict, confidence, analysis, updated_at)
		VALUES(?, ?, ?, ?, ?)
		ON CONFLICT(cache_key) DO UPDATE SET verdict=excluded.verdict, confidence=excluded.confidence, analysis=excluded.analysis, updated_at=excluded.updated_at`,
		key, verdict, confidence, analysis, time.Now().UTC(),
	)
}

func (s *Store) UpdateFindingAI(id, analysis string) error {
	_, err := s.db.Exec(`UPDATE findings SET ai_analysis = ? WHERE id = ?`, analysis, id)
	return err
}

func (s *Store) UpdateFindingStatus(id, status string) error {
	_, err := s.db.Exec(`UPDATE findings SET status = ? WHERE id = ?`, status, id)
	return err
}

func (s *Store) BulkUpdateFindingStatus(ids []string, status string) (int64, error) {
	if len(ids) == 0 {
		return 0, nil
	}
	if status != "open" && status != "resolved" && status != "false_positive" && status != "ai_safe" {
		return 0, errors.New("invalid status")
	}
	placeholders := strings.Repeat("?,", len(ids))
	placeholders = placeholders[:len(placeholders)-1]
	args := make([]any, 0, len(ids)+1)
	args = append(args, status)
	for _, id := range ids {
		args = append(args, id)
	}
	res, err := s.db.Exec(`UPDATE findings SET status = ? WHERE id IN (`+placeholders+`)`, args...)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

func (s *Store) GetFindingsByIDs(ids []string) ([]shared.Finding, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	placeholders := strings.Repeat("?,", len(ids))
	placeholders = placeholders[:len(placeholders)-1]
	args := make([]any, 0, len(ids))
	for _, id := range ids {
		args = append(args, id)
	}
	q := `SELECT f.id, f.agent_id, COALESCE(a.name, f.agent_id), f.category, f.severity, f.file_path, f.file_hash, f.line_number, f.rule_matched, f.snippet, f.ai_analysis, f.status, f.detected_at
	      FROM findings f LEFT JOIN agents a ON a.id = f.agent_id WHERE f.id IN (` + placeholders + `)`
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var res []shared.Finding
	for rows.Next() {
		var f shared.Finding
		if err := rows.Scan(&f.ID, &f.AgentID, &f.AgentName, &f.Category, &f.Severity, &f.FilePath, &f.FileHash, &f.LineNumber, &f.RuleMatched, &f.Snippet, &f.AIAnalysis, &f.Status, &f.DetectedAt); err == nil {
			res = append(res, f)
		}
	}
	return res, nil
}

func (s *Store) ListFindings(agentID, category, status string, limit int) ([]shared.Finding, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	q := `SELECT f.id, f.agent_id, COALESCE(a.name, f.agent_id), f.category, f.severity, f.file_path, f.file_hash, f.line_number, f.rule_matched, f.snippet, f.ai_analysis, f.status, f.detected_at
	      FROM findings f LEFT JOIN agents a ON a.id = f.agent_id WHERE 1=1`
	var args []any
	if agentID != "" {
		q += ` AND f.agent_id = ?`
		args = append(args, agentID)
	}
	if category != "" {
		q += ` AND f.category = ?`
		args = append(args, category)
	}
	if status != "" {
		q += ` AND f.status = ?`
		args = append(args, status)
	}
	q += ` ORDER BY f.detected_at DESC LIMIT ?`
	args = append(args, limit)

	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var res []shared.Finding
	for rows.Next() {
		var f shared.Finding
		if err := rows.Scan(&f.ID, &f.AgentID, &f.AgentName, &f.Category, &f.Severity, &f.FilePath, &f.FileHash, &f.LineNumber, &f.RuleMatched, &f.Snippet, &f.AIAnalysis, &f.Status, &f.DetectedAt); err == nil {
			res = append(res, f)
		}
	}
	return res, nil
}

// Traffic Events
func (s *Store) SaveTrafficEvent(ev shared.TrafficEvent) error {
	if ev.ID == "" {
		ev.ID = "trf_" + RandomHex(8)
	}
	if ev.CreatedAt.IsZero() {
		ev.CreatedAt = time.Now().UTC()
	}
	if ev.RuleVersion <= 0 {
		ev.RuleVersion = 1
	}
	_, err := s.db.Exec(`
		INSERT INTO traffic_events(id, agent_id, source_ip, method, path, query, user_agent, headers_sample, body_sample, category, severity, action, rule_id, rule_name, rule_version, matched_field, matched_sample, status_code, response_headers, response_sample, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		ev.ID, ev.AgentID, ev.SourceIP, ev.Method, ev.Path, ev.Query, ev.UserAgent, ev.HeadersSample, ev.BodySample, ev.Category, ev.Severity, ev.Action, ev.RuleID, ev.RuleName, ev.RuleVersion, ev.MatchedField, ev.MatchedSample, ev.StatusCode, ev.ResponseHeaders, ev.ResponseSample, ev.CreatedAt,
	)
	if err == nil && ev.RuleID != "" {
		_, _ = s.db.Exec(`UPDATE waf_rules SET hit_count = hit_count + 1 WHERE id = ?`, ev.RuleID)
	}
	return err
}

func parseDBTime(raw string) (time.Time, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return time.Time{}, false
	}
	if idx := strings.Index(s, " m="); idx > 0 {
		s = strings.TrimSpace(s[:idx])
	}
	layouts := []string{
		time.RFC3339Nano,
		time.RFC3339,
		"2006-01-02 15:04:05.999999999 -0700 MST",
		"2006-01-02 15:04:05 -0700 MST",
		"2006-01-02 15:04:05.999999999-07:00",
		"2006-01-02 15:04:05-07:00",
		"2006-01-02 15:04:05.999999999",
		"2006-01-02 15:04:05",
		"2006-01-02",
	}
	for _, layout := range layouts {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC(), true
		}
	}
	return time.Time{}, false
}

func clientLocation(tzOffsetMin int) *time.Location {
	if tzOffsetMin == 0 {
		return time.UTC
	}
	// JS getTimezoneOffset() = UTC - local in minutes (e.g. UTC+7 => -420)
	return time.FixedZone("client", -tzOffsetMin*60)
}

func matchesTimeFilter(rawTime string, fromT, toT time.Time, bucket string, loc *time.Location) bool {
	if fromT.IsZero() && toT.IsZero() && bucket == "" {
		return true
	}
	t, ok := parseDBTime(rawTime)
	if !ok {
		return false
	}
	tl := t.In(loc)
	if !fromT.IsZero() && tl.Before(fromT) {
		return false
	}
	if !toT.IsZero() && tl.After(toT) {
		return false
	}
	if bucket != "" {
		switch len(bucket) {
		case 4:
			return tl.Format("2006") == bucket
		case 7:
			return tl.Format("2006-01") == bucket
		case 10:
			return tl.Format("2006-01-02") == bucket
		case 16:
			return tl.Format("2006-01-02 15:00") == bucket
		default:
			return strings.HasPrefix(tl.Format("2006-01-02 15:00"), bucket)
		}
	}
	return true
}

func (s *Store) ListTrafficEvents(agentID, category, action string, limit int) ([]shared.TrafficEvent, error) {
	return s.ListTrafficEventsFiltered(TrafficFilter{
		AgentID:  agentID,
		Category: category,
		Action:   action,
		Limit:    limit,
	})
}

type TrafficFilter struct {
	AgentID     string
	Category    string
	Action      string
	From        string // YYYY-MM-DD
	To          string // YYYY-MM-DD
	Bucket      string // bucket key from TimeSeries
	TZOffsetMin int
	Limit       int
}

func (s *Store) ListTrafficEventsFiltered(f TrafficFilter) ([]shared.TrafficEvent, error) {
	limit := f.Limit
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	loc := clientLocation(f.TZOffsetMin)
	var fromT, toT time.Time
	if strings.TrimSpace(f.From) != "" {
		if d, err := time.ParseInLocation("2006-01-02", strings.TrimSpace(f.From), loc); err == nil {
			fromT = d
		}
	}
	if strings.TrimSpace(f.To) != "" {
		if d, err := time.ParseInLocation("2006-01-02", strings.TrimSpace(f.To), loc); err == nil {
			toT = d.Add(24*time.Hour - time.Nanosecond)
		}
	}
	if !fromT.IsZero() && !toT.IsZero() && toT.Before(fromT) {
		fromT, toT = time.Date(toT.Year(), toT.Month(), toT.Day(), 0, 0, 0, 0, loc),
			time.Date(fromT.Year(), fromT.Month(), fromT.Day(), 23, 59, 59, 999999999, loc)
	}

	q := `SELECT t.id, t.agent_id, COALESCE(a.name, t.agent_id), t.source_ip, t.method, t.path, t.query, t.user_agent, t.headers_sample, t.body_sample, t.category, t.severity, t.action, t.rule_id, t.rule_name, t.rule_version, t.matched_field, t.matched_sample, t.status_code, COALESCE(t.response_headers,''), COALESCE(t.response_sample,''), t.created_at
	      FROM traffic_events t LEFT JOIN agents a ON a.id = t.agent_id WHERE 1=1`
	var args []any
	if f.AgentID != "" {
		q += ` AND t.agent_id = ?`
		args = append(args, f.AgentID)
	}
	if f.Category != "" {
		q += ` AND t.category = ?`
		args = append(args, f.Category)
	}
	if f.Action != "" {
		q += ` AND t.action = ?`
		args = append(args, f.Action)
	}
	hasDateFilter := !fromT.IsZero() || !toT.IsZero() || strings.TrimSpace(f.Bucket) != ""
	queryLimit := limit
	if hasDateFilter && queryLimit < 1000 {
		queryLimit = 1000
	}
	q += ` ORDER BY t.created_at DESC LIMIT ?`
	args = append(args, queryLimit)

	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var res []shared.TrafficEvent
	for rows.Next() {
		var t shared.TrafficEvent
		var rawCreated string
		if err := rows.Scan(&t.ID, &t.AgentID, &t.AgentName, &t.SourceIP, &t.Method, &t.Path, &t.Query, &t.UserAgent, &t.HeadersSample, &t.BodySample, &t.Category, &t.Severity, &t.Action, &t.RuleID, &t.RuleName, &t.RuleVersion, &t.MatchedField, &t.MatchedSample, &t.StatusCode, &t.ResponseHeaders, &t.ResponseSample, &rawCreated); err == nil {
			if parsed, ok := parseDBTime(rawCreated); ok {
				t.CreatedAt = parsed
			}
			if !matchesTimeFilter(rawCreated, fromT, toT, strings.TrimSpace(f.Bucket), loc) {
				continue
			}
			res = append(res, t)
			if len(res) >= limit {
				break
			}
		}
	}
	return res, nil
}

// WAF Rules
func (s *Store) UpsertRule(r shared.WAFRule) error {
	if r.ID == "" {
		r.ID = "rule_" + RandomHex(8)
	}
	if r.CreatedAt.IsZero() {
		r.CreatedAt = time.Now().UTC()
	}
	if r.AgentID == "" {
		r.AgentID = "*"
	}
	if r.Version <= 0 {
		r.Version = 1
	}
	isRx := 0
	if r.IsRegex {
		isRx = 1
	}
	en := 0
	if r.Enabled {
		en = 1
	}
	var expVal any
	if r.ExpiresAt != nil {
		expVal = r.ExpiresAt.UTC()
	}
	_, err := s.db.Exec(`
		INSERT INTO waf_rules(id, agent_id, name, category, severity, source, target_field, path_prefix, pattern, is_regex, action, enabled, version, hit_count, reason, expires_at, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			name=excluded.name, category=excluded.category, severity=excluded.severity, target_field=excluded.target_field,
			path_prefix=excluded.path_prefix, pattern=excluded.pattern, is_regex=excluded.is_regex, action=excluded.action,
			enabled=excluded.enabled, version=waf_rules.version+1, reason=excluded.reason, expires_at=excluded.expires_at`,
		r.ID, r.AgentID, r.Name, r.Category, r.Severity, r.Source, r.TargetField, r.PathPrefix, r.Pattern, isRx, r.Action, en, r.Version, r.HitCount, r.Reason, expVal, r.CreatedAt,
	)
	return err
}

func (s *Store) ListRules(agentID string, onlyEnabled bool) ([]shared.WAFRule, error) {
	q := `SELECT id, agent_id, name, category, severity, source, target_field, path_prefix, pattern, is_regex, action, enabled, version, hit_count, reason, expires_at, created_at FROM waf_rules WHERE 1=1`
	var args []any
	if agentID != "" {
		q += ` AND (agent_id = '*' OR agent_id = ?)`
		args = append(args, agentID)
	}
	if onlyEnabled {
		q += ` AND enabled = 1 AND (expires_at IS NULL OR expires_at > datetime('now'))`
	}
	q += ` ORDER BY created_at DESC`
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var list []shared.WAFRule
	for rows.Next() {
		var r shared.WAFRule
		var isRx, en int
		var exp sql.NullTime
		if err := rows.Scan(&r.ID, &r.AgentID, &r.Name, &r.Category, &r.Severity, &r.Source, &r.TargetField, &r.PathPrefix, &r.Pattern, &isRx, &r.Action, &en, &r.Version, &r.HitCount, &r.Reason, &exp, &r.CreatedAt); err == nil {
			r.IsRegex = isRx == 1
			r.Enabled = en == 1
			if exp.Valid {
				t := exp.Time
				r.ExpiresAt = &t
			}
			list = append(list, r)
		}
	}
	return list, nil
}

func (s *Store) ToggleRule(id string, enabled bool) error {
	en := 0
	if enabled {
		en = 1
	}
	_, err := s.db.Exec(`UPDATE waf_rules SET enabled = ?, version = version + 1 WHERE id = ?`, en, id)
	return err
}

func (s *Store) PromoteRule(id string) error {
	_, err := s.db.Exec(`UPDATE waf_rules SET action = 'block', enabled = 1, version = version + 1 WHERE id = ?`, id)
	return err
}

func (s *Store) DemoteRuleToShadow(id string) error {
	_, err := s.db.Exec(`UPDATE waf_rules SET action = 'shadow', version = version + 1 WHERE id = ?`, id)
	return err
}

func (s *Store) DeleteRule(id string) error {
	_, err := s.db.Exec(`DELETE FROM waf_rules WHERE id = ?`, id)
	return err
}

func (s *Store) RulesHashForAgent(agentID string) (string, []shared.WAFRule, shared.AllowlistConfig, error) {
	rules, err := s.ListRules(agentID, true)
	if err != nil {
		return "", nil, shared.AllowlistConfig{}, err
	}
	aiCfg, _ := s.GetAISettings()
	if aiCfg.KillSwitch {
		for i := range rules {
			if rules[i].Source == "ai_self_hardening" {
				rules[i].Action = "shadow"
			}
		}
	}
	allow := s.GetAllowlist()
	// Exclude transient HitCount from rule sync hash so traffic counter updates do not force 4s regex recompiles
	hashRules := make([]shared.WAFRule, len(rules))
	copy(hashRules, rules)
	for i := range hashRules {
		hashRules[i].HitCount = 0
	}
	b, _ := json.Marshal(struct {
		R []shared.WAFRule       `json:"r"`
		A shared.AllowlistConfig `json:"a"`
	}{R: hashRules, A: allow})
	return HashString(string(b))[:16], rules, allow, nil
}

// Bypass Incidents
type IncidentRecord struct {
	shared.BypassIncident
	AgentName       string `json:"agent_name"`
	AISummary       string `json:"ai_summary"`
	GeneratedRuleID string `json:"generated_rule_id"`
	EngineUsed      string `json:"engine_used"`
}

func (s *Store) SaveBypassIncident(inc shared.BypassIncident, aiSummary, ruleID, engine string) error {
	if inc.ID == "" {
		inc.ID = "inc_" + RandomHex(8)
	}
	if inc.DetectedAt.IsZero() {
		inc.DetectedAt = time.Now().UTC()
	}
	_, err := s.db.Exec(`
		INSERT INTO bypass_incidents(id, agent_id, trigger_type, source_ip, method, path, query, user_agent, headers_sample, body_sample, response_status, response_sample, correlated_file, ai_summary, generated_rule_id, engine_used, detected_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		inc.ID, inc.AgentID, inc.TriggerType, inc.SourceIP, inc.Method, inc.Path, inc.Query, inc.UserAgent, inc.HeadersSample, inc.BodySample, inc.ResponseStatus, inc.ResponseSample, inc.CorrelatedFile, aiSummary, ruleID, engine, inc.DetectedAt,
	)
	return err
}

func (s *Store) ListIncidents(limit int) ([]IncidentRecord, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := s.db.Query(`
		SELECT b.id, b.agent_id, COALESCE(a.name, b.agent_id), b.trigger_type, b.source_ip, b.method, b.path, b.query, b.user_agent, b.headers_sample, b.body_sample, b.response_status, b.response_sample, b.correlated_file, b.ai_summary, b.generated_rule_id, b.engine_used, b.detected_at
		FROM bypass_incidents b LEFT JOIN agents a ON a.id = b.agent_id ORDER BY b.detected_at DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var list []IncidentRecord
	for rows.Next() {
		var r IncidentRecord
		if err := rows.Scan(&r.ID, &r.AgentID, &r.AgentName, &r.TriggerType, &r.SourceIP, &r.Method, &r.Path, &r.Query, &r.UserAgent, &r.HeadersSample, &r.BodySample, &r.ResponseStatus, &r.ResponseSample, &r.CorrelatedFile, &r.AISummary, &r.GeneratedRuleID, &r.EngineUsed, &r.DetectedAt); err == nil {
			list = append(list, r)
		}
	}
	return list, nil
}

// Notifications
func (s *Store) SaveNotification(n shared.NotificationEvent) error {
	if n.ID == "" {
		n.ID = "ntf_" + RandomHex(6)
	}
	if n.CreatedAt.IsZero() {
		n.CreatedAt = time.Now().UTC()
	}
	_, err := s.db.Exec(`
		INSERT INTO notifications(id, type, severity, agent_id, agent_name, title, message, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		n.ID, n.Type, n.Severity, n.AgentID, n.AgentName, n.Title, n.Message, n.CreatedAt,
	)
	return err
}

func (s *Store) ListNotifications(limit int) ([]shared.NotificationEvent, error) {
	if limit <= 0 || limit > 100 {
		limit = 30
	}
	rows, err := s.db.Query(`SELECT id, type, severity, agent_id, agent_name, title, message, created_at FROM notifications ORDER BY created_at DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var list []shared.NotificationEvent
	for rows.Next() {
		var n shared.NotificationEvent
		if err := rows.Scan(&n.ID, &n.Type, &n.Severity, &n.AgentID, &n.AgentName, &n.Title, &n.Message, &n.CreatedAt); err == nil {
			list = append(list, n)
		}
	}
	return list, nil
}

// Analytics & Infographics
type AnalyticsQuery struct {
	Granularity string
	AgentID     string
	From        string // YYYY-MM-DD in client local tz
	To          string // YYYY-MM-DD in client local tz
	TZOffsetMin int
}

type AnalyticsResponse struct {
	Granularity string           `json:"granularity"`
	From        string           `json:"from"`
	To          string           `json:"to"`
	KPI         AnalyticsKPI     `json:"kpi"`
	TimeSeries  []TimeBucket     `json:"time_series"`
	ByCategory  []CategoryMetric `json:"by_category"`
	ByAgent     []AgentMetric    `json:"by_agent"`
}

type AnalyticsKPI struct {
	TotalAgents    int `json:"total_agents"`
	OnlineAgents   int `json:"online_agents"`
	OfflineAgents  int `json:"offline_agents"`
	OpenFindings   int `json:"open_findings"`
	TotalBlocked   int `json:"total_blocked"`
	HardeningRules int `json:"hardening_rules"`
	TotalIncidents int `json:"total_incidents"`
}

type TimeBucket struct {
	Bucket   string `json:"bucket"`
	Findings int    `json:"findings"`
	Blocked  int    `json:"blocked"`
	Hardened int    `json:"hardened"`
}

type CategoryMetric struct {
	Category string `json:"category"`
	Source   string `json:"source"` // "finding" or "traffic"
	Count    int    `json:"count"`
}

type AgentMetric struct {
	AgentID        string  `json:"agent_id"`
	Name           string  `json:"name"`
	OS             string  `json:"os"`
	Status         string  `json:"status"`
	OpenFindings   int     `json:"open_findings"`
	BlockedTraffic int     `json:"blocked_traffic"`
	HardenedRules  int     `json:"hardened_rules"`
	CPUPercent     float64 `json:"cpu_percent"`
	MemoryMB       float64 `json:"memory_mb"`
}

func (s *Store) GetAnalytics(q AnalyticsQuery) (*AnalyticsResponse, error) {
	granularity := q.Granularity
	if granularity != "hour" && granularity != "day" && granularity != "month" && granularity != "year" {
		granularity = "day"
	}
	loc := clientLocation(q.TZOffsetMin)
	nowLocal := time.Now().In(loc)

	var winStart, winEnd time.Time
	hasCustom := strings.TrimSpace(q.From) != "" || strings.TrimSpace(q.To) != ""
	if hasCustom {
		if strings.TrimSpace(q.From) != "" {
			if d, err := time.ParseInLocation("2006-01-02", strings.TrimSpace(q.From), loc); err == nil {
				winStart = d
			}
		}
		if strings.TrimSpace(q.To) != "" {
			if d, err := time.ParseInLocation("2006-01-02", strings.TrimSpace(q.To), loc); err == nil {
				winEnd = d.Add(24*time.Hour - time.Nanosecond)
			}
		}
		if winStart.IsZero() && !winEnd.IsZero() {
			winStart = time.Date(winEnd.Year(), winEnd.Month(), winEnd.Day(), 0, 0, 0, 0, loc).AddDate(0, 0, -29)
		}
		if !winStart.IsZero() && winEnd.IsZero() {
			winEnd = time.Date(nowLocal.Year(), nowLocal.Month(), nowLocal.Day(), 23, 59, 59, 999999999, loc)
		}
		if winEnd.Before(winStart) {
			winStart, winEnd = time.Date(winEnd.Year(), winEnd.Month(), winEnd.Day(), 0, 0, 0, 0, loc),
				time.Date(winStart.Year(), winStart.Month(), winStart.Day(), 23, 59, 59, 999999999, loc)
		}
		spanDays := winEnd.Sub(winStart).Hours() / 24
		if spanDays <= 2.1 {
			granularity = "hour"
		} else if spanDays > 120 {
			granularity = "month"
		} else {
			granularity = "day"
		}
	} else {
		switch granularity {
		case "hour":
			winEnd = nowLocal
			winStart = time.Date(nowLocal.Year(), nowLocal.Month(), nowLocal.Day(), nowLocal.Hour(), 0, 0, 0, loc).Add(-23 * time.Hour)
		case "day":
			winEnd = time.Date(nowLocal.Year(), nowLocal.Month(), nowLocal.Day(), 23, 59, 59, 999999999, loc)
			winStart = time.Date(nowLocal.Year(), nowLocal.Month(), nowLocal.Day(), 0, 0, 0, 0, loc).AddDate(0, 0, -29)
		case "month":
			winEnd = time.Date(nowLocal.Year(), nowLocal.Month(), nowLocal.Day(), 23, 59, 59, 999999999, loc)
			winStart = time.Date(nowLocal.Year(), nowLocal.Month(), 1, 0, 0, 0, 0, loc).AddDate(0, -11, 0)
		case "year":
			winEnd = time.Date(nowLocal.Year(), nowLocal.Month(), nowLocal.Day(), 23, 59, 59, 999999999, loc)
			winStart = time.Date(nowLocal.Year()-4, 1, 1, 0, 0, 0, 0, loc)
		}
	}

	resp := &AnalyticsResponse{
		Granularity: granularity,
		From:        winStart.Format("2006-01-02"),
		To:          winEnd.Format("2006-01-02"),
	}

	// Agent KPIs
	agents, _ := s.ListAgents()
	resp.KPI.TotalAgents = len(agents)
	for _, ag := range agents {
		if ag.Status == "online" {
			resp.KPI.OnlineAgents++
		} else {
			resp.KPI.OfflineAgents++
		}
	}

	agentFilterF := ""
	agentFilterT := ""
	agentFilterB := ""
	var args []any
	if q.AgentID != "" {
		agentFilterF = " AND agent_id = ?"
		agentFilterT = " AND agent_id = ?"
		agentFilterB = " AND agent_id = ?"
		args = append(args, q.AgentID)
	}

	_ = s.db.QueryRow(`SELECT COUNT(*) FROM findings WHERE status='open'`+agentFilterF, args...).Scan(&resp.KPI.OpenFindings)
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM waf_rules WHERE source='ai_self_hardening' AND enabled=1`).Scan(&resp.KPI.HardeningRules)

	var timeFmt string
	switch granularity {
	case "hour":
		timeFmt = "2006-01-02 15:00"
	case "day":
		timeFmt = "2006-01-02"
	case "month":
		timeFmt = "2006-01"
	case "year":
		timeFmt = "2006"
	}

	buckets := map[string]*TimeBucket{}
	var orderedKeys []string
	ensureBucket := func(k string) *TimeBucket {
		if b, ok := buckets[k]; ok {
			return b
		}
		b := &TimeBucket{Bucket: k}
		buckets[k] = b
		orderedKeys = append(orderedKeys, k)
		return b
	}

	// Build continuous timeline buckets across [winStart, winEnd] in local time
	cur := winStart
	for !cur.After(winEnd) && len(orderedKeys) < 120 {
		ensureBucket(cur.Format(timeFmt))
		switch granularity {
		case "hour":
			cur = cur.Add(time.Hour)
		case "day":
			cur = cur.AddDate(0, 0, 1)
		case "month":
			cur = time.Date(cur.Year(), cur.Month()+1, 1, 0, 0, 0, 0, loc)
		case "year":
			cur = time.Date(cur.Year()+1, 1, 1, 0, 0, 0, 0, loc)
		}
	}

	inWindow := func(rawTS string) (time.Time, bool) {
		parsed, ok := parseDBTime(rawTS)
		if !ok {
			return time.Time{}, false
		}
		tl := parsed.In(loc)
		if tl.Before(winStart) || tl.After(winEnd) {
			return time.Time{}, false
		}
		return tl, true
	}

	fCatMap := map[string]int{}
	if rows, err := s.db.Query(`SELECT category, detected_at FROM findings WHERE 1=1`+agentFilterF, args...); err == nil {
		for rows.Next() {
			var cat, rawTS string
			if err := rows.Scan(&cat, &rawTS); err == nil {
				if tl, ok := inWindow(rawTS); ok {
					k := tl.Format(timeFmt)
					if b, exists := buckets[k]; exists {
						b.Findings++
					}
					if cat != "" {
						fCatMap[cat]++
					}
				}
			}
		}
		_ = rows.Close()
	}

	tCatMap := map[string]int{}
	if rows, err := s.db.Query(`SELECT category, action, created_at FROM traffic_events WHERE 1=1`+agentFilterT, args...); err == nil {
		for rows.Next() {
			var cat, action, rawTS string
			if err := rows.Scan(&cat, &action, &rawTS); err == nil {
				if tl, ok := inWindow(rawTS); ok {
					if action == "blocked" || action == "hardened" {
						resp.KPI.TotalBlocked++
						k := tl.Format(timeFmt)
						if b, exists := buckets[k]; exists {
							b.Blocked++
						}
					}
					if cat != "" {
						tCatMap[cat]++
					}
				}
			}
		}
		_ = rows.Close()
	}

	if rows, err := s.db.Query(`SELECT detected_at FROM bypass_incidents WHERE 1=1`+agentFilterB, args...); err == nil {
		for rows.Next() {
			var rawTS string
			if err := rows.Scan(&rawTS); err == nil {
				if tl, ok := inWindow(rawTS); ok {
					resp.KPI.TotalIncidents++
					k := tl.Format(timeFmt)
					if b, exists := buckets[k]; exists {
						b.Hardened++
					}
				}
			}
		}
		_ = rows.Close()
	}

	for _, k := range orderedKeys {
		resp.TimeSeries = append(resp.TimeSeries, *buckets[k])
	}

	for cat, cnt := range fCatMap {
		resp.ByCategory = append(resp.ByCategory, CategoryMetric{Category: cat, Source: "finding", Count: cnt})
	}
	for cat, cnt := range tCatMap {
		resp.ByCategory = append(resp.ByCategory, CategoryMetric{Category: cat, Source: "traffic", Count: cnt})
	}
	sort.Slice(resp.ByCategory, func(i, j int) bool {
		if resp.ByCategory[i].Count == resp.ByCategory[j].Count {
			return resp.ByCategory[i].Category < resp.ByCategory[j].Category
		}
		return resp.ByCategory[i].Count > resp.ByCategory[j].Count
	})

	// Per-Agent Breakdown
	for _, ag := range agents {
		am := AgentMetric{
			AgentID:    ag.ID,
			Name:       ag.Name,
			OS:         ag.OS,
			Status:     ag.Status,
			CPUPercent: ag.CPUPercent,
			MemoryMB:   ag.MemoryMB,
		}
		_ = s.db.QueryRow(`SELECT COUNT(*) FROM findings WHERE agent_id=? AND status='open'`, ag.ID).Scan(&am.OpenFindings)
		_ = s.db.QueryRow(`SELECT COUNT(*) FROM traffic_events WHERE agent_id=? AND action IN ('blocked','hardened')`, ag.ID).Scan(&am.BlockedTraffic)
		_ = s.db.QueryRow(`SELECT COUNT(*) FROM waf_rules WHERE source='ai_self_hardening' AND (agent_id=? OR agent_id='*') AND enabled=1`, ag.ID).Scan(&am.HardenedRules)
		resp.ByAgent = append(resp.ByAgent, am)
	}

	return resp, nil
}

// RetentionPolicy bounds high-volume SQLite tables so disk usage stays predictable under request floods.
type RetentionPolicy struct {
	TrafficMaxAgeDays   int
	TrafficMaxRows      int
	FindingsMaxAgeDays  int // Applies to non-open findings (resolved, false_positive, ai_safe)
	FindingsMaxRows     int
	IncidentsMaxAgeDays int
	IncidentsMaxRows    int
	NotifsMaxAgeDays    int
	NotifsMaxRows       int
	AIUsageMaxAgeDays   int
}

type PruneStats struct {
	TrafficDeleted   int64
	FindingsDeleted  int64
	IncidentsDeleted int64
	NotifsDeleted    int64
	AIUsageDeleted   int64
	Vacuumed         bool
}

func (p PruneStats) TotalDeleted() int64 {
	return p.TrafficDeleted + p.FindingsDeleted + p.IncidentsDeleted + p.NotifsDeleted + p.AIUsageDeleted
}

func DefaultRetentionPolicy() RetentionPolicy {
	return RetentionPolicy{
		TrafficMaxAgeDays:   14,
		TrafficMaxRows:      50000,
		FindingsMaxAgeDays:  30,
		FindingsMaxRows:     20000,
		IncidentsMaxAgeDays: 30,
		IncidentsMaxRows:    5000,
		NotifsMaxAgeDays:    14,
		NotifsMaxRows:       1000,
		AIUsageMaxAgeDays:   90,
	}
}

func normalizeRetentionPolicy(p RetentionPolicy) RetentionPolicy {
	d := DefaultRetentionPolicy()
	if p.TrafficMaxAgeDays <= 0 {
		p.TrafficMaxAgeDays = d.TrafficMaxAgeDays
	}
	if p.TrafficMaxRows <= 0 {
		p.TrafficMaxRows = d.TrafficMaxRows
	}
	if p.FindingsMaxAgeDays <= 0 {
		p.FindingsMaxAgeDays = d.FindingsMaxAgeDays
	}
	if p.FindingsMaxRows <= 0 {
		p.FindingsMaxRows = d.FindingsMaxRows
	}
	if p.IncidentsMaxAgeDays <= 0 {
		p.IncidentsMaxAgeDays = d.IncidentsMaxAgeDays
	}
	if p.IncidentsMaxRows <= 0 {
		p.IncidentsMaxRows = d.IncidentsMaxRows
	}
	if p.NotifsMaxAgeDays <= 0 {
		p.NotifsMaxAgeDays = d.NotifsMaxAgeDays
	}
	if p.NotifsMaxRows <= 0 {
		p.NotifsMaxRows = d.NotifsMaxRows
	}
	if p.AIUsageMaxAgeDays <= 0 {
		p.AIUsageMaxAgeDays = d.AIUsageMaxAgeDays
	}
	return p
}

// PruneOldData trims aged and overflow rows from high-churn tables while preserving audit_logs hash-chain integrity.
func (s *Store) PruneOldData(p RetentionPolicy) (PruneStats, error) {
	p = normalizeRetentionPolicy(p)
	now := time.Now().UTC()
	var stats PruneStats

	pruneByAge := func(table, col string, maxAgeDays int, extraWhere string) (int64, error) {
		cutoff := now.AddDate(0, 0, -maxAgeDays)
		q := fmt.Sprintf(`DELETE FROM %s WHERE %s < ?`, table, col)
		if extraWhere != "" {
			q += " AND (" + extraWhere + ")"
		}
		res, err := s.db.Exec(q, cutoff)
		if err != nil {
			return 0, err
		}
		return res.RowsAffected()
	}

	pruneByCap := func(table, orderExpr string, maxRows int) (int64, error) {
		q := fmt.Sprintf(`DELETE FROM %s WHERE rowid NOT IN (SELECT rowid FROM %s ORDER BY %s LIMIT ?)`, table, table, orderExpr)
		res, err := s.db.Exec(q, maxRows)
		if err != nil {
			return 0, err
		}
		return res.RowsAffected()
	}

	if n, err := pruneByAge("traffic_events", "created_at", p.TrafficMaxAgeDays, ""); err != nil {
		return stats, err
	} else {
		stats.TrafficDeleted += n
	}
	if n, err := pruneByCap("traffic_events", "created_at DESC, rowid DESC", p.TrafficMaxRows); err != nil {
		return stats, err
	} else {
		stats.TrafficDeleted += n
	}

	// Only expire non-open findings by age; preserve active open findings until row cap is reached.
	if n, err := pruneByAge("findings", "detected_at", p.FindingsMaxAgeDays, "status != 'open'"); err != nil {
		return stats, err
	} else {
		stats.FindingsDeleted += n
	}
	if n, err := pruneByCap("findings", "CASE WHEN status='open' THEN 0 ELSE 1 END ASC, detected_at DESC, rowid DESC", p.FindingsMaxRows); err != nil {
		return stats, err
	} else {
		stats.FindingsDeleted += n
	}

	if n, err := pruneByAge("bypass_incidents", "detected_at", p.IncidentsMaxAgeDays, ""); err != nil {
		return stats, err
	} else {
		stats.IncidentsDeleted += n
	}
	if n, err := pruneByCap("bypass_incidents", "detected_at DESC, rowid DESC", p.IncidentsMaxRows); err != nil {
		return stats, err
	} else {
		stats.IncidentsDeleted += n
	}

	if n, err := pruneByAge("notifications", "created_at", p.NotifsMaxAgeDays, ""); err != nil {
		return stats, err
	} else {
		stats.NotifsDeleted += n
	}
	if n, err := pruneByCap("notifications", "created_at DESC, rowid DESC", p.NotifsMaxRows); err != nil {
		return stats, err
	} else {
		stats.NotifsDeleted += n
	}

	aiCutoff := now.AddDate(0, 0, -p.AIUsageMaxAgeDays).Format("2006-01-02")
	if res, err := s.db.Exec(`DELETE FROM ai_usage WHERE day < ?`, aiCutoff); err != nil {
		return stats, err
	} else if n, err := res.RowsAffected(); err == nil {
		stats.AIUsageDeleted += n
	}

	if stats.TotalDeleted() > 0 {
		_, _ = s.db.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`)
		var freePages int64
		if err := s.db.QueryRow(`PRAGMA freelist_count`).Scan(&freePages); err == nil && freePages >= 512 {
			if _, err := s.db.Exec(`VACUUM`); err == nil {
				stats.Vacuumed = true
			}
		}
	}

	return stats, nil
}
