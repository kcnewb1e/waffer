package agent

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/fsnotify/fsnotify"
	"github.com/waffer/waffer/internal/shared"
)

type sigRule struct {
	Name     string
	Category string
	Severity string
	Regex    *regexp.Regexp
}

var scanSignatures = []sigRule{
	// Webshells & Backdoors
	{
		Name: "PHP Eval Base64/Inflate Webshell", Category: "webshell", Severity: "critical",
		Regex: regexp.MustCompile(`(?i)(eval|assert)\s*\(\s*(base64_decode|gzinflate|gzuncompress|str_rot13)\s*\(`),
	},
	{
		Name: "PHP Command Execution Input", Category: "webshell", Severity: "critical",
		Regex: regexp.MustCompile(`(?i)(shell_exec|passthru|system|proc_open|popen)\s*\([^)]*\$_(GET|POST|REQUEST|COOKIE)`),
	},
	{
		Name: "Known Webshell Signature (WSO/b374k/c99/FilesMan)", Category: "webshell", Severity: "critical",
		Regex: regexp.MustCompile(`(?i)(FilesMan|b374k|c99shell|r57shell|WSO\s+\d|IndoXploit|Alfa\s*Team)`),
	},
	{
		Name: "Reverse Shell Payload", Category: "backdoor", Severity: "critical",
		Regex: regexp.MustCompile(`(?i)(/dev/tcp/\d+\.\d+\.\d+\.\d+/\d+|bash\s+-i\s+>&|nc\s+-e\s+/bin/(ba)?sh|fsockopen\s*\([^)]*\$_(GET|POST|REQUEST))`),
	},
	{
		Name: "ASP.NET / Node Command Shell", Category: "webshell", Severity: "critical",
		Regex: regexp.MustCompile(`(?i)(Process\.Start\s*\([^)]*Request\[|child_process.*exec\s*\([^)]*req\.(query|body|params))`),
	},
	{
		Name: "Agentic Attack Probe / Persistence Artifact", Category: "backdoor", Severity: "critical",
		Regex: regexp.MustCompile(`(?i)(ARTEX_WRITE_PROBE|ARTX_PERSIST_OK|artex_control_marker|X-ARTX-KEY|zzartx0000)`),
	},

	// Judi Online (Judol) & SEO Spam / Cloaking
	{
		Name: "Judi Online Keyword / Spam Injection", Category: "judol", Severity: "high",
		Regex: regexp.MustCompile(`(?i)(slot\s*gacor|gacor\s*hari\s*ini|rtp\s*live\s*slot|maxwin\s*(hari|slot)|scatter\s*hitam|anti\s*rungkad|auto\s*jp|bonus\s*rollingan|bocoran\s*pola|server\s*thailand|link\s*alternatif\s*(slot|togel|sbobet|judi)|bandar\s*(togel|bola)|situs\s*judi\s*(online|slot|bola)|judi\s*bola|taruhan\s*bola|agen\s*(bola|sbobet)|mix\s*parlay|sbobet|ibcbet|pragmatic\s*play\s*gacor|depo\s*pulsa\s*tanpa\s*potongan)`),
	},
	{
		Name: "Cloaking Googlebot / Search Crawler Redirect", Category: "judol", Severity: "high",
		Regex: regexp.MustCompile(`(?i)(HTTP_USER_AGENT.*(googlebot|bingbot|slurp)|navigator\.userAgent.*googlebot).{0,180}(header\s*\(\s*['"]Location:|file_get_contents|curl_exec|window\.location)`),
	},
	{
		Name: "Malicious .htaccess Gambling Redirect", Category: "judol", Severity: "high",
		Regex: regexp.MustCompile(`(?i)RewriteRule.*(slot|gacor|togel|casino|judol|sbobet|maxwin)`),
	},
	{
		Name: "Hidden SEO Spam Link Block", Category: "judol", Severity: "medium",
		Regex: regexp.MustCompile(`(?i)(display\s*:\s*none|visibility\s*:\s*hidden|left\s*:\s*-9999px)[^>]{0,120}<a\s+href=[^>]{0,160}(slot|togel|casino|gacor|bet|poker)`),
	},

	// Heavy Obfuscation
	{
		Name: "Hex / CharCode Obfuscated Blob", Category: "obfuscation", Severity: "high",
		Regex: regexp.MustCompile(`(\\x[0-9a-fA-F]{2}){16,}|(chr\(\d+\)\.){10,}|String\.fromCharCode\s*\((\s*\d+\s*,){12,}`),
	},
}

var (
	rxExpressRoute = regexp.MustCompile(`(?i)\b(?:app|router)\.(get|post|put|delete|patch)\s*\(\s*['"]([^'"]+)['"]`)
	rxGoRoute      = regexp.MustCompile(`(?i)\bHandleFunc\s*\(\s*"(?:(GET|POST|PUT|DELETE|PATCH)\s+)?(/[^"]*)"`)
	rxPyRoute      = regexp.MustCompile(`(?i)@(?:app|router|bp)\.(?:route|get|post|put|delete)\s*\(\s*['"]([^'"]+)['"]`)
	rxLaravelRoute = regexp.MustCompile(`(?i)Route::(get|post|put|delete|patch)\s*\(\s*['"]([^'"]+)['"]`)
)

var rxDangerousJSSink = regexp.MustCompile(`(?i)(\beval\s*\(|\bnew\s+Function\s*\(|\batob\s*\(|document\.write\s*\(|window\.location|location\.(replace|assign|href)\b)`)

var scanExtensions = map[string]bool{
	".php": true, ".php5": true, ".php7": true, ".php8": true, ".phtml": true, ".phar": true, ".inc": true,
	".js": true, ".mjs": true, ".ts": true, ".jsx": true, ".tsx": true, ".vue": true, ".svelte": true,
	".py": true, ".go": true, ".rb": true, ".asp": true, ".aspx": true, ".jsp": true, ".cgi": true, ".pl": true,
	".html": true, ".htm": true, ".tpl": true, ".twig": true, ".svg": true, ".xml": true, ".htaccess": true, ".sh": true, ".ps1": true,
}

var skipDirs = map[string]bool{
	"node_modules": true, ".git": true, "vendor": true, ".next": true,
	"dist": true, "build": true, "__pycache__": true, ".venv": true, "venv": true,
}

type fileScanCacheEntry struct {
	size      int64
	modNano   int64
	findings  []shared.Finding
	endpoints []shared.EndpointInfo
}

type Scanner struct {
	maxSizeBytes int64
	workers      int
	cacheMu      sync.Mutex
	cache        map[string]fileScanCacheEntry
}

func NewScanner(maxScanKB, workers int) *Scanner {
	if maxScanKB <= 0 {
		maxScanKB = 2048
	}
	if workers <= 0 {
		workers = 2
	}
	return &Scanner{
		maxSizeBytes: int64(maxScanKB) * 1024,
		workers:      workers,
		cache:        make(map[string]fileScanCacheEntry),
	}
}

// EnumerateAndScan walks watchPaths lightly (throttled for small web servers) and returns inventory + findings.
func (s *Scanner) EnumerateAndScan(agentID string, watchPaths []string, observedEndpoints []shared.EndpointInfo) (shared.EnumerationReport, []shared.Finding) {
	rep := shared.EnumerationReport{
		AgentID:   agentID,
		ScannedAt: time.Now().UTC(),
		Webroots:  watchPaths,
	}

	stackSet := map[string]bool{}
	epSet := map[string]shared.EndpointInfo{}
	for _, ep := range observedEndpoints {
		epSet[ep.Method+" "+ep.Path] = ep
	}

	var filesToScan []string
	var sampleFiles []string
	totalFiles := 0

	for _, root := range watchPaths {
		root = strings.TrimSpace(root)
		if root == "" {
			continue
		}
		if _, err := os.Stat(root); err != nil {
			continue
		}
		_ = filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			name := d.Name()
			if d.IsDir() {
				if skipDirs[name] {
					return filepath.SkipDir
				}
				return nil
			}
			totalFiles++
			if len(sampleFiles) < 30 {
				sampleFiles = append(sampleFiles, path)
			}

			// Detect stack hints
			switch strings.ToLower(name) {
			case "composer.json":
				stackSet["PHP/Composer"] = true
			case "wp-config.php":
				stackSet["WordPress"] = true
			case "artisan":
				stackSet["Laravel"] = true
			case "package.json":
				stackSet["Node.js"] = true
			case "next.config.js", "next.config.mjs", "next.config.ts":
				stackSet["Next.js"] = true
			case "nuxt.config.js", "nuxt.config.ts":
				stackSet["Nuxt"] = true
			case "requirements.txt", "pyproject.toml":
				stackSet["Python"] = true
			case "manage.py":
				stackSet["Django"] = true
			case "go.mod":
				stackSet["Go"] = true
			case "gemfile":
				stackSet["Ruby"] = true
			case "cargo.toml":
				stackSet["Rust"] = true
			case "web.config":
				stackSet["IIS/ASP.NET"] = true
			}

			ext := strings.ToLower(filepath.Ext(name))
			if name == ".htaccess" {
				ext = ".htaccess"
			}
			if ext == ".php" || ext == ".php8" || ext == ".phtml" {
				stackSet["PHP"] = true
			}
			if scanExtensions[ext] {
				info, err := d.Info()
				if err == nil && info.Size() <= s.maxSizeBytes {
					filesToScan = append(filesToScan, path)
				}
			}
			return nil
		})
	}

	rep.TotalFiles = totalFiles
	rep.SampleFiles = sampleFiles
	rep.OpenPorts = probeLocalPorts()

	// Throttled worker pool so small servers stay responsive
	jobs := make(chan string, 64)
	var mu sync.Mutex
	var findings []shared.Finding
	var wg sync.WaitGroup

	for w := 0; w < s.workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for p := range jobs {
				fList, eps := s.scanSingleFile(agentID, p)
				if len(fList) > 0 || len(eps) > 0 {
					mu.Lock()
					findings = append(findings, fList...)
					for _, ep := range eps {
						epSet[ep.Method+" "+ep.Path] = ep
					}
					mu.Unlock()
				}
				// Gentle I/O pacing only when reading uncached files
				time.Sleep(500 * time.Microsecond)
			}
		}()
	}

	for _, f := range filesToScan {
		jobs <- f
	}
	close(jobs)
	wg.Wait()

	for k := range stackSet {
		rep.TechStack = append(rep.TechStack, k)
	}
	for _, ep := range epSet {
		rep.APIEndpoints = append(rep.APIEndpoints, ep)
	}
	return rep, findings
}

func containsAny(hay string, needles ...string) bool {
	for _, n := range needles {
		if strings.Contains(hay, n) {
			return true
		}
	}
	return false
}

func sigMatchesFastGate(sigName, lower, ext string) bool {
	switch sigName {
	case "PHP Eval Base64/Inflate Webshell":
		return containsAny(lower, "base64_decode", "gzinflate", "gzuncompress", "str_rot13")
	case "PHP Command Execution Input":
		return strings.Contains(lower, "$_") && containsAny(lower, "shell_exec", "passthru", "system", "proc_open", "popen")
	case "Known Webshell Signature (WSO/b374k/c99/FilesMan)":
		return containsAny(lower, "filesman", "b374k", "c99shell", "r57shell", "wso ", "indoxploit", "alfa")
	case "Reverse Shell Payload":
		return containsAny(lower, "/dev/tcp/", "bash -i", "fsockopen", "nc -e")
	case "ASP.NET / Node Command Shell":
		return containsAny(lower, "process.start", "child_process")
	case "Agentic Attack Probe / Persistence Artifact":
		return containsAny(lower, "artex", "artx", "zzartx0000")
	case "Judi Online Keyword / Spam Injection":
		return containsAny(lower, "slot", "gacor", "maxwin", "scatter", "rungkad", "auto jp", "rollingan", "bocoran", "server thailand", "modal receh", "link alternatif", "bandar", "situs judi", "judi bola", "taruhan bola", "agen ", "mix parlay", "sbobet", "ibcbet", "depo pulsa")
	case "Cloaking Googlebot / Search Crawler Redirect":
		return containsAny(lower, "googlebot", "bingbot", "slurp")
	case "Malicious .htaccess Gambling Redirect":
		return ext == ".htaccess" && strings.Contains(lower, "rewriterule")
	case "Hidden SEO Spam Link Block":
		return strings.Contains(lower, "<a ") && containsAny(lower, "display", "visibility", "-9999px")
	case "Hex / CharCode Obfuscated Blob":
		return containsAny(lower, `\x`, "chr(", "fromcharcode")
	default:
		return true
	}
}

// hasJudolObfuscationCue quickly checks in one linear byte pass whether text contains mixed letter+leet digits,
// spaced single-letter sequences, or non-ASCII homoglyph bytes before invoking full Judol normalization.
func hasJudolObfuscationCue(s string) bool {
	spacedSingles := 0
	inTok := false
	tokLen := 0
	hasLetter := false
	hasLeetDigit := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 0x80 {
			return true
		}
		isAlpha := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
		isDigit := c >= '0' && c <= '9'
		if isAlpha || isDigit || c == '@' || c == '$' {
			if !inTok {
				inTok = true
				tokLen = 0
				hasLetter = false
				hasLeetDigit = false
			}
			tokLen++
			if isAlpha {
				hasLetter = true
			} else if c == '0' || c == '1' || c == '3' || c == '4' || c == '5' || c == '7' || c == '@' || c == '$' {
				hasLeetDigit = true
			}
			if hasLetter && hasLeetDigit && tokLen >= 4 {
				return true
			}
		} else {
			if inTok && tokLen == 1 {
				spacedSingles++
				if spacedSingles >= 4 {
					return true
				}
			} else if c != ' ' && c != '\t' {
				spacedSingles = 0
			}
			inTok = false
		}
	}
	return false
}

func (s *Scanner) scanSingleFile(agentID, path string) ([]shared.Finding, []shared.EndpointInfo) {
	info, err := os.Stat(path)
	if err != nil || info.Size() == 0 || info.Size() > s.maxSizeBytes {
		return nil, nil
	}
	size := info.Size()
	modNano := info.ModTime().UnixNano()
	if s.cache != nil {
		s.cacheMu.Lock()
		cached, ok := s.cache[path]
		s.cacheMu.Unlock()
		if ok && cached.size == size && cached.modNano == modNano {
			return cached.findings, cached.endpoints
		}
	}

	f, err := os.Open(path)
	if err != nil {
		return nil, nil
	}
	defer f.Close()

	data, err := io.ReadAll(io.LimitReader(f, s.maxSizeBytes))
	if err != nil || len(data) == 0 {
		return nil, nil
	}

	sum := sha256.Sum256(data)
	hashHex := hex.EncodeToString(sum[:])[:16]
	content := string(data)

	var findings []shared.Finding
	var endpoints []shared.EndpointInfo

	lowerPath := strings.ToLower(filepath.ToSlash(path))
	ext := strings.ToLower(filepath.Ext(path))
	isMinifiedJS := strings.HasSuffix(lowerPath, ".min.js") || strings.HasSuffix(lowerPath, ".bundle.js")

	// Extract API routes scoped by file extension so non-route assets skip unnecessary regex scans
	if !isMinifiedJS {
		switch ext {
		case ".js", ".mjs", ".ts", ".jsx", ".tsx":
			for _, m := range rxExpressRoute.FindAllStringSubmatch(content, 20) {
				endpoints = append(endpoints, shared.EndpointInfo{Method: strings.ToUpper(m[1]), Path: m[2], Source: "code"})
			}
		case ".go":
			for _, m := range rxGoRoute.FindAllStringSubmatch(content, 20) {
				meth := m[1]
				if meth == "" {
					meth = "ANY"
				}
				endpoints = append(endpoints, shared.EndpointInfo{Method: meth, Path: m[2], Source: "code"})
			}
		case ".py":
			for _, m := range rxPyRoute.FindAllStringSubmatch(content, 20) {
				endpoints = append(endpoints, shared.EndpointInfo{Method: "ANY", Path: m[1], Source: "code"})
			}
		case ".php":
			for _, m := range rxLaravelRoute.FindAllStringSubmatch(content, 20) {
				endpoints = append(endpoints, shared.EndpointInfo{Method: strings.ToUpper(m[1]), Path: m[2], Source: "code"})
			}
		}
	}

	// Whole-file signature scan with cheap substring pre-gates; split lines lazily only on match
	lowerContent := strings.ToLower(content)
	var lines []string
	var normContent string
	normComputed := false
	shouldCheckNorm := !isMinifiedJS && ext != ".svg" && ext != ".xml" && len(content) <= 128*1024
	getLines := func() []string {
		if lines == nil {
			lines = strings.Split(content, "\n")
		}
		return lines
	}

	for _, sig := range scanSignatures {
		var loc []int
		if sigMatchesFastGate(sig.Name, lowerContent, ext) {
			loc = sig.Regex.FindStringIndex(content)
		}
		matchedNormalized := false
		if loc == nil && sig.Category == "judol" && shouldCheckNorm {
			if !normComputed {
				normComputed = true
				if hasJudolObfuscationCue(content) {
					normContent = NormalizeJudolText(content)
				}
			}
			if normContent != "" && sigMatchesFastGate(sig.Name, normContent, ext) {
				if nloc := sig.Regex.FindStringIndex(normContent); nloc != nil {
					loc = nloc
					matchedNormalized = true
				}
			}
		}
		if loc == nil {
			continue
		}

		fileLines := getLines()
		lineNo := 1
		var snip string
		if !matchedNormalized {
			// Locate exact line index for context snippet and minified-JS sink validation
			lineNo = 1 + strings.Count(content[:loc[0]], "\n")
			idx := lineNo - 1
			if idx >= 0 && idx < len(fileLines) {
				lineStart := strings.LastIndexByte(content[:loc[0]], '\n') + 1
				relStart := loc[0] - lineStart
				relEnd := loc[1] - lineStart
				if relEnd > len(fileLines[idx]) {
					relEnd = len(fileLines[idx])
				}
				if sig.Category == "obfuscation" && isMinifiedJS {
					win := extractMatchWindow(fileLines[idx], relStart, relEnd, 1000)
					if !rxDangerousJSSink.MatchString(win) && !strings.Contains(win, `\x`) {
						continue
					}
				}
				snip = extractContextSnippet(fileLines, idx, relStart, relEnd, 540)
			}
		} else {
			// Locate the matching normalized line for accurate line reporting
			for idx, l := range fileLines {
				if len(l) > 8192 {
					continue
				}
				if nl := NormalizeJudolText(l); nl != "" {
					if nloc := sig.Regex.FindStringIndex(nl); nloc != nil {
						lineNo = idx + 1
						snip = extractContextSnippet(fileLines, idx, 0, len(l), 540)
						break
					}
				}
			}
			if snip == "" {
				snip = extractMatchWindow(normContent, loc[0], loc[1], 540)
			}
		}

		findings = append(findings, shared.Finding{
			AgentID:     agentID,
			Category:    sig.Category,
			Severity:    sig.Severity,
			FilePath:    path,
			FileHash:    hashHex,
			LineNumber:  lineNo,
			RuleMatched: sig.Name,
			Snippet:     snip,
			Status:      "open",
			DetectedAt:  time.Now().UTC(),
		})
	}

	// Extra heuristic: executable/script file inside upload directories
	if (strings.Contains(lowerPath, "/uploads/") || strings.Contains(lowerPath, "/wp-content/uploads/") || strings.Contains(lowerPath, "/images/")) &&
		(ext == ".php" || ext == ".phtml" || ext == ".phar" || ext == ".aspx" || ext == ".jsp") && len(findings) == 0 {
		findings = append(findings, shared.Finding{
			AgentID:     agentID,
			Category:    "malware",
			Severity:    "critical",
			FilePath:    path,
			FileHash:    hashHex,
			LineNumber:  1,
			RuleMatched: "Executable Script in Upload Directory",
			Snippet:     "Script file discovered inside public upload path",
			Status:      "open",
			DetectedAt:  time.Now().UTC(),
		})
	}

	if s.cache != nil {
		s.cacheMu.Lock()
		if len(s.cache) > 25000 {
			s.cache = make(map[string]fileScanCacheEntry)
		}
		s.cache[path] = fileScanCacheEntry{
			size:      size,
			modNano:   modNano,
			findings:  findings,
			endpoints: endpoints,
		}
		s.cacheMu.Unlock()
	}

	return findings, endpoints
}

func extractMatchWindow(line string, start, end, maxLen int) string {
	if len(line) <= maxLen {
		return strings.TrimSpace(line)
	}
	mid := (start + end) / 2
	half := maxLen / 2
	left := mid - half
	right := mid + half
	if left < 0 {
		right -= left
		left = 0
	}
	if right > len(line) {
		left -= (right - len(line))
		if left < 0 {
			left = 0
		}
		right = len(line)
	}
	out := strings.TrimSpace(line[left:right])
	if left > 0 {
		out = "..." + out
	}
	if right < len(line) {
		out += "..."
	}
	return out
}

func extractContextSnippet(lines []string, idx, start, end, maxLen int) string {
	center := extractMatchWindow(lines[idx], start, end, maxLen)
	if len(lines) <= 1 || len(center) >= maxLen-40 {
		return center
	}
	var parts []string
	if idx > 0 {
		prev := strings.TrimSpace(lines[idx-1])
		if len(prev) > 120 {
			prev = prev[:120] + "..."
		}
		if prev != "" {
			parts = append(parts, prev)
		}
	}
	parts = append(parts, center)
	if idx+1 < len(lines) {
		next := strings.TrimSpace(lines[idx+1])
		if len(next) > 120 {
			next = next[:120] + "..."
		}
		if next != "" {
			parts = append(parts, next)
		}
	}
	return strings.Join(parts, "\n")
}

func probeLocalPorts() []shared.PortInfo {
	candidates := []struct {
		port int
		svc  string
	}{
		{80, "http"}, {443, "https"}, {3000, "node/next"}, {3001, "node-alt"},
		{4000, "app"}, {4200, "angular"}, {5000, "python/flask"}, {5173, "vite"},
		{7000, "app"}, {8000, "python/app"}, {8001, "app"}, {8008, "http-alt"},
		{8080, "http-alt"}, {8081, "app"}, {8082, "app"}, {8083, "app"}, {8088, "app"},
		{8443, "https-alt"}, {8888, "app"}, {9000, "php-fpm/app"}, {9001, "app"},
		{9091, "app"}, {3306, "mysql"}, {5432, "postgres"}, {6379, "redis"}, {27017, "mongodb"},
	}
	var mu sync.Mutex
	var wg sync.WaitGroup
	var open []shared.PortInfo
	for _, c := range candidates {
		c := c
		wg.Add(1)
		go func() {
			defer wg.Done()
			conn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", itoa(c.port)), 120*time.Millisecond)
			if err == nil {
				_ = conn.Close()
				mu.Lock()
				open = append(open, shared.PortInfo{
					Port: c.port, Protocol: "tcp", State: "open", Service: c.svc,
				})
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	return open
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [12]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}

// StartWatcher watches watchPaths in real-time and invokes onFindings whenever suspicious files appear/change.
func (s *Scanner) StartWatcher(stopCh <-chan struct{}, agentID string, watchPaths []string, onFindings func(filePath string, findings []shared.Finding)) error {
	watcher, err := fsnotify.NewWatcher()
	if err != nil {
		return err
	}

	addRecursive := func(root string) {
		_ = filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			if d.IsDir() {
				if skipDirs[d.Name()] {
					return filepath.SkipDir
				}
				_ = watcher.Add(p)
			}
			return nil
		})
	}

	for _, wp := range watchPaths {
		if _, err := os.Stat(wp); err == nil {
			addRecursive(wp)
		}
	}

	go func() {
		defer watcher.Close()
		for {
			select {
			case <-stopCh:
				return
			case ev, ok := <-watcher.Events:
				if !ok {
					return
				}
				if ev.Op&(fsnotify.Create|fsnotify.Write) == 0 {
					continue
				}
				info, err := os.Stat(ev.Name)
				if err != nil {
					continue
				}
				if info.IsDir() {
					if !skipDirs[info.Name()] {
						_ = watcher.Add(ev.Name)
					}
					continue
				}
				ext := strings.ToLower(filepath.Ext(ev.Name))
				if filepath.Base(ev.Name) == ".htaccess" {
					ext = ".htaccess"
				}
				if !scanExtensions[ext] {
					continue
				}
				findings, _ := s.scanSingleFile(agentID, ev.Name)
				if len(findings) > 0 {
					onFindings(ev.Name, findings)
				}
			case <-watcher.Errors:
			}
		}
	}()
	return nil
}
