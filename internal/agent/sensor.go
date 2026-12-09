package agent

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/waffer/waffer/internal/shared"
)

type sensorMessage struct {
	Phase       string `json:"phase"` // "pre" or "post"
	ReqID       string `json:"req_id"`
	IP          string `json:"ip"`
	Method      string `json:"method"`
	URI         string `json:"uri"`
	Headers     string `json:"headers"`
	UA          string `json:"ua"`
	Body        string `json:"body"`
	Files       string `json:"files"`
	Status      int    `json:"status"`
	RespHeaders string `json:"resp_headers"`
	ContentType string `json:"content_type"`
	RespSample  string `json:"resp_sample"`
}

type sensorReply struct {
	Action   string `json:"action"` // "allow" or "block"
	RuleName string `json:"rule_name,omitempty"`
	Category string `json:"category,omitempty"`
	OK       bool   `json:"ok,omitempty"`
}

type SensorServer struct {
	endpoint  string
	inspector *Inspector
	ln        net.Listener
}

var rxOpenBasedir = regexp.MustCompile(`(?im)^\s*(?:php_admin_value\[open_basedir\]|open_basedir)\s*=\s*([^\r\n;]+)`)

func DefaultSensorEndpoint() string {
	if runtime.GOOS == "windows" || runtime.GOOS == "darwin" {
		return "127.0.0.1:19876"
	}
	if len(detectOpenBasedirLists()) > 0 {
		// Loopback TCP is immune to PHP open_basedir filesystem restrictions
		return "127.0.0.1:19876"
	}
	return "/run/waffer/sensor.sock"
}

func SensorScriptPath() string {
	if runtime.GOOS == "windows" {
		pd := os.Getenv("ProgramData")
		if pd == "" {
			pd = `C:\ProgramData`
		}
		return filepath.Join(pd, "Waffer", "waffer-sensor.php")
	}
	return "/usr/local/share/waffer/waffer-sensor.php"
}

func SensorChainMapPath() string {
	return filepath.Join(filepath.Dir(SensorScriptPath()), "chain-map.php")
}

// detectOpenBasedirLists reads configured open_basedir directories from PHP / PHP-FPM configs.
func detectOpenBasedirLists() [][]string {
	if runtime.GOOS == "windows" {
		return nil
	}
	var globs = []string{
		"/etc/php-fpm.d/*.conf",
		"/etc/php/*/fpm/pool.d/*.conf",
		"/etc/php.ini",
		"/etc/php/*/fpm/php.ini",
		"/www/server/php/*/etc/php-fpm.d/*.conf",
		"/www/server/php/*/etc/php.ini",
	}
	var all [][]string
	for _, g := range globs {
		files, _ := filepath.Glob(g)
		for _, f := range files {
			b, err := os.ReadFile(f)
			if err != nil {
				continue
			}
			for _, m := range rxOpenBasedir.FindAllStringSubmatch(string(b), -1) {
				raw := strings.TrimSpace(strings.Trim(m[1], `"' `))
				if raw == "" || strings.EqualFold(raw, "none") {
					continue
				}
				var dirs []string
				for _, d := range strings.Split(raw, ":") {
					d = filepath.Clean(strings.TrimSpace(d))
					if d != "" && d != "." {
						dirs = append(dirs, d)
					}
				}
				if len(dirs) > 0 {
					all = append(all, dirs)
				}
			}
		}
	}
	return all
}

func isPathAllowedByAllBasedirs(candidate string, lists [][]string) bool {
	if len(lists) == 0 {
		return true
	}
	cleanCand := filepath.Clean(candidate)
	for _, dirs := range lists {
		allowed := false
		for _, d := range dirs {
			cleanDir := filepath.Clean(d)
			if cleanCand == cleanDir || strings.HasPrefix(cleanCand, cleanDir+string(filepath.Separator)) {
				allowed = true
				break
			}
		}
		if !allowed {
			return false
		}
	}
	return true
}

func chooseSensorScriptPath(webroot string, basedirLists [][]string) string {
	defPath := SensorScriptPath()
	if runtime.GOOS == "windows" || len(basedirLists) == 0 {
		return defPath
	}
	if isPathAllowedByAllBasedirs(defPath, basedirLists) {
		return defPath
	}
	// Check standard shared PHP directory often included in AlmaLinux/RHEL open_basedir
	usrSharePHP := "/usr/share/php/waffer-sensor.php"
	if info, err := os.Stat("/usr/share/php"); err == nil && info.IsDir() && isPathAllowedByAllBasedirs(usrSharePHP, basedirLists) {
		return usrSharePHP
	}
	// Fallback inside webroot (root-owned, direct HTTP access returns 404)
	return filepath.Join(webroot, ".waffer-sensor.php")
}

func NewSensorServer(endpoint string, ins *Inspector) *SensorServer {
	if endpoint == "" {
		endpoint = DefaultSensorEndpoint()
	}
	return &SensorServer{
		endpoint:  endpoint,
		inspector: ins,
	}
}

func (s *SensorServer) Endpoint() string {
	return s.endpoint
}

func (s *SensorServer) Start(stopCh <-chan struct{}) error {
	var ln net.Listener
	var err error
	if strings.Contains(s.endpoint, ":") && !strings.HasPrefix(s.endpoint, "/") {
		ln, err = net.Listen("tcp", s.endpoint)
		if err == nil {
			s.endpoint = ln.Addr().String()
		}
	} else {
		_ = os.MkdirAll(filepath.Dir(s.endpoint), 0755)
		_ = os.Remove(s.endpoint)
		ln, err = net.Listen("unix", s.endpoint)
		if err == nil {
			_ = os.Chmod(s.endpoint, 0666)
		}
	}
	if err != nil {
		ln, err = net.Listen("tcp", "127.0.0.1:19876")
		if err != nil {
			ln, err = net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				return err
			}
		}
		s.endpoint = ln.Addr().String()
	}
	s.ln = ln

	go func() {
		<-stopCh
		_ = ln.Close()
		if strings.HasPrefix(s.endpoint, "/") {
			_ = os.Remove(s.endpoint)
		}
	}()

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go s.handleConn(conn)
		}
	}()
	return nil
}

func (s *SensorServer) handleConn(conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(250 * time.Millisecond))

	sc := bufio.NewScanner(conn)
	sc.Buffer(make([]byte, 64*1024), 512*1024)
	if !sc.Scan() {
		return
	}

	var msg sensorMessage
	if err := json.Unmarshal(sc.Bytes(), &msg); err != nil {
		return
	}

	if msg.Phase == "post" {
		s.inspector.mu.Lock()
		rr, ok := s.inspector.byReqID[msg.ReqID]
		s.inspector.mu.Unlock()
		if !ok {
			path, rawQ := splitURI(msg.URI)
			rr = RecentRequest{
				ReqID:         msg.ReqID,
				Timestamp:     time.Now().UTC(),
				SourceIP:      msg.IP,
				Method:        msg.Method,
				Path:          path,
				Query:         rawQ,
				UserAgent:     trunc(msg.UA, 300),
				HeadersSample: trunc(msg.Headers, 4096),
				BodySample:    trunc(msg.Body, 4096),
			}
		}
		s.inspector.EvaluatePostResponseDetailed(rr, msg.Status, msg.RespHeaders, msg.ContentType, msg.RespSample)
		b, _ := json.Marshal(sensorReply{OK: true})
		_, _ = conn.Write(append(b, '\n'))
		return
	}

	path, rawQ := splitURI(msg.URI)
	decodedBody := normalizeInspectionBody(msg.Body, msg.Headers, true)
	combinedBody := decodedBody
	if msg.Files != "" {
		if combinedBody != "" {
			combinedBody += "\n"
		}
		combinedBody += msg.Files
	}

	rr := RecentRequest{
		ReqID:         msg.ReqID,
		Timestamp:     time.Now().UTC(),
		SourceIP:      msg.IP,
		Method:        msg.Method,
		Path:          path,
		Query:         trunc(rawQ, 1024),
		UserAgent:     trunc(msg.UA, 300),
		HeadersSample: trunc(msg.Headers, 4096),
		BodySample:    trunc(combinedBody, 4096),
		InspectBody:   trunc(combinedBody, 65536),
	}

	blocked, rule := s.inspector.InspectPre(rr, false)
	rep := sensorReply{Action: "allow"}
	if blocked {
		rep.Action = "block"
		rep.RuleName = rule.Name
		rep.Category = rule.Category
	}
	b, _ := json.Marshal(rep)
	_, _ = conn.Write(append(b, '\n'))
}

func splitURI(rawURI string) (string, string) {
	if rawURI == "" {
		return "/", ""
	}
	path := rawURI
	rawQ := ""
	if idx := strings.Index(rawURI, "?"); idx >= 0 {
		path = rawURI[:idx]
		rawQ = decodeQueryString(rawURI[idx+1:])
	}
	return path, rawQ
}

// ProvisionPHPSensor installs waffer-sensor.php respecting open_basedir and configures .user.ini across PHP webroots.
// Returns deployed script paths mapped to expected SHA-256 hashes.
func ProvisionPHPSensor(endpoint string, webroots []string) (deployed map[string]string, newlyActivated bool, err error) {
	basedirLists := detectOpenBasedirLists()
	deployed = map[string]string{}
	chainMap := map[string]string{}

	for _, root := range expandPHPWebroots(webroots) {
		if !looksLikePHPWebroot(root) {
			continue
		}
		scriptPath := chooseSensorScriptPath(root, basedirLists)
		chainPath := filepath.Join(filepath.Dir(scriptPath), "waffer-chain-map.php")

		if err := os.MkdirAll(filepath.Dir(scriptPath), 0755); err != nil {
			return deployed, newlyActivated, err
		}

		phpCode := buildPHPSensorScript(endpoint, chainPath)
		sum := sha256.Sum256([]byte(phpCode))
		deployed[scriptPath] = hex.EncodeToString(sum[:])

		if err := os.WriteFile(scriptPath, []byte(phpCode), 0644); err != nil {
			return deployed, newlyActivated, err
		}

		iniPath := filepath.Join(root, ".user.ini")
		existingBytes, readErr := os.ReadFile(iniPath)
		existing := string(existingBytes)

		targetLine := fmt.Sprintf(`auto_prepend_file = "%s"`, scriptPath)
		if readErr == nil && strings.Contains(existing, targetLine) {
			writeChainMapPHP(chainPath, chainMap)
			continue
		}

		var outLines []string
		if readErr == nil {
			for _, line := range strings.Split(existing, "\n") {
				trimmed := strings.TrimSpace(line)
				if strings.HasPrefix(strings.ToLower(trimmed), "auto_prepend_file") {
					if parts := strings.SplitN(trimmed, "=", 2); len(parts) == 2 {
						prev := strings.TrimSpace(strings.Trim(parts[1], `"' `))
						if prev != "" && !strings.Contains(prev, "waffer-sensor.php") {
							chainMap[filepath.Clean(root)] = prev
						}
					}
					continue
				}
				if trimmed != "" {
					outLines = append(outLines, line)
				}
			}
		}
		outLines = append(outLines, targetLine)
		if err := os.WriteFile(iniPath, []byte(strings.Join(outLines, "\n")+"\n"), 0644); err == nil {
			newlyActivated = true
		} else {
			return deployed, newlyActivated, fmt.Errorf("write %s: %w", iniPath, err)
		}
		writeChainMapPHP(chainPath, chainMap)
	}

	if newlyActivated && runtime.GOOS == "linux" {
		reloadPHPFPM()
	}
	return deployed, newlyActivated, nil
}

// VerifyPHPSensorIntegrity restores any tampered waffer-sensor.php file and returns a finding.
func VerifyPHPSensorIntegrity(agentID, endpoint string, deployed map[string]string) *shared.Finding {
	for scriptPath, expectedHash := range deployed {
		if expectedHash == "" {
			continue
		}
		b, err := os.ReadFile(scriptPath)
		if err == nil {
			sum := sha256.Sum256(b)
			if hex.EncodeToString(sum[:]) == expectedHash {
				continue
			}
		}
		chainPath := filepath.Join(filepath.Dir(scriptPath), "waffer-chain-map.php")
		phpCode := buildPHPSensorScript(endpoint, chainPath)
		_ = os.WriteFile(scriptPath, []byte(phpCode), 0644)

		return &shared.Finding{
			AgentID:     agentID,
			Category:    "backdoor",
			Severity:    "critical",
			FilePath:    scriptPath,
			FileHash:    expectedHash[:16],
			LineNumber:  1,
			RuleMatched: "Waffer Sensor Tamper Detected & Restored",
			Snippet:     "waffer-sensor.php was modified or removed and has been automatically restored.",
			Status:      "open",
			DetectedAt:  time.Now().UTC(),
		}
	}
	return nil
}

// UninstallPHPSensor cleanly removes Waffer .user.ini directives and sensor files.
func UninstallPHPSensor(webroots []string) {
	for _, root := range webroots {
		iniPath := filepath.Join(root, ".user.ini")
		b, err := os.ReadFile(iniPath)
		if err == nil {
			var kept []string
			changed := false
			for _, line := range strings.Split(string(b), "\n") {
				if strings.Contains(line, "waffer-sensor.php") {
					changed = true
					continue
				}
				if strings.TrimSpace(line) != "" {
					kept = append(kept, line)
				}
			}
			if changed {
				if len(kept) == 0 {
					_ = os.Remove(iniPath)
				} else {
					_ = os.WriteFile(iniPath, []byte(strings.Join(kept, "\n")+"\n"), 0644)
				}
			}
		}
		_ = os.Remove(filepath.Join(root, ".waffer-sensor.php"))
		_ = os.Remove(filepath.Join(root, "waffer-chain-map.php"))
	}
	_ = os.Remove(SensorScriptPath())
	_ = os.Remove(SensorChainMapPath())
	_ = os.Remove("/usr/share/php/waffer-sensor.php")
	_ = os.Remove("/usr/share/php/waffer-chain-map.php")
}

func expandPHPWebroots(roots []string) []string {
	seen := map[string]bool{}
	var out []string
	add := func(p string) {
		c := filepath.Clean(p)
		if c == "" || seen[c] {
			return
		}
		if info, err := os.Stat(c); err == nil && info.IsDir() {
			seen[c] = true
			out = append(out, c)
		}
	}
	for _, r := range roots {
		r = strings.TrimSpace(r)
		if r == "" {
			continue
		}
		add(r)
		// Support framework layouts where public entry sits inside a subdirectory (Laravel/Symfony/CodeIgniter)
		for _, sub := range []string{"public", "public_html", "web", "htdocs"} {
			add(filepath.Join(r, sub))
		}
	}
	return out
}

func looksLikePHPWebroot(root string) bool {
	if info, err := os.Stat(root); err != nil || !info.IsDir() {
		return false
	}
	for _, probe := range []string{"index.php", "wp-config.php", "wp-login.php", "artisan", "composer.json"} {
		if _, err := os.Stat(filepath.Join(root, probe)); err == nil {
			return true
		}
	}
	// Also recognize custom PHP APIs/apps without an index.php (any .php/.phtml in root)
	entries, err := os.ReadDir(root)
	if err == nil {
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			ext := strings.ToLower(filepath.Ext(e.Name()))
			if ext == ".php" || ext == ".phtml" || ext == ".php8" {
				return true
			}
		}
	}
	return false
}

func reloadPHPFPM() {
	for _, svc := range []string{
		"php-fpm", "php8.4-fpm", "php8.3-fpm", "php8.2-fpm", "php8.1-fpm", "php8.0-fpm", "php7.4-fpm",
		"php82-php-fpm", "php83-php-fpm", "php84-php-fpm",
		"php-fpm-74", "php-fpm-80", "php-fpm-81", "php-fpm-82", "php-fpm-83", "php-fpm-84",
	} {
		_ = exec.Command("systemctl", "reload", svc).Run()
	}
}

func writeChainMapPHP(path string, m map[string]string) {
	var b strings.Builder
	b.WriteString("<?php\nreturn [\n")
	for k, v := range m {
		b.WriteString(fmt.Sprintf("  %q => %q,\n", k, v))
	}
	b.WriteString("];\n")
	_ = os.WriteFile(path, []byte(b.String()), 0644)
}

func buildPHPSensorScript(endpoint, chainPath string) string {
	sockAddr := endpoint
	if strings.HasPrefix(endpoint, "/") {
		sockAddr = "unix://" + endpoint
	} else {
		sockAddr = "tcp://" + endpoint
	}

	return fmt.Sprintf(`<?php
// Waffer Runtime Sensor - Fail-Open (45ms timeout)
if (basename($_SERVER['SCRIPT_FILENAME'] ?? '') === '.waffer-sensor.php') {
    http_response_code(404);
    exit;
}
if (PHP_SAPI === 'cli' || PHP_SAPI === 'phpdbg' || defined('WAFFER_SENSOR_ACTIVE')) {
    return;
}
define('WAFFER_SENSOR_ACTIVE', true);

(function () {
    $endpoint = %q;
    $chainFile = %q;
    $reqId = bin2hex(random_bytes(8));

    $ip = $_SERVER['HTTP_X_FORWARDED_FOR'] ?? $_SERVER['HTTP_X_REAL_IP'] ?? $_SERVER['REMOTE_ADDR'] ?? '';
    if (strpos($ip, ',') !== false) {
        $ip = trim(explode(',', $ip)[0]);
    }
    $method = $_SERVER['REQUEST_METHOD'] ?? 'GET';
    $uri = $_SERVER['REQUEST_URI'] ?? '/';
    $ua = $_SERVER['HTTP_USER_AGENT'] ?? '';

    $hdrs = '';
    foreach ($_SERVER as $k => $v) {
        $name = '';
        if (strpos($k, 'HTTP_') === 0) {
            $name = ucwords(strtolower(str_replace('_', '-', substr($k, 5))), '-');
        } elseif ($k === 'CONTENT_TYPE' || $k === 'CONTENT_LENGTH') {
            $name = ucwords(strtolower(str_replace('_', '-', $k)), '-');
        }
        if ($name !== '') {
            $val = ($name === 'Cookie' || $name === 'Authorization') ? '[REDACTED]' : (is_string($v) ? $v : '');
            $hdrs .= $name . ': ' . $val . "\n";
            if (strlen($hdrs) > 4096) break;
        }
    }

    $body = '';
    if (!empty($_POST)) {
        $body = http_build_query($_POST);
    } else {
        $raw = @file_get_contents('php://input', false, null, 0, 262144);
        if (is_string($raw)) $body = $raw;
    }
    if (strlen($body) > 262144) $body = substr($body, 0, 262144);

    $filesInfo = '';
    if (!empty($_FILES)) {
        foreach ($_FILES as $field => $info) {
            $name = is_array($info['name'] ?? null) ? implode(',', $info['name']) : ($info['name'] ?? '');
            $tmp  = is_array($info['tmp_name'] ?? null) ? ($info['tmp_name'][0] ?? '') : ($info['tmp_name'] ?? '');
            $head = ($tmp && @is_readable($tmp)) ? @file_get_contents($tmp, false, null, 0, 4096) : '';
            $filesInfo .= "file=$name;field=$field;head=" . $head . "\n";
            if (strlen($filesInfo) > 16384) break;
        }
    }

    $payload = json_encode([
        'phase'   => 'pre',
        'req_id'  => $reqId,
        'ip'      => $ip,
        'method'  => $method,
        'uri'     => $uri,
        'headers' => $hdrs,
        'ua'      => $ua,
        'body'    => $body,
        'files'   => $filesInfo,
    ]);

    $fp = @stream_socket_client($endpoint, $errno, $errstr, 0.045);
    if ($fp) {
        @stream_set_timeout($fp, 0, 45000);
        @fwrite($fp, $payload . "\n");
        $line = @fgets($fp, 4096);
        @fclose($fp);
        if ($line) {
            $res = @json_decode($line, true);
            if (($res['action'] ?? '') === 'block') {
                if (!headers_sent()) {
                    http_response_code(403);
                    header('Content-Type: application/json');
                }
                echo json_encode([
                    'blocked_by' => 'Waffer Agentic WAF',
                    'rule'       => $res['rule_name'] ?? 'WAF Rule',
                    'category'   => $res['category'] ?? 'attack',
                ]);
                exit;
            }
        }
    }

    // Post-response check: always inspect requests with input, and fast-screen HTML pages for stored content injections
    $hasInput = (strpos($uri, '?') !== false || $body !== '' || $filesInfo !== '');
    $captured = '';
    @ob_start(function ($buf) use (&$captured) {
        if (strlen($captured) < 24576) {
            $captured .= substr($buf, 0, 24576 - strlen($captured));
        }
        return $buf;
    });

    register_shutdown_function(function () use ($endpoint, $reqId, $ip, $method, $uri, $ua, $body, $hasInput, &$captured) {
        $status = http_response_code();
        if (!is_int($status) || $status === 0) $status = 200;
        $ct = '';
        $respHdrs = '';
        foreach (headers_list() as $h) {
            $parts = explode(':', $h, 2);
            $hName = trim($parts[0] ?? '');
            if (strcasecmp($hName, 'set-cookie') === 0) {
                $respHdrs .= $hName . ": [REDACTED]\n";
            } else {
                $respHdrs .= $h . "\n";
            }
            if (stripos($h, 'content-type:') === 0) {
                $ct = trim(substr($h, 13));
            }
            if (strlen($respHdrs) > 4096) break;
        }
        $isHTML = ($ct === '' || stripos($ct, 'text/html') !== false);
        $isJSON = (stripos($ct, 'application/json') !== false);
        $hasAnomalyMarker = ($isHTML || $isJSON) && $captured !== '' && preg_match(
            '/(?:judi\s*bola|taruhan\s*bola|mix\s*parlay|sbobet\w*|ibcbet\w*|slot\s*gacor|gacor\s*hari\s*ini|rtp\s*live\s*slot|maxwin\s*(?:slot|hari)|scatter\s*hitam|bandar\s*(?:togel|bola)|situs\s*judi|agen\s*(?:bola|sbobet)|depo\s*pulsa\s*tanpa\s*potongan|<\s*script[^>]*>\s*(?:alert|confirm|prompt|eval\s*\(\s*atob|eval\s*\(\s*String\.fromCharCode)|on(?:error|load|toggle|begin)\s*=\s*["\x27]?\s*(?:alert|confirm|prompt|eval)\s*\(|error in your SQL syntax|Warning.*mysql_|Fatal error:.*Uncaught)/i',
            $captured
        );
        if (($hasInput && ($status >= 500 || $isHTML || $isJSON || $captured !== '')) || $status >= 500 || $hasAnomalyMarker) {
            $post = json_encode([
                'phase'        => 'post',
                'req_id'       => $reqId,
                'ip'           => $ip,
                'method'       => $method,
                'uri'          => $uri,
                'ua'           => $ua,
                'body'         => substr($body, 0, 4096),
                'status'       => $status,
                'resp_headers' => rtrim($respHdrs),
                'content_type' => $ct,
                'resp_sample'  => substr($captured, 0, 16384),
            ]);
            $fp2 = @stream_socket_client($endpoint, $e1, $e2, 0.045);
            if ($fp2) {
                @stream_set_timeout($fp2, 0, 45000);
                @fwrite($fp2, $post . "\n");
                @fclose($fp2);
            }
        }
    });

    // Chain any pre-existing auto_prepend_file safely
    if (is_file($chainFile)) {
        $map = @include $chainFile;
        $docRoot = isset($_SERVER['DOCUMENT_ROOT']) ? rtrim($_SERVER['DOCUMENT_ROOT'], '/\\') : '';
        if (is_array($map) && $docRoot !== '' && !empty($map[$docRoot])) {
            $prev = $map[$docRoot];
            if ($prev !== __FILE__ && is_file($prev)) {
                include_once $prev;
            }
        }
    }
})();
`, sockAddr, chainPath)
}
