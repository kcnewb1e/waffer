package agent

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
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

func DefaultSensorEndpoint() string {
	if runtime.GOOS == "windows" {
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
	} else {
		_ = os.MkdirAll(filepath.Dir(s.endpoint), 0755)
		_ = os.Remove(s.endpoint)
		ln, err = net.Listen("unix", s.endpoint)
		if err == nil {
			_ = os.Chmod(s.endpoint, 0666) // allow php-fpm/www-data/nginx worker access
		}
	}
	if err != nil {
		// Fallback to loopback TCP if unix socket creation failed
		ln, err = net.Listen("tcp", "127.0.0.1:19876")
		if err != nil {
			return err
		}
		s.endpoint = "127.0.0.1:19876"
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
				ReqID:      msg.ReqID,
				Timestamp:  time.Now().UTC(),
				SourceIP:   msg.IP,
				Method:     msg.Method,
				Path:       path,
				Query:      rawQ,
				UserAgent:  msg.UA,
				BodySample: trunc(msg.Body, 1000),
			}
		}
		s.inspector.EvaluatePostResponse(rr, msg.Status, msg.ContentType, msg.RespSample)
		b, _ := json.Marshal(sensorReply{OK: true})
		_, _ = conn.Write(append(b, '\n'))
		return
	}

	path, rawQ := splitURI(msg.URI)
	combinedBody := msg.Body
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
		Query:         trunc(rawQ, 500),
		UserAgent:     trunc(msg.UA, 200),
		HeadersSample: trunc(msg.Headers, 500),
		BodySample:    trunc(combinedBody, 1000),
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
		rawQ = rawURI[idx+1:]
		if dec, err := url.QueryUnescape(rawQ); err == nil && dec != "" {
			rawQ = dec
		}
	}
	return path, rawQ
}

// ProvisionPHPSensor installs waffer-sensor.php and configures .user.ini across PHP webroots.
// Returns expected SHA-256 hash of sensor script and whether any .user.ini was newly activated.
func ProvisionPHPSensor(endpoint string, webroots []string) (sensorHash string, installed bool, err error) {
	scriptPath := SensorScriptPath()
	chainPath := SensorChainMapPath()
	if err := os.MkdirAll(filepath.Dir(scriptPath), 0755); err != nil {
		return "", false, err
	}

	phpCode := buildPHPSensorScript(endpoint, chainPath)
	sum := sha256.Sum256([]byte(phpCode))
	sensorHash = hex.EncodeToString(sum[:])

	if err := os.WriteFile(scriptPath, []byte(phpCode), 0644); err != nil {
		return "", false, err
	}

	chainMap := map[string]string{}
	newlyActivated := false

	for _, root := range webroots {
		if !looksLikePHPWebroot(root) {
			continue
		}
		iniPath := filepath.Join(root, ".user.ini")
		existingBytes, readErr := os.ReadFile(iniPath)
		existing := string(existingBytes)

		targetLine := fmt.Sprintf(`auto_prepend_file = "%s"`, scriptPath)
		if readErr == nil && strings.Contains(existing, scriptPath) {
			continue
		}

		var outLines []string
		if readErr == nil {
			for _, line := range strings.Split(existing, "\n") {
				trimmed := strings.TrimSpace(line)
				if strings.HasPrefix(strings.ToLower(trimmed), "auto_prepend_file") {
					// Preserve previous auto_prepend_file for chaining (e.g. Wordfence)
					if parts := strings.SplitN(trimmed, "=", 2); len(parts) == 2 {
						prev := strings.TrimSpace(strings.Trim(parts[1], `"' `))
						if prev != "" && prev != scriptPath {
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
		}
	}

	// Write chain map PHP file (empty array if no previous prepend existed)
	writeChainMapPHP(chainPath, chainMap)

	if newlyActivated && runtime.GOOS == "linux" {
		reloadPHPFPM()
	}
	return sensorHash, newlyActivated, nil
}

// VerifyPHPSensorIntegrity restores waffer-sensor.php if tampered and returns a finding when tampered.
func VerifyPHPSensorIntegrity(agentID, endpoint, expectedHash string) *shared.Finding {
	if expectedHash == "" {
		return nil
	}
	scriptPath := SensorScriptPath()
	b, err := os.ReadFile(scriptPath)
	if err == nil {
		sum := sha256.Sum256(b)
		if hex.EncodeToString(sum[:]) == expectedHash {
			return nil
		}
	}
	// Restore clean sensor script immediately
	phpCode := buildPHPSensorScript(endpoint, SensorChainMapPath())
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

// UninstallPHPSensor cleanly removes Waffer .user.ini directives and sensor files.
func UninstallPHPSensor(webroots []string) {
	scriptPath := SensorScriptPath()
	for _, root := range webroots {
		iniPath := filepath.Join(root, ".user.ini")
		b, err := os.ReadFile(iniPath)
		if err != nil {
			continue
		}
		var kept []string
		changed := false
		for _, line := range strings.Split(string(b), "\n") {
			if strings.Contains(line, scriptPath) {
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
	_ = os.Remove(scriptPath)
	_ = os.Remove(SensorChainMapPath())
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
	return false
}

func reloadPHPFPM() {
	for _, svc := range []string{"php-fpm", "php8.3-fpm", "php8.2-fpm", "php8.1-fpm", "php8.0-fpm", "php7.4-fpm"} {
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
        if (strpos($k, 'HTTP_') === 0 && $k !== 'HTTP_COOKIE' && $k !== 'HTTP_AUTHORIZATION') {
            $hdrs .= substr($k, 5) . ': ' . (is_string($v) ? $v : '') . "\n";
            if (strlen($hdrs) > 600) break;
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

    // Post-response check for reflected XSS / error leaks when query or body is present
    $hasInput = (strpos($uri, '?') !== false || $body !== '' || $filesInfo !== '');
    if ($hasInput) {
        $captured = '';
        @ob_start(function ($buf) use (&$captured) {
            if (strlen($captured) < 24576) {
                $captured .= substr($buf, 0, 24576 - strlen($captured));
            }
            return $buf;
        });

        register_shutdown_function(function () use ($endpoint, $reqId, $ip, $method, $uri, $ua, $body, &$captured) {
            $status = http_response_code();
            if (!is_int($status) || $status === 0) $status = 200;
            $ct = '';
            foreach (headers_list() as $h) {
                if (stripos($h, 'content-type:') === 0) {
                    $ct = trim(substr($h, 13));
                    break;
                }
            }
            if ($status >= 500 || stripos($ct, 'text/html') !== false || $captured !== '') {
                $post = json_encode([
                    'phase'        => 'post',
                    'req_id'       => $reqId,
                    'ip'           => $ip,
                    'method'       => $method,
                    'uri'          => $uri,
                    'ua'           => $ua,
                    'body'         => substr($body, 0, 1000),
                    'status'       => $status,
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
    }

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
