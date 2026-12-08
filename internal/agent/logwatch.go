package agent

import (
	"bufio"
	"io"
	"log"
	"net"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Nginx/Apache combined log line parser
var rxCombinedLog = regexp.MustCompile(`^(\S+)\s+\S+\s+\S+\s+\[[^\]]+\]\s+"([A-Z]+)\s+([^\s"]+)\s+[^"]+"\s+(\d{3})\s+\S+(?:\s+"[^"]*"\s+"([^"]*)")?`)

// LogWatcher tails web server access logs in real-time without modifying web server configs.
type LogWatcher struct {
	paths     []string
	inspector *Inspector
}

func NewLogWatcher(paths []string, ins *Inspector) *LogWatcher {
	return &LogWatcher{
		paths:     paths,
		inspector: ins,
	}
}

func (lw *LogWatcher) Start(stopCh <-chan struct{}) {
	for _, p := range lw.paths {
		path := strings.TrimSpace(p)
		if path == "" {
			continue
		}
		go lw.tailFile(stopCh, path)
	}
}

func (lw *LogWatcher) tailFile(stopCh <-chan struct{}, path string) {
	var offset int64
	if info, err := os.Stat(path); err == nil {
		offset = info.Size() // Start at EOF to avoid replaying historical logs
	}

	ticker := time.NewTicker(400 * time.Millisecond)
	defer ticker.Stop()

	for {
		select {
		case <-stopCh:
			return
		case <-ticker.C:
			info, err := os.Stat(path)
			if err != nil {
				continue
			}
			if info.Size() < offset {
				offset = 0 // Log rotated/truncated
			}
			if info.Size() == offset {
				continue
			}

			f, err := os.Open(path)
			if err != nil {
				continue
			}
			_, _ = f.Seek(offset, io.SeekStart)
			sc := bufio.NewScanner(f)
			sc.Buffer(make([]byte, 32*1024), 512*1024)
			for sc.Scan() {
				lw.processLine(sc.Text())
			}
			pos, err := f.Seek(0, io.SeekCurrent)
			if err == nil {
				offset = pos
			}
			_ = f.Close()
		}
	}
}

func (lw *LogWatcher) processLine(line string) {
	m := rxCombinedLog.FindStringSubmatch(line)
	if m == nil {
		return
	}
	ip := m[1]
	method := m[2]
	rawURI := m[3]
	status, _ := strconv.Atoi(m[4])
	ua := m[5]

	reqPath, rawQ := splitURI(rawURI)
	rr := RecentRequest{
		Timestamp: time.Now().UTC(),
		SourceIP:  ip,
		Method:    method,
		Path:      reqPath,
		Query:     trunc(rawQ, 500),
		UserAgent: trunc(ua, 200),
		Status:    status,
	}

	_, matched := lw.inspector.InspectPre(rr, true)
	if matched.ID == "" && status >= 500 && (rxSuspiciousInput.MatchString(rawQ) || rxSuspiciousInput.MatchString(reqPath)) {
		lw.inspector.EvaluatePostResponse(rr, status, "", "")
	}
}

// FirewallBlocker bans repeat high/critical attacker IPs at the OS firewall level when enabled.
type FirewallBlocker struct {
	mu      sync.Mutex
	enabled bool
	scores  map[string][]time.Time
	banned  map[string]time.Time
}

func NewFirewallBlocker(enabled bool) *FirewallBlocker {
	return &FirewallBlocker{
		enabled: enabled,
		scores:  make(map[string][]time.Time),
		banned:  make(map[string]time.Time),
	}
}

func (fb *FirewallBlocker) SetEnabled(en bool) {
	fb.mu.Lock()
	fb.enabled = en
	fb.mu.Unlock()
}

func (fb *FirewallBlocker) RecordOffense(ip, severity string) {
	if !fb.isSafeBanTarget(ip) {
		return
	}
	now := time.Now()
	fb.mu.Lock()
	if !fb.enabled {
		fb.mu.Unlock()
		return
	}
	if until, ok := fb.banned[ip]; ok && now.Before(until) {
		fb.mu.Unlock()
		return
	}

	window := now.Add(-60 * time.Second)
	var kept []time.Time
	for _, t := range fb.scores[ip] {
		if t.After(window) {
			kept = append(kept, t)
		}
	}
	kept = append(kept, now)
	fb.scores[ip] = kept

	shouldBan := len(kept) >= 3
	if shouldBan {
		fb.banned[ip] = now.Add(1 * time.Hour)
		delete(fb.scores, ip)
	}
	fb.mu.Unlock()

	if shouldBan {
		go fb.applyOSBan(ip)
	}
}

func (fb *FirewallBlocker) applyOSBan(ip string) {
	log.Printf("[firewall] auto-banning repeat attacker IP %s for 1h", ip)
	if runtime.GOOS == "windows" {
		ruleName := "WafferBlock_" + strings.ReplaceAll(ip, ":", "_")
		_ = exec.Command("netsh", "advfirewall", "firewall", "add", "rule",
			"name="+ruleName, "dir=in", "action=block", "remoteip="+ip).Run()
		time.AfterFunc(1*time.Hour, func() {
			_ = exec.Command("netsh", "advfirewall", "firewall", "delete", "rule", "name="+ruleName).Run()
		})
		return
	}

	if _, err := exec.LookPath("firewall-cmd"); err == nil {
		rich := "rule family=\"ipv4\" source address=\"" + ip + "\" reject"
		if strings.Contains(ip, ":") {
			rich = "rule family=\"ipv6\" source address=\"" + ip + "\" reject"
		}
		if err := exec.Command("firewall-cmd", "--add-rich-rule="+rich).Run(); err == nil {
			time.AfterFunc(1*time.Hour, func() {
				_ = exec.Command("firewall-cmd", "--remove-rich-rule="+rich).Run()
			})
			return
		}
	}
	if _, err := exec.LookPath("ufw"); err == nil {
		if err := exec.Command("ufw", "deny", "from", ip).Run(); err == nil {
			time.AfterFunc(1*time.Hour, func() {
				_ = exec.Command("ufw", "delete", "deny", "from", ip).Run()
			})
			return
		}
	}
	if _, err := exec.LookPath("iptables"); err == nil {
		if !strings.Contains(ip, ":") {
			if err := exec.Command("iptables", "-I", "INPUT", "-s", ip, "-j", "DROP").Run(); err == nil {
				time.AfterFunc(1*time.Hour, func() {
					_ = exec.Command("iptables", "-D", "INPUT", "-s", ip, "-j", "DROP").Run()
				})
			}
		}
	}
}

func (fb *FirewallBlocker) isSafeBanTarget(ipStr string) bool {
	ip := net.ParseIP(strings.TrimSpace(ipStr))
	if ip == nil {
		return false
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsUnspecified() || ip.IsMulticast() {
		return false
	}
	return true
}
