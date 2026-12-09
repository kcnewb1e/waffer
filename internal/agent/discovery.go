package agent

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
)

// DiscoveryResult contains webroots, access logs, and PHP pools auto-detected on the host.
type DiscoveryResult struct {
	Webroots []string
	LogPaths []string
	PHPPools []string
	HasPHP   bool
}

var (
	rxNginxRoot      = regexp.MustCompile(`(?m)^\s*root\s+([^;]+);`)
	rxNginxAccessLog = regexp.MustCompile(`(?m)^\s*access_log\s+([^\s;]+)`)
	rxApacheDocRoot  = regexp.MustCompile(`(?im)^\s*DocumentRoot\s+"?([^"\s]+)"?`)
	rxApacheLog      = regexp.MustCompile(`(?im)^\s*CustomLog\s+"?([^"\s]+)"?`)
	rxCaddyRoot      = regexp.MustCompile(`(?m)^\s*root\s+\*\s+([^\s{]+)`)
	rxOLSRoot        = regexp.MustCompile(`(?im)^\s*docRoot\s+([^\s]+)`)
)

// DiscoverHost inspects the local OS (Linux or Windows) for webroots, logs, and PHP pools.
func DiscoverHost(configuredRoots, configuredLogs []string) DiscoveryResult {
	res := DiscoveryResult{}
	rootSet := map[string]bool{}
	logSet := map[string]bool{}
	poolSet := map[string]bool{}

	addRoot := func(p string) {
		p = strings.TrimSpace(strings.Trim(p, `"'`))
		if p == "" || strings.Contains(p, "$") {
			return
		}
		if info, err := os.Stat(p); err == nil && info.IsDir() {
			rootSet[filepath.Clean(p)] = true
		}
	}
	addLog := func(p string) {
		p = strings.TrimSpace(strings.Trim(p, `"'`))
		if p == "" || p == "off" || p == "/dev/null" || strings.Contains(p, "$") {
			return
		}
		if info, err := os.Stat(p); err == nil && !info.IsDir() {
			logSet[filepath.Clean(p)] = true
		}
	}

	if runtime.GOOS == "windows" {
		for _, p := range []string{`C:\inetpub\wwwroot`, `C:\xampp\htdocs`, `C:\laragon\www`} {
			addRoot(p)
		}
		if matches, err := filepath.Glob(`C:\inetpub\logs\LogFiles\W3SVC*\*.log`); err == nil {
			for _, m := range matches {
				addLog(m)
			}
		}
	} else {
		// 1. Parse active Nginx config via nginx -T if available
		if out, err := exec.Command("nginx", "-T").CombinedOutput(); err == nil {
			txt := string(out)
			for _, m := range rxNginxRoot.FindAllStringSubmatch(txt, -1) {
				addRoot(m[1])
			}
			for _, m := range rxNginxAccessLog.FindAllStringSubmatch(txt, -1) {
				addLog(m[1])
			}
		}

		// 2. Fallback: read Apache/Nginx/Caddy/OpenLiteSpeed config files directly
		confGlobs := []string{
			"/etc/nginx/conf.d/*.conf",
			"/etc/nginx/sites-enabled/*",
			"/etc/httpd/conf.d/*.conf",
			"/etc/apache2/sites-enabled/*.conf",
			"/opt/homebrew/etc/nginx/servers/*",
			"/usr/local/etc/nginx/servers/*",
			"/www/server/panel/vhost/nginx/*.conf",
			"/www/server/panel/vhost/apache/*.conf",
			"/etc/caddy/Caddyfile",
			"/etc/caddy/*.caddy",
			"/etc/caddy/conf.d/*",
			"/usr/local/lsws/conf/vhosts/*/vhconf.conf",
		}
		for _, g := range confGlobs {
			files, _ := filepath.Glob(g)
			for _, f := range files {
				if b, err := os.ReadFile(f); err == nil {
					txt := string(b)
					for _, m := range rxNginxRoot.FindAllStringSubmatch(txt, -1) {
						addRoot(m[1])
					}
					for _, m := range rxNginxAccessLog.FindAllStringSubmatch(txt, -1) {
						addLog(m[1])
					}
					for _, m := range rxApacheDocRoot.FindAllStringSubmatch(txt, -1) {
						addRoot(m[1])
					}
					for _, m := range rxApacheLog.FindAllStringSubmatch(txt, -1) {
						addLog(m[1])
					}
					for _, m := range rxCaddyRoot.FindAllStringSubmatch(txt, -1) {
						addRoot(m[1])
					}
					for _, m := range rxOLSRoot.FindAllStringSubmatch(txt, -1) {
						addRoot(m[1])
					}
				}
			}
		}

		// 3. Common webroot and access_log globs (VPS panels, Node/Python/Go/Laravel apps)
		for _, g := range []string{
			"/var/www/*/public",
			"/var/www/*/public_html",
			"/var/www/html",
			"/opt/homebrew/var/www",
			"/usr/local/var/www",
			"/home/*/public_html",
			"/home/*/htdocs",
			"/home/*/htdocs/*",
			"/home/*/web/*/public_html",
			"/www/wwwroot/*",
			"/srv/*",
		} {
			matches, _ := filepath.Glob(g)
			for _, m := range matches {
				addRoot(m)
			}
		}
		for _, g := range []string{
			"/var/log/nginx/access.log",
			"/var/log/nginx/*.access.log",
			"/opt/homebrew/var/log/nginx/access.log",
			"/usr/local/var/log/nginx/access.log",
			"/var/www/*/logs/nginx/access.log",
			"/var/www/*/logs/access.log",
			"/home/*/web/*/logs/*.log",
			"/var/log/httpd/access_log",
			"/var/log/apache2/access.log",
			"/var/log/caddy/*.log",
			"/usr/local/lsws/logs/access.log",
			"/www/wwwlogs/*.log",
		} {
			matches, _ := filepath.Glob(g)
			for _, m := range matches {
				if !strings.Contains(strings.ToLower(m), "error") {
					addLog(m)
				}
			}
		}

		// 4. Detect PHP-FPM pools
		for _, g := range []string{
			"/etc/php-fpm.d/*.conf",
			"/etc/php/*/fpm/pool.d/*.conf",
			"/www/server/php/*/etc/php-fpm.d/*.conf",
		} {
			matches, _ := filepath.Glob(g)
			for _, m := range matches {
				base := strings.TrimSuffix(filepath.Base(m), ".conf")
				if base != "" {
					poolSet[base] = true
				}
			}
		}
	}

	// Merge user-configured paths as well (skip missing default /var/www/html if real sites discovered)
	for _, r := range configuredRoots {
		addRoot(r)
	}
	for _, l := range configuredLogs {
		addLog(l)
	}
	if len(rootSet) == 0 {
		for _, r := range configuredRoots {
			if strings.TrimSpace(r) != "" {
				rootSet[r] = true
			}
		}
	}

	if _, err := exec.LookPath("php"); err == nil {
		res.HasPHP = true
	} else if len(poolSet) > 0 {
		res.HasPHP = true
	} else {
		// Check if any discovered root has index.php or wp-config.php
		for root := range rootSet {
			if _, err := os.Stat(filepath.Join(root, "index.php")); err == nil {
				res.HasPHP = true
				break
			}
			if _, err := os.Stat(filepath.Join(root, "wp-config.php")); err == nil {
				res.HasPHP = true
				break
			}
		}
	}

	for r := range rootSet {
		res.Webroots = append(res.Webroots, r)
	}
	for l := range logSet {
		res.LogPaths = append(res.LogPaths, l)
	}
	for p := range poolSet {
		res.PHPPools = append(res.PHPPools, p)
	}
	return res
}
