package honeypot

import "strings"

// ClassifyProbe categorizes an incoming honeypot request into a threat category
// for dashboard analytics and SIEM exports.
func ClassifyProbe(method, path, payload string) string {
	p := strings.ToLower(path)
	pay := strings.ToLower(payload)

	switch {
	case strings.Contains(p, "/.env") || strings.HasSuffix(p, ".env") ||
		strings.Contains(p, "/.aws") || strings.Contains(p, "/.docker") ||
		strings.Contains(p, "credentials") || strings.Contains(p, "secrets"):
		return "env_secret_probe"

	case strings.Contains(p, "/.git") || strings.Contains(p, "/.svn") || strings.Contains(p, "/.hg"):
		return "git_exposure"

	case strings.Contains(p, "wp-login") || strings.Contains(p, "wp-admin") ||
		strings.Contains(p, "wp-content") || strings.Contains(p, "xmlrpc.php"):
		return "wordpress_probe"

	case strings.Contains(p, "phpmyadmin") || strings.Contains(p, "/pma") ||
		strings.Contains(p, "/admin") || strings.Contains(p, "/manager/html") ||
		strings.Contains(p, "/actuator") || strings.Contains(p, "/console"):
		return "admin_panel"

	case strings.Contains(p, "boaform") || strings.Contains(p, "setup.cgi") ||
		strings.Contains(p, "/cgi-bin/") || strings.Contains(p, "eval-stdin") ||
		strings.Contains(p, "phpunit") || strings.Contains(p, "shell") ||
		strings.Contains(pay, "${jndi:") || strings.Contains(pay, "<?php"):
		return "rce_exploit"

	case p == "/" || p == "/index.html" || p == "/robots.txt" || p == "/sitemap.xml":
		return "unmapped_host"

	default:
		return "scanner_recon"
	}
}
