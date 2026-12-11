package scan

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strings"
	"time"

	"golang.org/x/net/html"

	"github.com/erennuygun/scannator/internal/report"
)

func (s *scanner) runHTTP(ctx context.Context) {
	s.module("http-crawl", "Crawling in-scope pages and reviewing responses", func() error {
		if s.visited == nil {
			s.visited = map[string]bool{}
		}
		type item struct {
			raw   string
			depth int
		}
		start := s.target.String()
		queue := []item{{raw: start}}
		pages := 0
		for len(queue) > 0 && pages < s.options.MaxPages {
			if err := ctx.Err(); err != nil {
				return err
			}
			next := queue[0]
			queue = queue[1:]
			key := normalizePageURL(next.raw)
			if key == "" || s.visited[key] {
				continue
			}
			s.visited[key] = true
			s.emit("http-crawl", "running", "Requesting "+report.Clean(report.Redact(next.raw), 180))
			result, err := s.fetch(ctx, next.raw, "GET")
			if err != nil {
				s.report.Errors = append(s.report.Errors, report.Clean(report.Redact(next.raw), 200)+": "+report.Clean(report.Redact(err.Error()), 240))
				continue
			}
			pages++
			if pages == 1 {
				s.root = &result
			}
			name := fmt.Sprintf("scan-page-%02d.http", pages)
			s.reviewResponse(ctx, name, next.raw, result)
			if next.depth < 2 {
				for _, link := range extractLinks(result.Body, next.raw) {
					if !s.inScopeURL(link) || s.visited[normalizePageURL(link)] {
						continue
					}
					queue = append(queue, item{raw: link, depth: next.depth + 1})
					if len(queue) > maxLinkBatch {
						break
					}
				}
			}
		}
		s.info.PagesCrawled = pages
		if pages == 0 {
			return errors.New("the target did not return a usable HTTP response")
		}
		s.emit("http-crawl", "completed", fmt.Sprintf("Reviewed %d in-scope pages", pages))
		return nil
	})
	s.runHTTPMethods(ctx)
}

func (s *scanner) runHTTPMethods(ctx context.Context) {
	if s.root == nil {
		return
	}
	s.emit("http-crawl", "running", "Checking advertised HTTP methods")
	result, err := s.fetch(ctx, s.target.String(), "OPTIONS")
	if err == nil {
		allow := strings.ToUpper(result.Header.Get("Allow"))
		for _, method := range []string{"PUT", "DELETE", "PATCH", "TRACE", "CONNECT"} {
			if containsToken(allow, method) {
				s.add("scan.http.method", "Sensitive HTTP method advertised", "low", "high", "http-methods",
					"http-options", 0, s.target.String(),
					"The OPTIONS response advertises the "+method+" method.",
					"Confirm the method requires authentication and authorization; disable unused methods at the edge.")
			}
		}
	}
	trace, err := s.fetch(ctx, s.target.String(), "TRACE")
	if err == nil && trace.Status >= 200 && trace.Status < 300 && bytes.Contains(bytes.ToUpper(trace.Body), []byte("TRACE /")) {
		s.add("scan.http.trace", "HTTP TRACE method enabled", "low", "high", "http-methods",
			"http-trace", 0, s.target.String(),
			"The server answered a TRACE request with a reflected request line.",
			"Disable TRACE unless a legacy client requires it.")
	}
	s.emit("http-crawl", "completed", "HTTP method review finished")
}

func (s *scanner) targetBase() string {
	u := *s.target
	u.RawQuery = ""
	u.ForceQuery = false
	u.Fragment = ""
	if u.Path == "" {
		u.Path = "/"
	}
	return u.String()
}

func (s *scanner) inScopeURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return false
	}
	return strings.EqualFold(strings.TrimSuffix(u.Hostname(), "."), strings.TrimSuffix(s.target.Hostname(), "."))
}

func normalizePageURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return ""
	}
	u.Fragment = ""
	u.RawFragment = ""
	u.User = nil
	for _, key := range []string{"utm_source", "utm_medium", "utm_campaign", "utm_term", "utm_content", "fbclid", "gclid"} {
		query := u.Query()
		query.Del(key)
		u.RawQuery = query.Encode()
	}
	u.Scheme = strings.ToLower(u.Scheme)
	u.Host = strings.ToLower(u.Host)
	return u.String()
}

func containsToken(value, token string) bool {
	for _, part := range strings.FieldsFunc(value, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' }) {
		if strings.EqualFold(part, token) {
			return true
		}
	}
	return false
}

// extractLinks returns bounded same-page link targets from HTML and common
// script/meta locations. Non-HTTP schemes are ignored.
func extractLinks(body []byte, base string) []string {
	parent, err := url.Parse(base)
	if err != nil {
		return nil
	}
	seen := map[string]bool{}
	links := []string{}
	add := func(raw string) {
		raw = strings.TrimSpace(raw)
		if raw == "" || strings.HasPrefix(raw, "#") || strings.HasPrefix(strings.ToLower(raw), "javascript:") || strings.HasPrefix(strings.ToLower(raw), "mailto:") || strings.HasPrefix(strings.ToLower(raw), "data:") || strings.HasPrefix(strings.ToLower(raw), "tel:") {
			return
		}
		ref, err := url.Parse(raw)
		if err != nil {
			return
		}
		ref = parent.ResolveReference(ref)
		if ref.Scheme != "http" && ref.Scheme != "https" {
			return
		}
		ref.Fragment = ""
		ref.RawFragment = ""
		value := ref.String()
		if !seen[value] {
			seen[value] = true
			links = append(links, value)
		}
	}
	tokenizer := html.NewTokenizer(bytes.NewReader(body))
	tokenizer.SetMaxBuf(1 << 20)
	tokens := 0
	for {
		kind := tokenizer.Next()
		if kind == html.ErrorToken {
			break
		}
		if kind != html.StartTagToken && kind != html.SelfClosingTagToken {
			continue
		}
		tokens++
		if tokens > 20000 {
			break
		}
		token := tokenizer.Token()
		for _, attr := range token.Attr {
			switch attr.Key {
			case "href":
				if token.Data == "a" || token.Data == "area" || token.Data == "link" || token.Data == "base" {
					add(attr.Val)
				}
			case "action":
				if token.Data == "form" {
					add(attr.Val)
				}
			case "content":
				if token.Data == "meta" && strings.Contains(strings.ToLower(attr.Val), "url=") {
					if index := strings.Index(strings.ToLower(attr.Val), "url="); index >= 0 {
						add(attr.Val[index+4:])
					}
				}
			}
		}
		if len(links) >= maxLinkBatch {
			break
		}
	}
	return links
}

func (s *scanner) runTLS(ctx context.Context) {
	if s.target.Scheme != "https" {
		s.emit("tls-review", "not_applicable", "Target uses HTTP; no TLS handshake was performed")
		return
	}
	s.module("tls-review", "Inspecting the TLS handshake and certificate", func() error {
		host := s.target.Hostname()
		port := s.target.Port()
		if port == "" {
			port = "443"
		}
		address := net.JoinHostPort(host, port)
		dialer := &net.Dialer{Timeout: s.options.Timeout}
		deadline, cancel := context.WithTimeout(ctx, s.options.Timeout)
		defer cancel()
		conn, err := dialer.DialContext(deadline, "tcp", address)
		if err != nil {
			return errors.New("could not open a TLS connection")
		}
		defer conn.Close()
		tlsConn := tls.Client(conn, &tls.Config{ServerName: host, InsecureSkipVerify: true, MinVersion: tls.VersionTLS10})
		if err = tlsConn.SetDeadline(time.Now().Add(s.options.Timeout)); err != nil {
			return err
		}
		if err = tlsConn.HandshakeContext(deadline); err != nil {
			return errors.New("TLS handshake failed")
		}
		state := tlsConn.ConnectionState()
		certs := state.PeerCertificates
		if len(certs) == 0 {
			return errors.New("TLS handshake returned no certificate")
		}
		cert := certs[0]
		s.info.TLSVersion = tlsVersionName(state.Version)
		s.info.TLSCipher = tls.CipherSuiteName(state.CipherSuite)
		if state.Version < tls.VersionTLS12 {
			s.add("scan.tls.weak-version", "Deprecated TLS version negotiated", "medium", "high", "tls",
				"tls-handshake", 0, s.info.Target,
				"The server negotiated "+tlsVersionName(state.Version)+".", "Require TLS 1.2 or newer and disable deprecated protocol versions.")
		}
		now := time.Now()
		if now.After(cert.NotAfter) {
			s.add("scan.tls.expiring", "TLS certificate has expired", "high", "high", "tls",
				"tls-certificate", 0, s.info.Target,
				"The presented certificate expired on "+cert.NotAfter.UTC().Format("2006-01-02")+".",
				"Replace the expired certificate and automate renewal.")
		} else if cert.NotAfter.Sub(now) < 30*24*time.Hour {
			s.add("scan.tls.expiring", "TLS certificate expires soon", "medium", "high", "tls",
				"tls-certificate", 0, s.info.Target,
				"The presented certificate expires on "+cert.NotAfter.UTC().Format("2006-01-02")+".",
				"Renew the certificate before expiry and automate rotation.")
		}
		if cert.Issuer.String() == cert.Subject.String() {
			s.add("scan.tls.self-signed", "TLS certificate appears self-signed", "medium", "medium", "tls",
				"tls-certificate", 0, s.info.Target,
				"The certificate subject and issuer are identical.", "Use a certificate from a trusted authority for public services.")
		}
		s.report.Notes = append(s.report.Notes, "tls-review: presented certificate issuer "+report.Clean(report.Redact(cert.Issuer.CommonName), 120)+", valid until "+cert.NotAfter.UTC().Format("2006-01-02")+".")
		s.emit("tls-review", "completed", "TLS handshake reviewed")
		return nil
	})
}

func tlsVersionName(version uint16) string {
	switch version {
	case tls.VersionTLS10:
		return "TLS 1.0"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS13:
		return "TLS 1.3"
	default:
		return "unknown TLS version"
	}
}

type librarySignature struct {
	Name      string
	Package   string
	Ecosystem string
	Vendor    string
	Product   string
	Pattern   *regexp.Regexp
}

var librarySignatures = []librarySignature{
	{"jQuery", "jquery", "npm", "jquery", "jquery", regexp.MustCompile(`(?i)jquery[^\d]{0,30}(\d+\.\d+\.\d+)`)},
	{"Bootstrap", "bootstrap", "npm", "getbootstrap", "bootstrap", regexp.MustCompile(`(?i)bootstrap[^\d]{0,30}(\d+\.\d+\.\d+)`)},
	{"Vue.js", "vue", "npm", "vuejs", "vue.js", regexp.MustCompile(`(?i)(?:vue(?:\.js)?|vue@)[^\d]{0,30}(\d+\.\d+\.\d+)`)},
	{"React", "react", "npm", "reactjs", "react", regexp.MustCompile(`(?i)react(?:-dom)?[^\d]{0,30}(\d+\.\d+\.\d+)`)},
	{"Angular", "@angular/core", "npm", "angular", "angular", regexp.MustCompile(`(?i)(?:ng-version="|@angular/core@|angular[^\d]{0,20})(\d+\.\d+\.\d+)`)},
	{"Moment.js", "moment", "npm", "momentjs", "moment", regexp.MustCompile(`(?i)moment(?:\.js)?[^\d]{0,30}(\d+\.\d+\.\d+)`)},
	{"Lodash", "lodash", "npm", "lodash", "lodash", regexp.MustCompile(`(?i)lodash[^\d]{0,30}(\d+\.\d+\.\d+)`)},
	{"Axios", "axios", "npm", "axios", "axios", regexp.MustCompile(`(?i)axios[^\d]{0,30}(\d+\.\d+\.\d+)`)},
	{"Handlebars", "handlebars", "npm", "handlebarsjs", "handlebars", regexp.MustCompile(`(?i)handlebars[^\d]{0,30}(\d+\.\d+\.\d+)`)},
	{"Underscore.js", "underscore", "npm", "underscorejs", "underscore", regexp.MustCompile(`(?i)underscore(?:\.js)?[^\d]{0,30}(\d+\.\d+\.\d+)`)},
	{"Select2", "select2", "npm", "select2", "select2", regexp.MustCompile(`(?i)select2[^\d]{0,30}(\d+\.\d+\.\d+)`)},
	{"Swiper", "swiper", "npm", "swiperjs", "swiper", regexp.MustCompile(`(?i)swiper[^\d]{0,30}(\d+\.\d+\.\d+)`)},
	{"WordPress", "", "", "wordpress", "wordpress", regexp.MustCompile(`(?i)(?:wordpress[^\d]{0,20}|wp-includes[^"'\s]{0,80}?ver=)(\d+\.\d+(?:\.\d+)?)`)},
	{"Drupal", "", "", "drupal", "drupal", regexp.MustCompile(`(?i)drupal[^\d]{0,20}(\d+\.\d+(?:\.\d+)?)`)},
	{"Joomla", "", "", "joomla", "joomla", regexp.MustCompile(`(?i)joomla[^\d]{0,20}(\d+\.\d+(?:\.\d+)?)`)},
	{"nginx", "", "", "nginx", "nginx", regexp.MustCompile(`(?i)nginx/(\d+\.\d+\.\d+)`)},
	{"Apache HTTP Server", "", "", "apache", "http_server", regexp.MustCompile(`(?i)apache/(\d+\.\d+\.\d+)`)},
	{"PHP", "", "", "php", "php", regexp.MustCompile(`(?i)php/(\d+\.\d+\.\d+)`)},
	{"Microsoft IIS", "", "", "microsoft", "internet_information_services", regexp.MustCompile(`(?i)microsoft-iis/(\d+\.\d+)`)},
}

func (s *scanner) addLibrary(library report.Library) {
	for _, existing := range s.info.Libraries {
		if strings.EqualFold(existing.Name, library.Name) && existing.Version == library.Version {
			return
		}
	}
	if len(s.info.Libraries) >= 256 {
		return
	}
	s.info.Libraries = append(s.info.Libraries, library)
}

func (s *scanner) detectLibraries(text, source string) {
	if len(text) > maxBodyBytes+65536 {
		text = text[:maxBodyBytes+65536]
	}
	for _, signature := range librarySignatures {
		match := signature.Pattern.FindStringSubmatch(text)
		if len(match) < 2 || !versionLike(match[1]) {
			continue
		}
		name := signature.Name + " " + match[1]
		s.addLibrary(report.Library{Name: signature.Name, Package: signature.Package, Version: match[1], Ecosystem: signature.Ecosystem, Vendor: signature.Vendor, Product: signature.Product, Source: source})
		seen := false
		for _, tech := range s.info.Technologies {
			if tech == name {
				seen = true
				break
			}
		}
		if !seen {
			s.info.Technologies = append(s.info.Technologies, name)
		}
	}
}

func versionLike(value string) bool {
	if value == "" || len(value) > 80 {
		return false
	}
	digits := 0
	for _, char := range value {
		if char >= '0' && char <= '9' {
			digits++
			continue
		}
		if char != '.' && char != '-' && char != '+' && char != '_' {
			return false
		}
	}
	return digits > 0
}

var techSignatures = []struct {
	name     string
	header   string
	needle   string
	severity string
}{
	{"WordPress", "", "wp-content/", "info"},
	{"WordPress", "x-powered-by", "wordpress", "info"},
	{"Drupal", "", "drupal-settings-json", "info"},
	{"Joomla", "", "joomla!", "info"},
	{"React", "", "data-reactroot", "info"},
	{"React", "", "__next_data__", "info"},
	{"Next.js", "x-powered-by", "next.js", "info"},
	{"Angular", "", "ng-version=", "info"},
	{"Vue.js", "", "data-v-", "info"},
	{"Laravel", "set-cookie", "laravel_session", "info"},
	{"Django", "set-cookie", "csrftoken", "info"},
	{"Django", "x-frame-options", "deny", "info"},
	{"ASP.NET", "x-powered-by", "asp.net", "info"},
	{"ASP.NET MVC", "x-aspnetmvc-version", "", "info"},
	{"PHP", "x-powered-by", "php", "info"},
	{"Express", "x-powered-by", "express", "info"},
	{"Nginx", "server", "nginx", "info"},
	{"Apache", "server", "apache", "info"},
	{"IIS", "server", "microsoft-iis", "info"},
	{"Cloudflare", "server", "cloudflare", "info"},
	{"Tomcat", "server", "tomcat", "info"},
	{"Jenkins", "", "jenkins-", "info"},
	{"Grafana", "", "grafana-app", "info"},
	{"Kibana", "", "kibana", "info"},
}

func (s *scanner) runTech(ctx context.Context) {
	s.module("tech-fingerprint", "Recognizing response technology indicators", func() error {
		if s.root == nil {
			result, err := s.fetch(ctx, s.target.String(), "GET")
			if err != nil {
				return errors.New("technology fingerprint requires one HTTP response")
			}
			s.root = &result
		}
		seen := map[string]bool{}
		add := func(name, evidence, severity string) {
			if name == "" || seen[name] {
				return
			}
			seen[name] = true
			s.info.Technologies = append(s.info.Technologies, name)
			s.add("scan.tech.detected", "Technology fingerprint: "+name, severity, "high", "fingerprint",
				"http-response", 0, s.target.String(), evidence,
				"Remove unnecessary version banners and keep the detected component patched.")
		}
		header := s.root.Header
		for _, name := range []string{"Server", "X-Powered-By", "X-AspNet-Version", "X-AspNetMvc-Version", "X-Generator", "Via", "X-Runtime"} {
			value := strings.TrimSpace(header.Get(name))
			if value == "" {
				continue
			}
			add(value, "The "+name+" response header disclosed: "+report.Clean(report.Redact(value), 180)+".", "info")
			for _, signature := range techSignatures {
				if signature.header == strings.ToLower(name) && (signature.needle == "" || strings.Contains(strings.ToLower(value), signature.needle)) {
					add(signature.name, "The "+name+" response header matched a "+signature.name+" fingerprint.", signature.severity)
				}
			}
		}
		lowerBody := strings.ToLower(string(s.root.Body))
		for _, signature := range techSignatures {
			if signature.needle != "" && signature.header == "" && strings.Contains(lowerBody, signature.needle) {
				add(signature.name, "The response body contained a "+signature.name+" technology marker.", signature.severity)
			}
		}
		if value := header.Get("Set-Cookie"); value != "" {
			for _, signature := range techSignatures {
				if signature.header == "set-cookie" && strings.Contains(strings.ToLower(value), signature.needle) {
					add(signature.name, "A response cookie matched a "+signature.name+" fingerprint.", signature.severity)
				}
			}
		}
		var headerText strings.Builder
		for name, values := range header {
			headerText.WriteString(name)
			headerText.WriteString(": ")
			headerText.WriteString(strings.Join(values, ", "))
			headerText.WriteString("\n")
		}
		s.detectLibraries(string(s.root.Body)+"\n"+headerText.String(), "http-response")
		s.emit("tech-fingerprint", "completed", fmt.Sprintf("%d technology and %d library indicators observed", len(s.info.Technologies), len(s.info.Libraries)))
		return nil
	})
}

type contentProbe struct {
	Path     string
	Needles  []string
	Severity string
	Rule     string
	Title    string
}

var contentProbes = map[string]contentProbe{
	"/.env":                     {Path: "/.env", Needles: []string{"APP_KEY", "DB_PASSWORD", "SECRET", "="}, Severity: "high", Rule: "scan.content.sensitive-file", Title: "Environment file exposed"},
	"/.git/HEAD":                {Path: "/.git/HEAD", Needles: []string{"ref:"}, Severity: "high", Rule: "scan.content.sensitive-file", Title: "Git metadata exposed"},
	"/.git/config":              {Path: "/.git/config", Needles: []string{"[core]"}, Severity: "high", Rule: "scan.content.sensitive-file", Title: "Git configuration exposed"},
	"/backup.zip":               {Path: "/backup.zip", Needles: []string{"PK"}, Severity: "high", Rule: "scan.content.sensitive-file", Title: "Backup archive exposed"},
	"/backup.sql":               {Path: "/backup.sql", Needles: []string{"CREATE", "INSERT", "--"}, Severity: "high", Rule: "scan.content.sensitive-file", Title: "Database backup exposed"},
	"/phpinfo.php":              {Path: "/phpinfo.php", Needles: []string{"phpinfo", "PHP Version"}, Severity: "medium", Rule: "scan.content.interesting-path", Title: "PHP information page exposed"},
	"/server-status":            {Path: "/server-status", Needles: []string{"Apache Server Status", "Server Status"}, Severity: "medium", Rule: "scan.content.interesting-path", Title: "Server status page exposed"},
	"/actuator/env":             {Path: "/actuator/env", Needles: []string{"propertySources", "activeProfiles"}, Severity: "high", Rule: "scan.content.sensitive-file", Title: "Actuator environment exposed"},
	"/actuator/health":          {Path: "/actuator/health", Needles: []string{"status"}, Severity: "info", Rule: "scan.content.interesting-path", Title: "Actuator health endpoint exposed"},
	"/swagger-ui.html":          {Path: "/swagger-ui.html", Needles: []string{"swagger", "Swagger UI"}, Severity: "medium", Rule: "scan.content.interesting-path", Title: "API documentation exposed"},
	"/openapi.json":             {Path: "/openapi.json", Needles: []string{"openapi", "paths"}, Severity: "medium", Rule: "scan.content.interesting-path", Title: "OpenAPI document exposed"},
	"/.well-known/security.txt": {Path: "/.well-known/security.txt", Needles: []string{"contact:", "expires:"}, Severity: "info", Rule: "scan.content.interesting-path", Title: "Security contact policy present"},
	"/robots.txt":               {Path: "/robots.txt", Needles: []string{"disallow:", "allow:"}, Severity: "info", Rule: "scan.content.interesting-path", Title: "robots.txt discovered"},
	"/sitemap.xml":              {Path: "/sitemap.xml", Needles: []string{"<urlset", "<sitemapindex"}, Severity: "info", Rule: "scan.content.interesting-path", Title: "Sitemap discovered"},
	"/.DS_Store":                {Path: "/.DS_Store", Needles: []string{"Bud1"}, Severity: "low", Rule: "scan.content.sensitive-file", Title: "macOS metadata file exposed"},
	"/web.config":               {Path: "/web.config", Needles: []string{"<configuration"}, Severity: "high", Rule: "scan.content.sensitive-file", Title: "IIS configuration exposed"},
	"/.htaccess":                {Path: "/.htaccess", Needles: []string{"RewriteRule", "Options", "AuthType"}, Severity: "medium", Rule: "scan.content.sensitive-file", Title: "Apache configuration exposed"},
	"/composer.json":            {Path: "/composer.json", Needles: []string{`"require"`}, Severity: "low", Rule: "scan.content.interesting-path", Title: "Composer manifest exposed"},
	"/package.json":             {Path: "/package.json", Needles: []string{`"dependencies"`}, Severity: "low", Rule: "scan.content.interesting-path", Title: "Package manifest exposed"},
	"/Dockerfile":               {Path: "/Dockerfile", Needles: []string{"FROM "}, Severity: "low", Rule: "scan.content.sensitive-file", Title: "Dockerfile exposed"},
	"/docker-compose.yml":       {Path: "/docker-compose.yml", Needles: []string{"services:"}, Severity: "medium", Rule: "scan.content.sensitive-file", Title: "Docker Compose file exposed"},
	"/metrics":                  {Path: "/metrics", Needles: []string{"# HELP", "go_gc"}, Severity: "low", Rule: "scan.content.interesting-path", Title: "Metrics endpoint exposed"},
	"/graphql":                  {Path: "/graphql", Needles: []string{"graphql", "query"}, Severity: "info", Rule: "scan.content.interesting-path", Title: "GraphQL endpoint discovered"},
	"/admin/":                   {Path: "/admin/", Needles: []string{"admin", "login", "dashboard"}, Severity: "info", Rule: "scan.content.interesting-path", Title: "Administrative interface discovered"},
	"/login/":                   {Path: "/login/", Needles: []string{"password", "login", "sign in"}, Severity: "info", Rule: "scan.content.interesting-path", Title: "Login interface discovered"},
	"/api/":                     {Path: "/api/", Needles: []string{"api", "version", "swagger"}, Severity: "info", Rule: "scan.content.interesting-path", Title: "API endpoint discovered"},
	"/debug/":                   {Path: "/debug/", Needles: []string{"debug", "trace"}, Severity: "low", Rule: "scan.content.interesting-path", Title: "Debug interface discovered"},
	"/console/":                 {Path: "/console/", Needles: []string{"console", "login"}, Severity: "low", Rule: "scan.content.interesting-path", Title: "Console interface discovered"},
	"/WEB-INF/web.xml":          {Path: "/WEB-INF/web.xml", Needles: []string{"<web-app"}, Severity: "high", Rule: "scan.content.sensitive-file", Title: "WEB-INF descriptor exposed"},
	"/META-INF/MANIFEST.MF":     {Path: "/META-INF/MANIFEST.MF", Needles: []string{"Manifest-Version"}, Severity: "low", Rule: "scan.content.interesting-path", Title: "Java manifest exposed"},
}

func (s *scanner) runContent(ctx context.Context) {
	s.module("content-discovery", "Requesting bounded well-known paths", func() error {
		paths := s.profileFor().ContentPaths
		if len(paths) == 0 {
			paths = standardPaths
		}
		found := 0
		for _, path := range paths {
			if err := ctx.Err(); err != nil {
				return err
			}
			if int(s.requests.Load()) >= s.options.MaxRequests {
				s.report.Errors = append(s.report.Errors, "content-discovery: request budget reached before all paths were checked")
				break
			}
			raw := strings.TrimSuffix(s.targetBase(), "/") + path
			result, err := s.fetch(ctx, raw, "GET")
			if err != nil {
				continue
			}
			if result.Status >= 400 {
				continue
			}
			probe, ok := contentProbes[path]
			needleMatch := false
			if ok {
				lower := strings.ToLower(string(result.Body))
				for _, needle := range probe.Needles {
					if strings.Contains(lower, strings.ToLower(needle)) {
						needleMatch = true
						break
					}
				}
			}
			contentType := result.Header.Get("Content-Type")
			if ok && needleMatch {
				found++
				if path == "/package.json" {
					s.addManifestDependencies(result.Body, "package.json (active scan)")
				}
				if path == "/composer.json" {
					s.addComposerDependencies(result.Body, "composer.json (active scan)")
				}
				severity := probe.Severity
				if severity == "info" && (path == "/robots.txt" || path == "/sitemap.xml" || path == "/.well-known/security.txt") {
					s.report.Notes = append(s.report.Notes, "content-discovery: "+path+" is present.")
				}
				s.add(probe.Rule, probe.Title, severity, "medium", "content-discovery",
					"http-probe", 0, raw,
					fmt.Sprintf("%s returned HTTP %d and matched the expected %s signature.", path, result.Status, report.Clean(report.Redact(contentType), 80)),
					"Review the exposed resource, remove deployment artifacts and require authentication where appropriate.")
				continue
			}
			if result.Status == 200 && path != "/robots.txt" && path != "/sitemap.xml" && !strings.Contains(strings.ToLower(contentType), "html") {
				found++
				s.add("scan.content.interesting-path", "Interesting non-HTML path returned HTTP 200", "low", "medium", "content-discovery",
					"http-probe", 0, raw,
					fmt.Sprintf("%s returned HTTP 200 with content type %s.", path, report.Clean(report.Redact(contentType), 80)),
					"Review the endpoint for authentication, data exposure and unintended functionality.")
			}
		}
		s.emit("content-discovery", "completed", fmt.Sprintf("%d interesting paths observed", found))
		return nil
	})
}

func (s *scanner) addManifestDependencies(body []byte, source string) {
	var root map[string]json.RawMessage
	if json.Unmarshal(body, &root) != nil {
		return
	}
	count := 0
	for _, group := range []string{"dependencies", "devDependencies", "optionalDependencies", "peerDependencies"} {
		var values map[string]string
		if json.Unmarshal(root[group], &values) != nil {
			continue
		}
		for name, version := range values {
			if name == "" || len(name) > 200 || len(version) > 100 {
				continue
			}
			s.report.Dependencies = append(s.report.Dependencies, report.Dependency{Name: name, Version: version, Source: source + " (" + group + ")"})
			count++
			if count >= 2000 {
				return
			}
		}
	}
}

func (s *scanner) addComposerDependencies(body []byte, source string) {
	var root struct {
		Require    map[string]string `json:"require"`
		RequireDev map[string]string `json:"require-dev"`
	}
	if json.Unmarshal(body, &root) != nil {
		return
	}
	count := 0
	for _, group := range []map[string]string{root.Require, root.RequireDev} {
		for name, version := range group {
			if name == "" || len(name) > 200 || len(version) > 100 {
				continue
			}
			s.report.Dependencies = append(s.report.Dependencies, report.Dependency{Name: name, Version: version, Source: source})
			count++
			if count >= 2000 {
				return
			}
		}
	}
}
