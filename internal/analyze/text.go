package analyze

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"

	"github.com/erennuygun/scannator/internal/report"
)

type textRule struct {
	ID, Title, Severity, Category, Review string
	Pattern                               *regexp.Regexp
}

var textRules = []textRule{
	{"source.dom-trust-bypass", "DOM-based XSS trust-boundary review", "info", "source", "Trace the value entering the framework trust bypass. A trust-bypass API alone is not proof of exploitable XSS.", regexp.MustCompile(`\bbypassSecurityTrust(?:Html|Script|Url|ResourceUrl)\s*\(|\bdangerouslySetInnerHTML\s*=`)},
	{"secret.aws-access-key", "Cloud access key identifier in source", "high", "secrets", "Identify the owner, check whether the value is live, rotate exposed credentials and remove them from distributed assets.", regexp.MustCompile(`(?:AKIA|ASIA)[A-Z0-9]{16}`)},
	{"secret.github-token", "GitHub token-shaped value in source", "high", "secrets", "Validate ownership without using the credential. Revoke exposed tokens and move secrets to server-side storage.", regexp.MustCompile(`gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}`)},
	{"secret.slack-token", "Slack token-shaped value in source", "high", "secrets", "Confirm whether the value is a test fixture; rotate genuine exposed credentials.", regexp.MustCompile(`xox[baprs]-[A-Za-z0-9-]{10,}`)},
	{"secret.private-key", "Private key material marker", "high", "secrets", "Determine whether the key is intentionally public test data. Replace exposed private keys and investigate distribution.", regexp.MustCompile(`-----BEGIN (?:[A-Z ]+ )?PRIVATE KEY-----`)},
	{"secret.jwt", "JWT-shaped value in source", "medium", "secrets", "Check whether the token is a dummy, expired or still sensitive. Avoid distributing reusable credentials.", regexp.MustCompile(`eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}`)},
	{"secret.assignment", "Potential hardcoded secret assignment", "medium", "secrets", "Review context and validate the candidate. Use server-side secret management for genuine credentials; public client identifiers may be intentional.", regexp.MustCompile(`(?i)(?:api[_-]?key|password|client[_-]?secret|access[_-]?token)["'\s]*[:=]\s*["'][^"'\r\n]{8,}["']`)},
	{"source.dom-sink", "DOM HTML-writing API requires review", "info", "source", "Trace the value to its origin manually. Prefer text APIs or context-appropriate sanitization. This pattern alone does not demonstrate DOM XSS.", regexp.MustCompile(`\b(?:innerHTML|outerHTML)\s*=|\bdocument\s*\.\s*(?:write|writeln)\s*\(`)},
	{"source.dynamic-code", "Dynamic JavaScript evaluation requires review", "info", "source", "Review whether untrusted input can reach the API. This indicator is not a verified injection vulnerability.", regexp.MustCompile(`\beval\s*\(|\bnew\s+Function\s*\(`)},
	{"source.source-map", "Source map reference observed", "info", "source", "Check release policy and the content of separately supplied maps. A reference does not prove that a map is publicly reachable.", regexp.MustCompile(`(?i)sourceMappingURL\s*=`)},
}
var sourceURL = regexp.MustCompile(`https?://[^\s"'<>\\)]+`)

func Rules() []map[string]string {
	result := make([]map[string]string, 0, len(textRules)+12)
	for _, r := range textRules {
		result = append(result, map[string]string{"id": r.ID, "title": r.Title, "severity": r.Severity, "category": r.Category})
	}
	for _, r := range headerRules {
		result = append(result, map[string]string{"id": r.ID, "title": r.Title, "severity": r.Severity, "category": "headers"})
	}
	for _, r := range []map[string]string{
		{"id": "cookie.secure", "title": "Cookie missing Secure", "severity": "medium", "category": "cookies"},
		{"id": "cookie.httponly", "title": "Cookie missing HttpOnly", "severity": "low", "category": "cookies"},
		{"id": "cookie.samesite", "title": "Cookie SameSite policy requires review", "severity": "low", "category": "cookies"},
		{"id": "form.password-get", "title": "Password form uses GET", "severity": "high", "category": "forms"},
		{"id": "form.insecure-action", "title": "Password form has an HTTP action", "severity": "high", "category": "forms"},
		{"id": "html.mixed-content", "title": "HTTP resource on an HTTPS page", "severity": "medium", "category": "html"},
		{"id": "html.external-script", "title": "External script without integrity metadata", "severity": "low", "category": "html"},
		{"id": "headers.cors-credentials", "title": "Wildcard CORS and credential policy conflict", "severity": "low", "category": "headers"},
		{"id": "headers.framing", "title": "HTML response has no framing policy", "severity": "low", "category": "headers"},
		{"id": "headers.hsts", "title": "HTTPS response has no HSTS header", "severity": "low", "category": "headers"},
		{"id": "scan.port.exposed", "title": "Open TCP service observed", "severity": "info", "category": "active-scan"},
		{"id": "scan.port.cleartext", "title": "Cleartext legacy service exposed", "severity": "low", "category": "active-scan"},
		{"id": "scan.port.database", "title": "Database or datastore port exposed", "severity": "medium", "category": "active-scan"},
		{"id": "scan.port.remote-admin", "title": "Remote administration port exposed", "severity": "low", "category": "active-scan"},
		{"id": "scan.tls.expiring", "title": "TLS certificate expiry", "severity": "medium", "category": "active-scan"},
		{"id": "scan.tls.self-signed", "title": "Self-signed TLS certificate", "severity": "medium", "category": "active-scan"},
		{"id": "scan.tls.weak-version", "title": "Deprecated TLS version", "severity": "medium", "category": "active-scan"},
		{"id": "scan.content.sensitive-file", "title": "Sensitive file exposed", "severity": "high", "category": "active-scan"},
		{"id": "scan.content.interesting-path", "title": "Interesting path discovered", "severity": "low", "category": "active-scan"},
		{"id": "scan.http.trace", "title": "HTTP TRACE enabled", "severity": "low", "category": "active-scan"},
		{"id": "scan.http.method", "title": "Sensitive HTTP method advertised", "severity": "low", "category": "active-scan"},
		{"id": "scan.tech.detected", "title": "Technology fingerprint observed", "severity": "info", "category": "active-scan"},
		{"id": "scan.tool.finding", "title": "External scanner result", "severity": "info", "category": "active-scan"},
		{"id": "vuln.library", "title": "Known vulnerable library version", "severity": "high", "category": "vulnerabilities"},
	} {
		result = append(result, r)
	}
	return result
}

func (e *engine) text(name string, data []byte, base string) {
	for _, category := range []string{"secrets", "source"} {
		module := "source-review"
		if category == "secrets" {
			module = "secret-review"
		}
		e.event(module, "running", name, 0, 0)
		for _, rule := range textRules {
			if e.context.Err() != nil {
				e.event(module, "cancelled", name, 0, 0)
				return
			}
			if rule.Category != category {
				continue
			}
			matches := rule.Pattern.FindAllIndex(data, 101)
			if len(matches) > 100 {
				e.limited = true
				matches = matches[:100]
			}
			for _, match := range matches {
				line := bytes.Count(data[:match[0]], []byte{'\n'}) + 1
				evidence := fmt.Sprintf("Pattern observed at line %d. Value/source omitted. Evidence fingerprint: %s.", line, report.Digest(string(data[match[0]:match[1]]))[:12])
				confidence := "medium"
				if rule.Category == "source" {
					confidence = "low"
				}
				e.finding(rule.ID, rule.Title, rule.Severity, confidence, rule.Category, name, line, base, evidence, rule.Review)
			}
		}
		e.event(module, "completed", name, 0, 0)
	}
	e.event("asset-inventory", "running", name, 0, 0)
	urls := sourceURL.FindAll(data, 2001)
	if len(urls) > 2000 {
		e.limited = true
		urls = urls[:2000]
	}
	for _, match := range urls {
		e.asset(string(match), base, "observed-url", name)
	}
	e.event("asset-inventory", "completed", name, 0, 0)
}

func (e *engine) dependencies(name string, root map[string]json.RawMessage) {
	if !strings.HasSuffix(name, "package.json") && !strings.HasSuffix(name, "package-lock.json") {
		return
	}
	e.event("package-inventory", "running", name, 0, 0)
	defer e.event("package-inventory", "completed", name, 0, 0)

	if strings.HasSuffix(name, "package-lock.json") {
		var packages map[string]struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		}
		if json.Unmarshal(root["packages"], &packages) == nil {
			for key, p := range packages {
				if key == "" || p.Version == "" {
					continue
				}
				label := p.Name
				if label == "" {
					index := strings.LastIndex(key, "node_modules/")
					if index < 0 {
						continue
					}
					label = key[index+len("node_modules/"):]
				}
				if len(e.result.Dependencies) >= 20000 {
					e.limited = true
					break
				}
				e.result.Dependencies = append(e.result.Dependencies, report.Dependency{Name: label, Version: p.Version, Source: name})
			}
		}
		return
	}
	if !strings.HasSuffix(name, "package.json") {
		return
	}
	for _, group := range []string{"dependencies", "devDependencies", "optionalDependencies", "peerDependencies"} {
		var values map[string]string
		if json.Unmarshal(root[group], &values) != nil {
			continue
		}
		for label, version := range values {
			if len(e.result.Dependencies) >= 20000 {
				e.limited = true
				break
			}
			e.result.Dependencies = append(e.result.Dependencies, report.Dependency{Name: label, Version: version, Source: name + " (" + group + ")"})
		}
	}
}
