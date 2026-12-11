package report

import (
	"regexp"
	"sort"
	"strings"
	"time"
)

type AIReview struct {
	Assessment string    `json:"assessment"`
	Confidence string    `json:"confidence"`
	Reason     string    `json:"reason"`
	Model      string    `json:"model"`
	ReviewedAt time.Time `json:"reviewed_at"`
}
type AuditEntry struct {
	At           time.Time `json:"at"`
	Action       string    `json:"action"`
	Status       string    `json:"status"`
	Verification string    `json:"verification"`
	Note         string    `json:"note,omitempty"`
}
type FindingGroup struct {
	ID         string   `json:"id"`
	Title      string   `json:"title"`
	Category   string   `json:"category"`
	CWE        string   `json:"cwe,omitempty"`
	Severity   string   `json:"severity"`
	Count      int      `json:"count"`
	FindingIDs []string `json:"finding_ids"`
}
type definition struct{ key, title, category, cwe, description, impact, reference string }

const cheats = "https://cheatsheetseries.owasp.org/cheatsheets/"

var domName = regexp.MustCompile(`\bdom\b`)

func vulnDefinition(f Finding) definition {
	library := strings.TrimPrefix(f.Rule, "vuln.")
	library = prettyLibrary(library)
	key := "vulnerable-library-" + strings.TrimPrefix(f.Rule, "vuln.")
	return definition{key, "Known vulnerabilities in " + library, "Vulnerabilities", "",
		"A detected library version matched a public advisory record. The match depends on the detected version and the advisory's affected ranges.",
		"If the version is accurate and the affected component is reachable, known weaknesses may be exploitable. Confirm the deployed version and apply the fixed release.",
		"https://nvd.nist.gov/"}
}

func prettyLibrary(value string) string {
	switch strings.ToLower(value) {
	case "jquery":
		return "jQuery"
	case "wordpress":
		return "WordPress"
	case "microsoft-iis":
		return "Microsoft IIS"
	case "apache-http-server":
		return "Apache HTTP Server"
	case "vue.js":
		return "Vue.js"
	case "moment.js":
		return "Moment.js"
	case "underscore.js":
		return "Underscore.js"
	}
	value = strings.ReplaceAll(value, "-", " ")
	if value == "" {
		return "library"
	}
	runes := []rune(value)
	runes[0] = []rune(strings.ToUpper(string(runes[0])))[0]
	return string(runes)
}

func toolDefinition(f Finding) definition {
	lower := strings.ToLower(f.Rule + " " + f.Title)
	tool := "External scanner"
	if index := strings.Index(f.Title, ":"); index > 0 {
		tool = strings.TrimSpace(f.Title[:index])
	}
	switch {
	case strings.Contains(lower, "xss") || strings.Contains(lower, "cross-site scripting"):
		return definition{"import-xss", "Cross-site scripting", "Injection", "CWE-79", "An external scanner reported a cross-site scripting result.", "If the reported context and input flow are accurate, script execution may be possible. Validate the original request and response.", cheats + "Cross_Site_Scripting_Prevention_Cheat_Sheet.html"}
	case strings.Contains(lower, "sql injection") || strings.Contains(lower, "sqli"):
		return definition{"import-sqli", "SQL injection", "Injection", "CWE-89", "An external scanner reported a SQL injection result.", "If the reported parameter is injectable, database confidentiality or integrity may be affected. Reproduce with a non-destructive payload.", cheats + "SQL_Injection_Prevention_Cheat_Sheet.html"}
	case strings.Contains(lower, "content-security-policy") || strings.Contains(lower, "csp"):
		return definition{"headers.csp", "Content Security Policy review", "Security configuration", "CWE-693", "An external scanner reported a Content-Security-Policy observation.", "Review the actual policy and deployment context.", cheats + "Content_Security_Policy_Cheat_Sheet.html"}
	case strings.Contains(lower, "strict-transport-security") || strings.Contains(lower, "hsts"):
		return definition{"headers.hsts", "HTTP Strict Transport Security review", "Security configuration", "CWE-693", "An external scanner reported an HSTS observation.", "Review the actual HSTS policy and preload readiness.", cheats + "HTTP_Strict_Transport_Security_Cheat_Sheet.html"}
	case strings.Contains(lower, "x-frame-options") || strings.Contains(lower, "frame-ancestors"):
		return definition{"headers.framing", "Frame embedding policy review", "Security configuration", "CWE-693", "An external scanner reported a framing-policy observation.", "Review clickjacking controls and the intended embedding policy.", cheats + "Clickjacking_Defense_Cheat_Sheet.html"}
	case strings.Contains(lower, "x-content-type-options") || strings.Contains(lower, "nosniff"):
		return definition{"headers.nosniff", "X-Content-Type-Options review", "Security configuration", "CWE-693", "An external scanner reported a nosniff observation.", "Serve accurate content types and set X-Content-Type-Options: nosniff.", cheats + "HTTP_Headers_Cheat_Sheet.html"}
	case strings.Contains(lower, "referrer-policy") || strings.Contains(lower, "referrer"):
		return definition{"headers.referrer", "Referrer Policy review", "Security configuration", "CWE-693", "An external scanner reported a Referrer-Policy observation.", "Choose a policy appropriate to the application's data exposure.", cheats + "HTTP_Headers_Cheat_Sheet.html"}
	case strings.Contains(lower, "cookie") && strings.Contains(lower, "httponly"):
		return definition{"cookie-httponly", "Cookie HttpOnly review", "Session management", "CWE-1004", "An external scanner reported a cookie HttpOnly observation.", "Review the cookie's purpose and JavaScript access requirements.", cheats + "Session_Management_Cheat_Sheet.html"}
	case strings.Contains(lower, "cookie") && strings.Contains(lower, "secure"):
		return definition{"cookie-secure", "Cookie Secure review", "Session management", "CWE-614", "An external scanner reported a cookie Secure observation.", "Review transport controls and the cookie's purpose.", cheats + "Session_Management_Cheat_Sheet.html"}
	case strings.Contains(lower, "cookie") && strings.Contains(lower, "samesite"):
		return definition{"cookie-samesite", "Cookie SameSite review", "Session management", "CWE-1275", "An external scanner reported a cookie SameSite observation.", "Review CSRF controls and the authentication flow.", cheats + "Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html"}
	case strings.Contains(lower, "open ") && strings.Contains(lower, "/tcp"):
		return definition{"tool-open-port", "Open network service", "Attack surface", "CWE-668", "An external scanner observed an open TCP service.", "Confirm the service is intended, patched and network-restricted.", cheats + "Attack_Surface_Analysis_Cheat_Sheet.html"}
	case strings.Contains(lower, "tls") || strings.Contains(lower, "ssl") || strings.Contains(lower, "certificate"):
		return definition{"tool-tls", "TLS observation", "Transport security", "CWE-295", "An external scanner reported a TLS or certificate observation.", "Confirm the negotiated protocol, certificate chain and expiry in context.", cheats + "Transport_Layer_Security_Cheat_Sheet.html"}
	case strings.Contains(lower, "cve-"):
		return definition{"tool-cve", "External CVE result", "Vulnerabilities", "", "An external scanner reported a CVE-linked result.", "Verify the product version and advisory applicability before assigning impact.", "https://nvd.nist.gov/"}
	case strings.Contains(lower, "header") || strings.Contains(lower, "cookie"):
		return definition{"tool-header", "Header or cookie observation", "Security configuration", "CWE-693", "An external scanner reported a response header or cookie observation.", "Review the original response and deployment context.", cheats + "HTTP_Headers_Cheat_Sheet.html"}
	default:
		return definition{"tool-" + strings.ToLower(strings.ReplaceAll(tool, " ", "-")), "External scanner observation", "External scanner", "", "An external scanner reported an observation.", "Validate the original tool output and application context.", cheats + "Attack_Surface_Analysis_Cheat_Sheet.html"}
	}
}

func scanDefinition(rule string) definition {
	switch rule {
	case "scan.port.exposed":
		return definition{"scan-exposed-service", "Exposed network service requires review", "Attack surface", "CWE-668", "A TCP port responded during the active port scan. The service banner was not used to prove exploitability.", "Every reachable service expands the attack surface. Confirm whether the service is intended, patched and restricted to trusted networks.", cheats + "Attack_Surface_Analysis_Cheat_Sheet.html"}
	case "scan.port.cleartext":
		return definition{"scan-cleartext-service", "Cleartext legacy service exposed", "Attack surface", "CWE-319", "A legacy cleartext service (for example FTP, Telnet or HTTP administration) accepted a TCP connection.", "Cleartext protocols expose credentials and traffic to network observers. Prefer encrypted equivalents and network restrictions.", cheats + "Transport_Layer_Security_Cheat_Sheet.html"}
	case "scan.port.database":
		return definition{"scan-database-service", "Database or datastore port exposed", "Attack surface", "CWE-284", "A database, cache or search service port accepted a TCP connection directly from the scanner.", "Directly reachable datastores may permit unauthorized access if authentication or network controls are weak. Restrict access and verify authentication.", cheats + "Database_Security_Cheat_Sheet.html"}
	case "scan.port.remote-admin":
		return definition{"scan-remote-admin", "Remote administration port exposed", "Attack surface", "CWE-284", "A remote administration service port (SSH, RDP, VNC or similar) accepted a TCP connection.", "Administrative interfaces should require strong authentication, patching and network restrictions. Confirm exposure is intentional.", cheats + "Attack_Surface_Analysis_Cheat_Sheet.html"}
	case "scan.tls.expiring":
		return definition{"scan-tls-expiring", "TLS certificate expires soon", "Transport security", "CWE-298", "The presented TLS certificate expires within 30 days.", "An expired certificate causes browser warnings and can interrupt service. Renew and automate certificate rotation.", cheats + "Transport_Layer_Security_Cheat_Sheet.html"}
	case "scan.tls.self-signed":
		return definition{"scan-tls-self-signed", "TLS certificate appears self-signed", "Transport security", "CWE-295", "The certificate subject and issuer are identical, suggesting a self-signed certificate.", "Self-signed certificates are not trusted by default clients. Use a certificate from a trusted authority for public services.", cheats + "Transport_Layer_Security_Cheat_Sheet.html"}
	case "scan.tls.weak-version":
		return definition{"scan-tls-weak-version", "Deprecated TLS version negotiated", "Transport security", "CWE-326", "The server negotiated TLS 1.0 or TLS 1.1, which are deprecated.", "Deprecated TLS versions have known weaknesses. Require TLS 1.2 or newer for all connections.", cheats + "Transport_Layer_Security_Cheat_Sheet.html"}
	case "scan.content.sensitive-file":
		return definition{"scan-sensitive-file", "Potentially sensitive file exposed", "Information exposure", "CWE-538", "A content-discovery request returned a response consistent with an exposed sensitive file (for example .env, .git or a backup).", "Confirm the content is not public by design and remove deployment artifacts from the web root.", cheats + "Attack_Surface_Analysis_Cheat_Sheet.html"}
	case "scan.content.interesting-path":
		return definition{"scan-interesting-path", "Interesting path discovered", "Information exposure", "CWE-200", "A content-discovery request returned an unusual status or body, revealing an additional endpoint.", "Review the endpoint for authentication, data exposure and unintended functionality.", cheats + "Attack_Surface_Analysis_Cheat_Sheet.html"}
	case "scan.http.trace":
		return definition{"scan-http-trace", "HTTP TRACE method enabled", "Security configuration", "CWE-693", "The server responded to the TRACE method with 2xx.", "TRACE can reflect request data and historically enabled cross-site tracing. Disable it unless required.", cheats + "HTTP_Headers_Cheat_Sheet.html"}
	case "scan.http.method":
		return definition{"scan-http-method", "Sensitive HTTP method advertised", "Security configuration", "CWE-693", "The Allow header or OPTIONS response advertises a write or debug method (PUT, DELETE, PATCH or TRACE).", "Confirm the method is required, authenticated and authorized for the exposed endpoint.", cheats + "REST_Security_Cheat_Sheet.html"}
	case "scan.tech.detected":
		return definition{"scan-technology", "Technology fingerprint observed", "Reconnaissance", "CWE-200", "Response headers, cookies or markup disclosed a recognizable technology or version.", "Version disclosure helps attackers target known issues. Remove unnecessary version banners and keep components patched.", cheats + "Attack_Surface_Analysis_Cheat_Sheet.html"}
	case "scan.tool.finding":
		return definition{"scan-tool-finding", "External scanner result", "External scanner", "", "A finding was parsed from an external scanner executed during the active scan.", "Validate the original tool output and application context before assigning impact.", cheats + "Attack_Surface_Analysis_Cheat_Sheet.html"}
	default:
		return definition{"scan-finding", "Active scan observation", "Active scan", "", "An observation was recorded during an active scan of the target.", "Review the observation in the context of the target application.", cheats + "Attack_Surface_Analysis_Cheat_Sheet.html"}
	}
}

func describe(f Finding) definition {
	switch {
	case strings.HasPrefix(f.Rule, "secret."):
		return definition{"credential-exposure", "Potential hardcoded credential exposure", "Sensitive data", "CWE-798", "A credential-shaped value or private key marker was observed in supplied source evidence. The value is omitted from the report; public identifiers and test data can produce false positives.", "A genuine reusable credential exposed to unintended readers may allow unauthorized access. Ownership, validity and actual distribution must be established.", cheats + "Secrets_Management_Cheat_Sheet.html"}
	case f.Rule == "source.dom-sink" || f.Rule == "source.dom-trust-bypass":
		return definition{"dom-xss", "DOM-based XSS review indicator", "Injection", "CWE-79", "A DOM-writing or framework trust-bypass API was observed. This is a source review indicator, not proof that attacker-controlled data reaches an executable HTML context.", "If untrusted input reaches this sink without appropriate controls, script execution in a user's browser may be possible. Manual data-flow validation is required.", cheats + "DOM_based_XSS_Prevention_Cheat_Sheet.html"}
	case f.Rule == "source.dynamic-code":
		return definition{"dynamic-code", "Dynamic code evaluation review indicator", "Injection", "CWE-95", "A dynamic JavaScript evaluation API was observed in supplied source evidence.", "Impact depends on whether untrusted data can reach the evaluator. The presence of the API alone does not establish code injection.", cheats + "Injection_Prevention_Cheat_Sheet.html"}
	case f.Rule == "form.password-get":
		return definition{"credentials-get", "Sensitive credentials submitted using GET", "Authentication", "CWE-598", "A password input belongs to a form whose method is GET or omitted. Runtime JavaScript may alter the submission and should be reviewed.", "Credentials placed in a URL can be retained in browser history, logs or referrer data.", cheats + "Authentication_Cheat_Sheet.html"}
	case f.Rule == "form.insecure-action":
		return definition{"cleartext-credentials", "Cleartext credential submission", "Authentication", "CWE-319", "The action of a password form resolves to an HTTP URL in the supplied evidence.", "If the form is submitted without an effective upgrade or runtime protection, credentials may be exposed in transit.", cheats + "Transport_Layer_Security_Cheat_Sheet.html"}
	case f.Rule == "html.mixed-content":
		return definition{"mixed-content", "Mixed content reference", "Transport security", "CWE-319", "An HTTPS document references an explicitly HTTP resource.", "An insecure resource may be intercepted, blocked or automatically upgraded. Impact depends on resource type and actual browser behavior.", cheats + "Transport_Layer_Security_Cheat_Sheet.html"}
	case f.Rule == "html.external-script":
		return definition{"external-script", "Third-party script integrity review", "Supply chain", "CWE-829", "A cross-origin script reference has no integrity attribute. Dynamic third-party services may intentionally not support fixed integrity metadata.", "A compromised trusted script source can affect application users. Review trust, CSP and release controls before assigning impact.", cheats + "Third_Party_Javascript_Management_Cheat_Sheet.html"}
	case f.Rule == "source.source-map":
		return definition{"source-map", "Source map reference review", "Information exposure", "CWE-200", "A source map reference was observed in supplied source. No referenced map was fetched.", "A publicly available map may reveal source structure or implementation details. A reference alone does not prove public exposure.", cheats + "Attack_Surface_Analysis_Cheat_Sheet.html"}
	case f.Rule == "cookie.secure":
		return definition{"cookie-secure", "Cookie missing the Secure attribute", "Session management", "CWE-614", "A captured HTTPS response sets a cookie without Secure. The cookie value is omitted.", "If a sensitive cookie can be sent over HTTP, its confidentiality may be affected. Confirm the cookie's purpose and effective transport controls.", cheats + "Session_Management_Cheat_Sheet.html"}
	case f.Rule == "cookie.httponly":
		return definition{"cookie-httponly", "Cookie missing the HttpOnly attribute", "Session management", "CWE-1004", "A captured cookie does not set HttpOnly. Some non-authentication cookies intentionally need JavaScript access.", "An existing script-execution issue could expose a sensitive JavaScript-readable cookie. Missing HttpOnly alone is not proof of session compromise.", cheats + "Session_Management_Cheat_Sheet.html"}
	case f.Rule == "cookie.samesite":
		return definition{"cookie-samesite", "Cookie SameSite policy review", "Session management", "CWE-1275", "A captured cookie has an omitted or potentially inconsistent SameSite policy.", "Cross-site cookie behavior may differ from the intended authentication flow. Review CSRF controls and browser defaults in context.", cheats + "Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html"}
	case strings.HasPrefix(f.Rule, "headers."):
		ref := "HTTP_Headers_Cheat_Sheet.html"
		title := "HTTP security header review"
		if f.Rule == "headers.csp" {
			title = "Content Security Policy not observed"
			ref = "Content_Security_Policy_Cheat_Sheet.html"
		}
		if f.Rule == "headers.hsts" {
			title = "HTTP Strict Transport Security not observed"
			ref = "HTTP_Strict_Transport_Security_Cheat_Sheet.html"
		}
		if f.Rule == "headers.framing" {
			title = "Frame embedding policy not observed"
			ref = "Clickjacking_Defense_Cheat_Sheet.html"
		}
		if f.Rule == "headers.nosniff" {
			title = "X-Content-Type-Options policy review"
		}
		if f.Rule == "headers.referrer" {
			title = "Referrer Policy not observed"
		}
		if f.Rule == "headers.cors-credentials" {
			title = "CORS credential policy conflict"
			ref = "CORS_Security_Cheat_Sheet.html"
		}
		return definition{f.Rule, title, "Security configuration", "CWE-693", "A response-header policy indicator was observed in supplied HTTP evidence. Review the evidence and deployment context.", "The security effect depends on application functionality and other controls. A missing defense-in-depth header is not automatically an exploitable vulnerability.", cheats + ref}
	case strings.HasPrefix(f.Rule, "vuln."):
		return vulnDefinition(f)
	case strings.HasPrefix(f.Rule, "scan.tool."):
		return toolDefinition(f)
	case strings.HasPrefix(f.Rule, "scan."):
		return scanDefinition(f.Rule)
	case strings.HasPrefix(f.Rule, "import."):
		lower := strings.ToLower(f.Rule + " " + f.Title)
		kind := f.Title
		if kind == "" {
			kind = "Imported assessment finding"
		}
		key := f.Rule
		cwe := ""
		category := "Imported results"
		ref := cheats + "Attack_Surface_Analysis_Cheat_Sheet.html"
		if strings.Contains(lower, "xss") || strings.Contains(lower, "cross-site scripting") {
			kind = "Cross-site scripting"
			key = "import-xss"
			cwe = "CWE-79"
			category = "Injection"
			if strings.Contains(lower, "reflected") {
				kind = "Reflected XSS"
				key = "reflected-xss"
			}
			if strings.Contains(lower, "stored") {
				kind = "Stored XSS"
				key = "stored-xss"
			}
			if domName.MatchString(strings.ReplaceAll(lower, "_", " ")) {
				kind = "DOM-based XSS"
				key = "import-dom-xss"
			}
			ref = cheats + "Cross_Site_Scripting_Prevention_Cheat_Sheet.html"
		}
		if strings.Contains(lower, "sql injection") || strings.Contains(lower, "sqli") {
			kind = "SQL injection"
			key = "import-sqli"
			cwe = "CWE-89"
			category = "Injection"
			ref = cheats + "SQL_Injection_Prevention_Cheat_Sheet.html"
		}
		return definition{key, kind, category, cwe, "This result was imported from an existing tool report. Scannator has not replayed its requests or independently verified the reported behavior.", "Impact is tool-reported and remains unverified until the original evidence and application context are reviewed.", ref}
	default:
		return definition{f.Rule, f.Title, "Review indicators", "", "A review indicator was recorded in supplied evidence.", "Determine impact from the original evidence and application context.", cheats + "Attack_Surface_Analysis_Cheat_Sheet.html"}
	}
}

func (r *Report) group() {
	groups := make(map[string]*FindingGroup)
	for i := range r.Findings {
		f := &r.Findings[i]
		d := describe(*f)
		f.GroupID = Digest(d.category + "\x00" + d.key)[:20]
		f.Family = d.category
		if d.cwe != "" {
			f.CWE = d.cwe
		}
		if !strings.HasPrefix(f.Rule, "import.") && !strings.HasPrefix(f.Rule, "scan.tool.") && !strings.HasPrefix(f.Rule, "vuln.") && d.title != "" {
			f.Title = d.title
		}
		f.Description = d.description
		f.Impact = d.impact
		if strings.HasPrefix(f.Rule, "vuln.") {
			f.References = append([]string{f.URL}, d.reference)
		} else {
			f.References = []string{d.reference}
		}
		if f.Verification != "verified" && f.Verification != "false_positive" {
			f.Verification = "not_verified"
		}
		g := groups[f.GroupID]
		if g == nil {
			g = &FindingGroup{ID: f.GroupID, Title: d.title, Category: d.category, CWE: d.cwe, Severity: f.Severity, FindingIDs: []string{}}
			groups[f.GroupID] = g
		}
		if Rank(f.Severity) > Rank(g.Severity) {
			g.Severity = f.Severity
		}
		g.Count++
		g.FindingIDs = append(g.FindingIDs, f.ID)
	}
	r.Groups = make([]FindingGroup, 0, len(groups))
	for _, g := range groups {
		r.Groups = append(r.Groups, *g)
	}
	sort.Slice(r.Groups, func(i, j int) bool {
		a, b := r.Groups[i], r.Groups[j]
		if Rank(a.Severity) != Rank(b.Severity) {
			return Rank(a.Severity) > Rank(b.Severity)
		}
		return a.Title < b.Title
	})
}

func AuditFinding(f *Finding, status, verification, note, action string) {
	if status != "" {
		f.Status = status
	}
	if verification != "" {
		f.Verification = verification
	}
	f.Note = Clean(Redact(note), 1000)
	f.Audit = append(f.Audit, AuditEntry{At: time.Now().UTC(), Action: action, Status: f.Status, Verification: f.Verification, Note: f.Note})
	if len(f.Audit) > 100 {
		f.Audit = f.Audit[len(f.Audit)-100:]
	}
}

func ValidVerification(value string) bool {
	return value == "" || value == "not_verified" || value == "verified" || value == "false_positive"
}
