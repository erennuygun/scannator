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
		f.CWE = d.cwe
		if !strings.HasPrefix(f.Rule, "import.") && d.title != "" {
			f.Title = d.title
		}
		f.Description = d.description
		f.Impact = d.impact
		f.References = []string{d.reference}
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
