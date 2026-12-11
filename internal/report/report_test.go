package report

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func fixture() Report {
	r := New(Scope{Name: "Example review", Include: []string{"app.example.test"}})
	r.Add(Finding{Rule: "test.rule", Title: "<script>alert(1)</script> ![remote](https://outside.test/image)", Severity: "high", Artifact: "page.html", Line: 4, Evidence: "<img src=x onerror=alert(1)>", Remediation: "Review sample", Source: "static"})
	return r
}
func TestHTMLAndMarkdownEscapeImportedContent(t *testing.T) {
	r := fixture()
	html, err := Encode(r, "html")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(html), "<script>") || strings.Contains(string(html), "<img src=x") {
		t.Fatal("unescaped active content")
	}
	markdown, _ := Encode(r, "md")
	if strings.Contains(string(markdown), "![remote](") {
		t.Fatal("markdown can load an imported image")
	}
	sarif, err := Encode(r, "sarif")
	if err != nil {
		t.Fatal(err)
	}
	var document map[string]any
	if json.Unmarshal(sarif, &document) != nil || document["version"] != "2.1.0" {
		t.Fatal("invalid SARIF output")
	}
}
func TestSafeURLDropsCredentialsQueriesAndLongIdentifiers(t *testing.T) {
	value, host, ok := SafeURL("https://user:password@app.example.test/reset/"+strings.Repeat("a", 64)+"?token=secret#fragment", "")
	if !ok || host != "app.example.test" {
		t.Fatal("invalid URL normalization")
	}
	for _, secret := range []string{"user", "password", "token", "secret", "fragment", strings.Repeat("a", 64)} {
		if strings.Contains(value, secret) {
			t.Fatal("URL metadata leaked", value)
		}
	}
	if _, _, ok = SafeURL("javascript:alert(1)", ""); ok {
		t.Fatal("active URL accepted")
	}
}
func TestExclusiveOutputAndPrivatePermissions(t *testing.T) {
	name := filepath.Join(t.TempDir(), "report.json")
	if err := WriteFile(name, []byte("first"), false); err != nil {
		t.Fatal(err)
	}
	if err := WriteFile(name, []byte("second"), false); err == nil {
		t.Fatal("existing file overwritten")
	}
	data, _ := os.ReadFile(name)
	if string(data) != "first" {
		t.Fatal("existing contents changed")
	}
	if err := WriteFile(name, []byte("third"), true); err != nil {
		t.Fatal(err)
	}
	info, _ := os.Stat(name)
	if info.Mode().Perm()&0077 != 0 && os.PathSeparator != '\\' {
		t.Fatal("report permissions too broad")
	}
}
func TestCopyAndEncodingDoNotMutateSharedState(t *testing.T) {
	r := fixture()
	r.Findings[0].Note = "api_key='DUMMY_VALUE_ONLY'"
	copy := r.Copy()
	copy.Findings[0].Status = "resolved"
	if r.Findings[0].Status == "resolved" {
		t.Fatal("copy shares mutable finding slice")
	}
	_, err := Encode(r, "json")
	if err != nil {
		t.Fatal(err)
	}
	if r.Findings[0].Note != "api_key='DUMMY_VALUE_ONLY'" {
		t.Fatal("encoding mutated input report")
	}
}
func TestDecodeRejectsUnknownSchemasAndInvalidIDs(t *testing.T) {
	if _, err := Decode(strings.NewReader(`{"schema_version":"1.0"}`)); err == nil {
		t.Fatal("legacy schema accepted")
	}
	r := fixture()
	r.Findings[0].ID = "not-a-valid-id"
	data, _ := json.Marshal(r)
	if _, err := Decode(strings.NewReader(string(data))); err == nil {
		t.Fatal("invalid ID accepted")
	}
}

func TestGroupsPreserveInstancesAndAuditDecisions(t *testing.T) {
	r := New(Scope{Name: "Grouped review", Include: []string{"app.example.test"}})
	for _, line := range []int{3, 7} {
		r.Add(Finding{Rule: "source.dom-sink", Title: "Sink", Artifact: "page.js", Line: line, Severity: "info"})
	}
	r.Findings = append(r.Findings, r.Findings[0])
	r.Finalize()
	if len(r.Findings) != 2 || len(r.Groups) != 1 || r.Groups[0].Count != 2 || r.Findings[0].CWE != "CWE-79" {
		t.Fatal("grouping lost or duplicated instances")
	}
	AuditFinding(&r.Findings[0], "false_positive", "false_positive", "Reviewed a constant value", "manual_review")
	copy := r.Copy()
	copy.Findings[0].Audit[0].Note = "changed"
	if r.Findings[0].Audit[0].Note == "changed" {
		t.Fatal("audit copy shares memory")
	}
	raw, err := Encode(r, "json")
	if err != nil {
		t.Fatal(err)
	}
	restored, err := Decode(strings.NewReader(string(raw)))
	if err != nil {
		t.Fatal(err)
	}
	if restored.Findings[0].Status != "false_positive" || restored.Findings[0].Verification != "false_positive" || len(restored.Findings[0].Audit) != 1 {
		t.Fatal("manual decision did not survive export")
	}
}

func TestAuthorizationSchemesAreRedactedAcrossExports(t *testing.T) {
	for _, header := range []string{
		"Authorization: Bearer SAMPLE_CREDENTIAL_VALUE",
		"Proxy-Authorization: Basic dXNlcjpTQU1QTEVfVkFMVUU=",
		"\"Authorization\": \"Bearer SAMPLE_CREDENTIAL_VALUE\"",
	} {
		r := fixture()
		r.Findings[0].Title = header
		r.Findings[0].Evidence = header
		AuditFinding(&r.Findings[0], "in_review", "not_verified", header, "manual_review")
		for _, format := range []string{"json", "md", "html", "sarif"} {
			raw, err := Encode(r, format)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(raw), "SAMPLE_CREDENTIAL_VALUE") || strings.Contains(string(raw), "dXNlcjpTQU1QTEVfVkFMVUU") {
				t.Fatalf("%s retained authorization credentials", format)
			}
		}
	}
}

func TestImportedXSSGroupsUseSubtypeWords(t *testing.T) {
	r := New(Scope{Name: "Import grouping", Include: []string{"app.example.test"}})
	r.Add(Finding{Rule: "import.nuclei.reflected-xss", Title: "Reflected XSS in domain search", Artifact: "results.jsonl", Line: 1})
	r.Add(Finding{Rule: "import.nuclei.dom-xss", Title: "DOM-based XSS", Artifact: "results.jsonl", Line: 2})
	r.Finalize()
	if len(r.Groups) != 2 {
		t.Fatal("unrelated XSS subtypes merged")
	}
	titles := map[string]bool{}
	for _, group := range r.Groups {
		titles[group.Title] = true
	}
	if !titles["Reflected XSS"] || !titles["DOM-based XSS"] {
		t.Fatal("substring changed an imported vulnerability subtype")
	}
}

func TestConsolidateMergesCrossSourceDuplicates(t *testing.T) {
	r := New(Scope{Name: "Dedupe", Include: []string{"app.example.test"}})
	base := Finding{Rule: "scan.port.database", Title: "Database port exposed", Severity: "medium", Artifact: "tcp:192.0.2.10", Evidence: "TCP port 3306 (mysql) accepted a connection.", Source: "active-scan"}
	r.Add(base)
	second := base
	second.Severity = "high"
	second.Source = "nmap"
	r.Add(second)
	r.Finalize()
	if len(r.Findings) != 1 {
		t.Fatalf("cross-source duplicate was not consolidated: %d findings", len(r.Findings))
	}
	finding := r.Findings[0]
	if finding.Severity != "high" || len(finding.Sources) < 2 {
		t.Fatalf("merged finding lost severity or sources: %+v", finding)
	}
}

func TestConsolidateKeepsDistinctExternalFindings(t *testing.T) {
	r := New(Scope{Name: "Dedupe", Include: []string{"app.example.test"}})
	r.Add(Finding{Rule: "scan.tool.finding", Title: "Nuclei: Reflected XSS", Severity: "high", Evidence: "one", Source: "external:nuclei"})
	r.Add(Finding{Rule: "scan.tool.finding", Title: "Nuclei: SQL injection", Severity: "high", Evidence: "two", Source: "external:nuclei"})
	r.Finalize()
	if len(r.Findings) != 2 {
		t.Fatalf("distinct external findings collapsed: %d", len(r.Findings))
	}
}
