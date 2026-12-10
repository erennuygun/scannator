package analyze

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/erennuygun/scannator/internal/report"
)

func options() Options {
	return Options{Scope: report.Scope{Name: "Test engagement", Include: []string{"app.example.test", "*.example.test"}, Exclude: []string{"billing.example.test"}}, BaseURL: "https://app.example.test"}
}
func hasRule(r report.Report, rule string) bool {
	for _, f := range r.Findings {
		if f.Rule == rule {
			return true
		}
	}
	return false
}
func analyzeOne(t *testing.T, name, text string) report.Report {
	t.Helper()
	r, err := Analyze([]Input{{Name: name, Data: []byte(text)}}, options())
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Errors) > 0 {
		t.Fatal(r.Errors)
	}
	return r
}
func TestScopeBoundaries(t *testing.T) {
	scope := options().Scope
	for host, want := range map[string]bool{"app.example.test": true, "api.example.test": true, "example.test": false, "billing.example.test": false, "example.test.attacker.test": false, "evil-example.test": false, "APP.EXAMPLE.TEST.": true} {
		if got := InScope(host, scope); got != want {
			t.Errorf("%s: got %t", host, got)
		}
	}
	scope.Include = []string{"https://example.test/"}
	if ValidateScope(scope) == nil {
		t.Fatal("URL was accepted as a host pattern")
	}
}
func TestSecretIndicatorsNeverExportMatchedValues(t *testing.T) {
	secret := "ghp_" + strings.Repeat("A", 36)
	r := analyzeOne(t, "app.js", `const api_key = "`+secret+`";`)
	if !hasRule(r, "secret.github-token") {
		t.Fatal("token indicator missing")
	}
	for _, format := range []string{"json", "md", "html", "sarif"} {
		data, err := report.Encode(r, format)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(data), secret) {
			t.Fatalf("secret leaked in %s", format)
		}
	}
}
func TestHTMLReviewAndAssetInventory(t *testing.T) {
	r := analyzeOne(t, "page.html", `<html><script src="https://cdn.example.test/app.js"></script><img src="http://static.example.test/a.png"><form action="http://app.example.test/login"><input type="password"></form><a href="https://user:pass@app.example.test/account?access_token=private#fragment">Account</a><script>target.innerHTML = value;</script></html>`)
	for _, rule := range []string{"form.password-get", "form.insecure-action", "html.mixed-content", "html.external-script", "source.dom-sink"} {
		if !hasRule(r, rule) {
			t.Error("missing", rule)
		}
	}
	for _, a := range r.Assets {
		if strings.Contains(a.URL, "private") || strings.Contains(a.URL, "user:pass") || strings.Contains(a.URL, "#") {
			t.Fatal("URL credentials retained")
		}
	}
}
func TestSavedEvidenceDoesNotFetchURLs(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { requests.Add(1) }))
	defer server.Close()
	opts := Options{Scope: report.Scope{Name: "Local fixture", Include: []string{"127.0.0.1"}}, BaseURL: server.URL}
	_, err := Analyze([]Input{{Name: "page.html", Data: []byte("<script src=\"" + server.URL + "/script.js\"></script>")}}, opts)
	if err != nil {
		t.Fatal(err)
	}
	if requests.Load() != 0 {
		t.Fatal("analysis performed a target request")
	}
}
func TestHARHeadersCookiesAndBodyRedaction(t *testing.T) {
	secret := "ghp_" + strings.Repeat("B", 36)
	body := base64.StdEncoding.EncodeToString([]byte("const value='" + secret + "';"))
	data := `{"log":{"entries":[{"request":{"url":"https://app.example.test/?session=private","headers":[{"name":"Authorization","value":"Bearer PRIVATE_CAPTURE_ONLY"}]},"response":{"status":200,"headers":[{"name":"Content-Type","value":"text/html"},{"name":"Set-Cookie","value":"sid=PRIVATE_COOKIE_VALUE; Path=/"}],"content":{"mimeType":"text/html","encoding":"base64","text":"` + body + `"}}}]}}`
	r := analyzeOne(t, "capture.har", data)
	for _, rule := range []string{"headers.csp", "headers.hsts", "cookie.secure", "cookie.httponly", "cookie.samesite", "secret.github-token"} {
		if !hasRule(r, rule) {
			t.Error("missing", rule)
		}
	}
	output, _ := json.Marshal(r)
	for _, private := range []string{secret, "PRIVATE_CAPTURE_ONLY", "PRIVATE_COOKIE_VALUE", "session=private"} {
		if strings.Contains(string(output), private) {
			t.Fatal("capture secret leaked")
		}
	}
}
func TestSecureJSONResponseDoesNotNeedDocumentHeaders(t *testing.T) {
	r := analyzeOne(t, "response.http", "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nSet-Cookie: sid=sample; Secure; HttpOnly; SameSite=Lax\r\nConnection: close\r\n\r\n{}")
	for _, f := range r.Findings {
		if f.Category == "headers" || f.Category == "cookies" {
			t.Fatal("unexpected document/cookie finding", f.Rule)
		}
	}
}
func TestImportsRespectScopeAndDropPayloads(t *testing.T) {
	one := `{"template-id":"example","matched-at":"https://app.example.test/a?token=PRIVATE","info":{"name":"Example result","severity":"high"},"request":"PRIVATE_REQUEST_PAYLOAD","response":"PRIVATE_RESPONSE_BODY"}`
	two := `{"template-id":"external","matched-at":"https://outside.test/","info":{"name":"Outside result","severity":"critical"}}`
	r := analyzeOne(t, "nuclei.jsonl", one+"\n"+two)
	if len(r.Findings) != 1 || r.Findings[0].Confidence != "unverified" {
		t.Fatal("incorrect import", r.Findings)
	}
	output, _ := json.Marshal(r)
	if strings.Contains(string(output), "PRIVATE") {
		t.Fatal("raw imported evidence leaked")
	}
	if len(r.Assets) != 2 {
		t.Fatal("observed asset inventory should include external evidence")
	}
}
func TestMalformedInputProducesCoverageError(t *testing.T) {
	r, err := Analyze([]Input{{Name: "broken.har", Data: []byte("{")}}, options())
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Errors) != 1 {
		t.Fatal("coverage error missing")
	}
}
func TestSymlinkAndSizeBoundaries(t *testing.T) {
	root := t.TempDir()
	file := filepath.Join(root, "page.html")
	if err := os.WriteFile(file, []byte("<html></html>"), 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "link.html")
	if err := os.Symlink(file, link); err != nil {
		t.Skip("symlinks unavailable on this platform")
	}
	if _, err := ReadBounded(link, 1000); err == nil {
		t.Fatal("explicit symlink accepted")
	}
	inputs, err := Collect([]string{root})
	if err != nil {
		t.Fatal(err)
	}
	if len(inputs) != 1 {
		t.Fatal("directory symlink was followed")
	}
	if _, err := ReadBounded(file, 2); err == nil {
		t.Fatal("file size limit not enforced")
	}
}
func TestDependencyInventoryPreservesRangesAndLockVersions(t *testing.T) {
	manifest := analyzeOne(t, "package.json", `{"dependencies":{"example-ui":"^1.2.3"}}`)
	lock := analyzeOne(t, "package-lock.json", `{"packages":{"node_modules/@example/ui":{"version":"1.2.4"}}}`)
	if manifest.Dependencies[0].Version != "^1.2.3" || lock.Dependencies[0].Name != "@example/ui" || lock.Dependencies[0].Version != "1.2.4" {
		t.Fatal("dependency metadata changed")
	}
}
func TestBoundedHTMLParserReportsIncompleteCoverage(t *testing.T) {
	r, err := Analyze([]Input{{Name: "large.html", Data: []byte("<div title=\"" + strings.Repeat("x", (1<<20)+1) + "\">")}}, options())
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Errors) == 0 {
		t.Fatal("oversized HTML token was not reported")
	}
}

func TestDNSInventoryOmitsTXTValuesAndDoesNotResolveRecords(t *testing.T) {
	r := analyzeOne(t, "dns.json", `{"schema":"scannator.dns.v1","records":[{"name":"app.example.test","type":"A","value":"192.0.2.10","ttl":300},{"name":"example.test","type":"TXT","value":"PRIVATE_OWNER_TOKEN","ttl":60}]}`)
	if len(r.DNSRecords) != 2 {
		t.Fatal("DNS records missing")
	}
	data, _ := json.Marshal(r)
	if strings.Contains(string(data), "PRIVATE_OWNER_TOKEN") {
		t.Fatal("TXT value retained")
	}
}

func TestSARIFKeepsIndependentInstances(t *testing.T) {
	data := `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"Example"}},"results":[{"ruleId":"same-rule","level":"warning","message":{"text":"First instance"}},{"ruleId":"same-rule","level":"warning","message":{"text":"Second instance"}}]}]}`
	r := analyzeOne(t, "findings.sarif", data)
	if len(r.Findings) != 2 || r.Findings[0].ID == r.Findings[1].ID {
		t.Fatal("independent imported findings were collapsed")
	}
}
func TestDuplicateArtifactLabelsAreRejected(t *testing.T) {
	_, err := Analyze([]Input{{Name: "same.html", Data: []byte("a")}, {Name: "same.html", Data: []byte("b")}}, options())
	if err == nil {
		t.Fatal("ambiguous artifact names accepted")
	}
}
func TestRuleMatchLimitIsReportedAsIncomplete(t *testing.T) {
	r, err := Analyze([]Input{{Name: "many.js", Data: []byte(strings.Repeat("target.innerHTML = value;\n", 102))}}, options())
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Errors) == 0 {
		t.Fatal("rule limit silently truncated coverage")
	}
}

func TestImportDeduplicatesIdenticalLocationsButKeepsParameters(t *testing.T) {
	first := "{\"template-id\":\"reflected-xss\",\"matched-at\":\"https://app.example.test/search?q=one\",\"info\":{\"name\":\"Reflected XSS\",\"severity\":\"medium\"}}\n"
	duplicate := strings.ReplaceAll(first, "q=one", "q=two")
	different := strings.ReplaceAll(first, "q=one", "term=one")
	r := analyzeOne(t, "results.jsonl", first+duplicate+different)
	if len(r.Findings) != 2 || len(r.Groups) != 1 || r.Groups[0].Count != 2 {
		t.Fatal("import deduplication or grouping failed")
	}
}

func TestDependencyInventoryLimitMarksCoverageIncomplete(t *testing.T) {
	var input strings.Builder
	input.WriteString("{\"dependencies\":{")
	for i := 0; i < 20001; i++ {
		if i > 0 {
			input.WriteString(",")
		}
		fmt.Fprintf(&input, "\"fixture-%d\":\"1.0.0\"", i)
	}
	input.WriteString("}}")
	r, err := Analyze([]Input{{Name: "package.json", Data: []byte(input.String())}}, options())
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Dependencies) != 20000 || len(r.Errors) == 0 {
		t.Fatal("dependency truncation was presented as complete")
	}
}
