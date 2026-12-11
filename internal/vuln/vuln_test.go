package vuln

import (
	"strings"
	"testing"

	"github.com/erennuygun/scannator/internal/report"
)

func TestParseOSVExtractsAdvisoryMetadata(t *testing.T) {
	raw := []byte(`{"vulns":[{"id":"GHSA-test-1234","summary":"XSS in example","details":"Example details","aliases":["CVE-2024-0001"],"database_specific":{"severity":"HIGH","cwe_ids":["CWE-79"]},"affected":[{"ranges":[{"events":[{"fixed":"2.0.0"}]}]}],"references":[{"type":"ADVISORY","url":"https://example.test/advisory"}]}]}`)
	items, err := parseOSV(raw, report.Library{Name: "example", Version: "1.0.0", Ecosystem: "npm"})
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 1 {
		t.Fatalf("expected one advisory, got %d", len(items))
	}
	item := items[0]
	if item.ID != "GHSA-test-1234" || item.Severity != "high" || item.CWE != "CWE-79" || item.Fixed != "2.0.0" {
		t.Fatalf("unexpected advisory: %+v", item)
	}
	if len(item.Aliases) != 1 || item.Aliases[0] != "CVE-2024-0001" {
		t.Fatal("aliases missing")
	}
	if !strings.Contains(item.URL, "example.test") {
		t.Fatal("reference URL not kept")
	}
}

func TestParseNVDExtractsMetricAndCWE(t *testing.T) {
	raw := []byte(`{"vulnerabilities":[{"cve":{"id":"CVE-2024-9999","descriptions":[{"lang":"en","value":"A test vulnerability."}],"metrics":{"cvssMetricV31":[{"type":"Primary","cvssData":{"baseScore":9.8,"baseSeverity":"CRITICAL"}}]},"weaknesses":[{"description":[{"value":"CWE-89"}]}],"references":[{"url":"https://example.test/cve"}]}}]}`)
	items, err := parseNVD(raw, report.Library{Name: "Example", Version: "1.2.3", Vendor: "example", Product: "example"})
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 1 {
		t.Fatalf("expected one advisory, got %d", len(items))
	}
	item := items[0]
	if item.Severity != "critical" || item.Score != 9.8 || item.CWE != "CWE-89" {
		t.Fatalf("unexpected advisory: %+v", item)
	}
}

func TestNormalizeAndDedupeLibraries(t *testing.T) {
	libraries := normalize([]report.Library{
		{Name: "jquery", Version: "v3.4.0", Ecosystem: "node"},
		{Name: "jquery", Version: "3.4.0", Ecosystem: "npm"},
		{Name: "jquery", Version: "*", Ecosystem: "npm"},
	})
	if len(libraries) != 1 || libraries[0].Ecosystem != "npm" || libraries[0].Version != "3.4.0" {
		t.Fatalf("unexpected libraries: %+v", libraries)
	}
}
