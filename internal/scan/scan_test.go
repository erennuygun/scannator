package scan

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/erennuygun/scannator/internal/report"
)

func hasRule(r report.Report, rule string) bool {
	for _, f := range r.Findings {
		if f.Rule == rule {
			return true
		}
	}
	return false
}

func TestActiveScanCrawlsAndReviewsResponses(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Header().Set("X-Powered-By", "Express")
		w.Header().Add("Set-Cookie", "session=abc; Path=/")
		_, _ = w.Write([]byte(`<html><title>Example</title><a href="/admin">Admin</a><script>target.innerHTML = value;</script></html>`))
	})
	mux.HandleFunc("/admin", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<title>Admin</title><form method="get"><input type="password"></form>`))
	})
	mux.HandleFunc("/.env", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("APP_KEY=base64:test\nDB_PASSWORD=test\n"))
	})
	mux.HandleFunc("/robots.txt", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("User-agent: *\nDisallow: /admin\n"))
	})
	server := httptest.NewServer(mux)
	defer server.Close()

	options := Options{
		Target: server.URL, Project: "Test scan", Profile: "quick",
		EnableHTTP: true, EnableTech: true, EnableContent: true,
		MaxPages: 4, MaxRequests: 40, Timeout: 3 * time.Second,
	}
	result, err := Run(context.Background(), options)
	if err != nil {
		t.Fatal(err)
	}
	if result.Report.Scan == nil || result.Report.Scan.PagesCrawled < 2 || result.Scan.Requests == 0 {
		t.Fatalf("scan metadata missing: %+v", result.Report.Scan)
	}
	if !hasRule(result.Report, "scan.content.sensitive-file") {
		t.Fatal("exposed .env was not reported")
	}
	if !hasRule(result.Report, "scan.tech.detected") {
		t.Fatal("technology fingerprint was not reported")
	}
	if !hasRule(result.Report, "source.dom-sink") {
		t.Fatal("reused source review rule was not merged")
	}
	if !hasRule(result.Report, "cookie.httponly") {
		t.Fatal("reused cookie review rule was not merged")
	}
	for _, finding := range result.Report.Findings {
		if strings.Contains(finding.Evidence, "APP_KEY=base64:test") {
			t.Fatal("raw secret value leaked into evidence")
		}
	}
}

func TestBuildPlanWarnsAboutIntrusiveAndDeepScans(t *testing.T) {
	plan := BuildPlan(Options{Target: "http://example.test", Profile: "deep", EnablePorts: true, EnableHTTP: true, EnableContent: true})
	if plan.Verdict != "caution" {
		t.Fatalf("deep profile should request caution, got %s", plan.Verdict)
	}
	if plan.PortCount != len(deepPorts) {
		t.Fatalf("unexpected port count %d", plan.PortCount)
	}
	plan = BuildPlan(Options{Target: "not a url"})
	if plan.Verdict != "invalid" {
		t.Fatal("invalid target was accepted")
	}
}

func TestNucleiAndNmapParsing(t *testing.T) {
	adds := 0
	add := func(rule, title, severity, evidence string) {
		adds++
		if rule != "scan.tool.finding" || severity == "" || evidence == "" {
			t.Fatal("invalid normalized tool finding")
		}
	}
	asset := func(string) {}
	nuclei := []byte(`{"template-id":"xss","matched-at":"http://example.test/a","info":{"name":"Reflected XSS","severity":"high"}}`)
	if count := parseNuclei("Nuclei", nuclei, "http://example.test", "example.test", add, asset); count != 1 {
		t.Fatalf("nuclei count %d", count)
	}
	nmap := []byte(`Host: 127.0.0.1 ()	Status: Up
Host: 127.0.0.1 ()	Ports: 80/open/tcp//http//nginx 1.2/, 443/open/tcp//https//nginx/`)
	if count := parseNmap("Nmap", nmap, "http://example.test", "example.test", add, asset); count != 2 {
		t.Fatalf("nmap count %d", count)
	}
	if adds != 3 {
		t.Fatalf("expected 3 findings, got %d", adds)
	}
}

func TestExternalAdapterExecutesAndParses(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell script adapter test")
	}
	directory := t.TempDir()
	script := "#!/bin/sh\n" + `echo '{"template-id":"fake","matched-at":"http://127.0.0.1:1/","info":{"name":"Fake finding","severity":"high"}}'` + "\n"
	if err := os.WriteFile(filepath.Join(directory, "nuclei"), []byte(script), 0755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", directory+string(os.PathListSeparator)+os.Getenv("PATH"))
	detectionCache.Lock()
	detectionCache.at = time.Time{}
	detectionCache.results = nil
	detectionCache.Unlock()
	result, err := Run(context.Background(), Options{Target: "http://127.0.0.1:1/", Profile: "quick", EnableExternal: true, Tools: []string{"nuclei"}, ToolTimeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Scan.Tools) != 1 || result.Scan.Tools[0].Status != "completed" || result.Scan.Tools[0].Findings != 1 {
		t.Fatalf("external tool was not executed: %+v", result.Scan.Tools)
	}
	if !hasRule(result.Report, "scan.tool.finding") {
		t.Fatal("external tool finding was not normalized")
	}
}

func TestExtractLinksNormalizesAndBounds(t *testing.T) {
	links := extractLinks([]byte(`<a href="/one#frag">1</a><a href="javascript:void(0)">2</a><a href="https://other.test/x">3</a>`), "https://example.test/start")
	if len(links) != 2 || !strings.HasPrefix(links[0], "https://example.test/one") {
		t.Fatalf("unexpected links %v", links)
	}
}

func TestLibraryDetectionAndConcreteVersions(t *testing.T) {
	s := &scanner{}
	s.detectLibraries(`<script src="/js/jquery-3.4.0.min.js"></script><div ng-version="15.2.9"></div><p>Bootstrap v5.1.3</p>`, "http-response")
	if len(s.info.Libraries) < 3 {
		t.Fatalf("libraries not detected: %+v", s.info.Libraries)
	}
	found := map[string]string{}
	for _, library := range s.info.Libraries {
		found[library.Name] = library.Version
	}
	if found["jQuery"] != "3.4.0" || found["Angular"] != "15.2.9" || found["Bootstrap"] != "5.1.3" {
		t.Fatalf("unexpected library versions: %+v", s.info.Libraries)
	}
	for input, want := range map[string]string{"^1.2.3": "1.2.3", "~4.17.21": "4.17.21", ">=2.0.0 <3.0.0": "2.0.0", "*": "", "workspace:*": ""} {
		if got := concreteVersion(input); got != want {
			t.Errorf("concreteVersion(%q) = %q, want %q", input, got, want)
		}
	}
}
