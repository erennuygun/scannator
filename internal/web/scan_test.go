package web

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/erennuygun/scannator/internal/scan"
)

func TestScanPlanAndActiveScanRun(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			w.Header().Set("Content-Type", "text/html")
			w.Header().Set("X-Powered-By", "Express")
			_, _ = w.Write([]byte(`<html><title>Target</title><script>el.innerHTML = value;</script></html>`))
			return
		}
		http.NotFound(w, r)
	}))
	defer target.Close()
	s, token := testServer(t)

	body, _ := json.Marshal(scanRequest{
		Target: target.URL, Project: "API scan", Profile: "quick",
		Modules: []string{"http", "tech"},
	})
	response := request(t, s, token, "POST", "/api/scan/plan", bytes.NewReader(body), s.origin)
	if response.StatusCode != 200 {
		t.Fatalf("plan status %d", response.StatusCode)
	}
	var planResponse struct {
		Plan scan.Plan `json:"plan"`
	}
	if err := json.NewDecoder(response.Body).Decode(&planResponse); err != nil {
		t.Fatal(err)
	}
	if planResponse.Plan.Verdict != "proceed" || planResponse.Plan.EstimatedRequests < 1 {
		t.Fatalf("unexpected plan %+v", planResponse.Plan)
	}

	body, _ = json.Marshal(scanRequest{
		Target: target.URL, Project: "API scan", Profile: "quick",
		Modules: []string{"http", "tech"}, Confirm: true,
	})
	response = request(t, s, token, "POST", "/api/scan", bytes.NewReader(body), s.origin)
	if response.StatusCode != 202 {
		t.Fatalf("scan status %d", response.StatusCode)
	}
	var run Run
	if err := json.NewDecoder(response.Body).Decode(&run); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	var completed *Run
	for time.Now().Before(deadline) {
		s.mu.RLock()
		completed = copyRun(s.runs[run.ID], true)
		s.mu.RUnlock()
		if completed.Status == "completed" || completed.Status == "completed_with_errors" || completed.Status == "failed" {
			break
		}
		time.Sleep(time.Millisecond)
	}
	if completed == nil || completed.Status == "failed" || completed.Report == nil || completed.Report.Scan == nil {
		t.Fatalf("scan did not produce a report: %+v", completed)
	}
	if len(completed.Report.Findings) == 0 {
		t.Fatal("scan report has no findings")
	}
	if completed.Report.Scan.Host == "" || completed.Report.Scan.PagesCrawled < 1 {
		t.Fatalf("scan metadata incomplete: %+v", completed.Report.Scan)
	}
}

func TestScanRequiresConfirmation(t *testing.T) {
	s, token := testServer(t)
	body, _ := json.Marshal(scanRequest{Target: "https://example.test", Profile: "quick", Modules: []string{"http"}})
	response := request(t, s, token, "POST", "/api/scan", bytes.NewReader(body), s.origin)
	if response.StatusCode != 400 {
		t.Fatalf("unconfirmed scan accepted: %d", response.StatusCode)
	}
}
