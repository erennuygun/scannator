package web

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/erennuygun/scannator/internal/analyze"
	"github.com/erennuygun/scannator/internal/report"
)

func TestLocalLabURLBoundary(t *testing.T) {
	for _, value := range []string{"https://example.test", "http://192.168.1.1:3000/", "http://127.0.0.1:3000/admin", "http://127.0.0.1:3000/?q=value", "http://user:pass@127.0.0.1:3000/", "http://127.0.0.1:80/", "http://127.0.0.1:3000/#fragment", "http://127.0.0.1:3000/?", "file:///tmp/page"} {
		if _, err := localLabURL(value); err == nil {
			t.Fatal("invalid local lab URL accepted", value)
		}
	}
	if value, err := localLabURL("http://localhost:3000"); err != nil || value.Host != "127.0.0.1:3000" {
		t.Fatal("localhost was not pinned to loopback")
	}
}
func TestLabReadsOneDocumentAndDoesNotFetchScripts(t *testing.T) {
	var root, other atomic.Int32
	lab := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.URL.Path != "/" {
			other.Add(1)
			http.NotFound(w, r)
			return
		}
		root.Add(1)
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<title>OWASP Juice Shop</title><script src='/main.js'></script>"))
	}))
	defer lab.Close()
	s, token := testServer(t)
	options := analyze.Options{Scope: report.Scope{Name: "Real local lab"}, BaseURL: lab.URL}
	run, err := s.startRunMode(nil, options, "local-lab")
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		s.mu.RLock()
		status := s.runs[run.ID].Status
		s.mu.RUnlock()
		if status == "completed" {
			break
		}
		time.Sleep(time.Millisecond)
	}
	response := request(t, s, token, "GET", "/api/runs/"+run.ID, nil, "")
	var result Run
	if json.NewDecoder(response.Body).Decode(&result) != nil || result.Status != "completed" || result.Report == nil || result.Target != lab.URL+"/" {
		t.Fatal("local lab did not complete")
	}
	if root.Load() != 1 || other.Load() != 0 || len(result.Report.Findings) == 0 {
		t.Fatal("unexpected lab requests or empty review")
	}
	for _, note := range result.Report.Notes {
		if strings.Contains(note, "no target was contacted") {
			t.Fatal("live capture was mislabeled as offline")
		}
	}
	for _, module := range result.Modules {
		if module.ID == "lab-capture" && module.State != "completed" {
			t.Fatal("capture execution not recorded")
		}
		if module.ID == "dns-inventory" && (module.State != "not_applicable" || module.Detail == "") {
			t.Fatal("unused module lacks a reason")
		}
	}
}
func TestLabRejectsRedirectWithoutFollowing(t *testing.T) {
	var reached atomic.Int32
	next := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { reached.Add(1) }))
	defer next.Close()
	first := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, next.URL, 302) }))
	defer first.Close()
	if _, err := captureLocalLab(t.Context(), first.URL, nil); err == nil || reached.Load() != 0 {
		t.Fatal("lab redirect followed")
	}
}

func TestFailedLabDoesNotClaimDownstreamModulesRan(t *testing.T) {
	lab := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<title>Some other local app</title>"))
	}))
	defer lab.Close()
	s, _ := testServer(t)
	run, err := s.startRunMode(nil, analyze.Options{Scope: report.Scope{Name: "Wrong application"}, BaseURL: lab.URL}, "local-lab")
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	var result *Run
	for time.Now().Before(deadline) {
		s.mu.RLock()
		result = copyRun(s.runs[run.ID], true)
		s.mu.RUnlock()
		if result.Status == "failed" {
			break
		}
		time.Sleep(time.Millisecond)
	}
	if result.Status != "failed" || result.Report != nil || s.snapshot() != nil {
		t.Fatal("failed capture produced a completed report")
	}
	for _, module := range result.Modules {
		if module.ID == "lab-capture" && module.State != "failed" {
			t.Fatal("failed capture was not recorded")
		}
		if module.ID == "header-review" && (module.State != "not_run" || module.Detail == "") {
			t.Fatal("unexecuted module reported an assessment")
		}
	}
}
