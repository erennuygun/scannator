package web

import (
	"encoding/json"
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/erennuygun/scannator/internal/analyze"
	"github.com/erennuygun/scannator/internal/report"
)

func TestAsyncRunHistoryProgressAndSelection(t *testing.T) {
	s, token := testServer(t)
	options := analyze.Options{Scope: report.Scope{Name: "Async fixture", Include: []string{"app.example.test"}}}
	run, err := s.startRun([]analyze.Input{{Name: "page.html", Data: []byte("<form><input type=password></form>")}}, options)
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
	var detail Run
	if json.NewDecoder(response.Body).Decode(&detail) != nil || detail.Status != "completed" || detail.Report == nil || len(detail.Report.Findings) == 0 || len(detail.Events) == 0 {
		t.Fatal("async run incomplete", detail.Status)
	}
	response = postJSON(t, s, token, "/api/runs/"+run.ID+"/select", map[string]string{})
	if response.StatusCode != http.StatusOK {
		t.Fatal("could not select completed run")
	}
	response = request(t, s, token, "GET", "/api/runs", nil, "")
	var list []Run
	_ = json.NewDecoder(response.Body).Decode(&list)
	if len(list) != 1 || list[0].Report != nil {
		t.Fatal("history leaked full reports")
	}
}
func TestRunCancellationDoesNotPublishPartialCleanReport(t *testing.T) {
	s, _ := testServer(t)
	options := analyze.Options{Scope: report.Scope{Name: "Cancellation fixture", Include: []string{"app.example.test"}}}
	inputs := []analyze.Input{}
	for i := 0; i < 64; i++ {
		inputs = append(inputs, analyze.Input{Name: fmt.Sprintf("source-%d.js", i), Data: []byte(strings.Repeat("const sample = 'inert';\n", 2000))})
	}
	run, err := s.startRun(inputs, options)
	if err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	cancel := s.cancels[run.ID]
	if cancel != nil {
		cancel()
	}
	s.mu.Unlock()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		s.mu.RLock()
		detail := copyRun(s.runs[run.ID], true)
		s.mu.RUnlock()
		if detail.Status == "cancelled" {
			if detail.Report != nil || s.snapshot() != nil {
				t.Fatal("cancelled run published a report")
			}
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("run did not cancel")
}
func TestHistoryPruningPreservesSelectedRun(t *testing.T) {
	s, _ := testServer(t)
	document, err := demoReport()
	if err != nil {
		t.Fatal(err)
	}
	if err = s.commitNew(document, "sample"); err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	selected := s.currentRunID
	for i := 0; i < 25; i++ {
		s.newRunLocked("history fixture", "evidence", 1)
	}
	if len(s.runOrder) > 20 || s.runs[selected] == nil {
		t.Fatal("history pruning removed selected report")
	}
}

func TestFailedAIProgressKeepsFindingCount(t *testing.T) {
	s, _ := testServer(t)
	document, err := demoReport()
	if err != nil {
		t.Fatal(err)
	}
	if err = s.commitNew(document, "sample"); err != nil {
		t.Fatal(err)
	}
	id := s.currentRunID
	s.progress(id, analyze.Progress{ModuleID: "ai-review", State: "failed", Detail: "Provider unavailable"})
	s.mu.RLock()
	count := s.runs[id].Findings
	s.mu.RUnlock()
	if count != len(document.Findings) {
		t.Fatal("AI progress erased finding count")
	}
}
func TestFailedHistorySelectionRollsBack(t *testing.T) {
	s, token := testServer(t)
	document, err := demoReport()
	if err != nil {
		t.Fatal(err)
	}
	if err = s.commitNew(document, "sample"); err != nil {
		t.Fatal(err)
	}
	first := s.currentRunID
	document.Project = "Second report"
	if err = s.commitNew(document, "sample"); err != nil {
		t.Fatal(err)
	}
	selected := s.currentRunID
	// An absent destination directory makes persistence fail without changing disk data.
	s.mu.Lock()
	s.workspace = filepath.Join(t.TempDir(), "missing", "workspace.json")
	s.mu.Unlock()
	response := postJSON(t, s, token, "/api/runs/"+first+"/select", map[string]string{})
	if response.StatusCode != 500 {
		t.Fatal("expected save failure")
	}
	s.mu.RLock()
	actual := s.currentRunID
	s.mu.RUnlock()
	if actual != selected || s.snapshot().Project != "Second report" {
		t.Fatal("failed selection changed the active report")
	}
}
