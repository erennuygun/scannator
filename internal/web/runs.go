package web

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/erennuygun/scannator/internal/analyze"
	"github.com/erennuygun/scannator/internal/report"
)

const workspaceSchema = "scannator.workspace.v1"
const maxWorkspaceBytes = 64 << 20

type ModuleState struct {
	analyze.Module
	State      string    `json:"state"`
	Detail     string    `json:"detail,omitempty"`
	Completed  int       `json:"completed"`
	Errors     int       `json:"errors"`
	StartedAt  time.Time `json:"started_at,omitempty"`
	FinishedAt time.Time `json:"finished_at,omitempty"`
}
type Run struct {
	ID         string             `json:"id"`
	Name       string             `json:"name"`
	Mode       string             `json:"mode"`
	Target     string             `json:"target,omitempty"`
	Status     string             `json:"status"`
	StartedAt  time.Time          `json:"started_at"`
	FinishedAt time.Time          `json:"finished_at,omitempty"`
	Processed  int                `json:"processed"`
	Total      int                `json:"total"`
	Findings   int                `json:"findings"`
	Error      string             `json:"error,omitempty"`
	Modules    []ModuleState      `json:"modules"`
	Events     []analyze.Progress `json:"events"`
	Report     *report.Report     `json:"report,omitempty"`
}
type workspaceDocument struct {
	Schema     string `json:"workspace_schema"`
	CurrentRun string `json:"current_run"`
	Runs       []*Run `json:"runs"`
}

func copyRun(run *Run, includeReport bool) *Run {
	copy := *run
	copy.Modules = append([]ModuleState{}, run.Modules...)
	copy.Events = append([]analyze.Progress{}, run.Events...)
	copy.Report = nil
	if includeReport && run.Report != nil {
		value := run.Report.Copy()
		copy.Report = &value
	}
	return &copy
}
func (s *Server) newRunLocked(name, mode string, total int) *Run {
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return nil
	}
	run := &Run{ID: hex.EncodeToString(raw), Name: report.Clean(report.Redact(name), 160), Mode: mode, Status: "queued", StartedAt: time.Now().UTC(), Total: total, Modules: []ModuleState{}, Events: []analyze.Progress{}}
	for _, module := range analyze.Modules() {
		run.Modules = append(run.Modules, ModuleState{Module: module, State: "queued"})
	}
	s.runs[run.ID] = run
	s.runOrder = append([]string{run.ID}, s.runOrder...)
	for len(s.runOrder) > 20 {
		if !s.pruneOldestLocked() {
			break
		}
	}
	return run
}
func (s *Server) pruneOldestLocked() bool {
	for i := len(s.runOrder) - 1; i >= 0; i-- {
		id := s.runOrder[i]
		if id == s.currentRunID || id == s.activeRunID {
			continue
		}
		delete(s.runs, id)
		s.runOrder = append(s.runOrder[:i], s.runOrder[i+1:]...)
		return true
	}
	return false
}
func (s *Server) progress(id string, event analyze.Progress) {
	s.mu.Lock()
	defer s.mu.Unlock()
	run := s.runs[id]
	if run == nil {
		return
	}
	event.Detail = report.Clean(report.Redact(event.Detail), 240)
	run.Events = append(run.Events, event)
	if len(run.Events) > 150 {
		run.Events = run.Events[len(run.Events)-150:]
	}
	if event.Total > 0 {
		run.Processed = event.Processed
		run.Total = event.Total
	}
	if event.ModuleID != "ai-review" {
		run.Findings = event.Findings
	}
	for i := range run.Modules {
		module := &run.Modules[i]
		if module.ID != event.ModuleID {
			continue
		}
		module.Detail = event.Detail
		if event.State == "running" {
			module.State = "running"
			if module.StartedAt.IsZero() {
				module.StartedAt = event.At
			}
		} else if event.State == "completed" {
			module.Completed++
			module.State = "completed"
			module.FinishedAt = event.At
		} else if event.State == "failed" {
			module.Errors++
			module.State = "failed"
			module.FinishedAt = event.At
		}
	}
}
func (s *Server) startRun(inputs []analyze.Input, options analyze.Options) (*Run, error) {
	return s.startRunMode(inputs, options, "evidence")
}
func (s *Server) startRunMode(inputs []analyze.Input, options analyze.Options, mode string) (*Run, error) {
	if mode != "evidence" && mode != "local-lab" {
		return nil, errors.New("choose saved evidence or a local lab check")
	}
	total := len(inputs)
	if mode == "local-lab" {
		target, err := localLabURL(options.BaseURL)
		if err != nil {
			return nil, err
		}
		options.BaseURL = target.String()
		options.Scope.Include = []string{target.Hostname()}
		options.Scope.Exclude = nil
		size := 0
		for _, input := range inputs {
			size += len(input.Data)
		}
		if size > analyze.MaxTotalBytes-analyze.MaxFileBytes {
			return nil, errors.New("local lab checks accept at most 24 MiB of additional evidence")
		}
		total++
	}
	if err := analyze.ValidateScope(options.Scope); err != nil {
		return nil, err
	}
	select {
	case s.work <- struct{}{}:
	default:
		return nil, errors.New("an analysis is already running")
	}
	s.mu.Lock()
	run := s.newRunLocked(options.Scope.Name, mode, total)
	if run == nil {
		s.mu.Unlock()
		<-s.work
		return nil, errors.New("could not create analysis ID")
	}
	run.Status = "running"
	if mode == "local-lab" {
		run.Target = options.BaseURL
	}
	s.activeRunID = run.ID
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	s.cancels[run.ID] = cancel
	if err := s.persistLocked(); err != nil {
		delete(s.runs, run.ID)
		s.runOrder = s.runOrder[1:]
		delete(s.cancels, run.ID)
		s.activeRunID = ""
		cancel()
		s.mu.Unlock()
		<-s.work
		return nil, errors.New("could not save the new run; check workspace permissions")
	}
	initial := copyRun(run, false)
	s.mu.Unlock()
	s.progress(run.ID, analyze.Progress{At: time.Now().UTC(), ModuleID: "ingestion", State: "completed", Detail: "Validated evidence intake", Total: total})
	go func() {
		defer func() { cancel(); <-s.work }()
		options.Progress = func(event analyze.Progress) { s.progress(run.ID, event) }
		var result report.Report
		var err error
		if mode == "local-lab" {
			var captured analyze.Input
			captured, err = captureLocalLab(ctx, options.BaseURL, options.Progress)
			if err == nil {
				inputs = append([]analyze.Input{captured}, inputs...)
			}
		}
		if err == nil {
			result, err = analyze.AnalyzeContext(ctx, inputs, options)
		}
		if err == nil && mode == "local-lab" {
			result.Notes[0] = "Local lab check: one ordinary GET of " + options.BaseURL + " supplied the captured HTTP document."
			result.Notes = append(result.Notes, "No linked scripts, API endpoints or exploit payloads were requested. Additional source files, if any, were supplied by the reviewer.")
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		current := s.runs[run.ID]
		delete(s.cancels, run.ID)
		s.activeRunID = ""
		if current == nil {
			return
		}
		current.FinishedAt = time.Now().UTC()
		switch {
		case ctx.Err() != nil:
			current.Status = "cancelled"
			current.Error = "Analysis stopped before completion. Start a new run to reassess the evidence."
		case err != nil:
			current.Status = "failed"
			current.Error = report.Clean(report.Redact(err.Error()), 500)
		default:
			current.Status = "completed"
			if len(result.Errors) > 0 {
				current.Status = "completed_with_errors"
			}
			current.Processed = len(inputs)
			current.Findings = len(result.Findings)
			value := result.Copy()
			current.Report = &value
			s.currentRunID = run.ID
			s.current = &value
		}
		for i := range current.Modules {
			module := &current.Modules[i]
			if module.State == "queued" {
				if current.Status == "failed" || current.Status == "cancelled" {
					module.State = "not_run"
					module.Detail = "Analysis stopped before this module started. Inspect the run error."
				} else {
					module.State = "not_applicable"
					module.Detail = unusedModuleReason(module.ID, mode)
				}
			}
			if module.State == "running" {
				module.State = current.Status
			}
			if module.Errors > 0 && current.Status == "completed_with_errors" {
				module.State = "completed_with_errors"
			}
		}
		if err = s.persistLocked(); err != nil {
			current.Error = "Autosave failed. Export the report before closing the workspace."
		}
	}()
	return initial, nil
}
func (s *Server) commitNew(value report.Report, mode string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	previousID := s.currentRunID
	run := s.newRunLocked(value.Project, mode, len(value.Artifacts))
	if run == nil {
		return errors.New("could not create analysis ID")
	}
	run.Status = "completed"
	run.FinishedAt = time.Now().UTC()
	run.Processed = run.Total
	run.Findings = len(value.Findings)
	if len(value.Errors) > 0 {
		run.Status = "completed_with_errors"
	}
	for i := range run.Modules {
		run.Modules[i].State = "not_run"
		run.Modules[i].Detail = unusedModuleReason(run.Modules[i].ID, mode)
	}
	s.currentRunID = run.ID
	if err := s.commitLocked(value); err != nil {
		s.currentRunID = previousID
		delete(s.runs, run.ID)
		s.runOrder = s.runOrder[1:]
		return err
	}
	return nil
}

func (s *Server) persistLocked() error {
	if s.workspace == "" {
		return nil
	}
	for {
		document := workspaceDocument{Schema: workspaceSchema, CurrentRun: s.currentRunID, Runs: []*Run{}}
		for _, id := range s.runOrder {
			if run := s.runs[id]; run != nil {
				document.Runs = append(document.Runs, run)
			}
		}
		data, err := json.Marshal(document)
		if err != nil {
			return err
		}
		if len(data) <= maxWorkspaceBytes {
			return report.WritePrivateFile(s.workspace, data, true, maxWorkspaceBytes)
		}
		if !s.pruneOldestLocked() {
			return errors.New("workspace exceeds size limit")
		}
	}
}

func readWorkspace(name string) (*workspaceDocument, error) {
	if name == "" {
		return nil, nil
	}
	data, err := analyze.ReadBounded(name, maxWorkspaceBytes)
	if err != nil {
		return nil, err
	}
	var header struct {
		Schema string `json:"workspace_schema"`
	}
	if json.Unmarshal(data, &header) != nil {
		return nil, errors.New("invalid workspace JSON")
	}
	if header.Schema == "" {
		value, err := report.Decode(strings.NewReader(string(data)))
		if err != nil {
			return nil, err
		}
		run := &Run{ID: report.Digest("legacy-workspace:" + name)[:32], Name: value.Project, Mode: "restored", Status: "completed", StartedAt: value.GeneratedAt, FinishedAt: value.GeneratedAt, Processed: len(value.Artifacts), Total: len(value.Artifacts), Findings: len(value.Findings), Modules: []ModuleState{}, Events: []analyze.Progress{}, Report: &value}
		return &workspaceDocument{Schema: workspaceSchema, CurrentRun: run.ID, Runs: []*Run{run}}, nil
	}
	if header.Schema != workspaceSchema {
		return nil, errors.New("unsupported workspace schema")
	}
	var document workspaceDocument
	if json.Unmarshal(data, &document) != nil || len(document.Runs) > 20 {
		return nil, errors.New("invalid workspace history")
	}
	seen := map[string]bool{}
	for _, run := range document.Runs {
		if run == nil || !validRunID(run.ID) || seen[run.ID] || len(run.Modules) > 30 || len(run.Events) > 150 {
			return nil, errors.New("invalid workspace run")
		}
		seen[run.ID] = true
		run.Name = report.Clean(report.Redact(run.Name), 160)
		run.Error = report.Clean(report.Redact(run.Error), 500)
		if run.Target != "" {
			if run.Mode == "local-lab" {
				target, err := localLabURL(run.Target)
				if err != nil {
					return nil, errors.New("invalid saved local lab target")
				}
				run.Target = target.String()
			} else {
				run.Target = report.Clean(report.Redact(run.Target), 2048)
			}
		}
		switch run.Mode {
		case "evidence", "local-lab", "active-scan", "sample", "import", "opened-report", "restored":
		default:
			run.Mode = "restored"
		}
		switch run.Status {
		case "completed", "completed_with_errors", "failed", "cancelled", "interrupted", "running", "queued", "cancelling":
		default:
			return nil, errors.New("invalid workspace status")
		}
		if run.Status == "running" || run.Status == "queued" || run.Status == "cancelling" {
			run.Status = "interrupted"
			run.Error = "The workspace closed before this analysis finished."
		}
		known := map[string]analyze.Module{}
		for _, module := range analyze.Modules() {
			known[module.ID] = module
		}
		for i := range run.Modules {
			module := &run.Modules[i]
			canonical, ok := known[module.ID]
			if !ok {
				return nil, errors.New("unknown workspace module")
			}
			module.Module = canonical
			module.Detail = report.Clean(report.Redact(module.Detail), 240)
			module.State = cleanModuleState(module.State)
		}
		for i := range run.Events {
			event := &run.Events[i]
			if _, ok := known[event.ModuleID]; !ok {
				return nil, errors.New("unknown workspace event module")
			}
			event.Detail = report.Clean(report.Redact(event.Detail), 240)
			event.State = cleanModuleState(event.State)
		}
		if run.Report != nil {
			raw, _ := json.Marshal(run.Report)
			value, err := report.Decode(strings.NewReader(string(raw)))
			if err != nil {
				return nil, err
			}
			run.Report = &value
		}
	}
	return &document, nil
}
func cleanModuleState(value string) string {
	switch value {
	case "running", "completed", "completed_with_errors", "failed", "cancelled", "skipped", "interrupted", "progress", "not_applicable", "not_run", "disabled":
		return value
	}
	return "queued"
}
func validRunID(id string) bool {
	if len(id) != 32 {
		return false
	}
	for _, c := range id {
		if !strings.ContainsRune("0123456789abcdef", c) {
			return false
		}
	}
	return true
}
func (s *Server) runEndpoint(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimPrefix(r.URL.Path, "/api/runs")
	if path == "" && r.Method == "GET" {
		s.mu.RLock()
		runs := []*Run{}
		for _, id := range s.runOrder {
			if run := s.runs[id]; run != nil {
				runs = append(runs, copyRun(run, false))
			}
		}
		s.mu.RUnlock()
		s.json(w, runs)
		return
	}
	parts := strings.Split(strings.Trim(path, "/"), "/")
	if len(parts) == 0 || !validRunID(parts[0]) {
		http.NotFound(w, r)
		return
	}
	id := parts[0]
	s.mu.Lock()
	run := s.runs[id]
	if run == nil {
		s.mu.Unlock()
		http.NotFound(w, r)
		return
	}
	if len(parts) == 1 && r.Method == "GET" {
		copy := copyRun(run, true)
		s.mu.Unlock()
		s.json(w, copy)
		return
	}
	if len(parts) == 2 && parts[1] == "cancel" && r.Method == "POST" {
		if cancel := s.cancels[id]; cancel != nil {
			run.Status = "cancelling"
			cancel()
		}
		copy := copyRun(run, false)
		s.mu.Unlock()
		s.json(w, copy)
		return
	}
	if len(parts) == 2 && parts[1] == "select" && r.Method == "POST" {
		if run.Report == nil {
			s.mu.Unlock()
			s.fail(w, "this run has no completed report", http.StatusConflict)
			return
		}
		value := run.Report.Copy()
		previous, previousID := s.current, s.currentRunID
		s.current = &value
		s.currentRunID = id
		err := s.persistLocked()
		if err != nil {
			s.current, s.currentRunID = previous, previousID
		}
		s.mu.Unlock()
		if err != nil {
			s.fail(w, "could not save workspace selection", http.StatusInternalServerError)
			return
		}
		s.json(w, value)
		return
	}
	s.mu.Unlock()
	http.NotFound(w, r)
}
