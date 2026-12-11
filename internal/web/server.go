package web

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/erennuygun/scannator/internal/analyze"
	"github.com/erennuygun/scannator/internal/report"
)

//go:embed static/*
var assets embed.FS

type Server struct {
	http         *http.Server
	listener     net.Listener
	host         string
	origin       string
	token        string
	version      string
	mu           sync.RWMutex
	current      *report.Report
	workspace    string
	work         chan struct{}
	runs         map[string]*Run
	runOrder     []string
	currentRunID string
	activeRunID  string
	cancels      map[string]context.CancelFunc
	ai           aiSettings
	aiPreviews   map[string]*aiPreview
}

func Start(address, version string, initial *report.Report) (*Server, error) {
	return StartWorkspace(address, version, initial, "")
}

func StartWorkspace(address, version string, initial *report.Report, workspace string) (*Server, error) {
	var stored *workspaceDocument
	if workspace != "" {
		if initial != nil {
			return nil, errors.New("--report and --workspace are separate modes; import a report after opening a workspace")
		}
		if info, err := os.Lstat(workspace); err == nil {
			if !info.Mode().IsRegular() {
				return nil, errors.New("workspace must be a regular file")
			}
			stored, err = readWorkspace(workspace)
			if err != nil {
				return nil, errors.New("saved workspace is invalid; move it aside or choose another workspace path")
			}
		} else if !os.IsNotExist(err) {
			return nil, errors.New("could not inspect workspace")
		}
	}

	host, _, err := net.SplitHostPort(address)
	if err != nil || host != "127.0.0.1" {
		return nil, errors.New("the dashboard must bind to 127.0.0.1")
	}
	listener, err := net.Listen("tcp4", address)
	if err != nil {
		return nil, errors.New("could not open the local dashboard port")
	}
	token := make([]byte, 32)
	if _, err = rand.Read(token); err != nil {
		listener.Close()
		return nil, err
	}
	s := &Server{listener: listener, host: listener.Addr().String(), token: hex.EncodeToString(token), version: version, workspace: workspace, work: make(chan struct{}, 1)}
	s.origin = "http://" + s.host
	s.runs = make(map[string]*Run)
	s.cancels = make(map[string]context.CancelFunc)
	if stored != nil {
		for _, run := range stored.Runs {
			s.runs[run.ID] = run
			s.runOrder = append(s.runOrder, run.ID)
		}
		s.currentRunID = stored.CurrentRun
		if run := s.runs[s.currentRunID]; run != nil && run.Report != nil {
			copy := run.Report.Copy()
			s.current = &copy
		}
		if s.current == nil {
			for _, id := range s.runOrder {
				if run := s.runs[id]; run.Report != nil {
					copy := run.Report.Copy()
					s.current = &copy
					s.currentRunID = id
					break
				}
			}
		}
	}
	if initial != nil {
		copy := initial.Copy()
		s.current = &copy
		run := s.newRunLocked(copy.Project, "opened-report", len(copy.Artifacts))
		if run != nil {
			run.Report = &copy
			run.Status = "completed"
			run.Processed = run.Total
			run.Findings = len(copy.Findings)
			run.FinishedAt = time.Now().UTC()
			for i := range run.Modules {
				run.Modules[i].State = "skipped"
			}
			s.currentRunID = run.ID
		}
	}
	s.http = &http.Server{Handler: http.HandlerFunc(s.handle), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 120 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 32 << 10}
	go func() { _ = s.http.Serve(listener) }()
	return s, nil
}

func (s *Server) URL() string { return s.origin + "/#session=" + s.token }
func (s *Server) Close(ctx context.Context) error {
	s.mu.Lock()
	for _, cancel := range s.cancels {
		cancel()
	}
	s.mu.Unlock()
	return s.http.Shutdown(ctx)
}

func (s *Server) handle(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Cross-Origin-Resource-Policy", "same-origin")
	w.Header().Set("Cross-Origin-Opener-Policy", "same-origin")
	w.Header().Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
	if r.Host != s.host {
		http.Error(w, "invalid host", http.StatusForbidden)
		return
	}
	if origin := r.Header.Get("Origin"); origin != "" && origin != s.origin {
		http.Error(w, "invalid origin", http.StatusForbidden)
		return
	}
	if strings.HasPrefix(r.URL.Path, "/api/") {
		provided := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if subtle.ConstantTimeCompare([]byte(provided), []byte(s.token)) != 1 {
			http.Error(w, "session required", http.StatusUnauthorized)
			return
		}
		if r.Method != "GET" && r.Header.Get("Origin") != s.origin {
			http.Error(w, "same-origin request required", http.StatusForbidden)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/api/runs") {
			s.runEndpoint(w, r)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/api/scan") {
			s.scanEndpoint(w, r)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/api/ai/") {
			s.aiEndpoint(w, r)
			return
		}
		switch {
		case r.URL.Path == "/api/jobs" && r.Method == "POST":
			s.analyze(w, r, true)
			return
		case r.URL.Path == "/api/meta" && r.Method == "GET":
			s.mu.RLock()
			current, active := s.currentRunID, s.activeRunID
			s.mu.RUnlock()
			s.json(w, map[string]any{"version": s.version, "autosave": s.workspace != "", "current_run": current, "active_run": active, "rules": analyze.Rules(), "modules": analyze.Modules(), "checklist": analyze.Checklist(), "limits": map[string]int{"file_bytes": analyze.MaxFileBytes, "total_bytes": analyze.MaxTotalBytes, "files": analyze.MaxFiles}})
			return
		case r.URL.Path == "/api/report" && r.Method == "GET":
			s.json(w, s.snapshot())
			return
		case r.URL.Path == "/api/demo" && r.Method == "POST":
			demo, err := demoReport()
			if err != nil {
				s.fail(w, "sample workspace unavailable", http.StatusInternalServerError)
				return
			}
			if err = s.commitNew(demo, "sample"); err != nil {
				s.fail(w, "could not save the workspace", http.StatusInternalServerError)
				return
			}
			s.json(w, demo)
			return
		case r.URL.Path == "/api/analyze" && r.Method == "POST":
			s.analyze(w, r, false)
			return
		case r.URL.Path == "/api/load" && r.Method == "POST":
			loaded, err := report.Decode(http.MaxBytesReader(w, r.Body, report.MaxReportBytes))
			if err != nil {
				s.fail(w, err.Error(), http.StatusBadRequest)
				return
			}
			if err = s.commitNew(loaded, "import"); err != nil {
				s.fail(w, "could not save the workspace", http.StatusInternalServerError)
				return
			}
			s.json(w, loaded)
			return
		case r.URL.Path == "/api/triage" && r.Method == "POST":
			s.triage(w, r)
			return
		case r.URL.Path == "/api/export" && r.Method == "GET":
			s.export(w, r)
			return
		default:
			http.NotFound(w, r)
			return
		}
	}
	if r.Method != "GET" {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	name := map[string]string{"/": "index.html", "/app.js": "app.js", "/style.css": "style.css"}[r.URL.Path]
	if name == "" {
		http.NotFound(w, r)
		return
	}
	data, err := assets.ReadFile("static/" + name)
	if err != nil {
		http.Error(w, "resource unavailable", http.StatusInternalServerError)
		return
	}
	kind := map[string]string{"index.html": "text/html; charset=utf-8", "app.js": "text/javascript; charset=utf-8", "style.css": "text/css; charset=utf-8"}[name]
	w.Header().Set("Content-Type", kind)
	_, _ = w.Write(data)
}

func (s *Server) snapshot() *report.Report {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.current == nil {
		return nil
	}
	copy := s.current.Copy()
	return &copy
}

func (s *Server) commit(value report.Report) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.commitLocked(value)
}
func (s *Server) commitLocked(value report.Report) error {
	copy := value.Copy()
	copy.Finalize()
	previous := s.current
	var previousRun *report.Report
	if run := s.runs[s.currentRunID]; run != nil {
		previousRun = run.Report
		run.Report = &copy
		run.Findings = len(copy.Findings)
	}
	s.current = &copy
	if err := s.persistLocked(); err != nil {
		s.current = previous
		if run := s.runs[s.currentRunID]; run != nil {
			run.Report = previousRun
		}
		return err
	}
	return nil
}

func (s *Server) json(w http.ResponseWriter, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(value)
}
func (s *Server) fail(w http.ResponseWriter, message string, status int) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": message})
}

func (s *Server) analyze(w http.ResponseWriter, r *http.Request, async bool) {
	if !async {
		select {
		case s.work <- struct{}{}:
			defer func() { <-s.work }()
		default:
			s.fail(w, "an analysis is already running", http.StatusConflict)
			return
		}
	}
	r.Body = http.MaxBytesReader(w, r.Body, analyze.MaxTotalBytes+(1<<20))
	reader, err := r.MultipartReader()
	if err != nil {
		s.fail(w, "expected multipart form data", http.StatusBadRequest)
		return
	}
	var inputs []analyze.Input
	var options analyze.Options
	mode := "evidence"
	total := 0
	fields := 0
	for {
		part, err := reader.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			s.fail(w, "upload could not be read within size limit", http.StatusBadRequest)
			return
		}
		if part.FileName() != "" {
			if part.FormName() != "files" || len(inputs) >= analyze.MaxFiles {
				part.Close()
				s.fail(w, "invalid or excessive uploaded files", http.StatusBadRequest)
				return
			}
			data, err := io.ReadAll(io.LimitReader(part, analyze.MaxFileBytes+1))
			part.Close()
			total += len(data)
			if err != nil || len(data) > analyze.MaxFileBytes || total > analyze.MaxTotalBytes {
				s.fail(w, "upload exceeds artifact limits", http.StatusRequestEntityTooLarge)
				return
			}
			name := filepath.Base(strings.ReplaceAll(part.FileName(), "\\", "/"))
			inputs = append(inputs, analyze.Input{Name: name, Data: data})
		} else {
			fields++
			if fields > 3 {
				part.Close()
				s.fail(w, "too many form fields", http.StatusBadRequest)
				return
			}
			data, err := io.ReadAll(io.LimitReader(part, 65537))
			part.Close()
			if err != nil || len(data) > 65536 {
				s.fail(w, "form field exceeds size limit", http.StatusBadRequest)
				return
			}
			switch part.FormName() {
			case "scope":
				if json.Unmarshal(data, &options.Scope) != nil {
					s.fail(w, "invalid scope", http.StatusBadRequest)
					return
				}
			case "base_url":
				options.BaseURL = string(data)
			case "mode":
				mode = string(data)
			default:
				s.fail(w, "unknown form field", http.StatusBadRequest)
				return
			}
		}
	}
	if async {
		run, err := s.startRunMode(inputs, options, mode)
		if err != nil {
			s.fail(w, err.Error(), http.StatusConflict)
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusAccepted)
		s.json(w, run)
		return
	}
	if mode != "evidence" {
		s.fail(w, "local lab checks use the asynchronous jobs endpoint", http.StatusBadRequest)
		return
	}
	result, err := analyze.Analyze(inputs, options)
	if err != nil {
		s.fail(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err = s.commitNew(result, "evidence"); err != nil {
		s.fail(w, "could not save the workspace", http.StatusInternalServerError)
		return
	}
	s.json(w, result)
}

func (s *Server) triage(w http.ResponseWriter, r *http.Request) {
	var change struct {
		ID           string `json:"id"`
		Status       string `json:"status"`
		Note         string `json:"note"`
		Verification string `json:"verification"`
	}
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10))
	d.DisallowUnknownFields()
	if d.Decode(&change) != nil || !report.ValidStatus(change.Status) || !report.ValidVerification(change.Verification) || len(change.Note) > 1000 {
		s.fail(w, "invalid triage update", http.StatusBadRequest)
		return
	}
	if d.Decode(new(any)) != io.EOF {
		s.fail(w, "unexpected trailing data", http.StatusBadRequest)
		return
	}
	s.mu.Lock()
	if s.current == nil {
		s.mu.Unlock()
		s.fail(w, "no report loaded", http.StatusConflict)
		return
	}
	copy := s.current.Copy()
	found := false
	for i := range copy.Findings {
		if copy.Findings[i].ID == change.ID {
			report.AuditFinding(&copy.Findings[i], change.Status, change.Verification, change.Note, "manual_review")
			found = true
			break
		}
	}
	if !found {
		s.mu.Unlock()
		s.fail(w, "finding not found", http.StatusNotFound)
		return
	}
	if err := s.commitLocked(copy); err != nil {
		s.mu.Unlock()
		s.fail(w, "could not save the workspace", http.StatusInternalServerError)
		return
	}
	s.mu.Unlock()
	s.json(w, copy)
}

func (s *Server) export(w http.ResponseWriter, r *http.Request) {
	current := s.snapshot()
	if current == nil {
		s.fail(w, "no report loaded", http.StatusConflict)
		return
	}
	format := r.URL.Query().Get("format")
	if format == "" {
		format = "json"
	}
	kind := map[string]string{"json": "application/json", "md": "text/markdown; charset=utf-8", "html": "text/html; charset=utf-8", "sarif": "application/sarif+json"}[format]
	if kind == "" {
		s.fail(w, "unsupported format", http.StatusBadRequest)
		return
	}
	data, err := report.Encode(*current, format)
	if err != nil {
		s.fail(w, "could not encode report", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", kind)
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=\"scannator-report.%s\"", format))
	_, _ = w.Write(data)
}
