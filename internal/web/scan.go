package web

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/erennuygun/scannator/internal/analyze"
	"github.com/erennuygun/scannator/internal/report"
	"github.com/erennuygun/scannator/internal/scan"
)

type scanRequest struct {
	Target      string   `json:"target"`
	Project     string   `json:"project"`
	Profile     string   `json:"profile"`
	Modules     []string `json:"modules"`
	Tools       []string `json:"tools"`
	Ports       []int    `json:"ports"`
	MaxPages    int      `json:"max_pages"`
	MaxRequests int      `json:"max_requests"`
	UseAI       bool     `json:"use_ai"`
	Confirm     bool     `json:"confirm"`
}

func (r scanRequest) options() (scan.Options, error) {
	options := scan.Options{
		Target: r.Target, Project: r.Project, Profile: r.Profile,
		Tools: append([]string{}, r.Tools...), Ports: append([]int{}, r.Ports...),
		MaxPages: r.MaxPages, MaxRequests: r.MaxRequests,
		NVDKey: os.Getenv("NVD_API_KEY"),
	}
	if options.Profile == "" {
		options.Profile = "standard"
	}
	modules := map[string]bool{}
	for _, module := range r.Modules {
		modules[strings.ToLower(strings.TrimSpace(module))] = true
	}
	if len(modules) == 0 {
		options.EnableDNS, options.EnablePorts, options.EnableHTTP = true, true, true
		options.EnableTLS, options.EnableTech, options.EnableContent = true, true, true
		options.EnableExternal, options.EnableVuln = true, true
	} else {
		options.EnableDNS = modules["dns"]
		options.EnablePorts = modules["ports"]
		options.EnableHTTP = modules["http"]
		options.EnableTLS = modules["tls"]
		options.EnableTech = modules["tech"]
		options.EnableContent = modules["content"]
		options.EnableExternal = modules["external"]
		options.EnableVuln = modules["vuln"]
	}
	if !options.EnableDNS && !options.EnablePorts && !options.EnableHTTP && !options.EnableTLS && !options.EnableTech && !options.EnableContent && !options.EnableExternal && !options.EnableVuln {
		return options, errors.New("select at least one scan module")
	}
	if len(options.Ports) > 2000 {
		return options, errors.New("at most 2,000 ports may be selected")
	}
	for _, port := range options.Ports {
		if port < 1 || port > 65535 {
			return options, errors.New("ports must be between 1 and 65535")
		}
	}
	if options.MaxPages < 0 || options.MaxPages > 100 || options.MaxRequests < 0 || options.MaxRequests > 2000 {
		return options, errors.New("page or request budget is out of range")
	}
	if len(r.Tools) > 16 {
		return options, errors.New("too many external tools selected")
	}
	return options, nil
}

// scanEndpoint serves active-scan discovery, planning and execution.
func (s *Server) scanEndpoint(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.URL.Path == "/api/scan/tools" && r.Method == "GET":
		s.json(w, map[string]any{
			"tools":         scan.AvailableTools(),
			"profiles":      []map[string]string{{"id": "quick", "name": "Quick", "description": "Small port and path set, five crawl pages."}, {"id": "standard", "name": "Standard", "description": "Common service ports, 25 crawl pages, well-known paths."}, {"id": "deep", "name": "Deep", "description": "Ports 1-1024 plus common high ports, 60 crawl pages, extended paths."}},
			"default_tools": scan.SelectedToolIDs(),
		})
	case r.URL.Path == "/api/scan/plan" && r.Method == "POST":
		s.planScan(w, r)
	case r.URL.Path == "/api/scan" && r.Method == "POST":
		s.startScan(w, r)
	default:
		http.NotFound(w, r)
	}
}

type aiScanReview struct {
	Verdict         string   `json:"verdict"`
	Summary         string   `json:"summary"`
	Recommendations []string `json:"recommendations"`
	Steps           []string `json:"steps"`
	Model           string   `json:"model"`
}

const scanPlanSystem = "You review a proposed authorized web security scan before it starts. Judge whether the target, profile, modules and external tools are proportionate. Return only JSON: {\"verdict\":\"proceed|caution|hold\",\"summary\":\"brief assessment\",\"recommendations\":[\"short actionable item\"],\"steps\":[\"short ordered step\"]}. Use caution for production hosts, broad port scans or intrusive tools. Use hold only when authorization or scope is clearly missing. Never claim the scan has already run. No tools, URLs, payloads or execution instructions."

func (s *Server) planScan(w http.ResponseWriter, r *http.Request) {
	var input scanRequest
	if decodeSmall(w, r, &input) != nil {
		s.fail(w, "invalid scan plan request", http.StatusBadRequest)
		return
	}
	options, err := input.options()
	if err != nil {
		s.fail(w, err.Error(), http.StatusBadRequest)
		return
	}
	plan := scan.BuildPlan(options)
	if plan.Verdict == "invalid" {
		s.fail(w, plan.Notes[0], http.StatusBadRequest)
		return
	}
	response := map[string]any{"plan": plan}
	if input.UseAI {
		s.mu.RLock()
		config := s.ai
		s.mu.RUnlock()
		if config.Enabled {
			review, err := s.reviewScanPlan(r.Context(), config, plan)
			if err != nil {
				response["ai_error"] = err.Error()
			} else {
				response["ai"] = review
			}
		}
	}
	s.json(w, response)
}

func (s *Server) reviewScanPlan(ctx context.Context, config aiSettings, plan scan.Plan) (*aiScanReview, error) {
	payload := map[string]any{
		"target_host": plan.Host, "scheme": schemeOf(plan.Target), "profile": plan.Profile,
		"modules": plan.Modules, "external_tools": plan.Tools, "estimated_requests": plan.EstimatedRequests,
		"tcp_ports": plan.PortCount, "sample_paths": plan.ContentPathCount, "intrusive": plan.Intrusive,
		"local_notes": plan.Notes,
	}
	data, _ := json.Marshal(payload)
	content, err := completeAI(ctx, config, scanPlanSystem, string(data))
	if err != nil {
		return nil, err
	}
	var review aiScanReview
	if json.Unmarshal([]byte(content), &review) != nil {
		return nil, errors.New("AI plan response did not match the expected schema")
	}
	review.Verdict = normalizeVerdict(review.Verdict)
	review.Summary = report.Clean(report.Redact(review.Summary), 1200)
	review.Model = report.Clean(report.Redact(config.Model), 120)
	review.Recommendations = boundedStrings(review.Recommendations, 10, 400)
	review.Steps = boundedStrings(review.Steps, 12, 300)
	if strings.TrimSpace(review.Summary) == "" {
		review.Summary = "The configured model returned an empty assessment."
	}
	return &review, nil
}

func schemeOf(raw string) string {
	if strings.HasPrefix(strings.ToLower(raw), "https://") {
		return "https"
	}
	return "http"
}

func normalizeVerdict(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "proceed", "caution", "hold":
		return strings.ToLower(strings.TrimSpace(value))
	}
	return "caution"
}

func boundedStrings(values []string, count, limit int) []string {
	result := make([]string, 0, len(values))
	for _, value := range values {
		value = report.Clean(report.Redact(value), limit)
		if strings.TrimSpace(value) == "" {
			continue
		}
		result = append(result, value)
		if len(result) >= count {
			break
		}
	}
	return result
}

func (s *Server) startScan(w http.ResponseWriter, r *http.Request) {
	var input scanRequest
	if decodeSmall(w, r, &input) != nil {
		s.fail(w, "invalid scan request", http.StatusBadRequest)
		return
	}
	if !input.Confirm {
		s.fail(w, "review the plan and confirm that active scanning is authorized", http.StatusBadRequest)
		return
	}
	options, err := input.options()
	if err != nil {
		s.fail(w, err.Error(), http.StatusBadRequest)
		return
	}
	plan := scan.BuildPlan(options)
	if plan.Verdict == "invalid" {
		s.fail(w, plan.Notes[0], http.StatusBadRequest)
		return
	}
	run, err := s.startScanRun(options, plan)
	if err != nil {
		s.fail(w, err.Error(), http.StatusConflict)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusAccepted)
	s.json(w, run)
}

func (s *Server) startScanRun(options scan.Options, plan scan.Plan) (*Run, error) {
	select {
	case s.work <- struct{}{}:
	default:
		return nil, errors.New("an analysis is already running")
	}
	s.mu.Lock()
	name := options.Project
	if strings.TrimSpace(name) == "" {
		name = plan.Host
	}
	total := plan.EstimatedRequests
	if total < 1 {
		total = 1
	}
	run := s.newRunLocked(name, "active-scan", total)
	if run == nil {
		s.mu.Unlock()
		<-s.work
		return nil, errors.New("could not create scan ID")
	}
	run.Status = "running"
	run.Target = plan.Target
	s.activeRunID = run.ID
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	s.cancels[run.ID] = cancel
	if err := s.persistLocked(); err != nil {
		delete(s.runs, run.ID)
		s.runOrder = s.runOrder[1:]
		delete(s.cancels, run.ID)
		s.activeRunID = ""
		cancel()
		s.mu.Unlock()
		<-s.work
		return nil, errors.New("could not save the new scan; check workspace permissions")
	}
	initial := copyRun(run, false)
	s.mu.Unlock()
	s.progress(run.ID, analyze.Progress{At: time.Now().UTC(), ModuleID: "scan-plan", State: "completed", Detail: "Active scan started after plan confirmation", Total: total})
	go func() {
		defer func() { cancel(); <-s.work }()
		options.Progress = func(event analyze.Progress) {
			if event.Total < total {
				event.Total = total
			}
			s.progress(run.ID, event)
		}
		result, err := scan.Run(ctx, options)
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
		case ctx.Err() == context.DeadlineExceeded:
			current.Status = "failed"
			current.Error = "The active scan exceeded the 15 minute limit. Review partial module activity and retry with a smaller profile."
		case ctx.Err() != nil:
			current.Status = "cancelled"
			current.Error = "Active scan stopped before completion."
		case err != nil:
			current.Status = "failed"
			current.Error = report.Clean(report.Redact(err.Error()), 500)
		default:
			current.Status = "completed"
			if len(result.Report.Errors) > 0 {
				current.Status = "completed_with_errors"
			}
			current.Processed = total
			current.Total = total
			current.Findings = len(result.Report.Findings)
			value := result.Report.Copy()
			current.Report = &value
			s.currentRunID = run.ID
			s.current = &value
		}
		for i := range current.Modules {
			module := &current.Modules[i]
			if module.State == "queued" {
				if current.Status == "failed" || current.Status == "cancelled" {
					module.State = "not_run"
					module.Detail = "The scan stopped before this module started."
				} else {
					module.State = "not_applicable"
					module.Detail = unusedModuleReason(module.ID, "active-scan")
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
