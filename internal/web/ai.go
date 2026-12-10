package web

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/erennuygun/scannator/internal/analyze"
	"github.com/erennuygun/scannator/internal/report"
)

// Configuration and API keys live only in process memory, never in a workspace.
type aiSettings struct {
	Enabled    bool   `json:"enabled"`
	Provider   string `json:"provider"`
	Endpoint   string `json:"endpoint"`
	Model      string `json:"model"`
	Key        string `json:"api_key,omitempty"`
	ClearKey   bool   `json:"clear_key,omitempty"`
	Generation uint64 `json:"-"`
}
type aiPreview struct {
	ID                 string          `json:"id"`
	Destination        string          `json:"destination"`
	Payload            json.RawMessage `json:"payload"`
	Expires            time.Time       `json:"expires_at"`
	runID, fingerprint string
	generation         uint64
	ids                map[string]bool
}
type aiItem struct {
	ID            string `json:"id"`
	Type          string `json:"type"`
	CWE           string `json:"cwe,omitempty"`
	Severity      string `json:"severity"`
	EvidenceClass string `json:"evidence_class"`
}
type aiResult struct {
	ID         string `json:"id"`
	Assessment string `json:"assessment"`
	Confidence string `json:"confidence"`
	Reason     string `json:"reason"`
}

const aiSystem = "You provide cautious security triage advice on normalized indicator metadata only. No source, requests, responses or data-flow evidence is provided. Never claim to have tested or verified an issue. Use needs_review when evidence is insufficient; a pattern alone cannot establish a false positive or an exploitable flaw. Return only JSON: {\"reviews\":[{\"id\":\"provided ID\",\"assessment\":\"needs_review|likely_false_positive|plausible_issue\",\"confidence\":\"low|medium|high\",\"reason\":\"brief explanation and evidence needed\"}]}. Include each supplied ID exactly once. No tools, URLs, payloads or execution instructions."

func validateAI(config aiSettings) (aiSettings, error) {
	if !config.Enabled {
		return aiSettings{Generation: config.Generation}, nil
	}
	if config.Provider != "ollama" && config.Provider != "openai-compatible" && config.Provider != "codex-sdk" && config.Provider != "claude-sdk" {
		return config, errors.New("choose a supported AI provider")
	}
	endpoint, err := url.Parse(config.Endpoint)
	if err != nil || endpoint.Hostname() == "" || endpoint.User != nil || endpoint.RawQuery != "" || endpoint.Fragment != "" {
		return config, errors.New("provide a provider base URL without credentials, query or fragment")
	}
	if endpoint.Scheme != "https" {
		host := strings.ToLower(endpoint.Hostname())
		ip := net.ParseIP(host)
		if endpoint.Scheme != "http" || !(host == "localhost" || ip != nil && ip.IsLoopback()) {
			return config, errors.New("remote providers require HTTPS; HTTP is allowed only on loopback")
		}
	}
	if config.Provider == "codex-sdk" || config.Provider == "claude-sdk" {
		ip := net.ParseIP(endpoint.Hostname())
		if endpoint.Hostname() != "localhost" && !(ip != nil && ip.IsLoopback()) {
			return config, errors.New("SDK bridges must run on loopback")
		}
		if config.Key == "" {
			return config, errors.New("enter the session key printed by the local SDK bridge")
		}
	}
	if len(config.Endpoint) > 1000 || len(config.Model) > 120 || strings.TrimSpace(config.Model) == "" || strings.ContainsAny(config.Model, "\r\n") || len(config.Key) > 4096 || strings.ContainsAny(config.Key, "\r\n") {
		return config, errors.New("invalid model or API key")
	}
	endpoint.Path = strings.TrimRight(endpoint.Path, "/")
	endpoint.RawPath = ""
	config.Endpoint = endpoint.String()
	config.ClearKey = false
	return config, nil
}
func (s *Server) publicAI() any {
	config := s.ai
	return map[string]any{"enabled": config.Enabled, "provider": config.Provider, "endpoint": config.Endpoint, "model": config.Model, "has_key": config.Key != "", "memory_only": true}
}
func decodeSmall(w http.ResponseWriter, r *http.Request, value any) error {
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32<<10))
	d.DisallowUnknownFields()
	if err := d.Decode(value); err != nil {
		return errors.New("invalid request")
	}
	if d.Decode(new(any)) != io.EOF {
		return errors.New("unexpected trailing data")
	}
	return nil
}
func fingerprint(value *report.Report) string {
	raw, _ := json.Marshal(value)
	return report.Digest(string(raw))
}
func (s *Server) aiEndpoint(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.URL.Path == "/api/ai/test" && r.Method == "POST":
		s.testAI(w, r)
	case r.URL.Path == "/api/ai/settings" && r.Method == "GET":
		s.mu.RLock()
		value := s.publicAI()
		s.mu.RUnlock()
		s.json(w, value)
	case r.URL.Path == "/api/ai/settings" && r.Method == "POST":
		var config aiSettings
		if decodeSmall(w, r, &config) != nil {
			s.fail(w, "invalid AI settings", 400)
			return
		}
		s.mu.Lock()
		if config.Key == "" && !config.ClearKey && config.Endpoint == s.ai.Endpoint && config.Provider == s.ai.Provider {
			config.Key = s.ai.Key
		}
		config.Generation = s.ai.Generation + 1
		clean, err := validateAI(config)
		if err != nil {
			s.mu.Unlock()
			s.fail(w, err.Error(), 400)
			return
		}
		s.ai = clean
		s.aiPreviews = make(map[string]*aiPreview)
		value := s.publicAI()
		s.mu.Unlock()
		s.json(w, value)
	case r.URL.Path == "/api/ai/preview" && r.Method == "POST":
		var input struct {
			IDs []string `json:"ids"`
		}
		if decodeSmall(w, r, &input) != nil || len(input.IDs) == 0 || len(input.IDs) > 20 {
			s.fail(w, "choose between 1 and 20 findings", 400)
			return
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		if !s.ai.Enabled || s.current == nil {
			s.fail(w, "enable an AI provider and open a report first", 409)
			return
		}
		ids := map[string]bool{}
		items := []aiItem{}
		for _, id := range input.IDs {
			if ids[id] {
				continue
			}
			for _, f := range s.current.Findings {
				if f.ID != id {
					continue
				}
				// Only trusted catalog data crosses the provider boundary. No imported names,
				// notes, paths, domains, evidence text, matched values or user-controlled rules.
				kind := "Security review indicator"
				class := "static-pattern"
				if strings.HasPrefix(f.Rule, "import.") {
					kind = "Imported tool finding"
					class = "unverified-import"
				} else if f.CWE != "" {
					kind = f.CWE + " review indicator"
				}
				if strings.HasPrefix(f.Rule, "headers.") || strings.HasPrefix(f.Rule, "cookie.") {
					class = "captured-configuration"
				}
				items = append(items, aiItem{ID: id, Type: kind, CWE: f.CWE, Severity: report.Severity(f.Severity), EvidenceClass: class})
				ids[id] = true
				break
			}
		}
		if len(items) == 0 || len(ids) != len(uniqueStrings(input.IDs)) {
			s.fail(w, "one or more findings are unavailable", 404)
			return
		}
		data, _ := json.Marshal(items)
		body := map[string]any{"model": s.ai.Model, "messages": []map[string]string{{"role": "system", "content": aiSystem}, {"role": "user", "content": string(data)}}, "stream": false}
		destination := aiDestination(s.ai)
		if s.ai.Provider == "ollama" {
			destination = s.ai.Endpoint + "/api/chat"
			body["format"] = "json"
		} else {
			body["response_format"] = map[string]string{"type": "json_object"}
		}
		payload, _ := json.Marshal(body)
		raw := make([]byte, 16)
		if _, err := rand.Read(raw); err != nil {
			s.fail(w, "could not prepare preview", 500)
			return
		}
		preview := &aiPreview{ID: hex.EncodeToString(raw), Destination: destination, Payload: payload, Expires: time.Now().Add(5 * time.Minute), runID: s.currentRunID, fingerprint: fingerprint(s.current), generation: s.ai.Generation, ids: ids}
		if s.aiPreviews == nil || len(s.aiPreviews) >= 20 {
			s.aiPreviews = map[string]*aiPreview{}
		}
		s.aiPreviews[preview.ID] = preview
		s.json(w, preview)
	case r.URL.Path == "/api/ai/review" && r.Method == "POST":
		s.reviewAI(w, r)
	default:
		http.NotFound(w, r)
	}
}
func uniqueStrings(values []string) map[string]bool {
	result := map[string]bool{}
	for _, v := range values {
		result[v] = true
	}
	return result
}
func (s *Server) reviewAI(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Preview string `json:"preview_id"`
		Confirm bool   `json:"confirm_send"`
	}
	if decodeSmall(w, r, &input) != nil || !input.Confirm {
		s.fail(w, "review the payload and explicitly confirm sending it", 400)
		return
	}
	select {
	case s.work <- struct{}{}:
		defer func() { <-s.work }()
	default:
		s.fail(w, "another analysis or AI review is running", 409)
		return
	}
	s.mu.Lock()
	preview := s.aiPreviews[input.Preview]
	delete(s.aiPreviews, input.Preview)
	if preview == nil || !s.ai.Enabled || preview.generation != s.ai.Generation || preview.runID != s.currentRunID || preview.fingerprint != fingerprint(s.current) || time.Now().After(preview.Expires) {
		s.mu.Unlock()
		s.fail(w, "preview expired or the report changed; prepare another preview", 409)
		return
	}
	config := s.ai
	s.mu.Unlock()
	s.progress(preview.runID, analyze.Progress{At: time.Now().UTC(), ModuleID: "ai-review", State: "running", Detail: "Reviewing the explicitly approved metadata summary"})
	results, err := callAI(r.Context(), config, preview)
	state := "completed"
	if err != nil {
		state = "failed"
	}
	s.progress(preview.runID, analyze.Progress{At: time.Now().UTC(), ModuleID: "ai-review", State: state, Detail: "AI advisory request finished"})
	if err != nil {
		s.fail(w, err.Error(), 502)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.ai.Enabled || s.ai.Generation != preview.generation || s.currentRunID != preview.runID || fingerprint(s.current) != preview.fingerprint {
		s.fail(w, "report changed during review; advice was discarded", 409)
		return
	}
	copy := s.current.Copy()
	for i := range copy.Findings {
		f := &copy.Findings[i]
		for _, result := range results {
			if result.ID == f.ID {
				f.AIReview = &report.AIReview{Assessment: result.Assessment, Confidence: result.Confidence, Reason: report.Clean(report.Redact(result.Reason), 1200), Model: report.Clean(report.Redact(config.Model), 120), ReviewedAt: time.Now().UTC()}
				report.AuditFinding(f, "", "", f.Note, "ai_advisory")
			}
		}
	}
	if err := s.commitLocked(copy); err != nil {
		s.fail(w, "could not save AI advice", 500)
		return
	}
	s.json(w, copy)
}
func callAI(ctx context.Context, config aiSettings, preview *aiPreview) ([]aiResult, error) {
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "POST", preview.Destination, bytes.NewReader(preview.Payload))
	if err != nil {
		return nil, errors.New("invalid provider request")
	}
	req.Header.Set("Content-Type", "application/json")
	if config.Key != "" {
		req.Header.Set("Authorization", "Bearer "+config.Key)
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 90 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("provider redirects are blocked") }}
	response, err := client.Do(req)
	if err != nil {
		return nil, errors.New("AI provider could not be reached; verify its endpoint and model")
	}
	defer response.Body.Close()
	if response.StatusCode != 200 {
		return nil, errors.New("AI provider rejected the request; verify configuration and provider limits")
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, (1<<20)+1))
	if err != nil || len(raw) > 1<<20 {
		return nil, errors.New("AI response exceeds the size limit")
	}
	var envelope struct {
		Message struct {
			Content string `json:"content"`
		} `json:"message"`
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
	}
	if json.Unmarshal(raw, &envelope) != nil {
		return nil, errors.New("invalid AI response")
	}
	content := envelope.Message.Content
	if config.Provider != "ollama" && len(envelope.Choices) > 0 {
		content = envelope.Choices[0].Message.Content
	}
	var answer struct {
		Reviews []aiResult `json:"reviews"`
	}
	decoder := json.NewDecoder(strings.NewReader(content))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&answer) != nil || decoder.Decode(new(any)) != io.EOF || len(answer.Reviews) != len(preview.ids) {
		return nil, errors.New("AI response did not match the review schema")
	}
	seen := map[string]bool{}
	for _, item := range answer.Reviews {
		if !preview.ids[item.ID] || seen[item.ID] || len(item.Reason) > 1200 || strings.TrimSpace(item.Reason) == "" {
			return nil, errors.New("AI response contained invalid finding references")
		}
		if item.Assessment != "needs_review" && item.Assessment != "likely_false_positive" && item.Assessment != "plausible_issue" {
			return nil, errors.New("AI response contained an invalid assessment")
		}
		if item.Confidence != "low" && item.Confidence != "medium" && item.Confidence != "high" {
			return nil, errors.New("AI response contained an invalid confidence")
		}
		seen[item.ID] = true
	}
	return answer.Reviews, nil
}
