package web

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/erennuygun/scannator/internal/report"
)

func postJSON(t *testing.T, s *Server, token, path string, value any) *http.Response {
	t.Helper()
	data, _ := json.Marshal(value)
	return request(t, s, token, "POST", path, bytes.NewReader(data), s.origin)
}
func TestAIRequiresPreviewConsentAndNeverVerifies(t *testing.T) {
	s, token := testServer(t)
	document := report.New(report.Scope{Name: "PRIVATE_PROJECT", Include: []string{"private.example.test"}})
	document.Add(report.Finding{Rule: "source.dom-sink", Title: "PRIVATE_TITLE", Artifact: "private-file.js", URL: "https://private.example.test/", Evidence: "PRIVATE_EVIDENCE", Note: "PRIVATE_NOTE"})
	document.Finalize()
	if err := s.commitNew(document, "evidence"); err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int32
	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		data, _ := io.ReadAll(r.Body)
		for _, private := range []string{"PRIVATE_", "private.example.test", "private-file.js", "MEMORY_KEY"} {
			if bytes.Contains(data, []byte(private)) {
				t.Errorf("provider received private metadata: %s", private)
			}
		}
		if r.URL.Path != "/api/chat" || r.Header.Get("Authorization") != "Bearer MEMORY_KEY" {
			t.Error("provider request mismatch")
		}
		content := fmt.Sprintf("{\"reviews\":[{\"id\":%q,\"assessment\":\"needs_review\",\"confidence\":\"low\",\"reason\":\"Data-flow evidence is required.\"}]}", document.Findings[0].ID)
		_ = json.NewEncoder(w).Encode(map[string]any{"message": map[string]string{"content": content}})
	}))
	defer mock.Close()
	disabled := postJSON(t, s, token, "/api/ai/preview", map[string]any{"ids": []string{document.Findings[0].ID}})
	if disabled.StatusCode != 409 {
		t.Fatal("disabled AI accepted")
	}
	settings := postJSON(t, s, token, "/api/ai/settings", map[string]any{"enabled": true, "provider": "ollama", "endpoint": mock.URL, "model": "local-test", "api_key": "MEMORY_KEY"})
	data, _ := io.ReadAll(settings.Body)
	if settings.StatusCode != 200 || bytes.Contains(data, []byte("MEMORY_KEY")) {
		t.Fatal("key returned in public settings", string(data))
	}
	previewResponse := postJSON(t, s, token, "/api/ai/preview", map[string]any{"ids": []string{document.Findings[0].ID}})
	var preview aiPreview
	if json.NewDecoder(previewResponse.Body).Decode(&preview) != nil || preview.ID == "" {
		t.Fatal("missing preview")
	}
	if calls.Load() != 0 {
		t.Fatal("preview contacted provider")
	}
	response := postJSON(t, s, token, "/api/ai/review", map[string]any{"preview_id": preview.ID, "confirm_send": false})
	if response.StatusCode != 400 || calls.Load() != 0 {
		t.Fatal("missing consent contacted provider")
	}
	response = postJSON(t, s, token, "/api/ai/review", map[string]any{"preview_id": preview.ID, "confirm_send": true})
	if response.StatusCode != 200 {
		raw, _ := io.ReadAll(response.Body)
		t.Fatal(response.StatusCode, string(raw))
	}
	current := s.snapshot()
	if calls.Load() != 1 || current.Findings[0].Verification != "not_verified" || current.Findings[0].Status != "open" || current.Findings[0].AIReview == nil || len(current.Findings[0].Audit) != 1 {
		t.Fatal("advice modified manual verification or was not recorded")
	}
	response = postJSON(t, s, token, "/api/ai/review", map[string]any{"preview_id": preview.ID, "confirm_send": true})
	if response.StatusCode != 409 || calls.Load() != 1 {
		t.Fatal("preview was reusable")
	}
	s.mu.Lock()
	s.workspace = filepath.Join(t.TempDir(), "workspace.json")
	err := s.persistLocked()
	s.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	stored, _ := os.ReadFile(s.workspace)
	if bytes.Contains(stored, []byte("MEMORY_KEY")) || bytes.Contains(stored, []byte(mock.URL)) {
		t.Fatal("AI credentials/config persisted")
	}
}
func TestAIPreviewInvalidatedByTriageAndConfiguration(t *testing.T) {
	s, token := testServer(t)
	document, err := demoReport()
	if err != nil {
		t.Fatal(err)
	}
	if err = s.commitNew(document, "sample"); err != nil {
		t.Fatal(err)
	}
	postJSON(t, s, token, "/api/ai/settings", map[string]any{"enabled": true, "provider": "ollama", "endpoint": "http://127.0.0.1:1", "model": "local-test"})
	response := postJSON(t, s, token, "/api/ai/preview", map[string]any{"ids": []string{document.Findings[0].ID}})
	var preview aiPreview
	_ = json.NewDecoder(response.Body).Decode(&preview)
	postJSON(t, s, token, "/api/triage", map[string]string{"id": document.Findings[0].ID, "status": "in_review", "verification": "not_verified", "note": "Reviewed"})
	response = postJSON(t, s, token, "/api/ai/review", map[string]any{"preview_id": preview.ID, "confirm_send": true})
	if response.StatusCode != 409 {
		t.Fatal("stale preview accepted")
	}
}
func TestAIEndpointValidationAndRedirects(t *testing.T) {
	for _, endpoint := range []string{"http://remote.example.test", "https://user:password@example.test", "https://example.test?key=bad", "file:///tmp/model", "https://example.test/#fragment"} {
		_, err := validateAI(aiSettings{Enabled: true, Provider: "ollama", Endpoint: endpoint, Model: "test"})
		if err == nil {
			t.Fatal("unsafe endpoint accepted", endpoint)
		}
	}
	var redirected atomic.Int32
	destination := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { redirected.Add(1) }))
	defer destination.Close()
	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, destination.URL, 307) }))
	defer redirect.Close()
	_, err := callAI(t.Context(), aiSettings{Provider: "ollama"}, &aiPreview{Destination: redirect.URL, Payload: json.RawMessage("{}"), ids: map[string]bool{"x": true}})
	if err == nil || redirected.Load() != 0 {
		t.Fatal("provider redirect followed")
	}
}
func TestAIRejectsInventedResults(t *testing.T) {
	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"message": map[string]string{"content": strings.TrimSpace("{\"reviews\":[{\"id\":\"invented\",\"assessment\":\"verified\",\"confidence\":\"high\",\"reason\":\"Trust me\"}]}")}})
	}))
	defer mock.Close()
	_, err := callAI(t.Context(), aiSettings{Provider: "ollama"}, &aiPreview{Destination: mock.URL, Payload: json.RawMessage("{}"), ids: map[string]bool{"expected": true}})
	if err == nil {
		t.Fatal("invented result accepted")
	}
}

func TestConnectionDiagnosticsDoNotEnableOrSendEvidence(t *testing.T) {
	s, token := testServer(t)
	document, err := demoReport()
	if err != nil {
		t.Fatal(err)
	}
	if err = s.commitNew(document, "sample"); err != nil {
		t.Fatal(err)
	}
	before := fingerprint(s.snapshot())
	var inference atomic.Int32
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "GET" && r.URL.Path == "/api/tags" {
			_ = json.NewEncoder(w).Encode(map[string]any{"models": []map[string]string{{"name": "fixture-model"}}})
			return
		}
		inference.Add(1)
		var body struct {
			Messages []struct {
				Content string `json:"content"`
			} `json:"messages"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		if len(body.Messages) != 2 || !strings.Contains(body.Messages[1].Content, "00000000000000000000") || strings.Contains(body.Messages[1].Content, document.Project) {
			t.Error("test transmitted report data")
		}
		content := "{\"reviews\":[{\"id\":\"00000000000000000000\",\"assessment\":\"needs_review\",\"confidence\":\"low\",\"reason\":\"Synthetic diagnostic only.\"}]}"
		_ = json.NewEncoder(w).Encode(map[string]any{"message": map[string]string{"content": content}})
	}))
	defer provider.Close()
	settings := map[string]any{"enabled": false, "provider": "ollama", "endpoint": provider.URL, "model": "fixture-model"}
	response := postJSON(t, s, token, "/api/ai/test", map[string]any{"settings": settings, "run_model": false})
	if response.StatusCode != 200 || inference.Load() != 0 {
		t.Fatal("connection test triggered inference")
	}
	response = postJSON(t, s, token, "/api/ai/test", map[string]any{"settings": settings, "run_model": true})
	if response.StatusCode != 200 || inference.Load() != 1 {
		t.Fatal("model diagnostic failed")
	}
	if s.ai.Enabled || fingerprint(s.snapshot()) != before {
		t.Fatal("test changed settings or report")
	}
}
