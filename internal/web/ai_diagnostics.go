package web

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/erennuygun/scannator/internal/report"
)

func aiDestination(config aiSettings) string {
	if config.Provider == "ollama" {
		return config.Endpoint + "/api/chat"
	}
	if strings.HasSuffix(config.Endpoint, "/v1") {
		return config.Endpoint + "/chat/completions"
	}
	return config.Endpoint + "/v1/chat/completions"
}
func (s *Server) testAI(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Settings aiSettings `json:"settings"`
		RunModel bool       `json:"run_model"`
	}
	if decodeSmall(w, r, &input) != nil {
		s.fail(w, "invalid connection test", 400)
		return
	}
	s.mu.RLock()
	config := input.Settings
	if config.Key == "" && !config.ClearKey && config.Endpoint == s.ai.Endpoint && config.Provider == s.ai.Provider {
		config.Key = s.ai.Key
	}
	s.mu.RUnlock()
	config.Enabled = true
	clean, err := validateAI(config)
	if err != nil {
		s.fail(w, err.Error(), 400)
		return
	}
	start := time.Now()
	if input.RunModel {
		select {
		case s.work <- struct{}{}:
			defer func() { <-s.work }()
		default:
			s.fail(w, "an analysis or model request is already running", 409)
			return
		}
		// The test contains only a fixed synthetic indicator, never project evidence.
		id := "00000000000000000000"
		item, _ := json.Marshal([]aiItem{{ID: id, Type: "Synthetic connection test", CWE: "CWE-79", Severity: "info", EvidenceClass: "static-pattern"}})
		payload := map[string]any{"model": clean.Model, "messages": []map[string]string{{"role": "system", "content": aiSystem}, {"role": "user", "content": string(item)}}, "stream": false}
		if clean.Provider == "ollama" {
			payload["format"] = "json"
		} else {
			payload["response_format"] = map[string]string{"type": "json_object"}
		}
		raw, _ := json.Marshal(payload)
		_, err = callAI(r.Context(), clean, &aiPreview{Destination: aiDestination(clean), Payload: raw, ids: map[string]bool{id: true}})
		if err != nil {
			s.fail(w, err.Error(), 502)
			return
		}
		s.json(w, map[string]any{"ok": true, "check": "model", "message": "Model round trip passed. A synthetic indicator received a valid structured response. No finding was sent or changed.", "elapsed_ms": time.Since(start).Milliseconds(), "provider": clean.Provider, "model": clean.Model})
		return
	}
	message, err := probeAI(r.Context(), clean)
	if err != nil {
		s.fail(w, err.Error(), 502)
		return
	}
	s.json(w, map[string]any{"ok": true, "check": "connection", "message": message, "elapsed_ms": time.Since(start).Milliseconds(), "provider": clean.Provider, "model": clean.Model})
}
func probeAI(ctx context.Context, config aiSettings) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	endpoint := config.Endpoint + "/v1/models"
	if strings.HasSuffix(config.Endpoint, "/v1") {
		endpoint = config.Endpoint + "/models"
	}
	if config.Provider == "ollama" {
		endpoint = config.Endpoint + "/api/tags"
	}
	request, err := http.NewRequestWithContext(ctx, "GET", endpoint, nil)
	if err != nil {
		return "", errors.New("invalid provider URL")
	}
	if config.Key != "" {
		request.Header.Set("Authorization", "Bearer "+config.Key)
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("provider redirects are blocked") }}
	response, err := client.Do(request)
	if err != nil {
		return "", errors.New("Connection failed. Check that the provider or SDK bridge is running at this address.")
	}
	defer response.Body.Close()
	if response.StatusCode == 401 || response.StatusCode == 403 {
		return "", errors.New("The provider rejected the API/session key. Copy the current key and try again.")
	}
	if response.StatusCode != 200 {
		return "", errors.New("Model discovery is unavailable at this base URL. Check the URL, or use Test model if your provider does not implement model listing.")
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, (1<<20)+1))
	if err != nil || len(data) > 1<<20 {
		return "", errors.New("Provider discovery response exceeds the size limit")
	}
	var result struct {
		Data []struct {
			ID string `json:"id"`
		} `json:"data"`
		Models []struct {
			Name  string `json:"name"`
			Model string `json:"model"`
		} `json:"models"`
		Provider   string `json:"scannator_provider"`
		CLIVersion string `json:"cli_version"`
	}
	if json.Unmarshal(data, &result) != nil {
		return "", errors.New("The endpoint did not return a valid model discovery response")
	}
	if config.Provider == "codex-sdk" || config.Provider == "claude-sdk" {
		expected := strings.TrimSuffix(config.Provider, "-sdk")
		if result.Provider != expected || result.CLIVersion == "" {
			return "", errors.New("This is not the matching Scannator SDK bridge. Start the current bridge and copy its endpoint/session key.")
		}
		return "Bridge connected · " + report.Clean(result.CLIVersion, 100) + ". Use Test model to verify provider sign-in and a real model response.", nil
	}
	found := false
	for _, item := range result.Data {
		if item.ID == config.Model {
			found = true
		}
	}
	for _, item := range result.Models {
		if item.Name == config.Model || item.Model == config.Model {
			found = true
		}
	}
	if !found {
		return "", errors.New("Connection succeeded, but the selected model was not listed. Check the model name or use Test model for an unlisted provider alias.")
	}
	return "Connection and model listing passed. No inference request was sent. Use Test model to check an actual response.", nil
}
