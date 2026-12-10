package web

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func testServer(t *testing.T) (*Server, string) {
	t.Helper()
	s, err := Start("127.0.0.1:0", "test", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = s.Close(ctx)
	})
	u, _ := url.Parse(s.URL())
	token := strings.TrimPrefix(u.Fragment, "session=")
	return s, token
}
func request(t *testing.T, s *Server, token, method, path string, body io.Reader, origin string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(method, s.origin+path, body)
	if err != nil {
		t.Fatal(err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	client := &http.Client{Timeout: 5 * time.Second}
	response, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { response.Body.Close() })
	return response
}
func TestAuthenticationOriginAndHostBoundaries(t *testing.T) {
	s, token := testServer(t)
	if r := request(t, s, "", "GET", "/api/meta", nil, ""); r.StatusCode != 401 {
		t.Fatal("anonymous API access", r.StatusCode)
	}
	if r := request(t, s, token, "GET", "/api/meta", nil, "https://outside.test"); r.StatusCode != 403 {
		t.Fatal("cross-origin access", r.StatusCode)
	}
	if r := request(t, s, token, "POST", "/api/demo", nil, ""); r.StatusCode != 403 {
		t.Fatal("missing POST origin accepted", r.StatusCode)
	}
	if r := request(t, s, token, "GET", "/api/meta", nil, ""); r.StatusCode != 200 {
		t.Fatal("valid session rejected", r.StatusCode)
	}
	req, _ := http.NewRequest("GET", s.origin+"/api/meta", nil)
	req.Host = "outside.test"
	req.Header.Set("Authorization", "Bearer "+token)
	r, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Body.Close()
	if r.StatusCode != 403 {
		t.Fatal("DNS rebinding host accepted")
	}
	if _, err := Start("0.0.0.0:0", "test", nil); err == nil {
		t.Fatal("non-loopback server started")
	}
}
func TestStaticResourcesCannotExposeEmbeddedSampleOrFilesystem(t *testing.T) {
	s, _ := testServer(t)
	for _, path := range []string{"/static/sample.html", "/sample.html", "/go.mod", "/../go.mod", "/api/unknown"} {
		r := request(t, s, "", "GET", path, nil, "")
		if r.StatusCode == 200 {
			t.Fatal("unexpected resource exposed", path)
		}
	}
	r := request(t, s, "", "GET", "/", nil, "")
	body, _ := io.ReadAll(r.Body)
	if !strings.Contains(string(body), "Scannator") || r.Header.Get("Content-Security-Policy") == "" || r.Header.Get("Cache-Control") != "no-store" {
		t.Fatal("static UI or security headers missing")
	}
}
func TestMultipartAnalysisTriageAndExport(t *testing.T) {
	s, token := testServer(t)
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	_ = writer.WriteField("scope", `{"name":"Fixture engagement","include":["app.example.test"]}`)
	_ = writer.WriteField("base_url", "https://app.example.test")
	part, _ := writer.CreateFormFile("files", "page.html")
	_, _ = part.Write([]byte(`<form><input type="password"></form>`))
	_ = writer.Close()
	req, _ := http.NewRequest("POST", s.origin+"/api/analyze", &body)
	req.Header.Set("Origin", s.origin)
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", writer.FormDataContentType())
	r, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Body.Close()
	if r.StatusCode != 200 {
		data, _ := io.ReadAll(r.Body)
		t.Fatal(r.StatusCode, string(data))
	}
	var document struct {
		Findings []struct {
			ID string `json:"id"`
		} `json:"findings"`
	}
	if err = json.NewDecoder(r.Body).Decode(&document); err != nil || len(document.Findings) == 0 {
		t.Fatal("missing analysis")
	}
	change := `{"id":"` + document.Findings[0].ID + `","status":"in_review","note":"Review context"}`
	r = request(t, s, token, "POST", "/api/triage", strings.NewReader(change), s.origin)
	if r.StatusCode != 200 {
		t.Fatal("triage failed")
	}
	r = request(t, s, token, "GET", "/api/export?format=html", nil, "")
	output, _ := io.ReadAll(r.Body)
	if r.StatusCode != 200 || !strings.Contains(string(output), "Fixture engagement") || !strings.Contains(r.Header.Get("Content-Disposition"), "attachment") {
		t.Fatal("export failed")
	}
	if r = request(t, s, token, "GET", "/api/export?format=invalid", nil, ""); r.StatusCode != 400 {
		t.Fatal("unsupported format accepted")
	}
}
func TestOversizedFormFieldAndMalformedReportAreRejected(t *testing.T) {
	s, token := testServer(t)
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	_ = writer.WriteField("scope", strings.Repeat("x", 65537))
	_ = writer.Close()
	req, _ := http.NewRequest("POST", s.origin+"/api/analyze", &body)
	req.Header.Set("Origin", s.origin)
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", writer.FormDataContentType())
	r, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Body.Close()
	if r.StatusCode != 400 {
		t.Fatal("oversized form field accepted", r.StatusCode)
	}
	if r = request(t, s, token, "POST", "/api/load", strings.NewReader(`{"schema_version":"unknown"}`), s.origin); r.StatusCode != 400 {
		t.Fatal("invalid report accepted")
	}
}
func TestConcurrentExportsAndTriage(t *testing.T) {
	s, token := testServer(t)
	r := request(t, s, token, "POST", "/api/demo", nil, s.origin)
	if r.StatusCode != 200 {
		t.Fatal("sample failed")
	}
	current := s.snapshot()
	if current == nil || len(current.Findings) == 0 {
		t.Fatal("missing sample")
	}
	id := current.Findings[0].ID
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(index int) {
			defer wg.Done()
			var req *http.Request
			if index%2 == 0 {
				payload := fmtPayload(id)
				req, _ = http.NewRequest("POST", s.origin+"/api/triage", strings.NewReader(payload))
				req.Header.Set("Origin", s.origin)
			} else {
				req, _ = http.NewRequest("GET", s.origin+"/api/export?format=json", nil)
			}
			req.Header.Set("Authorization", "Bearer "+token)
			response, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Error(err)
				return
			}
			defer response.Body.Close()
			if response.StatusCode != 200 {
				t.Errorf("concurrent operation failed: %d", response.StatusCode)
			}
			_, _ = io.Copy(io.Discard, response.Body)
		}(i)
	}
	wg.Wait()
}
func fmtPayload(id string) string {
	return `{"id":"` + id + `","status":"in_review","note":"Concurrent test"}`
}

func TestWorkspacePersistsTriageAndRestoresOnRestart(t *testing.T) {
	filename := filepath.Join(t.TempDir(), "workspace.json")
	s, err := StartWorkspace("127.0.0.1:0", "test", nil, filename)
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(s.URL())
	token := strings.TrimPrefix(u.Fragment, "session=")
	r := request(t, s, token, "POST", "/api/demo", nil, s.origin)
	if r.StatusCode != 200 {
		t.Fatal("sample failed")
	}
	current := s.snapshot()
	id := current.Findings[0].ID
	change := fmtPayload(id)
	r = request(t, s, token, "POST", "/api/triage", strings.NewReader(change), s.origin)
	if r.StatusCode != 200 {
		t.Fatal("triage failed")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err = s.Close(ctx); err != nil {
		t.Fatal(err)
	}
	restored, err := StartWorkspace("127.0.0.1:0", "test", nil, filename)
	if err != nil {
		t.Fatal(err)
	}
	defer restored.Close(ctx)
	found := false
	for _, f := range restored.snapshot().Findings {
		if f.ID == id && f.Status == "in_review" && f.Note == "Concurrent test" {
			found = true
		}
	}
	if !found {
		t.Fatal("review decision was not restored")
	}
	info, err := os.Stat(filename)
	if err != nil {
		t.Fatal(err)
	}
	if os.PathSeparator != '\\' && info.Mode().Perm()&0077 != 0 {
		t.Fatal("workspace is not private")
	}
}

func TestCorruptWorkspaceIsNotOverwritten(t *testing.T) {
	filename := filepath.Join(t.TempDir(), "workspace.json")
	if err := os.WriteFile(filename, []byte("not-json"), 0600); err != nil {
		t.Fatal(err)
	}
	if s, err := StartWorkspace("127.0.0.1:0", "test", nil, filename); err == nil {
		s.Close(context.Background())
		t.Fatal("corrupt workspace accepted")
	}
	data, _ := os.ReadFile(filename)
	if string(data) != "not-json" {
		t.Fatal("corrupt workspace was overwritten")
	}
}
