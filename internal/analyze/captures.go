package analyze

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"strings"

	"github.com/erennuygun/scannator/internal/report"
)

type headerRule struct{ ID, Title, Header, Severity, Review string }

var headerRules = []headerRule{
	{"headers.csp", "HTML response has no Content-Security-Policy", "Content-Security-Policy", "low", "Review a context-appropriate Content Security Policy. Missing CSP alone does not prove an exploitable injection."},
	{"headers.nosniff", "Response does not declare nosniff", "X-Content-Type-Options", "low", "Set X-Content-Type-Options: nosniff and serve accurate Content-Type values."},
	{"headers.referrer", "HTML response has no Referrer-Policy", "Referrer-Policy", "info", "Choose an appropriate Referrer-Policy for the application's data exposure requirements."},
}

type harCapture struct {
	Log struct {
		Entries []struct {
			Request struct {
				URL string `json:"url"`
			} `json:"request"`
			Response struct {
				Status  int `json:"status"`
				Headers []struct {
					Name  string `json:"name"`
					Value string `json:"value"`
				} `json:"headers"`
				Content struct {
					MIME     string `json:"mimeType"`
					Text     string `json:"text"`
					Encoding string `json:"encoding"`
				} `json:"content"`
			} `json:"response"`
		} `json:"entries"`
	} `json:"log"`
}

func (e *engine) har(name string, data []byte) error {
	var capture harCapture
	if json.Unmarshal(data, &capture) != nil {
		return errors.New("invalid HAR JSON")
	}
	if len(capture.Log.Entries) > 5000 {
		return errors.New("HAR exceeds 5,000 entries")
	}
	matched := 0
	for i, entry := range capture.Log.Entries {
		if err := e.context.Err(); err != nil {
			return err
		}
		target, host, ok := report.SafeURL(entry.Request.URL, "")
		if !ok {
			continue
		}
		e.asset(target, "", "captured-request", name)
		if !InScope(host, e.options.Scope) {
			continue
		}
		matched++
		label := fmt.Sprintf("%s#entry-%d", name, i+1)
		headers := make(http.Header)
		for _, header := range entry.Response.Headers {
			if len(header.Name) <= 200 && len(header.Value) <= 65536 {
				headers.Add(header.Name, header.Value)
			}
		}
		contentType := entry.Response.Content.MIME
		if contentType == "" {
			contentType = headers.Get("Content-Type")
		}
		e.headers(label, headers, target, contentType, entry.Response.Status)
		body := []byte(entry.Response.Content.Text)
		if entry.Response.Content.Encoding == "base64" {
			decoded, err := base64.StdEncoding.DecodeString(entry.Response.Content.Text)
			if err != nil {
				e.result.Errors = append(e.result.Errors, label+": invalid base64 response body")
				continue
			}
			body = decoded
		} else if entry.Response.Content.Encoding != "" {
			e.result.Errors = append(e.result.Errors, label+": unsupported response body encoding")
			continue
		}
		if len(body) > MaxFileBytes {
			e.result.Errors = append(e.result.Errors, label+": body exceeds size limit")
			continue
		}
		e.text(label, body, target)
		if isHTML(contentType) {
			if err := e.html(label, body, target); err != nil {
				e.result.Errors = append(e.result.Errors, label+": "+err.Error())
			}
		}
	}
	if matched == 0 {
		e.result.Notes = append(e.result.Notes, name+": no HTTP(S) entries matched the engagement scope.")
	}
	return nil
}

func isHTML(value string) bool {
	kind, _, err := mime.ParseMediaType(value)
	return err == nil && (kind == "text/html" || kind == "application/xhtml+xml")
}

func (e *engine) httpCapture(name string, data []byte) error {
	if !bytes.HasPrefix(data, []byte("HTTP/")) {
		data = append([]byte("HTTP/1.1 200 OK\r\n"), data...)
		if !bytes.Contains(data, []byte("\r\n\r\n")) && !bytes.Contains(data, []byte("\n\n")) {
			data = append(data, []byte("\r\n\r\n")...)
		}
	}
	response, err := http.ReadResponse(bufio.NewReader(bytes.NewReader(data)), nil)
	if err != nil {
		return errors.New("invalid saved HTTP response or headers")
	}
	defer response.Body.Close()
	target := e.options.BaseURL
	e.headers(name, response.Header, target, response.Header.Get("Content-Type"), response.StatusCode)
	body, err := io.ReadAll(io.LimitReader(response.Body, MaxFileBytes+1))
	if err != nil || len(body) > MaxFileBytes {
		return errors.New("could not read bounded HTTP response body")
	}
	e.text(name, body, target)
	if isHTML(response.Header.Get("Content-Type")) {
		return e.html(name, body, target)
	}
	return nil
}

func (e *engine) headers(name string, h http.Header, target, contentType string, status int) {
	if status < 200 || status >= 400 {
		return
	}
	e.event("header-review", "running", name, 0, 0)
	defer e.event("header-review", "completed", name, 0, 0)
	document := isHTML(contentType)
	if document {
		for _, rule := range headerRules {
			value := h.Get(rule.Header)
			if value == "" || (rule.Header == "X-Content-Type-Options" && !strings.EqualFold(strings.TrimSpace(value), "nosniff")) {
				e.finding(rule.ID, rule.Title, rule.Severity, "high", "headers", name, 0, target,
					"The captured HTML response is missing the expected header or value.", rule.Review)
			}
		}
		csp := strings.ToLower(h.Get("Content-Security-Policy"))
		if !strings.Contains(csp, "frame-ancestors") && h.Get("X-Frame-Options") == "" {
			e.finding("headers.framing", "HTML response has no framing policy", "low", "high", "headers", name, 0, target,
				"Neither CSP frame-ancestors nor X-Frame-Options was observed.",
				"Decide whether embedding is allowed and configure a framing policy. Verify sensitive actions before assigning impact.")
		}
		if strings.HasPrefix(target, "https://") && h.Get("Strict-Transport-Security") == "" {
			e.finding("headers.hsts", "HTTPS response has no HSTS header", "low", "high", "headers", name, 0, target,
				"The captured HTTPS document does not declare Strict-Transport-Security.",
				"Review HSTS deployment and subdomain readiness before enabling a suitable policy.")
		}
	}
	if h.Get("Access-Control-Allow-Origin") == "*" && strings.EqualFold(h.Get("Access-Control-Allow-Credentials"), "true") {
		e.finding("headers.cors-credentials", "Wildcard CORS and credential policy conflict", "low", "high", "headers", name, 0, target,
			"The response declares both a wildcard origin and credential support. Browsers normally reject this combination.",
			"Review the intended CORS policy and allow only required origins. This response alone does not establish credential theft.")
	}
	response := http.Response{Header: h}
	for _, cookie := range response.Cookies() {
		label := report.Clean(report.Redact(cookie.Name), 80)
		if strings.HasPrefix(target, "https://") && !cookie.Secure {
			e.finding("cookie.secure", "Cookie missing Secure", "medium", "medium", "cookies", name, 0, target,
				"Cookie "+label+" does not set Secure; its value is omitted.", "Use Secure for cookies that should only travel over HTTPS. Validate the cookie's purpose.")
		}
		if !cookie.HttpOnly {
			e.finding("cookie.httponly", "Cookie missing HttpOnly", "low", "medium", "cookies", name, 0, target,
				"Cookie "+label+" is accessible to JavaScript; its value is omitted.", "Use HttpOnly for authentication cookies unless JavaScript access is explicitly required.")
		}
		if cookie.SameSite == 0 || cookie.SameSite == http.SameSiteDefaultMode || cookie.SameSite == http.SameSiteNoneMode && !cookie.Secure {
			e.finding("cookie.samesite", "Cookie SameSite policy requires review", "low", "medium", "cookies", name, 0, target,
				"Cookie "+label+" has no explicit SameSite policy, or declares None without Secure. Its value is omitted.",
				"Select SameSite behavior for the actual authentication flow; SameSite=None requires Secure in modern browsers.")
		}
	}
}
