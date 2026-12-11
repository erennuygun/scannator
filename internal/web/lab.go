package web

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/erennuygun/scannator/internal/analyze"
)

// The local lab reader performs exactly one ordinary GET of a loopback root.
// It has no crawler, custom paths, payloads, external redirects or proxy support.
func localLabURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "http" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Opaque != "" || (u.Path != "" && u.Path != "/") {
		return nil, errors.New("use a local lab root URL, for example http://127.0.0.1:3000/")
	}
	host := u.Hostname()
	if host == "localhost" {
		host = "127.0.0.1"
	}
	ip := net.ParseIP(host)
	port, err := strconv.Atoi(u.Port())
	if ip == nil || !ip.IsLoopback() || err != nil || port < 1024 || port > 65535 {
		return nil, errors.New("local lab checks require a literal loopback address and a port from 1024 to 65535")
	}
	u.Host = net.JoinHostPort(ip.String(), strconv.Itoa(port))
	u.Path = "/"
	u.RawPath = ""
	return u, nil
}
func captureLocalLab(ctx context.Context, raw string, progress func(analyze.Progress)) (analyze.Input, error) {
	target, err := localLabURL(raw)
	if err != nil {
		return analyze.Input{}, err
	}
	event := func(state, detail string) {
		if progress != nil {
			progress(analyze.Progress{At: time.Now().UTC(), ModuleID: "lab-capture", State: state, Detail: detail})
		}
	}
	event("running", "Requesting the local Juice Shop root document")
	failed := func(message string) (analyze.Input, error) {
		event("failed", message)
		return analyze.Input{}, errors.New(message)
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	transport := &http.Transport{Proxy: nil, DisableKeepAlives: true, MaxResponseHeaderBytes: 32 << 10,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "tcp", target.Host)
		},
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("local lab redirects are blocked") }}
	request, err := http.NewRequestWithContext(ctx, "GET", target.String(), nil)
	if err != nil {
		return failed("Could not prepare the local lab request")
	}
	request.Header.Set("Accept", "text/html")
	request.Header.Set("User-Agent", "Scannator-Local-Lab/2")
	response, err := client.Do(request)
	if err != nil {
		return failed("Local lab is unreachable. Start Juice Shop and check its loopback URL; redirects are not followed.")
	}
	defer response.Body.Close()
	if response.StatusCode != 200 {
		return failed(fmt.Sprintf("Local lab returned HTTP %d; expected the Juice Shop root document", response.StatusCode))
	}
	kind, _, mimeErr := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if mimeErr != nil || kind != "text/html" {
		return failed("The local endpoint did not return an HTML document")
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, (2<<20)+1))
	if err != nil || len(body) > 2<<20 {
		return failed("Local lab response exceeds the 2 MiB capture limit")
	}
	if !bytes.Contains(bytes.ToLower(body), []byte("owasp juice shop")) {
		return failed("The root document was not recognized as OWASP Juice Shop; no further requests were sent")
	}
	var capture bytes.Buffer
	capture.WriteString("HTTP/1.1 200 OK\r\n")
	headers := response.Header.Clone()
	headers.Del("Transfer-Encoding")
	headers.Del("Content-Encoding")
	headers.Set("Content-Length", strconv.Itoa(len(body)))
	headers.Set("Connection", "close")
	if err = headers.Write(&capture); err != nil {
		return failed("Could not prepare captured response headers")
	}
	capture.WriteString("\r\n")
	capture.Write(body)
	event("completed", fmt.Sprintf("Captured one HTTP 200 document (%d bytes); linked resources were not fetched", len(body)))
	return analyze.Input{Name: "juice-shop-root.http", Data: capture.Bytes()}, nil
}
func unusedModuleReason(id, mode string) string {
	if mode == "sample" {
		return "This is sample data. No live module execution was recorded; start a local lab check for real activity."
	}
	if mode == "import" || mode == "opened-report" || mode == "restored" {
		return "Opened report; analysis was not replayed."
	}
	if mode == "active-scan" {
		switch id {
		case "lab-capture":
			return "Active scans crawl the approved target directly; the local lab capture module is not used."
		case "ingestion", "capture-review", "package-inventory", "report-import":
			return "Saved-evidence import is not part of an active scan."
		case "secret-review", "source-review", "asset-inventory", "header-review":
			return "Response review ran as part of the HTTP crawl module."
		case "dns-resolution":
			return "DNS resolution was disabled or not selected for this scan."
		case "port-scan":
			return "Port scanning was disabled or not selected for this scan."
		case "http-crawl":
			return "HTTP crawling was disabled or not selected for this scan."
		case "tls-review":
			return "TLS review was disabled, not selected, or the target is HTTP."
		case "tech-fingerprint":
			return "Technology fingerprinting was disabled or not selected for this scan."
		case "content-discovery":
			return "Content discovery was disabled or not selected for this scan."
		case "external-tools":
			return "No external scanner was selected or installed on PATH."
		case "vuln-check":
			return "Library vulnerability checking was disabled, or no versioned library was detected."
		case "scan-plan":
			return "The preflight plan module did not run."
		case "scan-summary":
			return "No AI scan summary was requested."
		case "ai-review":
			return "Per-finding AI advice was not requested."
		}
		return "This module does not apply to active scans."
	}
	switch id {
	case "lab-capture":
		return "Saved-evidence mode does not make HTTP requests."
	case "capture-review", "header-review":
		return "No HAR or HTTP response evidence was supplied."
	case "package-inventory":
		return "No package.json or package-lock.json evidence was supplied."
	case "dns-inventory":
		return "No owner-supplied DNS export was supplied. This module does not query DNS."
	case "report-import":
		return "No existing Nuclei JSONL or SARIF report was supplied. External scanners are not executed."
	case "ai-review":
		return "AI advice was not requested. Configure and test a provider in Settings."
	default:
		return "No matching evidence was available for this module."
	}
}
