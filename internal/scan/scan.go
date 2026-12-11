// Package scan implements bounded active security scanning for a single,
// explicitly approved web target. It reuses the evidence parsers for response
// review and adds DNS, TCP port, TLS, technology, content-discovery and
// external-tool adapters.
package scan

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"github.com/erennuygun/scannator/internal/analyze"
	"github.com/erennuygun/scannator/internal/report"
)

const (
	maxBodyBytes  = 2 << 20
	maxPages      = 100
	maxRequests   = 2000
	maxLinkBatch  = 400
	scanUserAgent = "Scannator-Active-Scan/3"
)

// Options controls one active scan. The zero value enables the standard
// profile with the common built-in modules; external tools default to all
// detected tools when EnableExternal is set.
type Options struct {
	Target         string                 `json:"target"`
	Project        string                 `json:"project"`
	Profile        string                 `json:"profile"`
	EnableDNS      bool                   `json:"enable_dns"`
	EnablePorts    bool                   `json:"enable_ports"`
	EnableHTTP     bool                   `json:"enable_http"`
	EnableTLS      bool                   `json:"enable_tls"`
	EnableTech     bool                   `json:"enable_tech"`
	EnableContent  bool                   `json:"enable_content"`
	EnableExternal bool                   `json:"enable_external"`
	EnableVuln     bool                   `json:"enable_vuln"`
	VulnOSV        bool                   `json:"vuln_osv"`
	VulnNVD        bool                   `json:"vuln_nvd"`
	NVDKey         string                 `json:"-"`
	VulnTimeout    time.Duration          `json:"-"`
	MaxVulnLibs    int                    `json:"max_vuln_libraries"`
	Tools          []string               `json:"tools"`
	Ports          []int                  `json:"ports"`
	MaxPages       int                    `json:"max_pages"`
	MaxRequests    int                    `json:"max_requests"`
	Timeout        time.Duration          `json:"-"`
	ToolTimeout    time.Duration          `json:"-"`
	Concurrency    int                    `json:"concurrency"`
	UserAgent      string                 `json:"user_agent"`
	Progress       func(analyze.Progress) `json:"-"`
}

// Result couples the normalized report with active-scan metadata.
type Result struct {
	Report report.Report
	Scan   report.ScanInfo
}

// Run performs the configured active scan and returns a finalized report.
func Run(ctx context.Context, options Options) (Result, error) {
	options, target, project, err := prepare(options)
	if err != nil {
		return Result{}, err
	}
	s := &scanner{options: options, target: target, started: time.Now().UTC()}
	s.report = report.New(report.Scope{Name: project, Include: []string{target.Hostname()}})
	s.report.Notes = []string{
		"Active scan: the approved target was contacted with bounded requests. Findings remain review observations, not exploit proofs.",
		"Only the supplied host is scanned; redirects and links outside that host are recorded but not followed.",
		"The scanner does not brute-force credentials, submit forms or attempt destructive write operations.",
		"Review scan metadata and report contents before sharing.",
	}
	s.info = report.ScanInfo{Target: target.String(), Host: target.Hostname(), Profile: options.Profile, StartedAt: s.started}
	s.report.Scan = &s.info
	s.emit("scan-plan", "completed", "Approved target, profile and module selection")

	if err := ctx.Err(); err != nil {
		return Result{}, err
	}
	if options.EnableDNS || options.EnablePorts {
		s.runDNS(ctx)
	}
	if options.EnablePorts {
		s.runPortScan(ctx)
	}
	if options.EnableHTTP {
		s.runHTTP(ctx)
	}
	if options.EnableTLS {
		s.runTLS(ctx)
	}
	if options.EnableTech {
		s.runTech(ctx)
	}
	if options.EnableContent {
		s.runContent(ctx)
	}
	if options.EnableExternal {
		s.runExternal(ctx)
	}
	if options.EnableVuln {
		s.runVulnerabilities(ctx)
	}
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}
	s.emit("consolidation", "running", "Consolidating scan findings")
	s.report.Finalize()
	s.info.FinishedAt = time.Now().UTC()
	s.info.Requests = int(s.requests.Load())
	s.report.Scan = &s.info
	s.emit("consolidation", "completed", fmt.Sprintf("Scan report prepared · %d requests · %d findings", s.info.Requests, len(s.report.Findings)))
	return Result{Report: s.report, Scan: s.info}, nil
}

func prepare(options Options) (Options, *url.URL, string, error) {
	raw := strings.TrimSpace(options.Target)
	if raw == "" {
		return options, nil, "", errors.New("a target URL is required")
	}
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	target, err := url.Parse(raw)
	if err != nil || (target.Scheme != "http" && target.Scheme != "https") || target.Hostname() == "" || target.User != nil {
		return options, nil, "", errors.New("target must be an HTTP(S) URL without embedded credentials")
	}
	if len(raw) > 2048 {
		return options, nil, "", errors.New("target URL is too long")
	}
	host := strings.TrimSuffix(strings.ToLower(target.Hostname()), ".")
	ip := net.ParseIP(host)
	if ip == nil {
		if err = analyze.ValidateScope(report.Scope{Name: "Target", Include: []string{host}}); err != nil {
			return options, nil, "", errors.New("target hostname is not valid")
		}
	}
	if !ValidProfile(options.Profile) {
		options.Profile = string(ProfileStandard)
	}
	profile := LookupProfile(options.Profile)
	if options.MaxPages <= 0 || options.MaxPages > maxPages {
		options.MaxPages = profile.CrawlPages
	}
	if options.MaxRequests <= 0 || options.MaxRequests > maxRequests {
		options.MaxRequests = profile.MaxRequests
	}
	if options.Timeout <= 0 {
		options.Timeout = profile.RequestTimeout
	}
	if options.ToolTimeout <= 0 {
		options.ToolTimeout = profile.ExternalTimeout
	}
	if options.Concurrency <= 0 || options.Concurrency > 200 {
		options.Concurrency = 50
	}
	if options.EnableVuln && !options.VulnOSV && !options.VulnNVD {
		options.VulnOSV, options.VulnNVD = true, true
	}
	if options.VulnTimeout <= 0 {
		options.VulnTimeout = 45 * time.Second
	}
	if options.MaxVulnLibs <= 0 || options.MaxVulnLibs > 200 {
		options.MaxVulnLibs = 60
	}
	if options.MaxVulnLibs > 0 && options.NVDKey == "" {
		// NVD without an API key is limited and slow; keep the unauthenticated
		// budget small and let OSV cover package ecosystems.
		options.MaxVulnLibs = minInt(options.MaxVulnLibs, 60)
	}
	if options.UserAgent == "" || len(options.UserAgent) > 200 || strings.ContainsAny(options.UserAgent, "\r\n") {
		options.UserAgent = scanUserAgent
	}
	if len(options.Ports) == 0 {
		options.Ports = append([]int{}, profile.Ports...)
	} else {
		options.Ports = uniqueInts(options.Ports)
	}
	project := strings.TrimSpace(options.Project)
	if project == "" {
		project = host
	}
	project = report.Clean(report.Redact(project), 160)
	if project == "" {
		project = host
	}
	target.Fragment = ""
	if target.Path == "" {
		target.Path = "/"
	}
	return options, target, project, nil
}

type scanner struct {
	options  Options
	target   *url.URL
	report   report.Report
	info     report.ScanInfo
	started  time.Time
	requests atomic.Int64
	profile  Profile
	visited  map[string]bool
	root     *fetchResult
}

func (s *scanner) profileFor() Profile {
	return LookupProfile(s.options.Profile)
}

func (s *scanner) emit(module, state, detail string) {
	if s.options.Progress == nil {
		return
	}
	processed := int(s.requests.Load())
	s.options.Progress(analyze.Progress{At: time.Now().UTC(), ModuleID: module, State: state, Detail: report.Clean(report.Redact(detail), 240), Processed: processed, Total: processed, Findings: len(s.report.Findings)})
}

func (s *scanner) module(module, detail string, work func() error) {
	s.emit(module, "running", detail)
	if err := work(); err != nil {
		s.report.Errors = append(s.report.Errors, module+": "+report.Clean(report.Redact(err.Error()), 500))
		s.emit(module, "failed", err.Error())
		return
	}
	s.emit(module, "completed", detail)
}

func (s *scanner) add(rule, title, severity, confidence, category, artifact string, line int, target, evidence, remediation string) {
	if len(s.report.Findings) >= analyze.MaxFindings {
		return
	}
	s.report.Add(report.Finding{Rule: rule, Title: title, Severity: severity, Confidence: confidence, Category: category, Artifact: artifact, Line: line, URL: target, Evidence: evidence, Remediation: remediation, Source: "active-scan"})
}

func (s *scanner) merge(other report.Report) {
	s.report.Findings = append(s.report.Findings, other.Findings...)
	s.report.Assets = append(s.report.Assets, other.Assets...)
	s.report.Dependencies = append(s.report.Dependencies, other.Dependencies...)
	s.report.DNSRecords = append(s.report.DNSRecords, other.DNSRecords...)
	s.report.Errors = append(s.report.Errors, other.Errors...)
}

// httpClient builds the shared client used for crawling and probes.
func (s *scanner) httpClient() *http.Client {
	transport := &http.Transport{
		Proxy:                  nil,
		DisableKeepAlives:      false,
		MaxIdleConns:           32,
		IdleConnTimeout:        30 * time.Second,
		TLSHandshakeTimeout:    s.options.Timeout,
		ResponseHeaderTimeout:  s.options.Timeout,
		MaxResponseHeaderBytes: 64 << 10,
		TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS10},
	}
	return &http.Client{
		Transport: transport,
		Timeout:   s.options.Timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return errors.New("too many redirects")
			}
			if !strings.EqualFold(req.URL.Hostname(), s.target.Hostname()) {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}
}

type fetchResult struct {
	URL      *url.URL
	Status   int
	Header   http.Header
	Body     []byte
	TLS      *tls.ConnectionState
	FinalURL string
	Elapsed  time.Duration
}

func (s *scanner) fetch(ctx context.Context, raw string, method string) (fetchResult, error) {
	if int(s.requests.Load()) >= s.options.MaxRequests {
		return fetchResult{}, errors.New("request budget reached")
	}
	start := time.Now()
	var body io.Reader
	request, err := http.NewRequestWithContext(ctx, method, raw, body)
	if err != nil {
		return fetchResult{}, err
	}
	request.Header.Set("User-Agent", s.options.UserAgent)
	request.Header.Set("Accept", "text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.8")
	s.requests.Add(1)
	client := s.httpClient()
	defer client.CloseIdleConnections()
	response, err := client.Do(request)
	if err != nil {
		return fetchResult{}, err
	}
	defer response.Body.Close()
	data, err := io.ReadAll(io.LimitReader(response.Body, maxBodyBytes+1))
	if err != nil || len(data) > maxBodyBytes {
		return fetchResult{}, errors.New("response body exceeds 2 MiB limit")
	}
	return fetchResult{URL: request.URL, Status: response.StatusCode, Header: response.Header.Clone(), Body: data, TLS: response.TLS, FinalURL: response.Request.URL.String(), Elapsed: time.Since(start)}, nil
}

// syntheticCapture renders a fetched response as an HTTP capture that the
// existing evidence parsers can review.
func syntheticCapture(name string, result fetchResult) analyze.Input {
	var buffer bytes.Buffer
	fmt.Fprintf(&buffer, "HTTP/1.1 %d %s\r\n", result.Status, http.StatusText(result.Status))
	headers := result.Header.Clone()
	headers.Del("Transfer-Encoding")
	headers.Del("Content-Encoding")
	headers.Set("Content-Length", fmt.Sprintf("%d", len(result.Body)))
	headers.Set("Connection", "close")
	_ = headers.Write(&buffer)
	buffer.WriteString("\r\n")
	buffer.Write(result.Body)
	return analyze.Input{Name: name, Data: buffer.Bytes()}
}

func (s *scanner) reviewResponse(ctx context.Context, name, base string, result fetchResult) {
	captured := syntheticCapture(name, result)
	scope := report.Scope{Name: s.report.Project, Include: []string{s.target.Hostname()}}
	reviewed, err := analyze.AnalyzeContext(ctx, []analyze.Input{captured}, analyze.Options{Scope: scope, BaseURL: base})
	if err != nil {
		s.report.Errors = append(s.report.Errors, name+": "+report.Clean(report.Redact(err.Error()), 300))
		return
	}
	s.merge(reviewed)
}

func (s *scanner) runDNS(ctx context.Context) {
	s.module("dns-resolution", "Resolving the approved target host", func() error {
		lookupCtx, cancel := context.WithTimeout(ctx, s.options.Timeout)
		defer cancel()
		host := s.target.Hostname()
		addresses, err := net.DefaultResolver.LookupHost(lookupCtx, host)
		if err != nil {
			return errors.New("target host could not be resolved")
		}
		sort.Strings(addresses)
		s.info.ResolvedIPs = append([]string{}, addresses...)
		for _, address := range addresses {
			kind := "AAAA"
			if net.ParseIP(address).To4() != nil {
				kind = "A"
			}
			s.report.DNSRecords = append(s.report.DNSRecords, report.DNSRecord{Name: strings.ToLower(host), Type: kind, Value: address, InScope: true, Source: "active-scan"})
		}
		if cname, err := net.DefaultResolver.LookupCNAME(lookupCtx, host); err == nil && strings.TrimSuffix(strings.ToLower(cname), ".") != strings.ToLower(host) {
			s.report.DNSRecords = append(s.report.DNSRecords, report.DNSRecord{Name: strings.ToLower(host), Type: "CNAME", Value: strings.TrimSuffix(cname, "."), InScope: true, Source: "active-scan"})
		}
		if records, err := net.DefaultResolver.LookupMX(lookupCtx, host); err == nil {
			for _, record := range records {
				s.report.DNSRecords = append(s.report.DNSRecords, report.DNSRecord{Name: strings.ToLower(host), Type: "MX", Value: fmt.Sprintf("%d %s", record.Pref, strings.TrimSuffix(record.Host, ".")), InScope: true, Source: "active-scan"})
			}
		}
		if records, err := net.DefaultResolver.LookupNS(lookupCtx, host); err == nil {
			for _, record := range records {
				s.report.DNSRecords = append(s.report.DNSRecords, report.DNSRecord{Name: strings.ToLower(host), Type: "NS", Value: strings.TrimSuffix(record.Host, "."), InScope: true, Source: "active-scan"})
			}
		}
		return nil
	})
}
