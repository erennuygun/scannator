// Package vuln checks detected libraries and package versions against public
// vulnerability databases: OSV for package ecosystems and NVD for CPE-style
// web components.
package vuln

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/erennuygun/scannator/internal/report"
)

const (
	osvEndpoint = "https://api.osv.dev/v1/query"
	nvdEndpoint = "https://services.nvd.nist.gov/rest/json/cves/2.0"
)

// Options bounds public database lookups.
type Options struct {
	EnableOSV    bool
	EnableNVD    bool
	NVDKey       string
	Timeout      time.Duration
	MaxLibraries int
	MaxNVD       int
	UserAgent    string
	Progress     func(string)
	Client       *http.Client
}

// Result is the bounded outcome of a vulnerability check.
type Result struct {
	Advisories []report.Advisory
	Errors     []string
	Checked    int
}

type cacheEntry struct {
	at         time.Time
	advisories []report.Advisory
	err        string
}

var (
	cacheMu sync.Mutex
	cache   = map[string]cacheEntry{}
)

func defaultClient() *http.Client {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	return &http.Client{Transport: transport, Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("database redirects are blocked") }}
}

func normalize(libraries []report.Library) []report.Library {
	seen := map[string]bool{}
	result := make([]report.Library, 0, len(libraries))
	for _, lib := range libraries {
		lib.Name = strings.TrimSpace(lib.Name)
		lib.Version = strings.TrimSpace(strings.TrimPrefix(lib.Version, "v"))
		lib.Ecosystem = canonicalEcosystem(lib.Ecosystem)
		if lib.Name == "" || !versionLike(lib.Version) {
			continue
		}
		key := strings.ToLower(lib.Ecosystem + ":" + lib.Package + ":" + lib.Name + ":" + lib.Version + ":" + lib.Vendor + ":" + lib.Product)
		if seen[key] {
			continue
		}
		seen[key] = true
		result = append(result, lib)
	}
	sort.SliceStable(result, func(i, j int) bool {
		if (result[i].Vendor != "") != (result[j].Vendor != "") {
			return result[i].Vendor != ""
		}
		return result[i].Name < result[j].Name
	})
	return result
}

func canonicalEcosystem(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "npm", "node", "nodejs":
		return "npm"
	case "pypi", "pip", "python":
		return "PyPI"
	case "packagist", "composer":
		return "Packagist"
	case "go", "golang":
		return "Go"
	case "crates.io", "cargo", "rust":
		return "crates.io"
	case "maven":
		return "Maven"
	case "rubygems", "gem":
		return "RubyGems"
	case "nuget":
		return "NuGet"
	}
	return strings.TrimSpace(value)
}

func versionLike(value string) bool {
	if value == "" || len(value) > 80 {
		return false
	}
	digits := 0
	for _, char := range value {
		if char >= '0' && char <= '9' {
			digits++
			continue
		}
		if char != '.' && char != '-' && char != '+' && char != '_' && (char < 'a' || char > 'z') && (char < 'A' || char > 'Z') {
			return false
		}
	}
	return digits > 0
}

// Check queries the enabled databases and returns deduplicated advisories.
func Check(ctx context.Context, libraries []report.Library, options Options) Result {
	if options.Timeout <= 0 {
		options.Timeout = 45 * time.Second
	}
	if options.MaxLibraries <= 0 || options.MaxLibraries > 200 {
		options.MaxLibraries = 60
	}
	if options.MaxNVD <= 0 || options.MaxNVD > 20 {
		options.MaxNVD = 6
	}
	if options.UserAgent == "" {
		options.UserAgent = "Scannator-VulnCheck/3"
	}
	client := options.Client
	if client == nil {
		client = defaultClient()
	}
	libraries = normalize(libraries)
	if len(libraries) > options.MaxLibraries {
		libraries = libraries[:options.MaxLibraries]
	}
	result := Result{}
	var mu sync.Mutex
	advisories := []report.Advisory{}

	if options.EnableOSV {
		semaphore := make(chan struct{}, 6)
		var group sync.WaitGroup
		for _, lib := range libraries {
			if lib.Ecosystem == "" || !osvEcosystem(lib.Ecosystem) {
				continue
			}
			group.Add(1)
			semaphore <- struct{}{}
			go func(lib report.Library) {
				defer group.Done()
				defer func() { <-semaphore }()
				if err := ctx.Err(); err != nil {
					return
				}
				found, err := queryOSV(ctx, client, lib, options.UserAgent)
				mu.Lock()
				defer mu.Unlock()
				result.Checked++
				if err != nil {
					result.Errors = append(result.Errors, "OSV "+lib.Name+"@"+lib.Version+": "+cleanError(err))
					return
				}
				advisories = append(advisories, found...)
			}(lib)
		}
		group.Wait()
	}

	if options.EnableNVD {
		nvdLibraries := make([]report.Library, 0, len(libraries))
		for _, lib := range libraries {
			if lib.Vendor != "" && lib.Product != "" {
				nvdLibraries = append(nvdLibraries, lib)
			}
		}
		if len(nvdLibraries) > options.MaxNVD {
			nvdLibraries = nvdLibraries[:options.MaxNVD]
		}
		spacing := 6 * time.Second
		if options.NVDKey != "" {
			spacing = 900 * time.Millisecond
		}
		for index, lib := range nvdLibraries {
			if err := ctx.Err(); err != nil {
				break
			}
			if index > 0 {
				select {
				case <-ctx.Done():
				case <-time.After(spacing):
				}
			}
			found, err := queryNVD(ctx, client, lib, options)
			result.Checked++
			if err != nil {
				result.Errors = append(result.Errors, "NVD "+lib.Name+"@"+lib.Version+": "+cleanError(err))
				continue
			}
			advisories = append(advisories, found...)
		}
	}

	result.Advisories = dedupe(advisories)
	return result
}

func cleanError(err error) string {
	return report.Clean(report.Redact(err.Error()), 200)
}

func osvPackageName(lib report.Library) string {
	if strings.TrimSpace(lib.Package) != "" {
		return strings.TrimSpace(lib.Package)
	}
	return lib.Name
}

func osvEcosystem(value string) bool {
	switch value {
	case "npm", "PyPI", "Packagist", "Go", "crates.io", "Maven", "RubyGems", "NuGet":
		return true
	}
	return false
}

func dedupe(values []report.Advisory) []report.Advisory {
	seen := map[string]int{}
	result := make([]report.Advisory, 0, len(values))
	for _, item := range values {
		item.ID = report.Clean(report.Redact(item.ID), 80)
		item.Library = report.Clean(report.Redact(item.Library), 120)
		item.Version = report.Clean(report.Redact(item.Version), 80)
		item.Title = report.Clean(report.Redact(item.Title), 300)
		item.Summary = report.Clean(report.Redact(item.Summary), 1500)
		item.Fixed = report.Clean(report.Redact(item.Fixed), 120)
		item.CWE = report.Clean(item.CWE, 40)
		item.Severity = report.Severity(item.Severity)
		canonical := canonicalID(item)
		key := strings.ToLower(item.Library + "@" + item.Version + ":" + canonical)
		if index, ok := seen[key]; ok {
			result[index] = mergeAdvisory(result[index], item)
			continue
		}
		seen[key] = len(result)
		result = append(result, item)
	}
	sort.SliceStable(result, func(i, j int) bool {
		if report.Rank(result[i].Severity) != report.Rank(result[j].Severity) {
			return report.Rank(result[i].Severity) > report.Rank(result[j].Severity)
		}
		if result[i].Library != result[j].Library {
			return result[i].Library < result[j].Library
		}
		return result[i].ID < result[j].ID
	})
	return result
}

func canonicalID(item report.Advisory) string {
	for _, alias := range item.Aliases {
		if strings.HasPrefix(strings.ToUpper(alias), "CVE-") {
			return strings.ToUpper(alias)
		}
	}
	return strings.ToUpper(item.ID)
}

func mergeAdvisory(a, b report.Advisory) report.Advisory {
	if report.Rank(b.Severity) > report.Rank(a.Severity) {
		a.Severity = b.Severity
	}
	if b.Score > a.Score {
		a.Score = b.Score
	}
	if a.Title == "" || strings.HasPrefix(a.Title, "CVE-") {
		a.Title = b.Title
	}
	if a.Summary == "" {
		a.Summary = b.Summary
	}
	if a.CWE == "" {
		a.CWE = b.CWE
	}
	if a.Fixed == "" {
		a.Fixed = b.Fixed
	}
	for _, alias := range b.Aliases {
		if !contains(a.Aliases, alias) {
			a.Aliases = append(a.Aliases, alias)
		}
	}
	if b.URL != "" && a.URL == "" {
		a.URL = b.URL
	}
	return a
}

func contains(values []string, value string) bool {
	for _, item := range values {
		if strings.EqualFold(item, value) {
			return true
		}
	}
	return false
}

func cacheKey(prefix string, lib report.Library) string {
	return prefix + ":" + strings.ToLower(lib.Ecosystem+":"+lib.Package+":"+lib.Vendor+":"+lib.Product+":"+lib.Name+":"+lib.Version)
}

func cacheGet(key string) ([]report.Advisory, string, bool) {
	cacheMu.Lock()
	defer cacheMu.Unlock()
	entry, ok := cache[key]
	if !ok || time.Since(entry.at) > time.Hour {
		return nil, "", false
	}
	return append([]report.Advisory{}, entry.advisories...), entry.err, true
}

func cachePut(key string, advisories []report.Advisory, err string) {
	cacheMu.Lock()
	defer cacheMu.Unlock()
	if len(cache) > 2000 {
		cache = map[string]cacheEntry{}
	}
	cache[key] = cacheEntry{at: time.Now(), advisories: append([]report.Advisory{}, advisories...), err: err}
}

func queryOSV(ctx context.Context, client *http.Client, lib report.Library, userAgent string) ([]report.Advisory, error) {
	key := cacheKey("osv", lib)
	if advisories, errText, ok := cacheGet(key); ok {
		if errText != "" {
			return nil, errors.New(errText)
		}
		return advisories, nil
	}
	payload, _ := json.Marshal(map[string]any{"package": map[string]string{"name": osvPackageName(lib), "ecosystem": lib.Ecosystem}, "version": lib.Version})
	request, err := http.NewRequestWithContext(ctx, "POST", osvEndpoint, bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("User-Agent", userAgent)
	response, err := client.Do(request)
	if err != nil {
		return nil, errors.New("OSV could not be reached")
	}
	defer response.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(response.Body, 4<<20))
	if err != nil || len(raw) > 4<<20 {
		return nil, errors.New("OSV response exceeds the size limit")
	}
	if response.StatusCode != 200 {
		return nil, fmt.Errorf("OSV returned HTTP %d", response.StatusCode)
	}
	advisories, err := parseOSV(raw, lib)
	if err != nil {
		return nil, err
	}
	cachePut(key, advisories, "")
	return advisories, nil
}

type osvResponse struct {
	Vulns []struct {
		ID       string   `json:"id"`
		Summary  string   `json:"summary"`
		Details  string   `json:"details"`
		Aliases  []string `json:"aliases"`
		Severity []struct {
			Type  string `json:"type"`
			Score string `json:"score"`
		} `json:"severity"`
		DatabaseSpecific struct {
			Severity string   `json:"severity"`
			CWEIDs   []string `json:"cwe_ids"`
		} `json:"database_specific"`
		Affected []struct {
			Package struct {
				Name      string `json:"name"`
				Ecosystem string `json:"ecosystem"`
			} `json:"package"`
			Ranges []struct {
				Type   string `json:"type"`
				Events []struct {
					Fixed string `json:"fixed"`
				} `json:"events"`
			} `json:"ranges"`
		} `json:"affected"`
		References []struct {
			Type string `json:"type"`
			URL  string `json:"url"`
		} `json:"references"`
	} `json:"vulns"`
}

func parseOSV(raw []byte, lib report.Library) ([]report.Advisory, error) {
	var document osvResponse
	if json.Unmarshal(raw, &document) != nil {
		return nil, errors.New("OSV response was not valid JSON")
	}
	result := make([]report.Advisory, 0, len(document.Vulns))
	for _, vuln := range document.Vulns {
		if vuln.ID == "" {
			continue
		}
		severity := vuln.DatabaseSpecific.Severity
		if severity == "" {
			severity = severityFromVector(firstScore(vuln.Severity))
		}
		aliases := append([]string{}, vuln.Aliases...)
		cwe := ""
		if len(vuln.DatabaseSpecific.CWEIDs) > 0 {
			cwe = vuln.DatabaseSpecific.CWEIDs[0]
		}
		fixed := ""
		for _, affected := range vuln.Affected {
			for _, item := range affected.Ranges {
				for _, event := range item.Events {
					if event.Fixed != "" && fixed == "" {
						fixed = event.Fixed
					}
				}
			}
		}
		reference := "https://osv.dev/vulnerability/" + url.PathEscape(vuln.ID)
		for _, ref := range vuln.References {
			if ref.Type == "ADVISORY" || ref.Type == "WEB" {
				if clean, _, ok := report.SafeURL(ref.URL, ""); ok {
					reference = clean
					break
				}
			}
		}
		title := vuln.Summary
		if title == "" {
			title = vuln.ID
		}
		summary := vuln.Details
		if summary == "" {
			summary = "OSV reported an advisory for this package version."
		}
		result = append(result, report.Advisory{
			ID: vuln.ID, Aliases: aliases, Source: "osv", Title: title, Summary: summary,
			Severity: report.Severity(severity), CWE: cwe, Library: lib.Name, Version: lib.Version,
			Ecosystem: lib.Ecosystem, Fixed: fixed, URL: reference,
		})
	}
	return result, nil
}

func firstScore(values []struct {
	Type  string `json:"type"`
	Score string `json:"score"`
}) string {
	for _, item := range values {
		if item.Score != "" {
			return item.Score
		}
	}
	return ""
}

func severityFromVector(vector string) string {
	upper := strings.ToUpper(vector)
	switch {
	case strings.Contains(upper, "/C:H") && strings.Contains(upper, "/I:H"):
		return "high"
	case strings.Contains(upper, "/C:H") || strings.Contains(upper, "/I:H") || strings.Contains(upper, "/A:H"):
		return "high"
	case strings.Contains(upper, "/C:L") || strings.Contains(upper, "/I:L") || strings.Contains(upper, "/A:L"):
		return "medium"
	}
	return "low"
}

type nvdResponse struct {
	Vulnerabilities []struct {
		CVE struct {
			ID           string `json:"id"`
			Descriptions []struct {
				Lang  string `json:"lang"`
				Value string `json:"value"`
			} `json:"descriptions"`
			Metrics struct {
				V31 []nvdMetric `json:"cvssMetricV31"`
				V30 []nvdMetric `json:"cvssMetricV30"`
				V2  []nvdMetric `json:"cvssMetricV2"`
			} `json:"metrics"`
			Weaknesses []struct {
				Description []struct {
					Value string `json:"value"`
				} `json:"description"`
			} `json:"weaknesses"`
			References []struct {
				URL  string   `json:"url"`
				Tags []string `json:"tags"`
			} `json:"references"`
		} `json:"cve"`
	} `json:"vulnerabilities"`
}

type nvdMetric struct {
	Type     string `json:"type"`
	CVSSData struct {
		BaseScore    float64 `json:"baseScore"`
		BaseSeverity string  `json:"baseSeverity"`
	} `json:"cvssData"`
}

func queryNVD(ctx context.Context, client *http.Client, lib report.Library, options Options) ([]report.Advisory, error) {
	key := cacheKey("nvd", lib)
	if advisories, errText, ok := cacheGet(key); ok {
		if errText != "" {
			return nil, errors.New(errText)
		}
		return advisories, nil
	}
	cpe := fmt.Sprintf("cpe:2.3:a:%s:%s:%s:*:*:*:*:*:*:*", cpePart(lib.Vendor), cpePart(lib.Product), cpePart(lib.Version))
	endpoint := nvdEndpoint + "?virtualMatchString=" + url.QueryEscape(cpe)
	request, err := http.NewRequestWithContext(ctx, "GET", endpoint, nil)
	if err != nil {
		return nil, err
	}
	request.Header.Set("User-Agent", options.UserAgent)
	if options.NVDKey != "" {
		request.Header.Set("apiKey", options.NVDKey)
	}
	response, err := client.Do(request)
	if err != nil {
		return nil, errors.New("NVD could not be reached")
	}
	defer response.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(response.Body, 8<<20))
	if err != nil || len(raw) > 8<<20 {
		return nil, errors.New("NVD response exceeds the size limit")
	}
	if response.StatusCode == 403 || response.StatusCode == 429 {
		return nil, fmt.Errorf("NVD rate limit (HTTP %d); retry later or set NVD_API_KEY", response.StatusCode)
	}
	if response.StatusCode != 200 {
		return nil, fmt.Errorf("NVD returned HTTP %d", response.StatusCode)
	}
	advisories, err := parseNVD(raw, lib)
	if err != nil {
		return nil, err
	}
	cachePut(key, advisories, "")
	return advisories, nil
}

func cpePart(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	value = strings.ReplaceAll(value, " ", "_")
	value = strings.ReplaceAll(value, "/", "_")
	return value
}

func parseNVD(raw []byte, lib report.Library) ([]report.Advisory, error) {
	var document nvdResponse
	if json.Unmarshal(raw, &document) != nil {
		return nil, errors.New("NVD response was not valid JSON")
	}
	result := make([]report.Advisory, 0, len(document.Vulnerabilities))
	for _, item := range document.Vulnerabilities {
		cve := item.CVE
		if cve.ID == "" {
			continue
		}
		description := ""
		for _, value := range cve.Descriptions {
			if value.Lang == "en" {
				description = value.Value
				break
			}
		}
		if description == "" && len(cve.Descriptions) > 0 {
			description = cve.Descriptions[0].Value
		}
		score, severity := 0.0, ""
		for _, metrics := range [][]nvdMetric{cve.Metrics.V31, cve.Metrics.V30, cve.Metrics.V2} {
			for _, metric := range metrics {
				if metric.CVSSData.BaseScore > 0 {
					score, severity = metric.CVSSData.BaseScore, metric.CVSSData.BaseSeverity
					break
				}
			}
			if score > 0 {
				break
			}
		}
		cwe := ""
		if len(cve.Weaknesses) > 0 && len(cve.Weaknesses[0].Description) > 0 {
			cwe = cve.Weaknesses[0].Description[0].Value
		}
		reference := "https://nvd.nist.gov/vuln/detail/" + url.PathEscape(cve.ID)
		for _, ref := range cve.References {
			if clean, _, ok := report.SafeURL(ref.URL, ""); ok {
				reference = clean
				break
			}
		}
		result = append(result, report.Advisory{
			ID: cve.ID, Source: "nvd", Title: cve.ID + " in " + lib.Name + " " + lib.Version,
			Summary: description, Severity: nvdSeverity(severity, score), Score: score, CWE: cwe,
			Library: lib.Name, Version: lib.Version, Ecosystem: lib.Ecosystem, URL: reference,
		})
	}
	return result, nil
}

func nvdSeverity(value string, score float64) string {
	if value != "" {
		return report.Severity(value)
	}
	switch {
	case score >= 9:
		return "critical"
	case score >= 7:
		return "high"
	case score >= 4:
		return "medium"
	case score > 0:
		return "low"
	}
	return "info"
}
