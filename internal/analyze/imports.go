package analyze

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strings"

	"github.com/erennuygun/scannator/internal/report"
)

func (e *engine) nucleiLines(name string, data []byte) error {
	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, 4096), 1<<20)
	line := 0
	for scanner.Scan() {
		line++
		if line > 5000 {
			return errors.New("JSONL import exceeds 5,000 records")
		}
		if len(bytes.TrimSpace(scanner.Bytes())) == 0 {
			continue
		}
		if err := e.nuclei(name, scanner.Bytes(), line); err != nil {
			return fmt.Errorf("invalid Nuclei JSON at line %d", line)
		}
	}
	if scanner.Err() != nil {
		return errors.New("JSONL record exceeds 1 MiB or cannot be read")
	}
	return nil
}

func (e *engine) nuclei(name string, data []byte, line int) error {
	var record struct {
		Template string `json:"template-id"`
		Matched  string `json:"matched-at"`
		Host     string `json:"host"`
		Matcher  string `json:"matcher-name"`
		Info     struct {
			Name     string `json:"name"`
			Severity string `json:"severity"`
		} `json:"info"`
	}
	if json.Unmarshal(data, &record) != nil || record.Template == "" {
		return errors.New("expected a Nuclei result object")
	}
	target := record.Matched
	if target == "" {
		target = record.Host
	}
	clean, host, ok := report.SafeURL(target, "")
	if !ok {
		return nil
	}
	e.asset(clean, "", "imported-result", name)
	if !InScope(host, e.options.Scope) {
		return nil
	}
	title := record.Info.Name
	if title == "" {
		title = record.Template
	}
	e.result.Add(report.Finding{
		ID:   report.Digest("nuclei:" + record.Template + "\x00" + importLocation(target) + "\x00" + record.Matcher)[:20],
		Rule: "import.nuclei." + report.Clean(record.Template, 80), Title: title, Severity: record.Info.Severity,
		Confidence: "unverified", Category: "imported", Artifact: name, Line: line, URL: clean,
		Evidence:    "Result imported from supplied Nuclei JSON. Requests, responses, extracted values and payloads were not copied.",
		Remediation: "Review the original evidence and validate the result within the engagement scope before assigning impact.",
		Source:      "nuclei-import",
	})
	return nil
}

func (e *engine) sarif(name string, data []byte) error {
	var document struct {
		Version string `json:"version"`
		Runs    []struct {
			Tool struct {
				Driver struct {
					Name string `json:"name"`
				} `json:"driver"`
			} `json:"tool"`
			Results []struct {
				RuleID  string `json:"ruleId"`
				Level   string `json:"level"`
				Message struct {
					Text string `json:"text"`
				} `json:"message"`
				Locations []struct {
					Physical struct {
						Artifact struct {
							URI string `json:"uri"`
						} `json:"artifactLocation"`
						Region struct {
							StartLine int `json:"startLine"`
						} `json:"region"`
					} `json:"physicalLocation"`
				} `json:"locations"`
			} `json:"results"`
		} `json:"runs"`
	}
	if json.Unmarshal(data, &document) != nil || document.Version != "2.1.0" {
		return errors.New("expected SARIF 2.1.0")
	}
	count := 0
	for _, run := range document.Runs {
		for _, item := range run.Results {
			count++
			if count > 5000 {
				return errors.New("SARIF exceeds 5,000 results")
			}
			sourceLine := 0
			target := ""
			if len(item.Locations) > 0 {
				sourceLine = item.Locations[0].Physical.Region.StartLine
				if clean, host, ok := report.SafeURL(item.Locations[0].Physical.Artifact.URI, ""); ok {
					e.asset(clean, "", "imported-result", name)
					if !InScope(host, e.options.Scope) {
						continue
					}
					target = clean
				}
			}
			// Use the SARIF message only as a bounded title, never copy raw tool traces.
			title := report.Clean(report.Redact(item.Message.Text), 180)
			if title == "" {
				title = "Imported " + item.RuleID
			}
			source := report.Clean(run.Tool.Driver.Name, 80)
			identity, _ := json.Marshal(item)
			e.result.Add(report.Finding{
				ID:   report.Digest("sarif:" + source + ":" + string(identity))[:20],
				Rule: "import.sarif." + report.Clean(item.RuleID, 80), Title: title, Severity: report.Severity(item.Level),
				Confidence: "unverified", Category: "imported", Artifact: name, Line: sourceLine, URL: target,
				Evidence:    "Finding imported from supplied SARIF. Raw traces, snippets and related locations were omitted.",
				Remediation: "Review the original tool evidence, relevance and location before accepting this result.",
				Source:      "sarif-import:" + source,
			})
		}
	}
	return nil
}

// Query values and payloads never enter the report. Parameter names distinguish
// injection locations while repeated matches at the same location collapse.
func importLocation(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	clean, _, _ := report.SafeURL(raw, "")
	keys := make([]string, 0, len(u.Query()))
	for key := range u.Query() {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return clean + "?" + strings.Join(keys, "&")
}

type checklistItem struct {
	Stage    string `json:"stage"`
	Task     string `json:"task"`
	Evidence string `json:"evidence"`
}

func Checklist() []checklistItem {
	return []checklistItem{
		{"Scope", "Record included and excluded hosts, contacts and authorization for active requests.", "Engagement scope file"},
		{"Plan", "Choose a scan profile, module and tool set, then review the preflight plan (optionally with an LLM).", "Confirmed scan plan"},
		{"Recon", "Resolve the approved host and review open TCP services.", "DNS records and port list"},
		{"Inventory", "Review crawled pages, scripts, forms and external origins in scope.", "HTTP crawl and observed assets"},
		{"DNS", "Review approved DNS inventory and authoritative configuration with the system owner.", "Active resolution and owner-provided DNS export"},
		{"Source", "Review secret candidates, HTML form behavior and JavaScript DOM-writing patterns.", "Crawled responses and saved source"},
		{"Configuration", "Review response headers, cookie flags, TLS and transport requirements.", "HTTP responses and TLS handshake"},
		{"Content", "Review exposed files, documentation and debug endpoints discovered by bounded probes.", "Content discovery results"},
		{"Dependencies", "Compare exact deployed packages with your maintained advisory source.", "Lockfiles and an independently reviewed advisory report"},
		{"Validation", "Review results produced by built-in modules and external scanners; separate observations from verified findings.", "Active scan report and tool output"},
		{"Reporting", "Triage findings, record evidence gaps and export a redacted report.", "JSON, Markdown, HTML or SARIF"},
		{"Retest", "Compare equivalent scans; manually verify apparent resolution.", "Two Scannator reports and a retest record"},
	}
}

func IsLegacyCommand(value string) bool {
	return strings.EqualFold(value, "dir") || strings.EqualFold(value, "sub")
}
