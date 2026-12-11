package report

import (
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const MaxReportBytes = 32 << 20

func Load(name string) (Report, error) {
	file, err := os.Open(name)
	if err != nil {
		return Report{}, errors.New("could not open report")
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > MaxReportBytes {
		return Report{}, errors.New("report must be a regular file under 32 MiB")
	}
	return Decode(file)
}

func Decode(input io.Reader) (Report, error) {
	data, err := io.ReadAll(io.LimitReader(input, MaxReportBytes+1))
	if err != nil || len(data) > MaxReportBytes {
		return Report{}, errors.New("report exceeds size limit")
	}
	var result Report
	if err := json.Unmarshal(data, &result); err != nil {
		return Report{}, errors.New("invalid report JSON")
	}
	if result.SchemaVersion != SchemaVersion {
		return Report{}, errors.New("unsupported report schema; expected 2.0")
	}
	if strings.TrimSpace(result.Project) == "" || len(result.Project) > 160 || len(result.Scope.Include) == 0 || len(result.Scope.Include) > 100 || len(result.Scope.Exclude) > 100 {
		return Report{}, errors.New("invalid report project or scope metadata")
	}
	if len(result.Notes) > 1000 || len(result.Errors) > 10000 {
		return Report{}, errors.New("report exceeds metadata limits")
	}
	if len(result.Findings) > 20000 || len(result.Assets) > 20000 || len(result.Artifacts) > 1000 || len(result.Dependencies) > 20000 || len(result.DNSRecords) > 5000 || len(result.Advisories) > 5000 {
		return Report{}, errors.New("report exceeds item limits")
	}
	if result.Scan != nil {
		if len(result.Scan.Target) > 2048 || len(result.Scan.Host) > 253 || len(result.Scan.ResolvedIPs) > 256 || len(result.Scan.OpenPorts) > 65535 || len(result.Scan.Technologies) > 256 || len(result.Scan.Tools) > 32 || len(result.Scan.Libraries) > 256 {
			return Report{}, errors.New("report exceeds scan metadata limits")
		}
		if result.Scan.AISummary != nil && (len(result.Scan.AISummary.TopRisks) > 20 || len(result.Scan.AISummary.NextSteps) > 20) {
			return Report{}, errors.New("report exceeds AI summary limits")
		}
	}
	for _, f := range result.Findings {
		if len(f.ID) != 20 {
			return Report{}, errors.New("invalid finding ID")
		}
		for _, c := range f.ID {
			if !strings.ContainsRune("0123456789abcdef", c) {
				return Report{}, errors.New("invalid finding ID")
			}
		}
	}
	result = result.Copy()
	result.Sanitize()
	result.Finalize()
	return result, nil
}

func WriteFile(name string, data []byte, overwrite bool) error {
	return WritePrivateFile(name, data, overwrite, MaxReportBytes)
}
func WritePrivateFile(name string, data []byte, overwrite bool, limit int) error {
	if len(data) > limit {
		return errors.New("output exceeds report size limit")
	}
	if info, err := os.Lstat(name); err == nil {
		if !overwrite {
			return errors.New("output exists; use --force to replace it")
		}
		if !info.Mode().IsRegular() {
			return errors.New("refusing to replace a symlink or special file")
		}
	} else if !os.IsNotExist(err) {
		return errors.New("could not inspect output path")
	}
	directory := filepath.Dir(name)
	temporary, err := os.CreateTemp(directory, ".scannator-report-*")
	if err != nil {
		return errors.New("could not create output in destination directory")
	}
	tempName := temporary.Name()
	defer os.Remove(tempName)
	if err = temporary.Chmod(0600); err != nil {
		temporary.Close()
		return err
	}
	if _, err = temporary.Write(data); err != nil {
		temporary.Close()
		return err
	}
	if err = temporary.Sync(); err != nil {
		temporary.Close()
		return err
	}
	if err = temporary.Close(); err != nil {
		return err
	}
	if !overwrite {
		// Hard-link publication is exclusive and never replaces an existing file.
		if err = os.Link(tempName, name); err != nil {
			return errors.New("could not publish output; destination may already exist")
		}
		return nil
	}
	return os.Rename(tempName, name)
}

func Encode(r Report, format string) ([]byte, error) {
	r = r.Copy()
	r.Sanitize()
	r.Finalize()
	switch format {
	case "json":
		return json.MarshalIndent(r, "", "  ")
	case "md", "markdown":
		return markdown(r), nil
	case "html":
		var output strings.Builder
		t, err := template.New("report").Parse(htmlTemplate)
		if err != nil {
			return nil, err
		}
		err = t.Execute(&output, r)
		return []byte(output.String()), err
	case "sarif":
		return sarif(r)
	default:
		return nil, errors.New("format must be json, md, html or sarif")
	}
}

func md(value string) string {
	return strings.NewReplacer("\\", "\\\\", "`", "\\`", "[", "\\[", "]", "\\]", "<", "&lt;", ">", "&gt;", "*", "\\*", "_", "\\_", "#", "\\#", "|", "\\|", "\n", " ").Replace(value)
}

func markdown(r Report) []byte {
	var out strings.Builder
	fmt.Fprintf(&out, "# Scannator — %s\n\nGenerated: %s\n\n%d findings · %d observed assets · %d dependencies\n\n", md(r.Project), r.GeneratedAt.Format("2006-01-02 15:04 UTC"), len(r.Findings), len(r.Assets), len(r.Dependencies))
	for _, note := range r.Notes {
		fmt.Fprintf(&out, "- %s\n", md(note))
	}
	if r.Scan != nil {
		s := r.Scan
		fmt.Fprintf(&out, "\n## Active scan\n\n- Target: %s\n- Host: %s\n- Profile: %s\n- HTTP requests: %d\n- Pages crawled: %d\n", md(s.Target), md(s.Host), md(s.Profile), s.Requests, s.PagesCrawled)
		if s.TLSVersion != "" {
			fmt.Fprintf(&out, "- TLS: %s · %s\n", md(s.TLSVersion), md(s.TLSCipher))
		}
		if len(s.ResolvedIPs) > 0 {
			fmt.Fprintf(&out, "- Resolved addresses: %s\n", md(strings.Join(s.ResolvedIPs, ", ")))
		}
		if len(s.OpenPorts) > 0 {
			out.WriteString("\n### Open services\n\n| Port | Service | Severity |\n| --- | --- | --- |\n")
			for _, port := range s.OpenPorts {
				fmt.Fprintf(&out, "| %d/tcp | %s | %s |\n", port.Port, md(port.Service), md(port.Severity))
			}
		}
		if len(s.Technologies) > 0 {
			fmt.Fprintf(&out, "\nTechnologies: %s\n", md(strings.Join(s.Technologies, ", ")))
		}
		if len(s.Tools) > 0 {
			out.WriteString("\n### External tools\n\n| Tool | Status | Findings | Detail |\n| --- | --- | --- | --- |\n")
			for _, tool := range s.Tools {
				fmt.Fprintf(&out, "| %s | %s | %d | %s |\n", md(tool.Name), md(tool.Status), tool.Findings, md(tool.Detail))
			}
		}
		if s.AISummary != nil {
			fmt.Fprintf(&out, "\n### AI scan summary (%s)\n\n%s\n", md(s.AISummary.Model), md(s.AISummary.Summary))
			if len(s.AISummary.TopRisks) > 0 {
				out.WriteString("\n**Top risks**\n\n")
				for _, risk := range s.AISummary.TopRisks {
					fmt.Fprintf(&out, "- %s\n", md(risk))
				}
			}
			if len(s.AISummary.NextSteps) > 0 {
				out.WriteString("\n**Next steps**\n\n")
				for _, step := range s.AISummary.NextSteps {
					fmt.Fprintf(&out, "- %s\n", md(step))
				}
			}
		}
	}
	if len(r.Advisories) > 0 {
		out.WriteString("\n## Advisories\n\n| Severity | ID | Library | Version | Fixed | CWE |\n| --- | --- | --- | --- | --- | --- |\n")
		for _, advisory := range r.Advisories {
			fmt.Fprintf(&out, "| %s | %s | %s | %s | %s | %s |\n", md(advisory.Severity), md(advisory.ID), md(advisory.Library), md(advisory.Version), md(advisory.Fixed), md(advisory.CWE))
		}
	}
	if len(r.Groups) > 0 {
		out.WriteString("\n## Finding groups\n\n| Type | Severity | Instances | CWE |\n| --- | --- | --- | --- |\n")
		for _, g := range r.Groups {
			fmt.Fprintf(&out, "| %s | %s | %d | %s |\n", md(g.Title), md(g.Severity), g.Count, md(g.CWE))
		}
	}
	for _, f := range r.Findings {
		fmt.Fprintf(&out, "\n## [%s] %s\n\n- ID: %s\n- Status: %s\n- Artifact: %s (line %d)\n- Rule: %s\n- Source: %s\n\n%s\n\n**Review / remediation:** %s\n", strings.ToUpper(f.Severity), md(f.Title), f.ID, md(f.Status), md(f.Artifact), f.Line, md(f.Rule), md(f.Source), md(f.Evidence), md(f.Remediation))
		fmt.Fprintf(&out, "\n**Description:** %s\n\n**Potential impact:** %s\n\n**Verification:** %s · %s\n", md(f.Description), md(f.Impact), md(f.Verification), md(f.CWE))
		for _, ref := range f.References {
			fmt.Fprintf(&out, "\nReference: %s\n", md(ref))
		}
		if f.AIReview != nil {
			fmt.Fprintf(&out, "\n**AI advisory (%s, %s confidence):** %s\n", md(f.AIReview.Assessment), md(f.AIReview.Confidence), md(f.AIReview.Reason))
		}
		for _, entry := range f.Audit {
			fmt.Fprintf(&out, "\n- Audit %s: %s · %s · %s · %s\n", entry.At.Format("2006-01-02 15:04 UTC"), md(entry.Action), md(entry.Status), md(entry.Verification), md(entry.Note))
		}
		if f.URL != "" {
			fmt.Fprintf(&out, "\nURL: %s\n", md(f.URL))
		}
		if f.Note != "" {
			fmt.Fprintf(&out, "\nTriage note: %s\n", md(f.Note))
		}
	}
	if len(r.Assets) > 0 {
		out.WriteString("\n## Observed assets\n\n| URL | Kind | Scope |\n| --- | --- | --- |\n")
		for _, a := range r.Assets {
			fmt.Fprintf(&out, "| %s | %s | %t |\n", md(a.URL), md(a.Kind), a.InScope)
		}
	}
	if len(r.Errors) > 0 {
		out.WriteString("\n## Coverage errors\n\n")
		for _, e := range r.Errors {
			fmt.Fprintf(&out, "- %s\n", md(e))
		}
	}
	if len(r.DNSRecords) > 0 {
		out.WriteString("\n## Supplied DNS inventory\n\n| Name | Type | Value | TTL |\n| --- | --- | --- | --- |\n")
		for _, d := range r.DNSRecords {
			fmt.Fprintf(&out, "| %s | %s | %s | %d |\n", md(d.Name), md(d.Type), md(d.Value), d.TTL)
		}
	}
	return []byte(out.String())
}

func sarif(r Report) ([]byte, error) {
	results := make([]any, 0, len(r.Findings))
	rules := make([]any, 0)
	seen := make(map[string]bool)
	for _, f := range r.Findings {
		if !seen[f.Rule] {
			rules = append(rules, map[string]any{"id": f.Rule, "shortDescription": map[string]string{"text": f.Title}})
			seen[f.Rule] = true
		}
		level := "note"
		if Rank(f.Severity) >= 3 {
			level = "error"
		} else if Rank(f.Severity) >= 1 {
			level = "warning"
		}
		item := map[string]any{
			"ruleId": f.Rule, "level": level,
			"message":             map[string]string{"text": f.Evidence + "\n" + f.Remediation},
			"partialFingerprints": map[string]string{"scannator/v2": f.ID},
			"properties":          map[string]any{"severity": f.Severity, "status": f.Status, "confidence": f.Confidence, "source": f.Source, "verification": f.Verification, "group_id": f.GroupID, "cwe": f.CWE, "description": f.Description, "impact": f.Impact, "audit": f.Audit, "ai_advisory": f.AIReview},
		}
		if f.Artifact != "" {
			line := f.Line
			if line < 1 {
				line = 1
			}
			item["locations"] = []any{map[string]any{"physicalLocation": map[string]any{
				"artifactLocation": map[string]string{"uri": filepath.ToSlash(f.Artifact)},
				"region":           map[string]int{"startLine": line},
			}}}
		}
		results = append(results, item)
	}
	return json.MarshalIndent(map[string]any{
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
		"runs": []any{map[string]any{"tool": map[string]any{"driver": map[string]any{
			"name": "Scannator", "informationUri": "https://github.com/erennuygun/scannator", "rules": rules,
		}}, "results": results}},
	}, "", "  ")
}

const htmlTemplate = `<!doctype html>
<html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>Scannator — {{.Project}}</title>
<style>body{font:15px system-ui;background:#10151d;color:#e8edf6;max-width:1000px;margin:50px auto;padding:24px}h1{font-size:36px}h2{font-size:20px}small,p,li{color:#b1bed1;line-height:1.7}article{border:1px solid #324055;border-radius:14px;padding:22px;margin:18px 0}code{word-break:break-all}header{border-bottom:1px solid #324055;padding-bottom:24px}.severity{color:#8ee3c3;text-transform:uppercase;font-size:12px}table{width:100%;border-collapse:collapse}td,th{text-align:left;padding:10px;border-bottom:1px solid #324055;overflow-wrap:anywhere}</style>
<header><p>SCANNATOR / ASSESSMENT REPORT</p><h1>{{.Project}}</h1><p>{{len .Findings}} findings · {{len .Assets}} observed assets · {{len .Dependencies}} dependencies</p><small>{{.GeneratedAt}}</small></header>
<ul>{{range .Notes}}<li>{{.}}</li>{{end}}</ul>
{{with .Scan}}<h2>Active scan</h2><table><tr><th>Target</th><td>{{.Target}}</td></tr><tr><th>Host</th><td>{{.Host}}</td></tr><tr><th>Profile</th><td>{{.Profile}}</td></tr><tr><th>Requests</th><td>{{.Requests}}</td></tr><tr><th>Pages crawled</th><td>{{.PagesCrawled}}</td></tr>{{if .TLSVersion}}<tr><th>TLS</th><td>{{.TLSVersion}} · {{.TLSCipher}}</td></tr>{{end}}</table>
{{if .OpenPorts}}<h3>Open services</h3><table><tr><th>Port</th><th>Service</th><th>Severity</th></tr>{{range .OpenPorts}}<tr><td>{{.Port}}/tcp</td><td>{{.Service}}</td><td>{{.Severity}}</td></tr>{{end}}</table>{{end}}
{{if .Technologies}}<p><b>Technologies:</b> {{range .Technologies}}{{.}} · {{end}}</p>{{end}}
{{if .Tools}}<h3>External tools</h3><table><tr><th>Tool</th><th>Status</th><th>Findings</th><th>Detail</th></tr>{{range .Tools}}<tr><td>{{.Name}}</td><td>{{.Status}}</td><td>{{.Findings}}</td><td>{{.Detail}}</td></tr>{{end}}</table>{{end}}
{{with .AISummary}}<h3>AI scan summary ({{.Model}})</h3><p>{{.Summary}}</p>{{if .TopRisks}}<h4>Top risks</h4><ul>{{range .TopRisks}}<li>{{.}}</li>{{end}}</ul>{{end}}{{if .NextSteps}}<h4>Next steps</h4><ul>{{range .NextSteps}}<li>{{.}}</li>{{end}}</ul>{{end}}{{end}}
{{end}}
{{if .Advisories}}<h2>Advisories</h2><table><tr><th>Severity</th><th>ID</th><th>Library</th><th>Fixed</th><th>Summary</th></tr>{{range .Advisories}}<tr><td>{{.Severity}}</td><td><a href="{{.URL}}">{{.ID}}</a></td><td>{{.Library}} {{.Version}}</td><td>{{.Fixed}}</td><td>{{.Summary}}</td></tr>{{end}}</table>{{end}}
<h2>Finding groups</h2><table><tr><th>Type</th><th>Severity</th><th>Instances</th><th>CWE</th></tr>{{range .Groups}}<tr><td>{{.Title}}</td><td>{{.Severity}}</td><td>{{.Count}}</td><td>{{.CWE}}</td></tr>{{end}}</table>
{{range .Findings}}<article><span class="severity">{{.Severity}} · {{.Status}} · {{.Confidence}} confidence</span><h2>{{.Title}}</h2><small>{{.Artifact}} · line {{.Line}} · {{.Rule}} · {{.Source}}</small><p><b>Description:</b> {{.Description}}</p><p><b>Potential impact:</b> {{.Impact}}</p><p><b>Verification:</b> {{.Verification}} · {{.CWE}}</p><details><summary>Evidence, remediation and review history</summary><p>{{.Evidence}}</p><p><b>Review / remediation:</b> {{.Remediation}}</p>{{if .URL}}<p><code>{{.URL}}</code></p>{{end}}{{if .Note}}<p><b>Triage:</b> {{.Note}}</p>{{end}}{{range .References}}<p><a href="{{.}}" rel="noreferrer">{{.}}</a></p>{{end}}{{if .AIReview}}<p><b>AI advisory ({{.AIReview.Assessment}}, {{.AIReview.Confidence}} confidence):</b> {{.AIReview.Reason}}</p>{{end}}{{range .Audit}}<p><b>Audit:</b> {{.At}} · {{.Action}} · {{.Status}} · {{.Verification}} · {{.Note}}</p>{{end}}</details><small>ID {{.ID}}</small></article>{{end}}
<h2>Observed assets</h2><table><thead><tr><th>URL</th><th>Kind</th><th>In scope</th></tr></thead><tbody>{{range .Assets}}<tr><td>{{.URL}}</td><td>{{.Kind}}</td><td>{{.InScope}}</td></tr>{{end}}</tbody></table>
<h2>Dependency inventory</h2><table><tr><th>Package</th><th>Version</th><th>Source</th></tr>{{range .Dependencies}}<tr><td>{{.Name}}</td><td>{{.Version}}</td><td>{{.Source}}</td></tr>{{end}}</table>
{{if .DNSRecords}}<h2>Supplied DNS inventory</h2><table><tr><th>Name</th><th>Type</th><th>Value</th><th>TTL</th></tr>{{range .DNSRecords}}<tr><td>{{.Name}}</td><td>{{.Type}}</td><td>{{.Value}}</td><td>{{.TTL}}</td></tr>{{end}}</table>{{end}}
{{if .Errors}}<h2>Coverage errors</h2><ul>{{range .Errors}}<li>{{.}}</li>{{end}}</ul>{{end}}
</html>`
