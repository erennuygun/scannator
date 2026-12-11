package report

import (
	"net/url"
	"regexp"
	"strings"
)

var secretPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)(?:proxy-)?authorization["'\s]*[:=]\s*["']?(?:bearer|basic)\s+[A-Za-z0-9._~+/-]+=*`),
	regexp.MustCompile(`(?:AKIA|ASIA)[A-Z0-9]{16}`),
	regexp.MustCompile(`gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}`),
	regexp.MustCompile(`xox[baprs]-[A-Za-z0-9-]{10,}`),
	regexp.MustCompile(`eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}`),
	regexp.MustCompile(`(?s)-----BEGIN (?:[A-Z ]+ )?PRIVATE KEY-----.*?-----END (?:[A-Z ]+ )?PRIVATE KEY-----`),
	regexp.MustCompile(`(?i)(?:api[_-]?key|password|client[_-]?secret|access[_-]?token|authorization)["'\s]*[:=]\s*["']?[^\s"',;<>]{6,}`),
}

func Redact(value string) string {
	for _, pattern := range secretPatterns {
		value = pattern.ReplaceAllString(value, "[redacted]")
	}
	return value
}

func SafeURL(raw, base string) (string, string, bool) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return "", "", false
	}
	if !u.IsAbs() {
		parent, err := url.Parse(base)
		if err != nil || parent.Host == "" {
			return "", "", false
		}
		u = parent.ResolveReference(u)
	}
	if (u.Scheme != "https" && u.Scheme != "http") || u.Hostname() == "" {
		return "", "", false
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	for _, ch := range host {
		if ch > 127 || ch < 33 {
			return "", "", false
		}
	}
	u.User = nil
	u.RawQuery = ""
	u.ForceQuery = false
	u.Fragment = ""
	u.RawFragment = ""
	parts := strings.Split(u.Path, "/")
	for i, part := range parts {
		if len(part) > 40 {
			parts[i] = "[redacted]"
		} else {
			parts[i] = Redact(part)
		}
	}
	u.Path = strings.Join(parts, "/")
	u.RawPath = ""
	return Clean(u.String(), 2048), host, true
}

func (r *Report) Sanitize() {
	r.Project = Clean(Redact(r.Project), 160)
	r.Scope.Name = r.Project
	for i := range r.Scope.Include {
		r.Scope.Include[i] = Clean(Redact(r.Scope.Include[i]), 253)
	}
	for i := range r.Scope.Exclude {
		r.Scope.Exclude[i] = Clean(Redact(r.Scope.Exclude[i]), 253)
	}
	for i := range r.Findings {
		f := &r.Findings[i]
		f.Title = Clean(Redact(f.Title), 240)
		f.Evidence = Clean(Redact(f.Evidence), 1200)
		f.Remediation = Clean(Redact(f.Remediation), 1600)
		f.Note = Clean(Redact(f.Note), 1000)
		f.Artifact = Clean(Redact(f.Artifact), 240)
		f.Rule = Clean(Redact(f.Rule), 120)
		if len(f.Sources) > 20 {
			f.Sources = f.Sources[:20]
		}
		for j := range f.Sources {
			f.Sources[j] = Clean(Redact(f.Sources[j]), 120)
		}
		f.Category = Clean(Redact(f.Category), 80)
		f.Source = Clean(Redact(f.Source), 120)
		f.Confidence = Clean(f.Confidence, 24)
		if len(f.Audit) > 100 {
			f.Audit = f.Audit[len(f.Audit)-100:]
		}
		for j := range f.Audit {
			a := &f.Audit[j]
			a.Note = Clean(Redact(a.Note), 1000)
			a.Action = Clean(a.Action, 40)
			a.Status = Clean(a.Status, 40)
			a.Verification = Clean(a.Verification, 40)
		}
		if f.AIReview != nil {
			a := f.AIReview
			a.Reason = Clean(Redact(a.Reason), 1200)
			a.Model = Clean(Redact(a.Model), 120)
			if a.Assessment != "likely_false_positive" && a.Assessment != "plausible_issue" {
				a.Assessment = "needs_review"
			}
			if a.Confidence != "high" && a.Confidence != "medium" {
				a.Confidence = "low"
			}
		}
		f.Severity = Severity(f.Severity)
		if !ValidStatus(f.Status) {
			f.Status = "open"
		}
		f.URL, _, _ = SafeURL(f.URL, "")
	}
	for i := range r.Assets {
		a := &r.Assets[i]
		a.URL, a.Host, _ = SafeURL(a.URL, "")
		a.Kind = Clean(Redact(a.Kind), 80)
		a.Source = Clean(Redact(a.Source), 240)
	}
	for i := range r.Artifacts {
		r.Artifacts[i].Name = Clean(Redact(r.Artifacts[i].Name), 240)
	}
	for i := range r.Dependencies {
		d := &r.Dependencies[i]
		d.Name = Clean(Redact(d.Name), 200)
		d.Version = Clean(Redact(d.Version), 100)
		d.Source = Clean(Redact(d.Source), 240)
	}
	for i := range r.DNSRecords {
		d := &r.DNSRecords[i]
		d.Name = Clean(Redact(d.Name), 253)
		d.Type = Clean(d.Type, 10)
		d.Source = Clean(Redact(d.Source), 240)
		if d.Type == "TXT" {
			d.Value = "[TXT value omitted]"
		} else {
			d.Value = Clean(Redact(d.Value), 500)
		}
	}
	for i := range r.Errors {
		r.Errors[i] = Clean(Redact(r.Errors[i]), 500)
	}
	for i := range r.Notes {
		r.Notes[i] = Clean(Redact(r.Notes[i]), 1000)
	}
	for i := range r.Advisories {
		a := &r.Advisories[i]
		a.ID = Clean(Redact(a.ID), 80)
		a.Source = Clean(Redact(a.Source), 40)
		a.Title = Clean(Redact(a.Title), 300)
		a.Summary = Clean(Redact(a.Summary), 1500)
		a.Severity = Severity(a.Severity)
		a.CWE = Clean(a.CWE, 40)
		a.Library = Clean(Redact(a.Library), 120)
		a.Version = Clean(Redact(a.Version), 80)
		a.Ecosystem = Clean(Redact(a.Ecosystem), 40)
		a.Fixed = Clean(Redact(a.Fixed), 120)
		a.URL, _, _ = SafeURL(a.URL, "")
		if len(a.Aliases) > 20 {
			a.Aliases = a.Aliases[:20]
		}
		for j := range a.Aliases {
			a.Aliases[j] = Clean(Redact(a.Aliases[j]), 80)
		}
	}
	if r.Scan != nil {
		s := r.Scan
		s.Target = Clean(Redact(s.Target), 2048)
		s.Host = Clean(Redact(s.Host), 253)
		s.Profile = Clean(Redact(s.Profile), 40)
		s.TLSVersion = Clean(Redact(s.TLSVersion), 40)
		s.TLSCipher = Clean(Redact(s.TLSCipher), 120)
		for i := range s.ResolvedIPs {
			s.ResolvedIPs[i] = Clean(s.ResolvedIPs[i], 64)
		}
		for i := range s.OpenPorts {
			s.OpenPorts[i].Service = Clean(Redact(s.OpenPorts[i].Service), 80)
			s.OpenPorts[i].Severity = Severity(s.OpenPorts[i].Severity)
		}
		for i := range s.Technologies {
			s.Technologies[i] = Clean(Redact(s.Technologies[i]), 120)
		}
		if len(s.Libraries) > 256 {
			s.Libraries = s.Libraries[:256]
		}
		for i := range s.Libraries {
			l := &s.Libraries[i]
			l.Name = Clean(Redact(l.Name), 120)
			l.Package = Clean(Redact(l.Package), 200)
			l.Version = Clean(Redact(l.Version), 80)
			l.Ecosystem = Clean(Redact(l.Ecosystem), 40)
			l.Vendor = Clean(Redact(l.Vendor), 80)
			l.Product = Clean(Redact(l.Product), 80)
			l.Source = Clean(Redact(l.Source), 240)
		}
		if len(s.Tools) > 32 {
			s.Tools = s.Tools[:32]
		}
		for i := range s.Tools {
			t := &s.Tools[i]
			t.Name = Clean(Redact(t.Name), 80)
			t.Version = Clean(Redact(t.Version), 120)
			t.Status = Clean(t.Status, 40)
			t.Detail = Clean(Redact(t.Detail), 500)
		}
		if s.AISummary != nil {
			a := s.AISummary
			a.Summary = Clean(Redact(a.Summary), 4000)
			a.Model = Clean(Redact(a.Model), 120)
			for i := range a.TopRisks {
				a.TopRisks[i] = Clean(Redact(a.TopRisks[i]), 500)
			}
			for i := range a.NextSteps {
				a.NextSteps[i] = Clean(Redact(a.NextSteps[i]), 500)
			}
			if len(a.TopRisks) > 20 {
				a.TopRisks = a.TopRisks[:20]
			}
			if len(a.NextSteps) > 20 {
				a.NextSteps = a.NextSteps[:20]
			}
		}
	}
}
