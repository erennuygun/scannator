package report

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
	"time"
	"unicode"
)

const SchemaVersion = "2.0"

type Scope struct {
	Name    string   `json:"name"`
	Include []string `json:"include"`
	Exclude []string `json:"exclude,omitempty"`
}

type Finding struct {
	ID           string       `json:"id"`
	Rule         string       `json:"rule"`
	Title        string       `json:"title"`
	Severity     string       `json:"severity"`
	Confidence   string       `json:"confidence"`
	Category     string       `json:"category"`
	Artifact     string       `json:"artifact"`
	Line         int          `json:"line,omitempty"`
	URL          string       `json:"url,omitempty"`
	Evidence     string       `json:"evidence"`
	Remediation  string       `json:"remediation"`
	Status       string       `json:"status"`
	Source       string       `json:"source"`
	Note         string       `json:"note,omitempty"`
	GroupID      string       `json:"group_id"`
	Family       string       `json:"family"`
	CWE          string       `json:"cwe,omitempty"`
	Description  string       `json:"description"`
	Impact       string       `json:"impact"`
	Verification string       `json:"verification"`
	References   []string     `json:"references"`
	Audit        []AuditEntry `json:"audit,omitempty"`
	AIReview     *AIReview    `json:"ai_review,omitempty"`
}

type Asset struct {
	URL     string `json:"url"`
	Host    string `json:"host"`
	Kind    string `json:"kind"`
	InScope bool   `json:"in_scope"`
	Source  string `json:"source"`
}

type Dependency struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Source  string `json:"source"`
}

type Artifact struct {
	Name   string `json:"name"`
	Kind   string `json:"kind"`
	SHA256 string `json:"sha256"`
	Bytes  int    `json:"bytes"`
}

type DNSRecord struct {
	Name    string `json:"name"`
	Type    string `json:"type"`
	Value   string `json:"value"`
	TTL     int64  `json:"ttl"`
	InScope bool   `json:"in_scope"`
	Source  string `json:"source"`
}

type Report struct {
	SchemaVersion string         `json:"schema_version"`
	Project       string         `json:"project"`
	GeneratedAt   time.Time      `json:"generated_at"`
	Scope         Scope          `json:"scope"`
	Artifacts     []Artifact     `json:"artifacts"`
	Findings      []Finding      `json:"findings"`
	Assets        []Asset        `json:"assets"`
	Dependencies  []Dependency   `json:"dependencies"`
	DNSRecords    []DNSRecord    `json:"dns_records"`
	Notes         []string       `json:"notes"`
	Errors        []string       `json:"errors,omitempty"`
	Groups        []FindingGroup `json:"groups"`
}

func (r Report) Copy() Report {
	r.Scope.Include = append([]string(nil), r.Scope.Include...)
	r.Scope.Exclude = append([]string(nil), r.Scope.Exclude...)
	r.Artifacts = append([]Artifact{}, r.Artifacts...)
	r.Findings = append([]Finding{}, r.Findings...)
	for i := range r.Findings {
		f := &r.Findings[i]
		f.References = append([]string{}, f.References...)
		f.Audit = append([]AuditEntry{}, f.Audit...)
		if f.AIReview != nil {
			value := *f.AIReview
			f.AIReview = &value
		}
	}
	r.Groups = append([]FindingGroup{}, r.Groups...)
	for i := range r.Groups {
		r.Groups[i].FindingIDs = append([]string{}, r.Groups[i].FindingIDs...)
	}
	r.Assets = append([]Asset{}, r.Assets...)
	r.Dependencies = append([]Dependency{}, r.Dependencies...)
	r.DNSRecords = append([]DNSRecord{}, r.DNSRecords...)
	r.Notes = append([]string{}, r.Notes...)
	r.Errors = append([]string{}, r.Errors...)
	return r
}

func New(scope Scope) Report {
	return Report{
		SchemaVersion: SchemaVersion, Project: scope.Name, Scope: scope, GeneratedAt: time.Now().UTC(),
		Artifacts: []Artifact{}, Findings: []Finding{}, Assets: []Asset{}, Dependencies: []Dependency{}, DNSRecords: []DNSRecord{},
		Notes: []string{
			"Analysis is based on supplied evidence; no target was contacted.",
			"Indicators and imported findings require manual validation.",
			"URLs omit credentials, query values and fragments. Secret matches omit their values.",
			"Dependency inventory is not an advisory database or proof of a vulnerable version.",
			"Review metadata and notes before sharing; redaction cannot identify every kind of sensitive value.",
		},
	}
}

func Digest(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}

func Clean(value string, limit int) string {
	runes := []rune(strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, value))
	if len(runes) > limit {
		runes = runes[:limit]
	}
	return string(runes)
}

func Severity(value string) string {
	switch strings.ToLower(value) {
	case "critical":
		return "critical"
	case "high", "error":
		return "high"
	case "medium", "moderate", "warning":
		return "medium"
	case "low":
		return "low"
	default:
		return "info"
	}
}

func Rank(value string) int {
	switch value {
	case "critical":
		return 4
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	default:
		return 0
	}
}

func ValidStatus(value string) bool {
	switch value {
	case "open", "in_review", "accepted_risk", "false_positive", "resolved":
		return true
	}
	return false
}

func (r *Report) Add(f Finding) {
	if f.Line < 0 {
		f.Line = 0
	}
	f.Rule = Clean(f.Rule, 120)
	f.Title = Clean(f.Title, 240)
	f.Artifact = Clean(f.Artifact, 240)
	f.Evidence = Clean(f.Evidence, 1200)
	f.Remediation = Clean(f.Remediation, 1600)
	f.Severity = Severity(f.Severity)
	if f.Status == "" {
		f.Status = "open"
	}
	if f.Confidence == "" {
		f.Confidence = "medium"
	}
	if f.Source == "" {
		f.Source = "static"
	}
	if f.ID == "" {
		f.ID = Digest(fmt.Sprintf("%s\x00%s\x00%d\x00%s\x00%s", f.Rule, f.Artifact, f.Line, f.URL, f.Evidence))[:20]
	}
	r.Findings = append(r.Findings, f)
}

func (r *Report) Finalize() {
	seenFindings := make(map[string]bool)
	findings := make([]Finding, 0, len(r.Findings))
	for _, f := range r.Findings {
		if !seenFindings[f.ID] {
			findings = append(findings, f)
			seenFindings[f.ID] = true
		}
	}
	r.Findings = findings
	r.group()
	sort.SliceStable(r.Findings, func(i, j int) bool {
		a, b := r.Findings[i], r.Findings[j]
		if Rank(a.Severity) != Rank(b.Severity) {
			return Rank(a.Severity) > Rank(b.Severity)
		}
		return a.ID < b.ID
	})
	seen := make(map[string]bool)
	assets := make([]Asset, 0, len(r.Assets))
	for _, a := range r.Assets {
		key := a.URL + "\x00" + a.Kind
		if !seen[key] {
			assets = append(assets, a)
			seen[key] = true
		}
	}
	sort.Slice(assets, func(i, j int) bool { return assets[i].URL < assets[j].URL })
	r.Assets = assets
	sort.Slice(r.Dependencies, func(i, j int) bool { return r.Dependencies[i].Name < r.Dependencies[j].Name })
}
