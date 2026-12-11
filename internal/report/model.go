package report

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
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
	Sources      []string     `json:"sources,omitempty"`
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

type PortState struct {
	Port     int    `json:"port"`
	Service  string `json:"service,omitempty"`
	Severity string `json:"severity,omitempty"`
}

type ToolExecution struct {
	Name       string `json:"name"`
	Version    string `json:"version,omitempty"`
	Status     string `json:"status"`
	Detail     string `json:"detail,omitempty"`
	Findings   int    `json:"findings"`
	DurationMS int64  `json:"duration_ms,omitempty"`
}

type ScanAISummary struct {
	Summary     string    `json:"summary"`
	TopRisks    []string  `json:"top_risks,omitempty"`
	NextSteps   []string  `json:"next_steps,omitempty"`
	Model       string    `json:"model"`
	GeneratedAt time.Time `json:"generated_at"`
}

type Library struct {
	Name      string `json:"name"`
	Package   string `json:"package,omitempty"`
	Version   string `json:"version"`
	Ecosystem string `json:"ecosystem,omitempty"`
	Vendor    string `json:"vendor,omitempty"`
	Product   string `json:"product,omitempty"`
	Source    string `json:"source,omitempty"`
}

type Advisory struct {
	ID        string   `json:"id"`
	Aliases   []string `json:"aliases,omitempty"`
	Source    string   `json:"source"`
	Title     string   `json:"title"`
	Summary   string   `json:"summary"`
	Severity  string   `json:"severity"`
	Score     float64  `json:"score,omitempty"`
	CWE       string   `json:"cwe,omitempty"`
	Library   string   `json:"library"`
	Version   string   `json:"version"`
	Ecosystem string   `json:"ecosystem,omitempty"`
	Fixed     string   `json:"fixed,omitempty"`
	URL       string   `json:"url"`
}

type ScanInfo struct {
	Target       string          `json:"target"`
	Host         string          `json:"host"`
	Profile      string          `json:"profile"`
	ResolvedIPs  []string        `json:"resolved_ips,omitempty"`
	OpenPorts    []PortState     `json:"open_ports,omitempty"`
	Technologies []string        `json:"technologies,omitempty"`
	Libraries    []Library       `json:"libraries,omitempty"`
	TLSVersion   string          `json:"tls_version,omitempty"`
	TLSCipher    string          `json:"tls_cipher,omitempty"`
	Tools        []ToolExecution `json:"tools,omitempty"`
	Requests     int             `json:"requests"`
	PagesCrawled int             `json:"pages_crawled"`
	StartedAt    time.Time       `json:"started_at,omitempty"`
	FinishedAt   time.Time       `json:"finished_at,omitempty"`
	AISummary    *ScanAISummary  `json:"ai_summary,omitempty"`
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
	Advisories    []Advisory     `json:"advisories,omitempty"`
	Notes         []string       `json:"notes"`
	Errors        []string       `json:"errors,omitempty"`
	Groups        []FindingGroup `json:"groups"`
	Scan          *ScanInfo      `json:"scan,omitempty"`
}

func (r Report) Copy() Report {
	r.Scope.Include = append([]string(nil), r.Scope.Include...)
	r.Scope.Exclude = append([]string(nil), r.Scope.Exclude...)
	r.Artifacts = append([]Artifact{}, r.Artifacts...)
	r.Findings = append([]Finding{}, r.Findings...)
	for i := range r.Findings {
		f := &r.Findings[i]
		f.References = append([]string{}, f.References...)
		f.Sources = append([]string{}, f.Sources...)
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
	r.Advisories = append([]Advisory{}, r.Advisories...)
	for i := range r.Advisories {
		r.Advisories[i].Aliases = append([]string{}, r.Advisories[i].Aliases...)
	}
	r.Notes = append([]string{}, r.Notes...)
	r.Errors = append([]string{}, r.Errors...)
	if r.Scan != nil {
		scan := *r.Scan
		scan.ResolvedIPs = append([]string{}, r.Scan.ResolvedIPs...)
		scan.OpenPorts = append([]PortState{}, r.Scan.OpenPorts...)
		scan.Technologies = append([]string{}, r.Scan.Technologies...)
		scan.Libraries = append([]Library{}, r.Scan.Libraries...)
		scan.Tools = append([]ToolExecution{}, r.Scan.Tools...)
		if r.Scan.AISummary != nil {
			summary := *r.Scan.AISummary
			summary.TopRisks = append([]string{}, r.Scan.AISummary.TopRisks...)
			summary.NextSteps = append([]string{}, r.Scan.AISummary.NextSteps...)
			scan.AISummary = &summary
		}
		r.Scan = &scan
	}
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
	if len(f.Sources) == 0 {
		f.Sources = []string{f.Source}
	}
	if f.ID == "" {
		f.ID = Digest(fmt.Sprintf("%s\x00%s\x00%d\x00%s\x00%s", f.Rule, f.Artifact, f.Line, f.URL, f.Evidence))[:20]
	}
	r.Findings = append(r.Findings, f)
}

func (r *Report) Finalize() {
	r.Findings = consolidate(r.Findings)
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

var (
	portEvidencePattern = regexp.MustCompile(`(?i)(?:tcp port|open)[^\d]{0,25}(\d{1,5})`)
	portSlashPattern    = regexp.MustCompile(`(\d{1,5})/tcp`)
)

func evidencePort(evidence string) string {
	if match := portSlashPattern.FindStringSubmatch(evidence); len(match) == 2 {
		return match[1]
	}
	if match := portEvidencePattern.FindStringSubmatch(evidence); len(match) == 2 {
		return match[1]
	}
	return ""
}

// findingKey identifies semantically identical observations so that the same
// issue reported by a built-in module and an external scanner is consolidated.
func findingKey(f Finding) string {
	if strings.HasPrefix(f.Rule, "vuln.") {
		canonical := strings.ToUpper(f.Title)
		if index := strings.Index(canonical, " "); index > 0 {
			canonical = canonical[:index]
		}
		return "vuln\x00" + strings.ToLower(f.Rule) + "\x00" + canonical
	}
	if strings.HasPrefix(f.Rule, "import.") {
		return "import\x00" + f.ID
	}
	if f.Rule == "scan.tool.finding" && strings.Contains(strings.ToLower(f.Title), "open") {
		if port := evidencePort(f.Evidence); port != "" {
			return "port\x00" + port
		}
	}
	if strings.HasPrefix(f.Rule, "scan.tool.") {
		return "tool\x00" + f.Rule + "\x00" + strings.ToLower(f.Title) + "\x00" + f.URL
	}
	if strings.HasPrefix(f.Rule, "scan.port.") {
		if port := evidencePort(f.Evidence); port != "" {
			return "port\x00" + port
		}
	}
	return f.Rule + "\x00" + f.URL + "\x00" + f.Artifact + "\x00" + fmt.Sprint(f.Line)
}

func consolidate(values []Finding) []Finding {
	index := map[string]int{}
	result := make([]Finding, 0, len(values))
	for _, finding := range values {
		key := findingKey(finding)
		if position, ok := index[key]; ok {
			result[position] = mergeFinding(result[position], finding)
			continue
		}
		index[key] = len(result)
		if len(finding.Sources) == 0 && finding.Source != "" {
			finding.Sources = []string{finding.Source}
		}
		result = append(result, finding)
	}
	return result
}

func mergeFinding(a, b Finding) Finding {
	if Rank(b.Severity) > Rank(a.Severity) {
		a.Severity = b.Severity
	}
	if b.Confidence == "high" && a.Confidence != "high" {
		a.Confidence = b.Confidence
	}
	for _, source := range b.Sources {
		if source == "" {
			continue
		}
		found := false
		for _, existing := range a.Sources {
			if strings.EqualFold(existing, source) {
				found = true
				break
			}
		}
		if !found && len(a.Sources) < 20 {
			a.Sources = append(a.Sources, source)
		}
	}
	if b.Source != "" && !strings.Contains(a.Source, b.Source) {
		switch {
		case a.Source == "":
			a.Source = b.Source
		case len(a.Source)+len(b.Source) < 200:
			a.Source += " + " + b.Source
		}
	}
	if a.CWE == "" {
		a.CWE = b.CWE
	}
	if b.Evidence != "" && b.Evidence != a.Evidence && !strings.Contains(a.Evidence, b.Evidence) && len(a.Evidence)+len(b.Evidence) < 1150 {
		a.Evidence += " Also: " + b.Evidence
	}
	for _, reference := range b.References {
		if reference == "" {
			continue
		}
		found := false
		for _, existing := range a.References {
			if existing == reference {
				found = true
				break
			}
		}
		if !found && len(a.References) < 10 {
			a.References = append(a.References, reference)
		}
	}
	return a
}
