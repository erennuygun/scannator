package scan

import (
	"context"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/erennuygun/scannator/internal/report"
	"github.com/erennuygun/scannator/internal/vuln"
)

var concreteVersionPattern = regexp.MustCompile(`\d+(?:\.\d+){1,3}(?:[-+][0-9A-Za-z.-]+)?`)

// concreteVersion extracts the first explicit version from a declared range.
// Ranges such as ^1.2.3, ~1.2.3, >=1.2.3 and "1.2.3 - 2.0.0" become 1.2.3.
// Wildcards and git references are skipped.
func concreteVersion(value string) string {
	value = strings.TrimSpace(value)
	if value == "" || value == "*" || strings.Contains(value, "://") || strings.HasPrefix(value, "git") || strings.HasPrefix(value, "file:") {
		return ""
	}
	match := concreteVersionPattern.FindString(value)
	return match
}

func dependencyEcosystem(source string) string {
	lower := strings.ToLower(source)
	switch {
	case strings.Contains(lower, "package-lock"), strings.Contains(lower, "package.json"):
		return "npm"
	case strings.Contains(lower, "composer"):
		return "Packagist"
	case strings.Contains(lower, "requirements"), strings.Contains(lower, "pipfile"):
		return "PyPI"
	case strings.Contains(lower, "go.mod"), strings.Contains(lower, "go.sum"):
		return "Go"
	case strings.Contains(lower, "gemfile"):
		return "RubyGems"
	case strings.Contains(lower, "cargo"):
		return "crates.io"
	case strings.Contains(lower, "pom.xml"):
		return "Maven"
	case strings.Contains(lower, "nuget"):
		return "NuGet"
	}
	return ""
}

func (s *scanner) collectLibraries() []report.Library {
	libraries := append([]report.Library{}, s.info.Libraries...)
	for _, dependency := range s.report.Dependencies {
		version := concreteVersion(dependency.Version)
		if version == "" {
			continue
		}
		libraries = append(libraries, report.Library{
			Name: dependency.Name, Version: version, Ecosystem: dependencyEcosystem(dependency.Source),
			Source: dependency.Source,
		})
	}
	seen := map[string]bool{}
	result := make([]report.Library, 0, len(libraries))
	for _, library := range libraries {
		key := strings.ToLower(library.Ecosystem + ":" + library.Package + ":" + library.Name + ":" + library.Version + ":" + library.Vendor + ":" + library.Product)
		if library.Name == "" || library.Version == "" || seen[key] {
			continue
		}
		seen[key] = true
		result = append(result, library)
	}
	sort.SliceStable(result, func(i, j int) bool {
		if (result[i].Vendor != "") != (result[j].Vendor != "") {
			return result[i].Vendor != ""
		}
		return result[i].Name < result[j].Name
	})
	return result
}

func (s *scanner) runVulnerabilities(ctx context.Context) {
	// Vulnerability lookup is a separate network boundary; it contacts public
	// advisory databases, not the target.
	s.module("vuln-check", "Checking detected libraries against OSV and NVD", func() error {
		libraries := s.collectLibraries()
		if len(libraries) == 0 {
			s.emit("vuln-check", "not_applicable", "No versioned library or dependency was detected")
			s.report.Notes = append(s.report.Notes, "vuln-check: no versioned library or package dependency was detected, so no advisory lookup was made.")
			return nil
		}
		checkCtx, cancel := context.WithTimeout(ctx, s.options.VulnTimeout)
		defer cancel()
		result := vuln.Check(checkCtx, libraries, vuln.Options{
			EnableOSV: s.options.VulnOSV, EnableNVD: s.options.VulnNVD,
			NVDKey: s.options.NVDKey, Timeout: s.options.VulnTimeout,
			MaxLibraries: s.options.MaxVulnLibs, MaxNVD: s.options.MaxNVDQueries(),
			UserAgent: s.options.UserAgent,
		})
		s.report.Errors = append(s.report.Errors, prefixErrors("vuln-check", result.Errors)...)
		if len(result.Advisories) == 0 {
			s.report.Notes = append(s.report.Notes, fmt.Sprintf("vuln-check: %d library version(s) checked; no matching advisory was returned.", len(libraries)))
			return nil
		}
		addAdvisories(&s.report, libraries, result.Advisories)
		s.report.Notes = append(s.report.Notes, fmt.Sprintf("vuln-check: %d library version(s) checked; %d advisory record(s) recorded. A version match is not exploit proof.", len(libraries), len(result.Advisories)))
		s.report.Notes = append(s.report.Notes, "vuln-check: OSV is used for package ecosystems and NVD CPE matching is best-effort; confirm the deployed version and the advisory's affected ranges.")
		return nil
	})
}

// LibrariesFromReport returns the versioned libraries and dependencies stored
// in an existing report.
func LibrariesFromReport(r report.Report) []report.Library {
	s := &scanner{report: r}
	if r.Scan != nil {
		s.info.Libraries = r.Scan.Libraries
	}
	return s.collectLibraries()
}

// CheckReport enriches an existing report with advisory records and findings.
func CheckReport(ctx context.Context, r *report.Report, options Options) vuln.Result {
	libraries := LibrariesFromReport(*r)
	if len(libraries) == 0 {
		return vuln.Result{}
	}
	timeout := options.VulnTimeout
	if timeout <= 0 {
		timeout = 45 * time.Second
	}
	checkCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	enableOSV := options.VulnOSV || (!options.VulnNVD && !options.VulnOSV)
	enableNVD := options.VulnNVD || (!options.VulnNVD && !options.VulnOSV)
	result := vuln.Check(checkCtx, libraries, vuln.Options{
		EnableOSV: enableOSV, EnableNVD: enableNVD,
		NVDKey: options.NVDKey, Timeout: timeout,
		MaxLibraries: options.MaxVulnLibs, MaxNVD: options.MaxNVDQueries(),
		UserAgent: options.UserAgent,
	})
	r.Errors = append(r.Errors, prefixErrors("vuln-check", result.Errors)...)
	if len(result.Advisories) > 0 {
		addAdvisories(r, libraries, result.Advisories)
	}
	r.Notes = append(r.Notes, fmt.Sprintf("vuln-check: %d library version(s) checked; %d advisory record(s) recorded. A version match is not exploit proof.", len(libraries), len(result.Advisories)))
	return result
}

func addAdvisories(r *report.Report, libraries []report.Library, advisories []report.Advisory) {
	limit := len(advisories)
	if limit > 1000 {
		limit = 1000
	}
	for _, advisory := range advisories[:limit] {
		r.Advisories = append(r.Advisories, advisory)
		confidence := "high"
		for _, library := range libraries {
			if strings.EqualFold(library.Name, advisory.Library) && library.Version == advisory.Version && library.Source == "http-response" {
				confidence = "medium"
				break
			}
		}
		title := advisory.ID + " · " + advisory.Library + " " + advisory.Version
		if advisory.Title != "" && !strings.HasPrefix(advisory.Title, advisory.ID) {
			title = advisory.ID + " · " + advisory.Title
		}
		evidence := advisory.Summary
		if evidence == "" {
			evidence = "The public advisory database matched this library version."
		}
		evidence = fmt.Sprintf("Detected %s %s. %s", advisory.Library, advisory.Version, evidence)
		remediation := "Review the advisory and upgrade to a fixed release."
		if advisory.Fixed != "" {
			remediation = "Upgrade to " + advisory.Fixed + " or later, then redeploy and retest."
		}
		r.Add(report.Finding{
			ID:   report.Digest("vuln:" + strings.ToUpper(advisory.ID) + "\x00" + strings.ToLower(advisory.Library) + "\x00" + advisory.Version)[:20],
			Rule: "vuln." + ruleLibrary(advisory.Library), Title: title, Severity: advisory.Severity, Confidence: confidence,
			Category: "vulnerabilities", Artifact: "advisory:" + advisory.Source, URL: advisory.URL,
			Evidence: evidence, Remediation: remediation, Source: advisory.Source, CWE: advisory.CWE,
			Sources: []string{advisory.Source},
		})
	}
}

func prefixErrors(module string, errors []string) []string {
	result := make([]string, 0, len(errors))
	for _, value := range errors {
		result = append(result, module+": "+value)
	}
	return result
}

var ruleLibraryPattern = regexp.MustCompile(`[^a-z0-9.@_-]+`)

func ruleLibrary(name string) string {
	value := strings.ToLower(strings.TrimSpace(name))
	value = ruleLibraryPattern.ReplaceAllString(value, "-")
	value = strings.Trim(value, "-")
	if value == "" {
		value = "library"
	}
	if len(value) > 80 {
		value = value[:80]
	}
	return value
}

func (s *scanner) addWithID(id, rule, title, severity, confidence, category, artifact string, line int, target, evidence, remediation, cwe, source string) {
	if len(s.report.Findings) >= analyzeMaxFindings {
		return
	}
	s.report.Add(report.Finding{
		ID: id, Rule: rule, Title: title, Severity: severity, Confidence: confidence, Category: category,
		Artifact: artifact, Line: line, URL: target, Evidence: evidence, Remediation: remediation,
		Source: source, CWE: cwe, Sources: []string{source},
	})
}

// analyzeMaxFindings mirrors the analyze package limit without importing it
// into this helper path twice.
const analyzeMaxFindings = 10000

// MaxNVDQueries keeps unauthenticated NVD lookups within the public rate
// limit; authenticated runs may check more.
func (o Options) MaxNVDQueries() int {
	if o.NVDKey != "" {
		return 12
	}
	return 5
}
