package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"time"

	"github.com/erennuygun/scannator/internal/analyze"
	"github.com/erennuygun/scannator/internal/report"
	"github.com/erennuygun/scannator/internal/scan"
	"github.com/erennuygun/scannator/internal/web"
)

const Help = `Scannator — local web security assessment workbench

Usage:
  scannator init       --name "Assessment" --host app.example.test
  scannator analyze    --scope scope.json --base-url https://app.example.test evidence/
  scannator scan       --target https://app.example.test --name "Assessment" [--yes]
  scannator import     --scope scope.json nuclei.jsonl results.sarif
  scannator summary    report.json
  scannator report     --input report.json --format html --out report.html
  scannator triage     --report report.json --id ID --status in_review --note "Review context"
  scannator vulncheck  --report report.json [--out report.json]
  scannator diff       previous.json current.json
  scannator serve      [--report report.json] [--listen 127.0.0.1:0]
  scannator rules
  scannator checklist
  scannator version

Analyze supplied HTML, JavaScript, HAR, saved HTTP responses and package manifests.
Import existing Nuclei JSONL and SARIF results. Export JSON, Markdown, HTML or SARIF.
Source patterns are review indicators; imported findings remain unverified.
Use COMMAND --help for flags. CLI evidence analysis makes no target requests.
scannator scan actively scans one approved host (DNS, TCP ports, HTTP crawl,
TLS, technology, content discovery, OSV/NVD library checks and installed tools).
scannator vulncheck enriches an existing report with OSV/NVD advisory matches.
The dashboard adds an LLM review of the scan plan before it starts.
`

func Run(args []string, out, errOut io.Writer, version string) int {
	if len(args) == 0 {
		fmt.Fprint(out, Help)
		return 0
	}
	var err error
	code := 0
	switch args[0] {
	case "help", "--help", "-h":
		fmt.Fprint(out, Help)
	case "version", "--version", "-v":
		fmt.Fprintln(out, "Scannator "+version)
	case "init":
		err = initScope(args[1:], out, errOut)
	case "analyze", "import":
		code, err = analyzeCommand(args[1:], out, errOut)
	case "scan":
		code, err = scanCommand(args[1:], out, errOut)
	case "summary":
		err = summary(args[1:], out)
	case "report":
		err = convert(args[1:], out, errOut)
	case "triage":
		err = triage(args[1:], out, errOut)
	case "vulncheck":
		err = vulncheckCommand(args[1:], out, errOut)
	case "diff":
		err = diff(args[1:], out)
	case "serve":
		err = serve(args[1:], out, errOut, version)
	case "rules":
		err = json.NewEncoder(out).Encode(analyze.Rules())
	case "checklist":
		err = json.NewEncoder(out).Encode(analyze.Checklist())
	default:
		if analyze.IsLegacyCommand(args[0]) {
			err = errors.New("legacy wordlist probing commands were retired; use analyze for saved evidence or import for existing reports")
		} else {
			err = errors.New("unknown command; use scannator --help")
		}
	}
	if errors.Is(err, flag.ErrHelp) {
		return 0
	}
	if err != nil {
		fmt.Fprintln(errOut, "error:", report.Clean(report.Redact(err.Error()), 500))
		return 1
	}
	return code
}

func flags(name string, output io.Writer) *flag.FlagSet {
	set := flag.NewFlagSet(name, flag.ContinueOnError)
	set.SetOutput(output)
	return set
}

func initScope(args []string, out, errOut io.Writer) error {
	set := flags("init", errOut)
	name := set.String("name", "Assessment", "Engagement name")
	output := set.String("out", "scope.json", "Scope file to create")
	force := set.Bool("force", false, "Replace an existing scope file")
	var hosts, excludes []string
	set.Func("host", "Included hostname; repeat as needed. Use *.example.test explicitly for child hosts.", func(value string) error { hosts = append(hosts, value); return nil })
	set.Func("exclude", "Excluded hostname; repeat as needed", func(value string) error { excludes = append(excludes, value); return nil })
	if err := set.Parse(args); err != nil {
		return err
	}
	if set.NArg() != 0 {
		return errors.New("init does not accept positional arguments")
	}
	scope := report.Scope{Name: *name, Include: hosts, Exclude: excludes}
	if err := analyze.ValidateScope(scope); err != nil {
		return err
	}
	data, err := json.MarshalIndent(scope, "", "  ")
	if err != nil {
		return err
	}
	if err = report.WriteFile(*output, data, *force); err != nil {
		return err
	}
	fmt.Fprintln(out, "Scope file created.")
	return nil
}

func analyzeCommand(args []string, out, errOut io.Writer) (int, error) {
	set := flags("analyze", errOut)
	scopeFile := set.String("scope", "", "Engagement scope JSON (required)")
	base := set.String("base-url", "", "HTTP(S) context for saved sources; never fetched")
	format := set.String("format", "json", "json, md, html or sarif")
	output := set.String("out", "", "Output file; defaults to stdout")
	force := set.Bool("force", false, "Replace an existing output file")
	failOn := set.String("fail-on", "", "Exit 2 if open findings meet info, low, medium, high or critical")
	var inputs []string
	set.Func("input", "Input file or directory; repeat or use positional paths", func(value string) error { inputs = append(inputs, value); return nil })
	if err := set.Parse(args); err != nil {
		return 0, err
	}
	if *scopeFile == "" {
		return 0, errors.New("--scope is required; create one with scannator init")
	}
	if *failOn != "" && !validSeverity(*failOn) {
		return 0, errors.New("invalid --fail-on severity")
	}
	scope, err := analyze.LoadScope(*scopeFile)
	if err != nil {
		return 0, err
	}
	inputs = append(inputs, set.Args()...)
	if len(inputs) == 0 {
		return 0, errors.New("provide at least one evidence file or directory")
	}
	collected, err := analyze.Collect(inputs)
	if err != nil {
		return 0, err
	}
	result, err := analyze.Analyze(collected, analyze.Options{Scope: scope, BaseURL: *base})
	if err != nil {
		return 0, err
	}
	data, err := report.Encode(result, *format)
	if err != nil {
		return 0, err
	}
	if err = emit(data, *output, *force, out); err != nil {
		return 0, err
	}
	if *output != "" {
		fmt.Fprintf(errOut, "Analyzed %d artifacts: %d findings, %d observed assets, %d dependencies.\n", len(result.Artifacts), len(result.Findings), len(result.Assets), len(result.Dependencies))
	}
	if len(result.Errors) > 0 {
		fmt.Fprintf(errOut, "Coverage incomplete: %d artifact errors; inspect the report's errors field.\n", len(result.Errors))
		return 3, nil
	}
	if *failOn != "" {
		for _, f := range result.Findings {
			if (f.Status == "open" || f.Status == "in_review") && report.Rank(f.Severity) >= report.Rank(*failOn) {
				return 2, nil
			}
		}
	}
	return 0, nil
}

func scanCommand(args []string, out, errOut io.Writer) (int, error) {
	set := flags("scan", errOut)
	target := set.String("target", "", "HTTP(S) target URL (required)")
	name := set.String("name", "", "Engagement name; defaults to the target host")
	profile := set.String("profile", "standard", "quick, standard or deep")
	output := set.String("out", "", "Output file; defaults to stdout")
	format := set.String("format", "json", "json, md, html or sarif")
	force := set.Bool("force", false, "Replace an existing output file")
	yes := set.Bool("yes", false, "Confirm that active scanning is authorized")
	planOnly := set.Bool("plan", false, "Print the local preflight plan and exit")
	portsValue := set.String("ports", "", "Comma-separated TCP ports; defaults to the profile")
	toolsValue := set.String("tools", "", "Comma-separated external tools (nuclei,nmap,nikto,whatweb,testssl,subfinder,gobuster,sqlmap)")
	pages := set.Int("pages", 0, "Maximum crawl pages")
	requests := set.Int("requests", 0, "Maximum HTTP request budget")
	failOn := set.String("fail-on", "", "Exit 2 if open findings meet info, low, medium, high or critical")
	noDNS := set.Bool("no-dns", false, "Skip DNS resolution")
	noPorts := set.Bool("no-ports", false, "Skip the TCP port scan")
	noHTTP := set.Bool("no-http", false, "Skip the HTTP crawl")
	noTLS := set.Bool("no-tls", false, "Skip TLS review")
	noTech := set.Bool("no-tech", false, "Skip technology fingerprinting")
	noContent := set.Bool("no-content", false, "Skip content discovery")
	noExternal := set.Bool("no-external", false, "Skip external scanner adapters")
	noVuln := set.Bool("no-vuln", false, "Skip OSV/NVD library vulnerability checks")
	if err := set.Parse(args); err != nil {
		return 0, err
	}
	if set.NArg() != 0 {
		return 0, errors.New("scan does not accept positional arguments; use --target")
	}
	if *target == "" {
		return 0, errors.New("--target is required")
	}
	if !scan.ValidProfile(*profile) {
		return 0, errors.New("--profile must be quick, standard or deep")
	}
	if *failOn != "" && !validSeverity(*failOn) {
		return 0, errors.New("invalid --fail-on severity")
	}
	options := scan.Options{Target: *target, Project: *name, Profile: *profile, MaxPages: *pages, MaxRequests: *requests}
	options.EnableDNS = !*noDNS
	options.EnablePorts = !*noPorts
	options.EnableHTTP = !*noHTTP
	options.EnableTLS = !*noTLS
	options.EnableTech = !*noTech
	options.EnableContent = !*noContent
	options.EnableExternal = !*noExternal
	options.EnableVuln = !*noVuln
	options.NVDKey = os.Getenv("NVD_API_KEY")
	if *portsValue != "" {
		for _, value := range strings.Split(*portsValue, ",") {
			port, err := strconv.Atoi(strings.TrimSpace(value))
			if err != nil || port < 1 || port > 65535 {
				return 0, errors.New("--ports must contain numbers between 1 and 65535")
			}
			options.Ports = append(options.Ports, port)
		}
	}
	if *toolsValue != "" {
		for _, value := range strings.Split(*toolsValue, ",") {
			if value = strings.TrimSpace(strings.ToLower(value)); value != "" {
				options.Tools = append(options.Tools, value)
			}
		}
	}
	plan := scan.BuildPlan(options)
	if plan.Verdict == "invalid" {
		return 0, errors.New(plan.Notes[0])
	}
	if *planOnly {
		return 0, json.NewEncoder(out).Encode(plan)
	}
	if !*yes {
		lines, _ := json.MarshalIndent(plan, "", "  ")
		fmt.Fprintf(out, "Preflight plan:\n%s\n\nRe-run with --yes to start this active scan.\n", lines)
		return 0, nil
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	result, err := scan.Run(ctx, options)
	if err != nil {
		return 0, err
	}
	data, err := report.Encode(result.Report, *format)
	if err != nil {
		return 0, err
	}
	if err = emit(data, *output, *force, out); err != nil {
		return 0, err
	}
	if *output != "" {
		fmt.Fprintf(errOut, "Active scan finished: %d requests, %d findings, %d open ports, %d pages.\n", result.Scan.Requests, len(result.Report.Findings), len(result.Scan.OpenPorts), result.Scan.PagesCrawled)
	}
	for _, tool := range result.Scan.Tools {
		fmt.Fprintf(errOut, "  %-12s %s · %d findings\n", tool.Name, tool.Status, tool.Findings)
	}
	if *failOn != "" {
		for _, f := range result.Report.Findings {
			if (f.Status == "open" || f.Status == "in_review") && report.Rank(f.Severity) >= report.Rank(*failOn) {
				return 2, nil
			}
		}
	}
	return 0, nil
}

func validSeverity(value string) bool {
	return value == "info" || value == "low" || value == "medium" || value == "high" || value == "critical"
}
func emit(data []byte, name string, force bool, out io.Writer) error {
	if name != "" {
		return report.WriteFile(name, append(data, '\n'), force)
	}
	_, err := out.Write(append(data, '\n'))
	return err
}

func summary(args []string, out io.Writer) error {
	if len(args) != 1 {
		return errors.New("summary expects one report path")
	}
	r, err := report.Load(args[0])
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "%s\n%d artifacts · %d findings · %d observed assets · %d dependencies\n", r.Project, len(r.Artifacts), len(r.Findings), len(r.Assets), len(r.Dependencies))
	if r.Scan != nil {
		fmt.Fprintf(out, "Active scan: %s · %s profile · %d requests · %d pages · %d open ports\n", r.Scan.Target, r.Scan.Profile, r.Scan.Requests, r.Scan.PagesCrawled, len(r.Scan.OpenPorts))
		for _, tool := range r.Scan.Tools {
			fmt.Fprintf(out, "  tool %-12s %s · %d findings\n", tool.Name, tool.Status, tool.Findings)
		}
	}
	for _, severity := range []string{"critical", "high", "medium", "low", "info"} {
		count := 0
		for _, f := range r.Findings {
			if f.Severity == severity {
				count++
			}
		}
		fmt.Fprintf(out, "  %-8s %d\n", severity, count)
	}
	fmt.Fprintf(out, "Coverage errors: %d\n", len(r.Errors))
	return nil
}

func convert(args []string, out, errOut io.Writer) error {
	set := flags("report", errOut)
	input := set.String("input", "", "Scannator JSON report")
	output := set.String("out", "", "Output file; defaults to stdout")
	format := set.String("format", "html", "json, md, html or sarif")
	force := set.Bool("force", false, "Replace an existing output file")
	if err := set.Parse(args); err != nil {
		return err
	}
	if *input == "" || set.NArg() != 0 {
		return errors.New("report requires --input and no positional arguments")
	}
	r, err := report.Load(*input)
	if err != nil {
		return err
	}
	data, err := report.Encode(r, *format)
	if err != nil {
		return err
	}
	return emit(data, *output, *force, out)
}

func triage(args []string, out, errOut io.Writer) error {
	set := flags("triage", errOut)
	input := set.String("report", "", "Scannator report to update in place")
	id := set.String("id", "", "Finding ID")
	status := set.String("status", "", "open, in_review, accepted_risk, false_positive or resolved")
	verification := set.String("verification", "", "not_verified, verified or false_positive; manual decision only")
	note := set.String("note", "", "Triage note (maximum 1,000 bytes)")
	if err := set.Parse(args); err != nil {
		return err
	}
	if *input == "" || *id == "" || !report.ValidStatus(*status) || !report.ValidVerification(*verification) || len(*note) > 1000 || set.NArg() != 0 {
		return errors.New("provide --report, --id, a valid --status and a bounded --note")
	}
	r, err := report.Load(*input)
	if err != nil {
		return err
	}
	found := false
	for i := range r.Findings {
		if r.Findings[i].ID == *id {
			report.AuditFinding(&r.Findings[i], *status, *verification, *note, "manual_review")
			found = true
			break
		}
	}
	if !found {
		return errors.New("finding ID was not found")
	}
	data, err := report.Encode(r, "json")
	if err != nil {
		return err
	}
	if err = report.WriteFile(*input, data, true); err != nil {
		return err
	}
	fmt.Fprintln(out, "Finding triage updated.")
	return nil
}

func vulncheckCommand(args []string, out, errOut io.Writer) error {
	set := flags("vulncheck", errOut)
	input := set.String("report", "", "Scannator report with dependencies or detected libraries (required)")
	output := set.String("out", "", "Output file; defaults to updating --report")
	noOSV := set.Bool("no-osv", false, "Skip OSV package advisory lookups")
	noNVD := set.Bool("no-nvd", false, "Skip NVD CPE advisory lookups")
	timeout := set.Int("timeout", 45, "Total advisory lookup timeout in seconds")
	force := set.Bool("force", false, "Replace an existing --out file")
	if err := set.Parse(args); err != nil {
		return err
	}
	if *input == "" || set.NArg() != 0 {
		return errors.New("vulncheck requires --report and no positional arguments")
	}
	if *timeout < 5 || *timeout > 300 {
		return errors.New("--timeout must be between 5 and 300 seconds")
	}
	r, err := report.Load(*input)
	if err != nil {
		return err
	}
	libraries := scan.LibrariesFromReport(r)
	if len(libraries) == 0 {
		return errors.New("report has no versioned libraries or dependencies; run an active scan or import package manifests first")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	result := scan.CheckReport(ctx, &r, scan.Options{
		EnableVuln: true, VulnOSV: !*noOSV, VulnNVD: !*noNVD,
		NVDKey: os.Getenv("NVD_API_KEY"), VulnTimeout: time.Duration(*timeout) * time.Second,
	})
	data, err := report.Encode(r, "json")
	if err != nil {
		return err
	}
	target := *output
	if target == "" {
		target = *input
		fmt.Fprintf(errOut, "Checked %d libraries: %d advisories (%d lookup errors). Report updated in place.\n", len(libraries), len(result.Advisories), len(result.Errors))
		if err = report.WriteFile(target, data, true); err != nil {
			return err
		}
		return nil
	}
	if err = report.WriteFile(target, data, *force); err != nil {
		return err
	}
	fmt.Fprintf(errOut, "Checked %d libraries: %d advisories. Output written.\n", len(libraries), len(result.Advisories))
	return nil
}

func diff(args []string, out io.Writer) error {
	if len(args) != 2 {
		return errors.New("diff expects previous.json and current.json")
	}
	before, err := report.Load(args[0])
	if err != nil {
		return err
	}
	after, err := report.Load(args[1])
	if err != nil {
		return err
	}
	oldIDs := map[string]report.Finding{}
	newIDs := map[string]report.Finding{}
	for _, f := range before.Findings {
		oldIDs[f.ID] = f
	}
	for _, f := range after.Findings {
		newIDs[f.ID] = f
	}
	added := []report.Finding{}
	absent := []report.Finding{}
	retained := 0
	for _, f := range after.Findings {
		if _, ok := oldIDs[f.ID]; !ok {
			added = append(added, f)
		} else {
			retained++
		}
	}
	for _, f := range before.Findings {
		if _, ok := newIDs[f.ID]; !ok {
			absent = append(absent, f)
		}
	}
	return json.NewEncoder(out).Encode(map[string]any{
		"added": added, "absent_from_current": absent, "retained": retained,
		"note": "Compare equivalent evidence sets. Missing indicators do not prove remediation; changed source positions can change finding IDs.",
	})
}

func serve(args []string, out, errOut io.Writer, version string) error {
	set := flags("serve", errOut)
	input := set.String("report", "", "Optional Scannator JSON report to open")
	workspace := set.String("workspace", "", "Optional JSON workspace file; restore and autosave the current report")
	listen := set.String("listen", "127.0.0.1:0", "Loopback bind address; port 0 chooses an available port")
	machine := set.Bool("machine", false, "Print one JSON startup record for the desktop launcher")
	if err := set.Parse(args); err != nil {
		return err
	}
	if set.NArg() != 0 {
		return errors.New("serve does not accept positional arguments")
	}
	var initial *report.Report
	if *input != "" {
		r, err := report.Load(*input)
		if err != nil {
			return err
		}
		initial = &r
	}
	server, err := web.StartWorkspace(*listen, version, initial, *workspace)
	if err != nil {
		return err
	}
	if *machine {
		if err = json.NewEncoder(out).Encode(map[string]string{"url": server.URL(), "version": version}); err != nil {
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			_ = server.Close(ctx)
			return err
		}
	} else {
		fmt.Fprintf(out, "Scannator local workspace\n%s\n\nKeep this terminal open. Press Ctrl+C to stop.\n", server.URL())
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	<-ctx.Done()
	shutdown, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	return server.Close(shutdown)
}
