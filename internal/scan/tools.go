package scan

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/erennuygun/scannator/internal/report"
)

// ToolInfo describes an external pentest tool adapter and whether its binary
// is installed on this machine.
type ToolInfo struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
	Category    string `json:"category"`
	Available   bool   `json:"available"`
	Path        string `json:"path,omitempty"`
	Version     string `json:"version,omitempty"`
	Intrusive   bool   `json:"intrusive"`
}

type toolAdapter struct {
	ID          string
	Name        string
	Description string
	Category    string
	Binaries    []string
	Intrusive   bool
	Args        func(target, host string, timeout time.Duration) []string
	Parse       func(name string, output []byte, target, host string, add func(string, string, string, string), asset func(string)) int
}

var toolAdapters = []toolAdapter{
	{
		ID: "nuclei", Name: "Nuclei", Category: "vulnerability",
		Description: "Template-driven vulnerability scanner. JSONL results are normalized into findings.",
		Binaries:    []string{"nuclei"},
		Args: func(target, host string, timeout time.Duration) []string {
			return []string{"-u", target, "-jsonl", "-silent", "-nc", "-no-color", "-timeout", "10", "-retries", "1"}
		},
		Parse: parseNuclei,
	},
	{
		ID: "nmap", Name: "Nmap", Category: "network",
		Description: "Service and version discovery using top TCP ports. Uses -Pn and a bounded host timeout.",
		Binaries:    []string{"nmap"},
		Args: func(target, host string, timeout time.Duration) []string {
			return []string{"-Pn", "-T4", "--top-ports", "200", "-sV", "--version-light", "--host-timeout", "120s", "-oG", "-", host}
		},
		Parse: parseNmap,
	},
	{
		ID: "nikto", Name: "Nikto", Category: "web",
		Description: "Web server misconfiguration scanner. Text output is normalized into review findings.",
		Binaries:    []string{"nikto"},
		Args: func(target, host string, timeout time.Duration) []string {
			return []string{"-h", target, "-nointeractive", "-maxtime", fmt.Sprintf("%ds", int(timeout.Seconds())), "-Tuning", "123b"}
		},
		Parse: parseNikto,
	},
	{
		ID: "whatweb", Name: "WhatWeb", Category: "fingerprint",
		Description: "Technology fingerprinting. The brief output line is recorded as an observation.",
		Binaries:    []string{"whatweb"},
		Args: func(target, host string, timeout time.Duration) []string {
			return []string{"--color=never", "--no-errors", "--log-brief=-", target}
		},
		Parse: parseWhatWeb,
	},
	{
		ID: "testssl", Name: "testssl.sh", Category: "tls",
		Description: "TLS configuration and certificate testing. High-severity lines are normalized.",
		Binaries:    []string{"testssl.sh", "testssl"},
		Args: func(target, host string, timeout time.Duration) []string {
			return []string{"--quiet", "--severity", "HIGH", "--color", "0", target}
		},
		Parse: parseTestSSL,
	},
	{
		ID: "subfinder", Name: "Subfinder", Category: "recon",
		Description: "Passive subdomain enumeration for the target host. Results become in-scope assets.",
		Binaries:    []string{"subfinder"},
		Args: func(target, host string, timeout time.Duration) []string {
			return []string{"-d", host, "-silent", "-timeout", "10"}
		},
		Parse: parseSubfinder,
	},
	{
		ID: "gobuster", Name: "Gobuster", Category: "content",
		Description: "Directory discovery using a small built-in wordlist. Bounded and non-destructive.",
		Binaries:    []string{"gobuster"},
		Args: func(target, host string, timeout time.Duration) []string {
			return []string{"dir", "-u", target, "-w", "WORDLIST", "-q", "-t", "20", "--no-error", "-k"}
		},
		Parse: parseGobuster,
	},
	{
		ID: "sqlmap", Name: "sqlmap", Category: "injection",
		Description: "Smart SQL injection check at level/risk 1. Intrusive and slower; enable explicitly.",
		Binaries:    []string{"sqlmap"},
		Intrusive:   true,
		Args: func(target, host string, timeout time.Duration) []string {
			return []string{"-u", target, "--batch", "--smart", "--level=1", "--risk=1", "--flush-session", "--output-dir", "SQLMAPDIR"}
		},
		Parse: parseSQLMap,
	},
}

var gobusterWords = []string{
	"admin", "login", "logout", "api", "docs", "swagger", "openapi.json", "robots.txt",
	"sitemap.xml", "backup", "backups", "db", "database", "config", "backup.zip",
	"backup.sql", ".env", ".git", "server-status", "phpinfo.php", "test", "dev",
	"staging", "old", "private", "uploads", "files", "static", "assets", "js", "css",
	"images", "download", "downloads", "dashboard", "console", "health", "status",
	"metrics", "version", "graphql", "graphiql", "wp-admin", "wp-login.php",
	"administrator", "user", "users", "account", "register", "signup", "reset",
	"password", "auth", "token", "keys", "secret", "secrets", "logs", "tmp", "temp",
}

var detectionCache struct {
	sync.Mutex
	at      time.Time
	results []ToolInfo
}

// AvailableTools returns detection results for every adapter. Results are
// cached briefly to keep the dashboard responsive.
func AvailableTools() []ToolInfo {
	detectionCache.Lock()
	defer detectionCache.Unlock()
	if time.Since(detectionCache.at) < 30*time.Second && detectionCache.results != nil {
		return append([]ToolInfo{}, detectionCache.results...)
	}
	results := make([]ToolInfo, 0, len(toolAdapters))
	for _, adapter := range toolAdapters {
		info := ToolInfo{ID: adapter.ID, Name: adapter.Name, Description: adapter.Description, Category: adapter.Category, Intrusive: adapter.Intrusive}
		for _, binary := range adapter.Binaries {
			path, err := exec.LookPath(binary)
			if err != nil {
				continue
			}
			info.Available = true
			info.Path = path
			info.Version = toolVersion(path)
			break
		}
		results = append(results, info)
	}
	detectionCache.at = time.Now()
	detectionCache.results = results
	return append([]ToolInfo{}, results...)
}

func toolVersion(path string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	for _, args := range [][]string{{"--version"}, {"-version"}, {"-V"}} {
		command := exec.CommandContext(ctx, path, args...)
		output, err := command.Output()
		if err != nil || len(output) == 0 {
			continue
		}
		line := strings.TrimSpace(strings.SplitN(string(output), "\n", 2)[0])
		return report.Clean(report.Redact(line), 120)
	}
	return ""
}

func (s *scanner) runExternal(ctx context.Context) {
	detected := AvailableTools()
	available := map[string]ToolInfo{}
	for _, tool := range detected {
		if tool.Available {
			available[tool.ID] = tool
		}
	}
	selected := []string{}
	if len(s.options.Tools) > 0 {
		for _, id := range s.options.Tools {
			id = strings.ToLower(strings.TrimSpace(id))
			if _, ok := available[id]; ok {
				selected = append(selected, id)
			}
		}
	} else {
		for _, adapter := range toolAdapters {
			if adapter.Intrusive {
				continue
			}
			if _, ok := available[adapter.ID]; ok {
				selected = append(selected, adapter.ID)
			}
		}
	}
	if len(selected) == 0 {
		s.emit("external-tools", "not_applicable", "No selected external scanner binaries were found on PATH")
		s.report.Notes = append(s.report.Notes, "external-tools: no selected external scanner was installed. Built-in modules still ran.")
		return
	}
	s.emit("external-tools", "running", fmt.Sprintf("Running %d external scanner(s)", len(selected)))
	byID := map[string]toolAdapter{}
	for _, adapter := range toolAdapters {
		byID[adapter.ID] = adapter
	}
	for _, id := range selected {
		if err := ctx.Err(); err != nil {
			return
		}
		adapter := byID[id]
		info := available[id]
		s.runTool(ctx, adapter, info)
	}
	s.emit("external-tools", "completed", "External scanner adapters finished")
}

func (s *scanner) runTool(ctx context.Context, adapter toolAdapter, info ToolInfo) {
	start := time.Now()
	entry := report.ToolExecution{Name: adapter.Name, Version: info.Version, Status: "running"}
	s.emit("external-tools", "running", "Running "+adapter.Name)
	timeout := s.options.ToolTimeout
	toolCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	args := adapter.Args(s.target.String(), s.target.Hostname(), timeout)
	cleanup := func() {}
	if adapter.ID == "gobuster" {
		directory, err := os.MkdirTemp("", "scannator-gobuster-*")
		if err != nil {
			entry.Status, entry.Detail = "failed", "could not create a temporary wordlist"
			s.info.Tools = append(s.info.Tools, entry)
			return
		}
		wordlist := directory + string(os.PathSeparator) + "words.txt"
		if err = os.WriteFile(wordlist, []byte(strings.Join(gobusterWords, "\n")+"\n"), 0600); err != nil {
			cleanup = func() { os.RemoveAll(directory) }
			cleanup()
			entry.Status, entry.Detail = "failed", "could not write a temporary wordlist"
			s.info.Tools = append(s.info.Tools, entry)
			return
		}
		cleanup = func() { os.RemoveAll(directory) }
		for index := range args {
			if args[index] == "WORDLIST" {
				args[index] = wordlist
			}
		}
	}
	if adapter.ID == "sqlmap" {
		directory, err := os.MkdirTemp("", "scannator-sqlmap-*")
		if err != nil {
			entry.Status, entry.Detail = "failed", "could not create a temporary sqlmap directory"
			s.info.Tools = append(s.info.Tools, entry)
			return
		}
		cleanup = func() { os.RemoveAll(directory) }
		for index := range args {
			if args[index] == "SQLMAPDIR" {
				args[index] = directory
			}
		}
	}
	defer cleanup()
	command := exec.CommandContext(toolCtx, info.Path, args...)
	command.Env = append(os.Environ(), "NO_COLOR=1", "TERM=dumb")
	output, err := command.CombinedOutput()
	if len(output) > 8<<20 {
		output = output[:8<<20]
	}
	entry.DurationMS = time.Since(start).Milliseconds()
	if toolCtx.Err() == context.DeadlineExceeded {
		entry.Status = "timeout"
		entry.Detail = "the tool exceeded its allotted time; partial output was parsed"
	} else if err != nil && toolCtx.Err() == nil && len(bytes.TrimSpace(output)) == 0 {
		entry.Status = "failed"
		entry.Detail = report.Clean(report.Redact(err.Error()), 300)
	} else {
		entry.Status = "completed"
	}
	before := len(s.report.Findings)
	count := adapter.Parse(adapter.Name, output, s.target.String(), s.target.Hostname(), func(rule, title, severity, evidence string) {
		category := adapter.Category
		s.add(rule, title, severity, "unverified", category, "external:"+adapter.ID, 0, s.target.String(), evidence, "Review the original "+adapter.Name+" output and validate the result within the engagement scope.")
	}, func(raw string) {
		if clean, host, ok := report.SafeURL(raw, ""); ok && (strings.EqualFold(host, s.target.Hostname()) || strings.HasSuffix(strings.ToLower(host), "."+strings.ToLower(s.target.Hostname()))) {
			s.report.Assets = append(s.report.Assets, report.Asset{URL: clean, Host: host, Kind: "external-" + adapter.ID, InScope: true, Source: "external:" + adapter.ID})
		}
	})
	entry.Findings = len(s.report.Findings) - before
	_ = count
	s.info.Tools = append(s.info.Tools, entry)
	s.emit("external-tools", "completed", fmt.Sprintf("%s finished · %d findings", adapter.Name, entry.Findings))
}

func parseNuclei(name string, output []byte, target, host string, add func(string, string, string, string), asset func(string)) int {
	count := 0
	scanner := bufio.NewScanner(bytes.NewReader(output))
	scanner.Buffer(make([]byte, 4096), 1<<20)
	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 || line[0] != '{' {
			continue
		}
		var record struct {
			Template string `json:"template-id"`
			Matched  string `json:"matched-at"`
			Matcher  string `json:"matcher-name"`
			Info     struct {
				Name     string `json:"name"`
				Severity string `json:"severity"`
			} `json:"info"`
		}
		if json.Unmarshal(line, &record) != nil || record.Template == "" {
			continue
		}
		title := record.Info.Name
		if title == "" {
			title = record.Template
		}
		location := record.Matched
		if location == "" {
			location = target
		}
		clean, _, ok := report.SafeURL(location, "")
		if ok {
			asset(clean)
		}
		add("scan.tool.finding", "Nuclei: "+report.Clean(report.Redact(title), 180), report.Severity(record.Info.Severity),
			"Nuclei template "+record.Template+" matched "+report.Clean(report.Redact(location), 300)+".")
		count++
	}
	return count
}

var nmapPortLine = regexp.MustCompile(`(\d+)/open/(tcp|udp)//([^/]*)//?([^/]*)`)

func parseNmap(name string, output []byte, target, host string, add func(string, string, string, string), asset func(string)) int {
	count := 0
	scanner := bufio.NewScanner(bytes.NewReader(output))
	for scanner.Scan() {
		line := scanner.Text()
		if !strings.Contains(line, "Ports:") {
			continue
		}
		for _, match := range nmapPortLine.FindAllStringSubmatch(line, -1) {
			port := match[1]
			service := match[3]
			version := strings.TrimSpace(match[4])
			evidence := "Nmap reported " + port + "/" + match[2] + " open (" + service
			if version != "" {
				evidence += " " + version
			}
			evidence += ")."
			add("scan.tool.finding", "Nmap: open "+port+"/"+match[2]+" "+report.Clean(report.Redact(service), 60), "info", evidence)
			count++
		}
	}
	return count
}

func parseNikto(name string, output []byte, target, host string, add func(string, string, string, string), asset func(string)) int {
	count := 0
	scanner := bufio.NewScanner(bytes.NewReader(output))
	scanner.Buffer(make([]byte, 4096), 1<<20)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if !strings.HasPrefix(line, "+ ") {
			continue
		}
		if strings.HasPrefix(line, "+ Target") || strings.HasPrefix(line, "+ Start") || strings.HasPrefix(line, "+ End") || strings.HasPrefix(line, "+ Server") {
			continue
		}
		severity := "low"
		lower := strings.ToLower(line)
		if strings.Contains(lower, "osvdb") || strings.Contains(lower, "cve-") || strings.Contains(lower, "vulnerable") {
			severity = "medium"
		}
		add("scan.tool.finding", "Nikto: "+report.Clean(report.Redact(strings.TrimPrefix(line, "+ ")), 180), severity, report.Clean(report.Redact(line), 500))
		count++
	}
	return count
}

func parseWhatWeb(name string, output []byte, target, host string, add func(string, string, string, string), asset func(string)) int {
	line := strings.TrimSpace(string(output))
	if line == "" {
		return 0
	}
	if index := strings.Index(line, " "); index > 0 && strings.HasPrefix(line, target) {
		line = strings.TrimSpace(line[index:])
	}
	if line == "" {
		return 0
	}
	add("scan.tool.finding", "WhatWeb: technology fingerprint", "info", "WhatWeb reported: "+report.Clean(report.Redact(line), 400))
	return 1
}

func parseTestSSL(name string, output []byte, target, host string, add func(string, string, string, string), asset func(string)) int {
	count := 0
	scanner := bufio.NewScanner(bytes.NewReader(output))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		lower := strings.ToLower(line)
		if line == "" || (!strings.Contains(lower, "vulnerable") && !strings.Contains(lower, "expired") && !strings.Contains(lower, "weak") && !strings.Contains(lower, "deprecated") && !strings.Contains(lower, "offered")) {
			continue
		}
		severity := "info"
		if strings.Contains(lower, "vulnerable") {
			severity = "high"
		} else if strings.Contains(lower, "weak") || strings.Contains(lower, "expired") {
			severity = "medium"
		}
		add("scan.tool.finding", "testssl.sh: "+report.Clean(report.Redact(line), 180), severity, report.Clean(report.Redact(line), 500))
		count++
	}
	return count
}

func parseSubfinder(name string, output []byte, target, host string, add func(string, string, string, string), asset func(string)) int {
	count := 0
	scanner := bufio.NewScanner(bytes.NewReader(output))
	for scanner.Scan() {
		value := strings.TrimSpace(scanner.Text())
		if value == "" || strings.ContainsAny(value, " /\\") {
			continue
		}
		asset("https://" + value)
		count++
	}
	if count > 0 {
		add("scan.tool.finding", "Subfinder: subdomains discovered", "info", fmt.Sprintf("Subfinder reported %d passive subdomain result(s) for %s.", count, host))
	}
	return count
}

var gobusterLine = regexp.MustCompile(`^(/\S*)\s+\(Status:\s*(\d{3})\)`)

func parseGobuster(name string, output []byte, target, host string, add func(string, string, string, string), asset func(string)) int {
	count := 0
	scanner := bufio.NewScanner(bytes.NewReader(output))
	for scanner.Scan() {
		match := gobusterLine.FindStringSubmatch(strings.TrimSpace(scanner.Text()))
		if match == nil {
			continue
		}
		if match[2] == "200" || match[2] == "204" || match[2] == "301" || match[2] == "302" || match[2] == "401" || match[2] == "403" {
			add("scan.tool.finding", "Gobuster: "+match[1]+" ("+match[2]+")", "info", "Gobuster discovered "+match[1]+" returning HTTP "+match[2]+".")
			count++
		}
	}
	return count
}

func parseSQLMap(name string, output []byte, target, host string, add func(string, string, string, string), asset func(string)) int {
	lower := strings.ToLower(string(output))
	if !strings.Contains(lower, "is vulnerable") && !strings.Contains(lower, "sqlmap identified the following injection point") {
		return 0
	}
	evidence := "sqlmap reported a SQL injection point."
	for _, line := range strings.Split(string(output), "\n") {
		if strings.Contains(strings.ToLower(line), "parameter") || strings.Contains(strings.ToLower(line), "type:") || strings.Contains(strings.ToLower(line), "payload:") {
			evidence += " " + strings.TrimSpace(line)
		}
	}
	add("scan.tool.finding", "sqlmap: SQL injection reported", "high", report.Clean(report.Redact(evidence), 900))
	return 1
}

// SelectedToolIDs returns the default selection used by the UI when the user
// does not choose specific external tools.
func SelectedToolIDs() []string {
	tools := []string{}
	for _, adapter := range toolAdapters {
		if !adapter.Intrusive {
			tools = append(tools, adapter.ID)
		}
	}
	sort.Strings(tools)
	return tools
}
