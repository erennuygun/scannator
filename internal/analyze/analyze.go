package analyze

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/erennuygun/scannator/internal/report"
)

const MaxFileBytes = 8 << 20
const MaxTotalBytes = 32 << 20
const MaxFiles = 256
const MaxFindings = 10000

type Input struct {
	Name string
	Data []byte
}
type Options struct {
	Scope    report.Scope
	BaseURL  string
	Progress func(Progress)
}
type engine struct {
	result  report.Report
	options Options
	total   int
	limited bool
	context context.Context
}

func ValidateScope(scope report.Scope) error {
	if strings.TrimSpace(scope.Name) == "" || len(scope.Name) > 160 {
		return errors.New("scope requires a project name under 160 bytes")
	}
	if len(scope.Include) == 0 || len(scope.Include) > 100 || len(scope.Exclude) > 100 {
		return errors.New("scope needs 1–100 included host patterns and at most 100 exclusions")
	}
	for _, value := range append(append([]string{}, scope.Include...), scope.Exclude...) {
		host := strings.TrimPrefix(value, "*.")
		if strings.Contains(host, ":") && net.ParseIP(host) != nil {
			continue
		}
		if len(host) > 253 || host == "" || strings.Contains(host, "..") || strings.HasPrefix(host, ".") {
			return errors.New("invalid scope host pattern")
		}
		for _, ch := range host {
			if !(ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' || ch >= '0' && ch <= '9' || ch == '.' || ch == '-') {
				return errors.New("scope accepts hostnames or *.hostnames, not URLs or paths")
			}
		}
	}
	return nil
}

func InScope(host string, scope report.Scope) bool {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	matches := func(pattern string) bool {
		pattern = strings.ToLower(strings.TrimSuffix(pattern, "."))
		if strings.HasPrefix(pattern, "*.") {
			base := strings.TrimPrefix(pattern, "*.")
			return strings.HasSuffix(host, "."+base) && host != base
		}
		return host == pattern
	}
	for _, pattern := range scope.Exclude {
		if matches(pattern) {
			return false
		}
	}
	for _, pattern := range scope.Include {
		if matches(pattern) {
			return true
		}
	}
	return false
}

func LoadScope(name string) (report.Scope, error) {
	data, err := ReadBounded(name, 64<<10)
	if err != nil {
		return report.Scope{}, err
	}
	var scope report.Scope
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&scope); err != nil {
		return scope, errors.New("invalid scope JSON")
	}
	if decoder.Decode(new(any)) != io.EOF {
		return scope, errors.New("scope must contain one JSON object")
	}
	return scope, ValidateScope(scope)
}

func ReadBounded(name string, limit int64) ([]byte, error) {
	info, err := os.Lstat(name)
	if err != nil {
		return nil, errors.New("could not inspect input file")
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("input must be a regular file; symlinks and devices are not accepted")
	}
	if info.Size() > limit {
		return nil, errors.New("input exceeds size limit")
	}
	file, err := os.Open(name)
	if err != nil {
		return nil, errors.New("could not open input file")
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil || !opened.Mode().IsRegular() || !os.SameFile(info, opened) {
		return nil, errors.New("input changed while opening")
	}
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil || int64(len(data)) > limit {
		return nil, errors.New("could not read input within size limit")
	}
	return data, nil
}

func Supported(name string) bool {
	switch strings.ToLower(filepath.Ext(name)) {
	case ".html", ".htm", ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".json", ".jsonl", ".har", ".http", ".headers", ".txt", ".sarif", ".map", ".css", ".env":
		return true
	}
	return strings.HasPrefix(filepath.Base(name), ".env")
}

func Collect(paths []string) ([]Input, error) {
	var inputs []Input
	total := 0
	add := func(name, label string) error {
		if len(inputs) >= MaxFiles {
			return errors.New("input exceeds 256 file limit")
		}
		data, err := ReadBounded(name, MaxFileBytes)
		if err != nil {
			return fmt.Errorf("%s: %w", report.Clean(filepath.Base(name), 120), err)
		}
		total += len(data)
		if total > MaxTotalBytes {
			return errors.New("inputs exceed 32 MiB total limit")
		}
		inputs = append(inputs, Input{Name: filepath.ToSlash(label), Data: data})
		return nil
	}
	for _, name := range paths {
		info, err := os.Lstat(name)
		if err != nil {
			return nil, errors.New("input path does not exist or cannot be read")
		}
		if info.IsDir() {
			root := filepath.Clean(name)
			err = filepath.WalkDir(root, func(current string, entry fs.DirEntry, walkErr error) error {
				if walkErr != nil {
					return errors.New("could not read an input directory")
				}
				if entry.Type()&os.ModeSymlink != 0 {
					return nil
				}
				if entry.IsDir() {
					if current != root && (entry.Name() == ".git" || entry.Name() == "node_modules" || entry.Name() == "vendor" || strings.Count(strings.TrimPrefix(current, root), string(filepath.Separator)) > 12) {
						return filepath.SkipDir
					}
					return nil
				}
				if !entry.Type().IsRegular() || !Supported(entry.Name()) {
					return nil
				}
				relative, _ := filepath.Rel(root, current)
				return add(current, filepath.Join(filepath.Base(root), relative))
			})
			if err != nil {
				return nil, err
			}
		} else {
			if err := add(name, filepath.Base(name)); err != nil {
				return nil, err
			}
		}
	}
	if len(inputs) == 0 {
		return nil, errors.New("no supported input files were found")
	}
	sort.Slice(inputs, func(i, j int) bool { return inputs[i].Name < inputs[j].Name })
	return inputs, nil
}

func Analyze(inputs []Input, options Options) (report.Report, error) {
	return AnalyzeContext(context.Background(), inputs, options)
}
func AnalyzeContext(ctx context.Context, inputs []Input, options Options) (report.Report, error) {
	if err := ValidateScope(options.Scope); err != nil {
		return report.Report{}, err
	}
	if options.BaseURL != "" {
		if _, host, ok := report.SafeURL(options.BaseURL, ""); !ok || !InScope(host, options.Scope) {
			return report.Report{}, errors.New("base URL must be HTTP(S) and match the engagement scope")
		}
	}
	if len(inputs) == 0 || len(inputs) > MaxFiles {
		return report.Report{}, errors.New("provide between 1 and 256 artifacts")
	}
	e := engine{result: report.New(options.Scope), options: options, context: ctx}
	names := make(map[string]bool)
	for index, input := range inputs {
		if err := ctx.Err(); err != nil {
			return report.Report{}, err
		}
		if len(input.Data) > MaxFileBytes {
			return report.Report{}, errors.New("artifact exceeds 8 MiB limit")
		}
		e.total += len(input.Data)
		if e.total > MaxTotalBytes {
			return report.Report{}, errors.New("artifacts exceed 32 MiB total limit")
		}
		if len(e.result.Findings) >= MaxFindings {
			return report.Report{}, errors.New("finding limit exceeded; split the evidence into smaller batches")
		}
		name := report.Clean(filepath.ToSlash(input.Name), 240)
		if name == "" {
			return report.Report{}, errors.New("artifact name is required")
		}
		if names[name] {
			return report.Report{}, errors.New("artifact names must be unique within a batch")
		}
		if !Supported(name) {
			return report.Report{}, errors.New("unsupported artifact type")
		}
		names[name] = true
		if err := e.artifact(name, input.Data); err != nil {
			e.result.Errors = append(e.result.Errors, name+": "+err.Error())
		}
		e.event("ingestion", "progress", name, index+1, len(inputs))
	}
	if err := ctx.Err(); err != nil {
		return report.Report{}, err
	}
	e.event("consolidation", "running", "Consolidating findings", len(inputs), len(inputs))
	e.result.Sanitize()
	e.result.Finalize()
	if e.limited {
		e.result.Errors = append(e.result.Errors, "Extraction limit reached (findings, assets or dependencies); split the evidence into smaller batches.")
	}
	if len(e.result.Findings) > MaxFindings || len(e.result.Assets) > 20000 {
		return report.Report{}, errors.New("result limit exceeded; split evidence into smaller batches")
	}
	e.event("consolidation", "completed", "Report prepared", len(inputs), len(inputs))
	return e.result, nil
}

func (e *engine) artifact(name string, data []byte) error {
	extension := strings.ToLower(filepath.Ext(name))
	e.result.Artifacts = append(e.result.Artifacts, report.Artifact{Name: name, Kind: strings.TrimPrefix(extension, "."), SHA256: report.Digest(string(data)), Bytes: len(data)})
	switch extension {
	case ".har":
		return e.module("capture-review", name, func() error { return e.har(name, data) })
	case ".http", ".headers":
		return e.module("capture-review", name, func() error { return e.httpCapture(name, data) })
	case ".jsonl":
		return e.module("report-import", name, func() error { return e.nucleiLines(name, data) })
	case ".sarif":
		return e.module("report-import", name, func() error { return e.sarif(name, data) })
	case ".json":
		var root map[string]json.RawMessage
		if err := json.Unmarshal(data, &root); err != nil {
			return errors.New("invalid JSON artifact")
		}
		if _, ok := root["template-id"]; ok {
			return e.module("report-import", name, func() error { return e.nuclei(name, data, 1) })
		}
		if _, ok := root["runs"]; ok {
			return e.module("report-import", name, func() error { return e.sarif(name, data) })
		}
		if _, ok := root["log"]; ok {
			return e.module("capture-review", name, func() error { return e.har(name, data) })
		}
		var schema string
		_ = json.Unmarshal(root["schema"], &schema)
		if schema == "scannator.dns.v1" {
			return e.module("dns-inventory", name, func() error { return e.dns(name, data) })
		}
		e.dependencies(name, root)
	}
	e.text(name, data, e.options.BaseURL)
	if extension == ".html" || extension == ".htm" {
		return e.html(name, data, e.options.BaseURL)
	}
	return nil
}

func (e *engine) asset(raw, base, kind, source string) {
	if len(e.result.Assets) >= 20000 {
		e.limited = true
		return
	}
	value, host, ok := report.SafeURL(raw, base)
	if !ok {
		return
	}
	e.result.Assets = append(e.result.Assets, report.Asset{URL: value, Host: host, Kind: kind, InScope: InScope(host, e.options.Scope), Source: source})
}

func (e *engine) finding(rule, title, severity, confidence, category, artifact string, line int, target, evidence, remediation string) {
	if len(e.result.Findings) >= MaxFindings {
		e.limited = true
		return
	}
	e.result.Add(report.Finding{Rule: rule, Title: title, Severity: severity, Confidence: confidence, Category: category, Artifact: artifact, Line: line, URL: target, Evidence: evidence, Remediation: remediation})
}
