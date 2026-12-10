package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/erennuygun/scannator/internal/report"
)

func invoke(args ...string) (int, string, string) {
	var out, err bytes.Buffer
	code := Run(args, &out, &err, "test")
	return code, out.String(), err.String()
}
func TestCLIEndToEndEvidenceReportAndTriage(t *testing.T) {
	root := t.TempDir()
	scope := filepath.Join(root, "scope.json")
	evidence := filepath.Join(root, "page.html")
	output := filepath.Join(root, "report.json")
	html := filepath.Join(root, "report.html")
	if code, _, message := invoke("init", "--name", "Fixture", "--host", "app.example.test", "--out", scope); code != 0 {
		t.Fatal(message)
	}
	if err := os.WriteFile(evidence, []byte("<form><input type=\"password\"></form>"), 0600); err != nil {
		t.Fatal(err)
	}
	code, _, message := invoke("analyze", "--scope", scope, "--base-url", "https://app.example.test", "--out", output, "--fail-on", "high", evidence)
	if code != 2 {
		t.Fatal(code, message)
	}
	r, err := report.Load(output)
	if err != nil || len(r.Findings) == 0 {
		t.Fatal("report not created", err)
	}
	if code, _, message = invoke("triage", "--report", output, "--id", r.Findings[0].ID, "--status", "accepted_risk", "--note", "Owner accepted"); code != 0 {
		t.Fatal(message)
	}
	r, err = report.Load(output)
	if err != nil || r.Findings[0].Status != "accepted_risk" {
		t.Fatal("triage was not saved")
	}
	if code, _, message = invoke("report", "--input", output, "--format", "html", "--out", html); code != 0 {
		t.Fatal(message)
	}
	if code, _, _ = invoke("report", "--input", output, "--format", "html", "--out", html); code != 1 {
		t.Fatal("existing output overwritten")
	}
	if code, text, message := invoke("diff", output, output); code != 0 {
		t.Fatal(message)
	} else {
		var diff map[string]any
		if json.Unmarshal([]byte(text), &diff) != nil || diff["retained"].(float64) < 1 {
			t.Fatal("invalid diff")
		}
	}
}
func TestCLIRejectsMalformedInputAndLegacyProbeCommands(t *testing.T) {
	for _, args := range [][]string{{"dir", "-u", "https://app.example.test"}, {"sub", "-u", "app.example.test"}, {"analyze"}, {"init", "--host", "https://app.example.test"}, {"triage", "--status", "invalid"}, {"missing-command"}} {
		if code, _, _ := invoke(args...); code != 1 {
			t.Fatal("invalid command accepted", args)
		}
	}
	for _, args := range [][]string{{"--help"}, {"analyze", "--help"}, {"rules"}, {"checklist"}, {"version"}} {
		if code, _, message := invoke(args...); code != 0 {
			t.Fatal(args, message)
		}
	}
}
func TestArtifactErrorsHaveDistinctExitCode(t *testing.T) {
	root := t.TempDir()
	scope := filepath.Join(root, "scope.json")
	bad := filepath.Join(root, "broken.har")
	if code, _, message := invoke("init", "--host", "app.example.test", "--out", scope); code != 0 {
		t.Fatal(message)
	}
	if err := os.WriteFile(bad, []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	if code, _, message := invoke("analyze", "--scope", scope, bad); code != 3 {
		t.Fatal(code, message)
	}
}
