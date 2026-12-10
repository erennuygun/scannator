package analyze

import "time"

type Module struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
	Kind        string `json:"kind"`
}
type Progress struct {
	At        time.Time `json:"at"`
	ModuleID  string    `json:"module_id"`
	State     string    `json:"state"`
	Detail    string    `json:"detail"`
	Processed int       `json:"processed"`
	Total     int       `json:"total"`
	Findings  int       `json:"findings"`
}

func Modules() []Module {
	return []Module{
		{"lab-capture", "Local Juice Shop capture", "Read one loopback root document using a normal GET; no crawling or exploit probes.", "built-in"},
		{"ingestion", "Evidence intake", "Validate scope, artifact types and size limits.", "built-in"},
		{"capture-review", "Capture reader", "Read supplied HAR and HTTP response evidence.", "built-in"},
		{"secret-review", "Sensitive data review", "Identify credential patterns without retaining matched values.", "built-in"},
		{"source-review", "Source & DOM review", "Review source patterns and HTML forms without executing them.", "built-in"},
		{"asset-inventory", "Asset inventory", "Extract observed URLs and classify them against scope.", "built-in"},
		{"header-review", "Header & cookie review", "Inspect captured response policy and cookie attributes.", "built-in"},
		{"package-inventory", "Dependency inventory", "Read package declarations and lockfile versions.", "built-in"},
		{"dns-inventory", "DNS evidence inventory", "Review owner-supplied DNS records without resolving them.", "built-in"},
		{"report-import", "Nuclei / SARIF importer", "Normalize existing tool reports; no external tool is launched.", "importer"},
		{"consolidation", "Finding consolidation", "Deduplicate exact instances, group related findings and prepare the report.", "built-in"},
		{"ai-review", "Optional AI advisory", "Review a user-approved redacted summary; never marks a vulnerability verified.", "optional"},
	}
}

func (e *engine) event(module, state, detail string, processed, total int) {
	if e.options.Progress != nil {
		e.options.Progress(Progress{At: time.Now().UTC(), ModuleID: module, State: state, Detail: detail, Processed: processed, Total: total, Findings: len(e.result.Findings)})
	}
}
func (e *engine) module(id, name string, work func() error) error {
	e.event(id, "running", name, 0, 0)
	err := work()
	if err != nil {
		e.event(id, "failed", name, 0, 0)
	} else {
		e.event(id, "completed", name, 0, 0)
	}
	return err
}
