package scan

import (
	"fmt"
	"net"
	"sort"
	"strings"
)

// Plan is a preflight summary shown to the operator (and optionally sent to an
// LLM for review) before an active scan starts.
type Plan struct {
	Target            string   `json:"target"`
	Host              string   `json:"host"`
	Profile           string   `json:"profile"`
	Modules           []string `json:"modules"`
	Tools             []string `json:"tools"`
	AvailableTools    []string `json:"available_tools"`
	PortCount         int      `json:"port_count"`
	ContentPathCount  int      `json:"content_path_count"`
	EstimatedRequests int      `json:"estimated_requests"`
	Intrusive         bool     `json:"intrusive"`
	Verdict           string   `json:"verdict"`
	Notes             []string `json:"notes"`
}

// BuildPlan produces a local, deterministic preflight plan. It makes no
// network requests and sends nothing to a provider.
func BuildPlan(options Options) Plan {
	_, target, _, err := prepare(options)
	if err != nil {
		return Plan{Verdict: "invalid", Notes: []string{err.Error()}}
	}
	profile := LookupProfile(options.Profile)
	plan := Plan{
		Target: target.String(), Host: target.Hostname(), Profile: profile.Name,
		PortCount: len(options.Ports), ContentPathCount: len(profile.ContentPaths),
	}
	if plan.PortCount == 0 {
		plan.PortCount = len(profile.Ports)
	}
	if options.EnableDNS || options.EnablePorts {
		plan.Modules = append(plan.Modules, "DNS resolution")
	}
	if options.EnablePorts {
		plan.Modules = append(plan.Modules, "TCP port scan")
		plan.EstimatedRequests += plan.PortCount
	}
	if options.EnableHTTP {
		plan.Modules = append(plan.Modules, "HTTP crawl & response review")
		plan.EstimatedRequests += options.MaxPages
		if options.MaxPages == 0 {
			plan.EstimatedRequests += profile.CrawlPages
		}
		plan.EstimatedRequests += 2
	}
	if options.EnableTLS {
		plan.Modules = append(plan.Modules, "TLS review")
		plan.EstimatedRequests++
	}
	if options.EnableTech {
		plan.Modules = append(plan.Modules, "Technology fingerprint")
		plan.EstimatedRequests++
	}
	if options.EnableContent {
		plan.Modules = append(plan.Modules, "Content discovery")
		plan.EstimatedRequests += plan.ContentPathCount
	}
	if options.EnableExternal {
		plan.Modules = append(plan.Modules, "External scanner adapters")
		available := map[string]ToolInfo{}
		for _, tool := range AvailableTools() {
			if tool.Available {
				available[tool.ID] = tool
				plan.AvailableTools = append(plan.AvailableTools, tool.Name)
			}
		}
		sort.Strings(plan.AvailableTools)
		selected := options.Tools
		if len(selected) == 0 {
			selected = SelectedToolIDs()
		}
		for _, id := range selected {
			if tool, ok := available[id]; ok {
				plan.Tools = append(plan.Tools, tool.Name)
				if tool.Intrusive {
					plan.Intrusive = true
				}
			}
		}
		sort.Strings(plan.Tools)
	}
	if options.EnableVuln {
		plan.Modules = append(plan.Modules, "Library vulnerability check (OSV / NVD)")
		plan.Notes = append(plan.Notes, "Public advisory lookups (OSV and NVD) are sent from this machine; no target data beyond library names and versions is shared.")
	}
	plan.Verdict = "proceed"
	if target.Scheme == "http" {
		plan.Notes = append(plan.Notes, "The target is plain HTTP. Credentials and session data may travel in cleartext.")
	}
	ip := net.ParseIP(target.Hostname())
	if ip == nil && !strings.HasSuffix(strings.ToLower(target.Hostname()), ".local") && target.Hostname() != "localhost" {
		plan.Notes = append(plan.Notes, "This is a named host and may be a production system. Confirm you are authorized to send requests.")
	}
	if profile.Name == "deep" {
		plan.Notes = append(plan.Notes, "The deep profile sends more port and path probes. Confirm the target can tolerate the load.")
		plan.Verdict = "caution"
	}
	if plan.Intrusive {
		plan.Notes = append(plan.Notes, "At least one selected tool is intrusive (for example sqlmap). It may send active injection probes.")
		plan.Verdict = "caution"
	}
	if options.EnablePorts && plan.PortCount > 500 {
		plan.Notes = append(plan.Notes, fmt.Sprintf("%d TCP ports will be contacted. Confirm network monitoring and rate limits.", plan.PortCount))
	}
	if len(plan.Notes) == 0 {
		plan.Notes = append(plan.Notes, "Bounded active scan of the approved host only. No credential brute force, form submission or destructive writes.")
	}
	return plan
}
