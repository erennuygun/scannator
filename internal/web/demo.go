package web

import (
	"github.com/erennuygun/scannator/internal/analyze"
	"github.com/erennuygun/scannator/internal/report"
)

func demoReport() (report.Report, error) {
	html, err := assets.ReadFile("static/sample.html")
	if err != nil {
		return report.Report{}, err
	}
	return analyze.Analyze([]analyze.Input{
		{Name: "page.html", Data: html},
		{Name: "response.http", Data: []byte("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nSet-Cookie: example_session=SAMPLE_ONLY; Path=/\r\nConnection: close\r\n\r\n<html><title>Sample evidence</title></html>")},
		{Name: "package.json", Data: []byte(`{"name":"sample-evidence-only","dependencies":{"example-ui-component":"^1.0.0"}}`)},
	}, analyze.Options{
		Scope:   report.Scope{Name: "Example application · sample workspace", Include: []string{"app.example.test", "*.example.test"}, Exclude: []string{"billing.example.test"}},
		BaseURL: "https://app.example.test",
	})
}
