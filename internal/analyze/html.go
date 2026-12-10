package analyze

import (
	"bytes"
	"errors"
	"io"
	"net/url"
	"strings"

	"golang.org/x/net/html"
)

func (e *engine) html(name string, data []byte, base string) error {
	e.event("source-review", "running", name, 0, 0)
	defer e.event("source-review", "completed", name, 0, 0)
	z := html.NewTokenizer(bytes.NewReader(data))
	z.SetMaxBuf(1 << 20)
	line := 1
	formAction, formMethod := "", "get"
	insideForm := false
	tokens := 0
	for {
		if err := e.context.Err(); err != nil {
			return err
		}
		kind := z.Next()
		if kind == html.ErrorToken {
			if z.Err() == io.EOF {
				return nil
			}
			return errors.New("HTML token exceeds parser limit or is malformed")
		}
		tokens++
		if tokens > 50000 {
			return errors.New("HTML exceeds 50,000 token limit")
		}
		tokenLine := line
		line += bytes.Count(z.Raw(), []byte{'\n'})
		if kind == html.EndTagToken {
			token := z.Token()
			if token.Data == "form" {
				insideForm = false
			}
			continue
		}
		if kind != html.StartTagToken && kind != html.SelfClosingTagToken {
			continue
		}
		token := z.Token()
		attrs := make(map[string]string, len(token.Attr))
		for _, attr := range token.Attr {
			attrs[attr.Key] = attr.Val
		}
		if token.Data == "base" && attrs["href"] != "" {
			// Inventory the supplied base tag; keep the analyst's base URL authoritative.
			e.asset(attrs["href"], base, "document-base", name)
		}
		for _, attribute := range []string{"href", "src", "action", "poster"} {
			if value := attrs[attribute]; value != "" {
				e.asset(value, base, token.Data, name)
			}
		}
		if token.Data == "form" {
			insideForm = true
			formAction = attrs["action"]
			if formAction == "" {
				formAction = base
			}
			formMethod = strings.ToLower(attrs["method"])
			if formMethod == "" {
				formMethod = "get"
			}
		}
		if token.Data == "input" && strings.EqualFold(attrs["type"], "password") && insideForm {
			if formMethod == "get" {
				e.finding("form.password-get", "Password form uses GET", "high", "high", "forms", name, tokenLine, base,
					"A password input is inside a form whose method is GET or omitted. Submission may place credentials in a URL.",
					"Use HTTPS and an appropriate POST-based authentication flow. Confirm the actual runtime submission behavior.")
			}
			action, err := url.Parse(formAction)
			if err == nil {
				if parent, err := url.Parse(base); err == nil {
					action = parent.ResolveReference(action)
				}
				if action.Scheme == "http" {
					e.finding("form.insecure-action", "Password form has an HTTP action", "high", "high", "forms", name, tokenLine, base,
						"A password form resolves to an unencrypted HTTP action.",
						"Submit credentials over HTTPS and verify all redirects and runtime handlers.")
				}
			}
		}
		resource := attrs["src"]
		if resource == "" && token.Data == "link" {
			resource = attrs["href"]
		}
		if strings.HasPrefix(base, "https://") && strings.HasPrefix(strings.ToLower(resource), "http://") {
			e.finding("html.mixed-content", "HTTP resource on an HTTPS page", "medium", "high", "html", name, tokenLine, base,
				"An explicitly HTTP resource is referenced by an HTTPS document.",
				"Serve the resource over HTTPS. Verify whether the browser blocks or upgrades this resource.")
		}
		if token.Data == "script" && attrs["src"] != "" && attrs["integrity"] == "" {
			parent, _ := url.Parse(base)
			src, err := url.Parse(attrs["src"])
			if err == nil && parent != nil && parent.Hostname() != "" {
				src = parent.ResolveReference(src)
				if src.Hostname() != "" && !strings.EqualFold(parent.Hostname(), src.Hostname()) {
					e.finding("html.external-script", "External script without integrity metadata", "low", "medium", "html", name, tokenLine, base,
						"A cross-origin script tag has no integrity attribute. This can be intentional for dynamic resources.",
						"Review third-party script trust, update controls and CSP. Use SRI for immutable assets when supported.")
				}
			}
		}
	}
}
