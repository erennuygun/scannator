<div align="center">

<img src="desktop/icons/scannator.png" alt="Scannator radar icon" width="128" height="128" />

# Scannator

**An open-source workspace for deliberate web application security review.**

Collect evidence. Follow the analysis. Review findings. Share a clear report.

[CLI & desktop setup](docs/INSTALL.md) · [Capabilities](docs/CAPABILITIES.md) · [AI connections](docs/AI.md) · [Contribute](CONTRIBUTING.md) · [Releases](https://github.com/erennuygun/scannator/releases)

</div>

---

Scannator brings saved web evidence and existing assessment results into one local workspace. It runs as a small Go CLI, a loopback web dashboard, or an Electron desktop app.

Security tooling is often expensive. Scannator is **free and open source under Apache-2.0**, built as a contribution to the security community. There is no paid edition, activation server, account requirement, telemetry or subscription inside Scannator. Contributions of any size are welcome: rules, fixes, tests, documentation, usability improvements and careful false-positive reports.

**Version 3 turns Scannator into an active pentest workbench.** It runs bounded active scans (DNS, TCP ports, HTTP crawl, TLS, technology fingerprinting, content discovery) and executes installed external scanners such as Nuclei, Nmap, Nikto, WhatWeb, testssl.sh, Subfinder, Gobuster and sqlmap. An optional LLM reviews the scan plan before any request is sent and can summarize the completed run. Saved-evidence analysis remains fully offline.

## A workspace you can follow

- **Start analysis:** choose an active pentest scan of an approved host, a real local Juice Shop check or scoped saved evidence.
- **Preflight plan:** review the target, profile, module and tool set. When AI is enabled, an LLM comments on proportionality and cautions before you authorize the scan.
- **Active pentest modules:** DNS resolution, TCP port scan, in-scope HTTP crawl, response review, TLS/certificate checks, technology fingerprinting and bounded content discovery.
- **External adapters:** run installed Nuclei, Nmap, Nikto, WhatWeb, testssl.sh, Subfinder, Gobuster or sqlmap and normalize their output into the same report.
- **Knowledge checks:** detected library and dependency versions are matched against OSV (package ecosystems) and NVD (CPE-style web components), producing CVE/advisory records and grouped findings.
- **Live activity:** real module states, processed request counts, external tool status, coverage errors and an event timeline. Fast analyses can complete immediately.
- **Analysis history:** reopen completed runs, their findings and review decisions. Desktop history saves locally.
- **Grouped findings:** related issues share a group; distinct occurrences remain inspectable in expandable tables. Exact imported duplicates are consolidated.
- **Inline details:** description, conditional impact, evidence, verification, remediation and OWASP references.
- **Audit and triage:** open, in review, accepted risk, false positive or resolved; manual verification is recorded separately.
- **Portable reports:** JSON, HTML, Markdown and SARIF 2.1.0 exports. HTML reports work without JavaScript or external assets.
- **Optional AI advice:** plan review, per-finding advisory and scan summary through Codex SDK, Claude Agent SDK, Ollama and OpenAI-compatible APIs. Off by default; every AI request needs an explicit action.

## What it reads

| Evidence                                           | What you get                                                                                                 |
| -------------------------------------------------- | ------------------------------------------------------------------------------------------------------------ |
| Saved HTML, JavaScript, TypeScript and source maps | DOM-writing/trust-bypass indicators, form behavior, observed URLs, mixed-content and script-integrity review |
| Source and text files                              | Credential-shaped indicators with matched values omitted                                                     |
| HAR and saved HTTP responses                       | Captured header and cookie policy review; supplied response bodies                                           |
| `package.json` and `package-lock.json`             | Dependency declarations and exact versions where present                                                     |
| Owner-supplied DNS JSON                            | DNS inventory, with TXT values omitted                                                                       |
| Existing Nuclei JSONL and SARIF                    | Normalized, scoped, unverified imported findings                                                             |

Saved-evidence mode makes no target requests. Local Juice Shop mode reads exactly one loopback root document with a normal GET. **Active pentest mode** is explicit: it resolves the approved host, connects to selected TCP ports, crawls in-scope pages, inspects TLS, fingerprints technology, probes bounded well-known paths and runs installed external scanners. It does not brute-force credentials, submit forms, attempt destructive writes or leave the approved host. External tool availability and versions are shown in **Tools & modules**. See the [capability and coverage contract](docs/CAPABILITIES.md).

## Quick start

Build with Go 1.27 or newer:

```sh
git clone https://github.com/erennuygun/scannator.git
cd scannator
go build -trimpath -o scannator .
./scannator serve --workspace ./workspace.json
```

Open the local URL printed by the command. Choose **Start analysis**, select a local Juice Shop check or saved evidence, and follow **Live analysis**. The sample workspace is available from the empty overview.

For an active pentest of an approved host (this sends real requests):

```sh
./scannator scan --target https://app.example.test --name "Example pentest" --profile standard
# The command prints a preflight plan. Add --yes to start.
./scannator scan --target https://app.example.test --name "Example pentest" --yes \
  --out report.json
```

If `nuclei`, `nmap`, `nikto`, `whatweb`, `testssl.sh`, `subfinder`, `gobuster` or `sqlmap` are installed on `PATH`, Scannator detects them and runs the selected adapters. Availability and versions are listed under **Tools & modules**; the preflight plan names the tools that will run.

Library and dependency versions are checked against **OSV** and **NVD**. OSV covers npm, PyPI, Packagist, Go, crates.io, Maven, RubyGems and NuGet. NVD CPE lookups are best-effort and rate-limited; set `NVD_API_KEY` for faster authenticated lookups. No target data is sent, only library names and versions.

For an offline CLI review:

```sh
./scannator init --name "Example review" --host app.example.test --out scope.json
./scannator analyze --scope scope.json --base-url https://app.example.test \
  --input samples/page.html --input samples/response.http --out report.json
./scannator summary report.json
./scannator report --input report.json --format html --out report.html
```

The page context URL helps interpret relative references; it is never fetched. Existing output files require `--force` to replace.

To enrich an existing report with OSV/NVD advisory matches for detected libraries and lockfile dependencies:

```sh
./scannator vulncheck --report report.json --out report-with-advisories.json
```


For the desktop app, see [installation and packaging](docs/INSTALL.md). Release workflows prepare native macOS, Windows and Linux archives plus SHA-256 checksums as a **draft release**. Downloadable assets appear after a maintainer publishes a release.

## AI, on your terms

AI can review the active-scan preflight plan, advise on individual findings and summarize a completed scan. Start a pentest scan, choose **Ask the configured LLM to review the plan**, and the model sees only the target host, scheme, profile, module names, tool names, request estimate and local cautions. Nothing is sent until you submit the plan, and no request reaches the target until you authorize the scan.

Per-finding advice and scan summaries use the same explicit, bounded path. AI never changes verification or triage.

Use an installed, signed-in Codex or Claude CLI through the optional Node SDK bridge:

```sh
npm ci --prefix sdk-bridge --omit=optional
npm run codex --prefix sdk-bridge
# Alternatively: npm run claude --prefix sdk-bridge
```

Select the matching SDK in **Settings**, copy the bridge's loopback endpoint and session key, and use model `default` or an available model name. The bridge is an optional developer component and needs Node 24+; it is not bundled into the desktop archives.

Ollama and OpenAI-compatible APIs connect directly. Provider access and usage charges are separate from Scannator. An installed SDK may use a cloud model; it is not automatically offline. [AI setup, data boundaries and limitations](docs/AI.md).

AI advice cannot establish exploitability from metadata. It never automatically verifies a finding or changes triage.

## Juice Shop benchmark

A packaged macOS run against the official Juice Shop **v20.5.0** container captured its local root response and processed the matching package manifest and lockfile. **Nine modules completed**, producing **two header observations** (Content Security Policy and Referrer Policy not observed) and **1,373 dependency inventory records**. These observations remain unverified; dependency records are not vulnerability matches.

A reproducible, offline check against the official OWASP Juice Shop source found **3 of 3 expected trust-bypass API indicators in two selected files**, including a context/control comparison. All remain **unverified**.

This is a static extraction check, not a claim that Scannator finds all Juice Shop vulnerabilities. Runtime XSS, SQL injection, authentication, access control and business logic were not tested. Read the [method and results](docs/BENCHMARK.md).

## Development

```sh
go test -race ./...
go vet ./...
npm ci --prefix desktop
npm test --prefix desktop
npm run format:check --prefix desktop
npm ci --prefix sdk-bridge --omit=optional
npm test --prefix sdk-bridge
```

Raw evidence is processed in memory. Reports retain redacted indicators, source locations, hashes, inventory and review notes. Review metadata before sharing; redaction cannot recognize every possible sensitive value.

[Security policy](SECURITY.md) · [Architecture](docs/ARCHITECTURE.md) · [Release process](docs/RELEASING.md)

Copyright contributors. Licensed under the [Apache License 2.0](LICENSE).
