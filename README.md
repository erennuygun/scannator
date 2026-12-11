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

**Version 2 is a beta modernization of the original project.** It is an evidence review assistant. It does not perform a complete web penetration test, reproduce exploits or run external scanners.

## A workspace you can follow

- **Start analysis:** choose a real local Juice Shop check or supply scoped, saved evidence.
- **Live activity:** real module states, processed artifact counts, coverage errors and an event timeline. Fast analyses can complete immediately.
- **Analysis history:** reopen completed runs, their findings and review decisions. Desktop history saves locally.
- **Grouped findings:** related issues share a group; distinct occurrences remain inspectable in expandable tables. Exact imported duplicates are consolidated.
- **Inline details:** description, conditional impact, evidence, verification, remediation and OWASP references.
- **Audit and triage:** open, in review, accepted risk, false positive or resolved; manual verification is recorded separately.
- **Portable reports:** JSON, HTML, Markdown and SARIF 2.1.0 exports. HTML reports work without JavaScript or external assets.
- **Optional AI advice:** Codex SDK, Claude Agent SDK, Ollama and OpenAI-compatible APIs. Off by default, with an exact payload preview and explicit sending.

## What it reads

| Evidence                                           | What you get                                                                                                 |
| -------------------------------------------------- | ------------------------------------------------------------------------------------------------------------ |
| Saved HTML, JavaScript, TypeScript and source maps | DOM-writing/trust-bypass indicators, form behavior, observed URLs, mixed-content and script-integrity review |
| Source and text files                              | Credential-shaped indicators with matched values omitted                                                     |
| HAR and saved HTTP responses                       | Captured header and cookie policy review; supplied response bodies                                           |
| `package.json` and `package-lock.json`             | Dependency declarations and exact versions where present                                                     |
| Owner-supplied DNS JSON                            | DNS inventory, with TXT values omitted                                                                       |
| Existing Nuclei JSONL and SARIF                    | Normalized, scoped, unverified imported findings                                                             |

Saved-evidence mode makes no target requests. Local Juice Shop mode reads exactly one loopback root document with a normal GET. Scannator does not crawl, fetch linked scripts, execute supplied JavaScript, resolve target DNS names, brute-force directories, attempt zone transfers, or launch Nuclei/SQLmap. A dependency inventory is not a vulnerability advisory database. See the [capability and coverage contract](docs/CAPABILITIES.md).

## Quick start

Build with Go 1.27 or newer:

```sh
git clone https://github.com/erennuygun/scannator.git
cd scannator
go build -trimpath -o scannator .
./scannator serve --workspace ./workspace.json
```

Open the local URL printed by the command. Choose **Start analysis**, select a local Juice Shop check or saved evidence, and follow **Live analysis**. The sample workspace is available from the empty overview.

For a CLI-only review:

```sh
./scannator init --name "Example review" --host app.example.test --out scope.json
./scannator analyze --scope scope.json --base-url https://app.example.test \
  --input samples/page.html --input samples/response.http --out report.json
./scannator summary report.json
./scannator report --input report.json --format html --out report.html
```

The page context URL helps interpret relative references; it is never fetched. Existing output files require `--force` to replace.

For the desktop app, see [installation and packaging](docs/INSTALL.md). Release workflows prepare native macOS, Windows and Linux archives plus SHA-256 checksums as a **draft release**. Downloadable assets appear after a maintainer publishes a release.

## AI, on your terms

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
