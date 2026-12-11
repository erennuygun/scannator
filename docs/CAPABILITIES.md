# Capabilities and coverage

Scannator has two ways to collect results: an active pentest scan of one approved host, and offline analysis of supplied evidence.

## Active pentest scans

An active scan is explicit and bounded. It contacts only the approved target host and records its real request count and module activity. Profiles:

| Profile | Crawl pages | TCP ports | Well-known paths |
| --- | --- | --- | --- |
| Quick | 5 | 80, 443, 3000, 8000, 8080, 8443 | Core files only |
| Standard | 25 | Common service and database ports | Standard set |
| Deep | 60 | Ports 1–1024 plus common high ports | Extended set |

Built-in active modules:

- **DNS resolution** — resolves the target host and records A/AAAA, CNAME, MX and NS evidence.
- **TCP port scan** — bounded connect scan; records open ports and flags cleartext, datastore and remote-administration services.
- **HTTP crawl & response review** — requests in-scope pages, follows same-host links up to the profile depth, and reuses the evidence parsers for headers, cookies, forms, DOM-source patterns, mixed content, assets and URL inventory. OPTIONS and TRACE are checked.
- **TLS review** — inspects the negotiated protocol version and certificate expiry, self-signing and weak versions.
- **Technology fingerprint** — recognizes servers, frameworks and libraries from response headers, cookies and markup.
- **Content discovery** — requests a bounded list of well-known paths (`.env`, `.git`, backups, actuator, Swagger, robots, sitemap and more) and reports signature-confirmed exposures.
- **Library and dependency versions** — recognizes common JavaScript libraries and servers from responses (jQuery, Bootstrap, Angular, React, Vue, Moment, lodash, axios, WordPress, nginx, Apache, PHP and more) and reads exposed `package.json` / `composer.json` manifests.
- **Vulnerability check** — matches detected versions against OSV (package ecosystems) and NVD (CPE-style web components). Results become advisories plus grouped findings, with fixed-version hints where available.
- **External scanner adapters** — runs installed binaries found on `PATH`:
  - Nuclei (`-jsonl`)
  - Nmap (top ports, `-sV`, grepable output)
  - Nikto
  - WhatWeb
  - testssl.sh
  - Subfinder
  - Gobuster (small built-in wordlist)
  - sqlmap (intrusive; explicit selection only)

The preflight plan shows the target, profile, modules, tool selection, request estimate and cautions. The scan does not start until you confirm it. When AI is enabled, the configured model can review the same normalized plan first.

Active scans do **not** brute-force credentials, submit forms, attempt destructive writes, exploit vulnerabilities or scan hosts outside the target. External tools use their own defaults and may send additional requests; their output is normalized as unverified observations.

## Saved evidence

Offline analysis makes no target requests. Local Juice Shop mode performs one ordinary GET of an explicitly entered loopback root URL and analyzes the captured response.

| Evidence | What you get |
| --- | --- |
| Saved HTML, JavaScript, TypeScript and source maps | DOM-writing/trust-bypass indicators, form behavior, observed URLs, mixed-content and script-integrity review |
| Source and text files | Credential-shaped indicators with matched values omitted |
| HAR and saved HTTP responses | Captured header and cookie policy review; supplied response bodies |
| `package.json` and `package-lock.json` | Dependency declarations and exact versions where present |
| Owner-supplied DNS JSON | DNS inventory, with TXT values omitted |
| Existing Nuclei JSONL and SARIF | Normalized, scoped, unverified imported findings |

## Consolidation and grouping

- Exact duplicates are removed by a stable finding ID.
- Semantically identical observations from different sources are merged: the same open TCP port reported by the built-in scanner and Nmap, the same CVE/library version from OSV and NVD, or the same rule/location/artifact. The merged finding keeps the higher severity and records every source in `sources`.
- Related findings share a group: all XSS (imported and external), all SQL injection, built-in and external header observations, and all advisories for the same library. Instances remain expandable, so grouping never hides individual occurrences.
- A group is an organizational aid, not a shared root-cause proof.

## Interpretation

- Port scan results prove reachability, not exploitability. Service names are derived from well-known ports and external tool output.
- DOM sinks, framework trust bypass and dynamic evaluation are source indicators. There is no JavaScript execution, AST data-flow analysis, taint tracking or exploit verification.
- Header/cookie observations apply to captured responses. Missing defense-in-depth headers are not automatically exploitable issues.
- Secret candidates show location and a short digest, not the matched value.
- URLs omit credentials, query values and fragments; long path segments are redacted.
- Manifest versions may be ranges. Lockfile entries are inventory, not advisory matches.
- DNS records from active scans come from the local resolver. TXT values are omitted.
- Nuclei JSONL and SARIF are imported without replaying requests when supplied as evidence.
- Groups organize related types; they do not prove a shared root cause.
- Manual verification and triage are separate. Audit history is a local record, not a tamper-proof compliance log.
- AI sees normalized metadata only. It cannot decide false positives from missing source/runtime evidence.

## Limits and omissions

8 MiB/artifact, 32 MiB/intake, 256 artifacts, 10,000 findings, 5,000 capture/import/DNS records, 2 MiB per scanned response, 100 crawl pages, 2,000 HTTP requests and a 15-minute scan limit protect the local application. Coverage errors remain when extraction is truncated.

There is no authenticated crawling beyond supplied cookies, no credential brute force, no form submission, no exploit verification and no advisory feed bundled offline. Content discovery is not a full directory brute force. External scanners run only when their binaries are installed and selected.

OSV and NVD are public network services. Their availability, rate limits and data freshness affect results; NVD without `NVD_API_KEY` is limited and slower. A version match is a lead, not proof of exploitability, and library version fingerprints can be inaccurate.
