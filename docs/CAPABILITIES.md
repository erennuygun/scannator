# Capabilities and coverage

Saved-evidence analysis makes no target requests. Local Juice Shop mode performs one ordinary GET of an explicitly entered loopback root URL, validates the expected application marker, and analyzes the captured response. It accepts no remote targets, arbitrary paths, redirects, crawling or exploit payloads.

The module catalog describes actual execution: intake, capture reading, sensitive-data patterns, source/DOM review, asset extraction, headers/cookies, packages, DNS evidence, report imports, consolidation and optional AI advice. Unneeded modules are marked not applicable with a reason. Modules prevented from starting by a failure are marked not run. Imported/sample reports do not pretend to have a live execution timeline.

## Interpretation

- DOM sinks, framework trust bypass and dynamic evaluation are source indicators. There is no JavaScript execution, AST data-flow analysis, taint tracking or exploit verification.
- Header/cookie observations apply to captured responses. Missing defense-in-depth headers are not automatically exploitable issues.
- Secret candidates show location and a short digest, not the matched value. Dummy values and public identifiers can match. There is no credential validity check.
- URLs omit credentials, query values and fragments; long path segments are redacted. Short path segments and filenames can still contain sensitive metadata.
- Manifest versions may be ranges. Lockfile entries are inventory, not advisory matches.
- DNS records come from `scannator.dns.v1` JSON, illustrated in `samples/dns.json`. TXT values are omitted. There is no resolver or zone-transfer operation.
- Nuclei JSONL and SARIF are imported without replaying requests. Raw requests, responses, snippets and payloads are omitted.
- Nuclei deduplication uses template, normalized URL, parameter names and matcher. Query values are ignored. Identical SARIF records from the same tool collapse; differing locations/messages remain distinct.
- Groups organize related types; they do not prove a shared root cause. CWE/OWASP references guide review, without claiming certification or complete OWASP coverage.
- Manual verification and triage are separate. Audit history is a local record, not a tamper-proof compliance log.
- AI sees normalized metadata only. It cannot decide false positives from missing source/runtime evidence.

## Limits and omissions

8 MiB/artifact, 32 MiB/intake, 256 artifacts, 10,000 findings, 5,000 capture/import/DNS records where applicable, source match caps, bounded HTML parsing and activity history protect the local application. Coverage errors remain when extraction is truncated. Large UI tables are bounded and filterable; JSON retains the complete stored inventory.

There is no active crawling, directory/subdomain brute force, zone transfer testing, vulnerability payload generation, Nuclei/SQLmap execution, authentication testing, advisory feed or automated exploitation. Collect evidence through your approved process and import its reviewed results.
