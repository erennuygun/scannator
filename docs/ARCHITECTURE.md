# Architecture and trust boundaries

```mermaid
flowchart LR
  E[Saved evidence and tool reports] --> P[Bounded Go parsers]
  P --> R[Redacted grouped report]
  R --> C[CLI exports]
  R --> W[Authenticated loopback dashboard]
  W --> D[Sandboxed Electron renderer]
  W --> H[Private local history]
  W --> Q[Explicit AI preview]
  Q --> A[Optional API or SDK bridge]
```

Go owns parsing, scope, normalization, triage, export and history. The UI uses text nodes; evidence is never active HTML. Electron launches a fixed core binary without a shell, with Node integration disabled. Navigation, permissions, popups and downloads are restricted. Reference links use a narrow HTTPS allowlist.

The API requires an unpredictable bearer token, exact loopback Host and same-origin mutations. It has no filesystem browser or command execution endpoint. Raw multipart evidence is bounded and stays in memory. CLI collection rejects symlinks/special files. Reports are copied before concurrent mutation/export.

Reports/workspaces use bounded JSON and private files. Writes replace regular destinations through a same-directory temporary file; directory ownership remains the user's responsibility. Windows permissions depend on parent ACLs.

Threat boundaries include malicious evidence, imported metadata, hostile websites reaching localhost, a compromised renderer, untrusted AI responses, external scanner output and supply chains. Scannator does not defend against an administrator or malware already reading process memory/workspace files.

## Active scan boundary

Active scans are an explicit, operator-confirmed action. The target is normalized to one HTTP(S) host; redirects and links outside that host are recorded but not followed. DNS uses the local resolver. The TCP scan is a bounded connect scan. HTTP responses are capped at 2 MiB, crawling at 100 pages, requests at 2,000 and a run at 15 minutes. External tools run without a shell, with bounded time and a small environment; their binaries come from the operator's `PATH`.

The per-run preflight plan and optional LLM review happen before the first request. AI plan review uses only normalized target/profile/module/tool metadata. Scan summaries use normalized finding metadata. Neither can mark a finding verified or change triage. Library vulnerability checks contact `api.osv.dev` and `services.nvd.nist.gov` with library names and versions only; they do not send target data.

AI secrets never enter reports. Approved summaries are bound to report fingerprints and configuration generations. Responses are schema-checked text. The SDK bridge is separately started; account authentication/model transport belong to the provider CLI.

Limits reduce resource exhaustion but do not guarantee safety for every malicious file. Notes may contain reviewer-entered sensitive data. Audit history is editable, unsigned local data.

## Local lab capture boundary

Local Juice Shop mode accepts only HTTP loopback roots with an explicit non-privileged port. Hostnames are not resolved to external addresses: localhost is normalized to a literal loopback IP and the transport dials that validated address directly, without proxies. Redirects, arbitrary paths, credentials, queries and linked resources are rejected. Headers are bounded at 32 KiB and the response body at 2 MiB; a recognized application marker is required before analysis.

The worker captures one ordinary response, records real progress, and passes that saved representation to the existing parsers. Notes distinguish this live local capture from offline evidence. There are no custom request headers or methods exposed to the UI.

AI diagnostics validate the same provider settings and response bounds as advisory requests. Connection checks make no inference call. Model checks send only a fixed synthetic indicator and leave the report and saved AI settings unchanged.
