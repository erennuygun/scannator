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

Threat boundaries include malicious evidence, imported metadata, hostile websites reaching localhost, a compromised renderer, untrusted AI responses and supply chains. Scannator does not defend against an administrator or malware already reading process memory/workspace files.

AI secrets never enter reports. Approved summaries are bound to report fingerprints and configuration generations. Responses are schema-checked text. The SDK bridge is separately started; account authentication/model transport belong to the provider CLI.

Limits reduce resource exhaustion but do not guarantee safety for every malicious file. Notes may contain reviewer-entered sensitive data. Audit history is editable, unsigned local data.
