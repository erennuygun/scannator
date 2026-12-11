# Optional AI advisory

AI starts disabled after every restart. Settings and keys live only in Go process memory. Public settings return `has_key`, never a saved API key.

AI is used in three explicit places:

1. **Active-scan preflight** — after you fill the scan form, the model receives only the target host, scheme, profile, module names, tool names, request estimate and local cautions. It returns a proceed/caution/hold verdict plus recommendations. You still choose whether to authorize the scan.
2. **Per-finding advisory** — prepare a preview from an occurrence's **Details** tab and send an approved normalized summary.
3. **Scan summary** — after an active scan completes, request a summary of normalized finding metadata. Top risks and next steps are saved in the report.

Choose a provider in Settings. Only an explicit action initiates a request. Advisory previews show the exact JSON and destination, expire after five minutes, are single-use and become invalid when the report/configuration changes.

The summary contains IDs, catalog-derived CWE/type, normalized severity and evidence class. It excludes project names, domains, URLs, paths, notes, code, evidence text, matched secrets and untrusted imported names. Limited context limits conclusions. Advice never changes verification or triage.

Responses are bounded and must match a strict ID/assessment schema. Redirects are blocked, remote endpoints require HTTPS and TLS validation stays enabled.

## Installed Codex or Claude

The optional `sdk-bridge/` package uses official TypeScript SDKs. Node 24+ and a separately installed, signed-in CLI are required:

```sh
npm ci --prefix sdk-bridge --omit=optional
npm run codex --prefix sdk-bridge
# or
npm run claude --prefix sdk-bridge
```

Select **Local Codex SDK** or **Local Claude Agent SDK** and enter the ephemeral loopback endpoint/session key printed by the bridge. Use model `default` for the CLI default, or a model your account supports.

Use `SCANNATOR_CODEX_PATH` or `SCANNATOR_CLAUDE_PATH` for an absolute executable path when absent from PATH. No browser-supplied command or executable path is accepted. Windows must expose a native `.exe`; shell wrappers are not launched.

Each request uses a new empty temporary directory. Codex requests a read-only sandbox with target network access, shell execution, patching, search, hooks, connectors, skills and delegation disabled; MCP/hook configuration is overridden. These controls depend on the installed CLI honoring the requested configuration; use a compatible current CLI. The development smoke check used Codex CLI 0.171.0-alpha.13.2 with SDK 0.175.0. Claude uses no tools, strict empty MCP, no filesystem settings/plugins/skills, denied tool permissions and no session persistence.

Codex can retain normalized summaries in its own session storage; the history setting is disabled, but Scannator does not manage provider CLI retention. Both SDKs contact their model service using the installed account. Their policies/billing apply. An installed client does not make the model local.

The bridge requires an ephemeral bearer key, rejects browser origins and accepts only normalized summaries. Stop with `Ctrl+C`. Dependencies are pinned; adapter contracts have tests. Codex received a minimal live smoke check; Claude needs a signed-in installation for a live check. The bridge is optional source tooling, not bundled in desktop archives.

## Ollama

Enter a loopback base URL such as `http://localhost:11434` and your installed model. Scannator uses `/api/chat` with non-streaming JSON output. Manage the model service separately.

## OpenAI-compatible API

Enter a base URL, model and optional key. Scannator appends `/v1/chat/completions` and requests JSON output. Providers must support this response shape and `response_format: {"type":"json_object"}`. Arbitrary providers are not guaranteed to implement that contract.

Provider usage may incur charges. Scannator has no paid feature or cloud backend.

Official references: [Codex SDK](https://github.com/openai/codex/tree/main/sdk/typescript), [Claude SDK](https://code.claude.com/docs/en/agent-sdk/typescript), [Ollama](https://docs.ollama.com/api/chat), [Chat Completions](https://developers.openai.com/api/reference/resources/chat).

## Connection diagnostics

Settings provides two separate checks using the current form fields, without enabling AI or modifying a report:

- **Test connection** checks authentication and model discovery. SDK bridges additionally report the installed CLI version; this does not verify provider sign-in.
- **Test model response** sends one fixed synthetic indicator and requires a valid structured model response. It contains no project information and may use your provider allowance.

Changing provider, endpoint, model or key resets the displayed test state. Diagnostics show failures inline instead of presenting an untested configuration as connected.
