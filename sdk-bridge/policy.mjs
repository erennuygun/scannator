import { accessSync, constants } from "node:fs";
import path from "node:path";

export function executable(provider, env = process.env) {
  const override =
    env[
      provider === "codex" ? "SCANNATOR_CODEX_PATH" : "SCANNATOR_CLAUDE_PATH"
    ];
  const name = provider === "codex" ? "codex" : "claude";
  const candidates = override
    ? [override]
    : (env.PATH || "")
        .split(path.delimiter)
        .filter(Boolean)
        .map((directory) =>
          path.join(
            directory,
            name + (process.platform === "win32" ? ".exe" : ""),
          ),
        );
  for (const candidate of candidates) {
    if (!path.isAbsolute(candidate)) continue;
    try {
      accessSync(candidate, constants.X_OK);
      return candidate;
    } catch {}
  }
  throw new Error(
    "Install and sign in to the " +
      name +
      " CLI first, or set its SCANNATOR executable path.",
  );
}
export function validateRequest(body) {
  if (
    !body ||
    typeof body.model !== "string" ||
    body.model.length > 120 ||
    !Array.isArray(body.messages) ||
    body.messages.length !== 2 ||
    body.messages[0].role !== "system" ||
    body.messages[1].role !== "user"
  )
    throw new Error("Invalid advisory request.");
  const items = JSON.parse(body.messages[1].content);
  if (!Array.isArray(items) || items.length < 1 || items.length > 20)
    throw new Error("Invalid indicator count.");
  const ids = new Set();
  for (const item of items) {
    if (
      Object.keys(item).some(
        (key) =>
          !["id", "type", "cwe", "severity", "evidence_class"].includes(key),
      ) ||
      !/^[a-f0-9]{20}$/.test(item.id) ||
      ids.has(item.id) ||
      !["critical", "high", "medium", "low", "info"].includes(item.severity) ||
      ![
        "static-pattern",
        "unverified-import",
        "captured-configuration",
      ].includes(item.evidence_class) ||
      (item.cwe && !/^CWE-\d{1,5}$/.test(item.cwe))
    )
      throw new Error("Invalid normalized indicator.");
    ids.add(item.id);
  }
  // Ignore the caller's system prompt and free-form type entirely.
  return {
    model: body.model === "default" ? undefined : body.model,
    items: items.map(({ id, cwe, severity, evidence_class }) => ({
      id,
      cwe,
      severity,
      evidence_class,
    })),
  };
}
export const instructions =
  'Provide cautious security triage advice on normalized metadata only. You have no source or runtime evidence. Never claim to have tested or verified a vulnerability. Use needs_review when evidence is insufficient. Do not use tools, read files, execute commands, access the network, load skills or delegate. Return JSON only, with one review per supplied ID: {"reviews":[{"id":"ID","assessment":"needs_review|likely_false_positive|plausible_issue","confidence":"low|medium|high","reason":"Evidence required for manual review"}]}. Do not provide attack payloads or exploitation instructions.';
export const schema = {
  type: "object",
  additionalProperties: false,
  required: ["reviews"],
  properties: {
    reviews: {
      type: "array",
      maxItems: 20,
      items: {
        type: "object",
        additionalProperties: false,
        required: ["id", "assessment", "confidence", "reason"],
        properties: {
          id: { type: "string" },
          assessment: {
            type: "string",
            enum: ["needs_review", "likely_false_positive", "plausible_issue"],
          },
          confidence: { type: "string", enum: ["low", "medium", "high"] },
          reason: { type: "string", maxLength: 1200 },
        },
      },
    },
  },
};
export function codexPolicy(cwd, model) {
  return {
    thread: {
      workingDirectory: cwd,
      skipGitRepoCheck: true,
      sandboxMode: "read-only",
      approvalPolicy: "never",
      networkAccessEnabled: false,
      webSearchMode: "disabled",
      model,
    },
    config: {
      developer_instructions: instructions,
      project_doc_max_bytes: 0,
      history: { persistence: "none" },
      skills: {
        include_instructions: false,
        bundled: { enabled: false },
        config: [],
      },
      features: {
        shell_tool: false,
        unified_exec: false,
        apply_patch_freeform: false,
        multi_agent: false,
        multi_agent_v2: false,
        apps: false,
        connectors: false,
        hooks: false,
        codex_hooks: false,
        plugin_hooks: false,
        computer_use: false,
        browser_use: false,
        image_generation: false,
        js_repl: false,
        memory_tool: false,
        skill_search: false,
        skip_host_skill_discovery: true,
        code_mode: false,
      },
      tools: { update_plan: { enabled: false } },
    },
    overrides: ["mcp_servers={}", "hooks={}"],
  };
}
export function claudePolicy(cwd, model, cli, controller) {
  return {
    cwd,
    model,
    pathToClaudeCodeExecutable: cli,
    abortController: controller,
    tools: [],
    allowedTools: [],
    disallowedTools: ["mcp__*"],
    mcpServers: {},
    strictMcpConfig: true,
    settingSources: [],
    skills: [],
    plugins: [],
    agents: {},
    permissionMode: "dontAsk",
    permissionPrompts: "none",
    canUseTool: async () => ({
      behavior: "deny",
      message: "Scannator advisory has no tool permissions.",
    }),
    persistSession: false,
    maxTurns: 1,
    maxBudgetUsd: 0.25,
    systemPrompt: instructions,
    outputFormat: { type: "json_schema", schema },
  };
}
