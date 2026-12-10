import test from "node:test";
import assert from "node:assert/strict";
import { startBridge } from "../server.mjs";
import { codexPolicy, claudePolicy, validateRequest } from "../policy.mjs";

const request = {
  model: "default",
  messages: [
    { role: "system", content: "UNTRUSTED SYSTEM INSTRUCTIONS" },
    {
      role: "user",
      content: JSON.stringify([
        {
          id: "a".repeat(20),
          type: "UNTRUSTED TYPE",
          cwe: "CWE-79",
          severity: "info",
          evidence_class: "static-pattern",
        },
      ]),
    },
  ],
};
test("SDK request drops free-form fields and rejects raw evidence", () => {
  const normalized = validateRequest(request);
  assert.equal(normalized.model, undefined);
  assert.equal(JSON.stringify(normalized).includes("UNTRUSTED"), false);
  const changed = structuredClone(request);
  changed.messages[1].content = JSON.stringify([
    { id: "a".repeat(20), evidence: "raw code" },
  ]);
  assert.throws(() => validateRequest(changed));
});
test("SDK policies disable execution, browsing, MCP and inherited project instructions", async () => {
  const codex = codexPolicy("/temporary/empty", undefined);
  assert.equal(codex.thread.sandboxMode, "read-only");
  assert.equal(codex.thread.networkAccessEnabled, false);
  assert.equal(codex.thread.webSearchMode, "disabled");
  assert.equal(codex.config.features.shell_tool, false);
  assert.equal(codex.config.features.hooks, false);
  assert.equal(codex.config.features.multi_agent, false);
  assert.deepEqual(codex.overrides, ["mcp_servers={}", "hooks={}"]);
  const claude = claudePolicy(
    "/temporary/empty",
    undefined,
    "/installed/claude",
    new AbortController(),
  );
  assert.deepEqual(claude.tools, []);
  assert.deepEqual(claude.settingSources, []);
  assert.equal(claude.strictMcpConfig, true);
  assert.equal(claude.persistSession, false);
  assert.equal((await claude.canUseTool()).behavior, "deny");
});
test("bridge requires session key and rejects browser origins before invoking an SDK", async (t) => {
  let calls = 0;
  const bridge = await startBridge("codex", async (_provider, normalized) => {
    calls++;
    return JSON.stringify({
      reviews: normalized.items.map(({ id }) => ({
        id,
        assessment: "needs_review",
        confidence: "low",
        reason: "Review original evidence.",
      })),
    });
  });
  t.after(() => new Promise((resolve) => bridge.server.close(resolve)));
  let response = await fetch(bridge.endpoint + "/v1/chat/completions", {
    method: "POST",
    body: JSON.stringify(request),
  });
  assert.equal(response.status, 401);
  response = await fetch(bridge.endpoint + "/v1/chat/completions", {
    method: "POST",
    headers: {
      Authorization: "Bearer " + bridge.token,
      Origin: "http://outside.test",
    },
    body: JSON.stringify(request),
  });
  assert.equal(response.status, 403);
  assert.equal(calls, 0);
  response = await fetch(bridge.endpoint + "/v1/chat/completions", {
    method: "POST",
    headers: { Authorization: "Bearer " + bridge.token },
    body: JSON.stringify(request),
  });
  assert.equal(response.status, 200);
  assert.equal(calls, 1);
  const json = await response.json();
  assert.equal(
    JSON.parse(json.choices[0].message.content).reviews[0].assessment,
    "needs_review",
  );
});
