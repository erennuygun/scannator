import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import {
  executable,
  codexPolicy,
  claudePolicy,
  schema,
  instructions,
} from "./policy.mjs";

export async function advise(provider, request, signal) {
  const cli = executable(provider);
  const directory = await mkdtemp(path.join(tmpdir(), "scannator-advisory-"));
  const controller = new AbortController();
  const abort = () => controller.abort();
  signal.addEventListener("abort", abort, { once: true });
  if (signal.aborted) controller.abort();
  try {
    if (provider === "codex") {
      const { Codex } = await import("@openai/codex-sdk");
      const policy = codexPolicy(directory, request.model);
      const client = new Codex({
        codexPathOverride: cli,
        config: policy.config,
        configOverrides: policy.overrides,
      });
      const thread = client.startThread(policy.thread);
      const result = await thread.run(
        instructions + "\nIndicators:\n" + JSON.stringify(request.items),
        { outputSchema: schema, signal: controller.signal },
      );
      if (
        result.items.some(
          (item) =>
            !["agent_message", "reasoning", "error"].includes(item.type),
        )
      )
        throw new Error(
          "Unexpected SDK activity: " +
            result.items.map((item) => item.type).join(", "),
        );
      return result.finalResponse;
    }
    const { query } = await import("@anthropic-ai/claude-agent-sdk");
    const stream = query({
      prompt: JSON.stringify(request.items),
      options: claudePolicy(directory, request.model, cli, controller),
    });
    try {
      for await (const message of stream) {
        if (message.type === "result" && message.subtype === "success")
          return JSON.stringify(
            message.structured_output ?? JSON.parse(message.result),
          );
        if (message.type === "result")
          throw new Error("Claude did not complete the advisory.");
      }
    } finally {
      stream.close();
    }
    throw new Error("SDK returned no advisory.");
  } finally {
    signal.removeEventListener("abort", abort);
    await rm(directory, { recursive: true, force: true });
  }
}
