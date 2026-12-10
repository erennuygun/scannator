import { startBridge } from "./server.mjs";
import { advise } from "./adapters.mjs";
import { executable } from "./policy.mjs";
const provider = process.argv[2];
if (!["codex", "claude"].includes(provider))
  throw new Error("Usage: node serve.mjs codex|claude");
executable(provider);
const bridge = await startBridge(provider, advise);
console.log(
  JSON.stringify({
    provider: provider + "-sdk",
    endpoint: bridge.endpoint,
    session_key: bridge.token,
    model: "default",
    notice:
      "Use these session settings in Scannator. SDK authentication and provider billing apply; this is not an offline model.",
  }),
);
for (const signal of ["SIGINT", "SIGTERM"])
  process.on(signal, () => bridge.server.close(() => process.exit(0)));
