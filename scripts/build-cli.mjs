import { spawnSync } from "node:child_process";
import { readFileSync, mkdirSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const version = JSON.parse(
  readFileSync(path.join(root, "desktop/package.json"), "utf8"),
).version;
const output = path.join(
  root,
  "dist",
  process.platform === "win32" ? "scannator.exe" : "scannator",
);
mkdirSync(path.dirname(output), { recursive: true });
const result = spawnSync(
  process.env.SCANNATOR_GO || "go",
  [
    "build",
    "-trimpath",
    "-ldflags",
    "-s -w -X main.version=" + version,
    "-o",
    output,
    ".",
  ],
  {
    cwd: root,
    stdio: "inherit",
    shell: false,
    env: { ...process.env, CGO_ENABLED: "0" },
  },
);
if (result.error) throw result.error;
process.exitCode = result.status || 0;
