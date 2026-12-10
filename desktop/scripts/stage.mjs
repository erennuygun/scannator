import { spawnSync } from "node:child_process";
import {
  mkdirSync,
  readFileSync,
  copyFileSync,
  existsSync,
  chmodSync,
} from "node:fs";
import { fileURLToPath } from "node:url";
import path from "node:path";

const desktop = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  "..",
);
const root = path.dirname(desktop);
const version = JSON.parse(
  readFileSync(path.join(desktop, "package.json"), "utf8"),
).version;
const output = path.join(
  desktop,
  "resources",
  "bin",
  process.platform === "win32" ? "scannator.exe" : "scannator",
);
mkdirSync(path.dirname(output), { recursive: true });
const go = process.env.SCANNATOR_GO || "go";
const result = spawnSync(
  go,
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
if (result.status !== 0) process.exit(result.status || 1);
console.log(
  "Staged the Scannator core for " + process.platform + "/" + process.arch,
);

const licenseDirectory = path.join(desktop, "resources", "licenses");
mkdirSync(licenseDirectory, { recursive: true });
function stageLicense(source, name) {
  const destination = path.join(licenseDirectory, name);
  if (existsSync(destination)) chmodSync(destination, 0o644);
  copyFileSync(source, destination);
  chmodSync(destination, 0o644);
}
stageLicense(path.join(root, "LICENSE"), "Scannator-Apache-2.0.txt");
const moduleInfo = spawnSync(go, ["list", "-m", "-json", "golang.org/x/net"], {
  cwd: root,
  encoding: "utf8",
  shell: false,
});
if (moduleInfo.status !== 0)
  throw new Error("Could not locate the Go dependency license.");
stageLicense(
  path.join(JSON.parse(moduleInfo.stdout).Dir, "LICENSE"),
  "golang-x-net-BSD-3-Clause.txt",
);
