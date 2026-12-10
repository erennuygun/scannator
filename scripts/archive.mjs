import { execFileSync } from "node:child_process";
import {
  readFileSync,
  writeFileSync,
  mkdirSync,
  mkdtempSync,
  cpSync,
  rmSync,
} from "node:fs";
import { createHash } from "node:crypto";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const desktop = path.join(root, "desktop");
const version = JSON.parse(
  readFileSync(path.join(desktop, "package.json"), "utf8"),
).version;
const platform = { darwin: "macos", win32: "windows", linux: "linux" }[
  process.platform
];
if (!platform || !["arm64", "x64"].includes(process.arch))
  throw new Error("Unsupported packaging platform.");
const dist = path.join(root, "dist");
mkdirSync(dist, { recursive: true });
const temp = mkdtempSync(path.join(tmpdir(), "scannator-archive-"));
const pack = (source, output, keepParent = false) => {
  if (process.platform === "darwin") {
    execFileSync("ditto", [
      "-c",
      "-k",
      "--sequesterRsrc",
      ...(keepParent ? ["--keepParent"] : []),
      source,
      output,
    ]);
  } else {
    const args =
      process.platform === "win32" ? ["-a", "-cf", output] : ["-czf", output];
    const systemRoot = process.env.SystemRoot || process.env.WINDIR;
    if (process.platform === "win32" && !systemRoot)
      throw new Error("Windows system directory is unavailable.");
    // Git Bash also places GNU tar on PATH, which treats a drive letter as a
    // remote-host prefix. Use the native Windows archiver for Windows paths.
    const tar =
      process.platform === "win32"
        ? path.join(systemRoot, "System32", "tar.exe")
        : "tar";
    execFileSync(tar, [
      ...args,
      "-C",
      path.dirname(source),
      path.basename(source),
    ]);
  }
};
const extension = process.platform === "linux" ? ".tar.gz" : ".zip";
const created = [];
try {
  const cli = path.join(temp, "Scannator-CLI");
  mkdirSync(cli);
  const binaryName =
    process.platform === "win32" ? "scannator.exe" : "scannator";
  cpSync(path.join(dist, binaryName), path.join(cli, binaryName));
  cpSync(path.join(root, "LICENSE"), path.join(cli, "LICENSE.txt"));
  cpSync(path.join(root, "docs/INSTALL.md"), path.join(cli, "INSTALL.txt"));
  cpSync(path.join(desktop, "resources/licenses"), path.join(cli, "licenses"), {
    recursive: true,
  });
  const cliArchive = path.join(
    dist,
    "scannator-cli-" +
      version +
      "-" +
      platform +
      "-" +
      process.arch +
      extension,
  );
  pack(cli, cliArchive, true);
  created.push(cliArchive);
  const native = path.join(
    desktop,
    "dist",
    "Scannator-" + process.platform + "-" + process.arch,
  );
  const nativeSource =
    process.platform === "darwin" ? path.join(native, "Scannator.app") : native;
  const desktopArchive = path.join(
    dist,
    "scannator-desktop-" +
      version +
      "-" +
      platform +
      "-" +
      process.arch +
      extension,
  );
  pack(nativeSource, desktopArchive, true);
  created.push(desktopArchive);
  for (const file of created) {
    const digest = createHash("sha256")
      .update(readFileSync(file))
      .digest("hex");
    writeFileSync(
      file + ".sha256",
      digest + "  " + path.basename(file) + "\n",
      { mode: 0o600 },
    );
    console.log(file);
  }
} finally {
  rmSync(temp, { recursive: true, force: true });
}
