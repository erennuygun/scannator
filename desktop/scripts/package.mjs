import { packager } from "@electron/packager";
import { readFileSync, existsSync } from "node:fs";
import { fileURLToPath } from "node:url";
import path from "node:path";

const desktop = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  "..",
);
const config = JSON.parse(
  readFileSync(path.join(desktop, "package.json"), "utf8"),
);
const core = path.join(
  desktop,
  "resources",
  "bin",
  process.platform === "win32" ? "scannator.exe" : "scannator",
);
if (!existsSync(core)) throw new Error("Run npm run stage before packaging.");
const iconExtension = { darwin: "icns", win32: "ico", linux: "png" }[
  process.platform
];
if (!iconExtension) throw new Error("Unsupported packaging platform.");
const icon = path.join(desktop, "icons", "scannator." + iconExtension);
if (!existsSync(icon)) throw new Error("The application icon is missing.");
const output = await packager({
  dir: desktop,
  out: path.join(desktop, "dist"),
  name: "Scannator",
  platform: process.platform,
  arch: process.arch,
  appVersion: config.version,
  appBundleId: "com.erennuygun.scannator",
  appCategoryType: "public.app-category.developer-tools",
  executableName: "Scannator",
  icon,
  overwrite: true,
  asar: true,
  extraResource: [
    path.join(desktop, "resources", "bin"),
    path.join(desktop, "resources", "licenses"),
  ],
  ignore: [
    /^\/resources($|\/)/,
    /^\/dist($|\/)/,
    /^\/scripts($|\/)/,
    /^\/test($|\/)/,
  ],
  prune: true,
  osxSign: process.env.SCANNATOR_SIGN_IDENTITY
    ? { identity: process.env.SCANNATOR_SIGN_IDENTITY }
    : undefined,
});
for (const item of output) console.log(item);
