"use strict";
const { app, BrowserWindow, dialog, session, shell } = require("electron");
const { spawn } = require("node:child_process");
const path = require("node:path");
const fs = require("node:fs");
const {
  parseStartup,
  allowedNavigation,
  allowedReference,
} = require("./policy.cjs");

let child;
let window;
let expectedOrigin;
let stopping = false;
const isDevelopment = !app.isPackaged;
const binary = path.join(
  isDevelopment ? __dirname : process.resourcesPath,
  isDevelopment ? "resources/bin" : "bin",
  process.platform === "win32" ? "scannator.exe" : "scannator",
);

function stopCore() {
  stopping = true;
  if (child && !child.killed) child.kill();
}
function showFailure(message) {
  if (stopping) return;
  dialog.showErrorBox("Scannator could not start", message);
  app.quit();
}
function openWindow(startup) {
  expectedOrigin = new URL(startup.url).origin;
  window = new BrowserWindow({
    width: 1320,
    height: 910,
    minWidth: 860,
    minHeight: 650,
    title: "Scannator",
    icon: path.join(__dirname, "icons", "scannator.png"),
    backgroundColor: "#0c1018",
    show: false,
    webPreferences: {
      nodeIntegration: false,
      contextIsolation: true,
      sandbox: true,
      webSecurity: true,
      allowRunningInsecureContent: false,
      devTools: isDevelopment,
      spellcheck: false,
    },
  });
  window.webContents.setWindowOpenHandler(({ url }) => {
    if (allowedReference(url)) void shell.openExternal(url);
    return { action: "deny" };
  });
  window.webContents.on("will-navigate", (event, url) => {
    if (!allowedNavigation(url, expectedOrigin)) event.preventDefault();
  });
  window.webContents.on("will-redirect", (event, url) => {
    if (!allowedNavigation(url, expectedOrigin)) event.preventDefault();
  });
  window.webContents.on("will-attach-webview", (event) =>
    event.preventDefault(),
  );
  window.once("ready-to-show", () => window.show());
  window.on("closed", () => {
    window = null;
    app.quit();
  });
  window
    .loadURL(startup.url)
    .catch(() => showFailure("The local workspace could not be opened."));
}
function startCore() {
  if (!fs.existsSync(binary)) {
    showFailure(
      "The bundled Scannator core is missing. For development, run npm run stage first.",
    );
    return;
  }
  // Arguments are fixed. User input never reaches a shell or child-process command.
  const workspaceDirectory = app.getPath("userData");
  fs.mkdirSync(workspaceDirectory, { recursive: true, mode: 0o700 });
  child = spawn(
    binary,
    [
      "serve",
      "--machine",
      "--workspace",
      path.join(workspaceDirectory, "workspace.json"),
    ],
    {
      stdio: ["ignore", "pipe", "pipe"],
      windowsHide: true,
      shell: false,
    },
  );
  let buffer = "";
  let started = false;
  const timeout = setTimeout(() => {
    showFailure("The local core did not become ready in time.");
  }, 15000);
  child.stdout.setEncoding("utf8");
  child.stdout.on("data", (chunk) => {
    if (started) return;
    buffer += chunk;
    if (buffer.length > 4096) {
      clearTimeout(timeout);
      showFailure("The core returned an invalid startup message.");
      return;
    }
    const newline = buffer.indexOf("\n");
    if (newline < 0) return;
    clearTimeout(timeout);
    try {
      const startup = parseStartup(buffer.slice(0, newline));
      started = true;
      openWindow(startup);
    } catch (_) {
      showFailure("The core returned an invalid local workspace address.");
    }
  });
  // Drain errors without exposing local paths, captured evidence or session credentials.
  child.stderr.on("data", () => {});
  child.on("error", () => {
    clearTimeout(timeout);
    showFailure("The bundled core could not be launched on this platform.");
  });
  child.on("exit", () => {
    clearTimeout(timeout);
    if (!stopping)
      showFailure(
        "The local core stopped. Restart Scannator to open a new session.",
      );
  });
}

if (!app.requestSingleInstanceLock()) {
  app.quit();
} else {
  app.on("second-instance", () => {
    if (window) {
      if (window.isMinimized()) window.restore();
      window.show();
      window.focus();
    }
  });
  app.whenReady().then(() => {
    session.defaultSession.setPermissionRequestHandler(
      (_contents, _permission, callback) => callback(false),
    );
    session.defaultSession.setPermissionCheckHandler(() => false);
    session.defaultSession.on("will-download", (_event, item) => {
      const value = item.getURL();
      if (!expectedOrigin || !value.startsWith("blob:" + expectedOrigin + "/"))
        item.cancel();
    });
    startCore();
  });
}
app.on("before-quit", stopCore);
app.on("window-all-closed", () => app.quit());
