import { createServer } from "node:http";
import { randomBytes, timingSafeEqual } from "node:crypto";
import { validateRequest, executable } from "./policy.mjs";

import { execFileSync } from "node:child_process";

export async function startBridge(provider, advise) {
  if (!["codex", "claude"].includes(provider))
    throw new Error("Choose codex or claude.");
  const token = randomBytes(32).toString("hex");
  let host,
    busy = false;
  const server = createServer(async (req, res) => {
    res.setHeader("Content-Type", "application/json");
    res.setHeader("Cache-Control", "no-store");
    const fail = (code, message) => {
      res.writeHead(code);
      res.end(JSON.stringify({ error: message }));
    };
    // The Go core connects server-to-server. Browser origins are always rejected.
    if (req.headers.host !== host || req.headers.origin) {
      fail(403, "Invalid request origin or host.");
      return;
    }
    const auth = Buffer.from(req.headers.authorization || "");
    const expected = Buffer.from("Bearer " + token);
    if (auth.length !== expected.length || !timingSafeEqual(auth, expected)) {
      fail(401, "Bridge session required.");
      return;
    }
    if (req.method === "GET" && req.url === "/v1/models") {
      try {
        const version = execFileSync(executable(provider), ["--version"], {
          encoding: "utf8",
          timeout: 5000,
          maxBuffer: 8192,
          windowsHide: true,
          shell: false,
          stdio: ["ignore", "pipe", "pipe"],
        })
          .trim()
          .slice(0, 100);
        res.end(
          JSON.stringify({
            object: "list",
            data: [{ id: "default", object: "model" }],
            scannator_provider: provider,
            cli_version: version,
          }),
        );
      } catch {
        fail(
          503,
          "The provider CLI is unavailable. Check its installation or SCANNATOR executable path.",
        );
      }
      return;
    }
    if (req.method !== "POST" || req.url !== "/v1/chat/completions") {
      fail(404, "Unknown route.");
      return;
    }
    if (busy) {
      fail(409, "An advisory is already running.");
      return;
    }
    busy = true;
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 85000);
    const closed = () => {
      if (!res.writableEnded) controller.abort();
    };
    res.on("close", closed);
    try {
      const chunks = [];
      let size = 0;
      for await (const chunk of req) {
        size += chunk.length;
        if (size > 32768) {
          fail(413, "Request too large.");
          req.destroy();
          return;
        }
        chunks.push(chunk);
      }
      const request = validateRequest(
        JSON.parse(Buffer.concat(chunks).toString("utf8")),
      );
      const content = await advise(provider, request, controller.signal);
      if (typeof content !== "string" || Buffer.byteLength(content) > 65536)
        throw new Error("Invalid SDK response.");
      res.end(
        JSON.stringify({
          choices: [{ message: { role: "assistant", content } }],
        }),
      );
    } catch {
      if (!res.destroyed)
        fail(
          502,
          "SDK advisory unavailable. Check CLI sign-in, model and version compatibility.",
        );
    } finally {
      clearTimeout(timer);
      res.removeListener("close", closed);
      busy = false;
    }
  });
  server.requestTimeout = 30000;
  server.headersTimeout = 10000;
  server.maxHeadersCount = 30;
  await new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", resolve);
  });
  host = "127.0.0.1:" + server.address().port;
  return { server, endpoint: "http://" + host, token, provider };
}
