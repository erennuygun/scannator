"use strict";

function parseStartup(line) {
  const value = JSON.parse(line);
  if (!value || typeof value.url !== "string")
    throw new Error("missing startup URL");
  const url = new URL(value.url);
  if (
    url.protocol !== "http:" ||
    url.hostname !== "127.0.0.1" ||
    !url.port ||
    url.username ||
    url.password ||
    url.pathname !== "/" ||
    url.search
  ) {
    throw new Error("startup URL must be the local core");
  }
  const params = new URLSearchParams(url.hash.slice(1));
  if (
    !/^[a-f0-9]{64}$/.test(params.get("session") || "") ||
    Array.from(params.keys()).length !== 1
  ) {
    throw new Error("invalid session credential");
  }
  return { url: url.toString() };
}
function allowedNavigation(value, expectedOrigin) {
  try {
    const url = new URL(value);
    return (
      url.origin === expectedOrigin &&
      url.pathname === "/" &&
      !url.username &&
      !url.password &&
      !url.search
    );
  } catch (_) {
    return false;
  }
}
function allowedReference(value) {
  try {
    const url = new URL(value);
    const parts = url.pathname.split("/");
    const owasp =
      url.hostname === "cheatsheetseries.owasp.org" &&
      parts.length === 3 &&
      parts[1] === "cheatsheets" &&
      /^[A-Za-z0-9_-]+[.]html$/.test(parts[2]);
    const cwe =
      url.hostname === "cwe.mitre.org" &&
      parts.length === 4 &&
      parts[1] === "data" &&
      parts[2] === "definitions" &&
      /^[0-9]+[.]html$/.test(parts[3]);
    return (
      url.protocol === "https:" &&
      !url.username &&
      !url.password &&
      !url.port &&
      !url.search &&
      !url.hash &&
      (owasp || cwe)
    );
  } catch {
    return false;
  }
}
module.exports = { parseStartup, allowedNavigation, allowedReference };
