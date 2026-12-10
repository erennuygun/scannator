const test = require("node:test");
const assert = require("node:assert/strict");
const {
  parseStartup,
  allowedNavigation,
  allowedReference,
} = require("../policy.cjs");
const token = "a".repeat(64);
const origin = "http://127.0.0.1:45678";
test("accepts only the local core startup URL", () => {
  assert.equal(
    parseStartup(JSON.stringify({ url: origin + "/#session=" + token })).url,
    origin + "/#session=" + token,
  );
  for (const url of [
    "https://example.test/#session=" + token,
    "http://localhost:45678/#session=" + token,
    origin + "/api/report#session=" + token,
    origin + "/?token=" + token,
    "file:///etc/passwd",
    origin + "/#session=short",
  ]) {
    assert.throws(() => parseStartup(JSON.stringify({ url })));
  }
});
test("prevents remote navigation and unexpected local routes", () => {
  assert.equal(allowedNavigation(origin + "/", origin), true);
  for (const url of [
    "https://example.test/",
    "javascript:alert(1)",
    origin + "/api/export",
    origin + "/?redirect=https://example.test",
    "http://127.0.0.1:45679/",
  ]) {
    assert.equal(allowedNavigation(url, origin), false);
  }
});

test("opens only trusted HTTPS reference paths", () => {
  assert.equal(
    allowedReference(
      "https://cheatsheetseries.owasp.org/cheatsheets/DOM_based_XSS_Prevention_Cheat_Sheet.html",
    ),
    true,
  );
  for (const url of [
    "file:///etc/passwd",
    "https://outside.test/",
    "https://cheatsheetseries.owasp.org/?redirect=bad",
    "https://cheatsheetseries.owasp.org:9999/cheatsheets/Test.html",
    "https://user:password@cwe.mitre.org/data/definitions/79.html",
  ])
    assert.equal(allowedReference(url), false);
});
