# OWASP Juice Shop static benchmark

Official [OWASP Juice Shop](https://github.com/juice-shop/juice-shop), revision `9fdb1f8f09d13bf12b18219ace3d8f7c3d77222f`.

Two frontend source files were analyzed offline. No server was started, public demo contacted or exploit replayed. Source is not vendored; the result records SHA-256 hashes.

| Source                       | Lines observed | Outcome                              |
| ---------------------------- | -------------- | ------------------------------------ |
| `search-result.component.ts` | 113, 146       | Trust-bypass API indicators          |
| `score-board.component.ts`   | 103            | Context/control comparison; same API |

**3 expected occurrences, 3 observed, none missing in these files.** Each is informational and `not_verified`. The scoreboard comparison demonstrates why a pattern cannot establish a vulnerability.

This measures extraction of a selected pattern. It does not measure false-positive rate, vulnerability recall, exploitability or challenge completion. Runtime DOM/reflected/stored XSS, SQL injection, authentication, access control and business logic were not assessed.

## Reproduce

Obtain the official checkout, then:

```sh
git -C /path/to/juice-shop checkout 9fdb1f8f09d13bf12b18219ace3d8f7c3d77222f
node scripts/benchmark-juice-shop.mjs /path/to/juice-shop /tmp/juice-shop-result.json
```

Requires Go and Node. The output must not exist. The script reads two files, invokes the offline CLI and records provenance, pattern locations and limitations. It does not install or run Juice Shop.

[Machine-readable result](../benchmarks/juice-shop-static.json) · [OWASP project](https://owasp.org/projects/juice-shop) · [DOM XSS guidance](https://cheatsheetseries.owasp.org/cheatsheets/DOM_based_XSS_Prevention_Cheat_Sheet.html)

## Local root-response check

The packaged macOS beta.2 app was also exercised against the official v20.5.0 image, bound to `127.0.0.1:3001`. It made one root-page GET and analyzed that response with the same container's `package.json` and `package-lock.json`. Nine modules completed, producing two unverified header observations and 1,373 dependency records, with no coverage errors.

This root-response check did not assess runtime XSS, injection, authentication, access control or business logic. Header observations and package inventory do not establish exploitability.
