import { execFileSync } from "node:child_process";
import { readFileSync, writeFileSync, mkdtempSync, rmSync } from "node:fs";
import { createHash } from "node:crypto";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const source = process.argv[2];
const output = process.argv[3];
if (!source || !output)
  throw new Error(
    "Usage: node scripts/benchmark-juice-shop.mjs /path/to/juice-shop /path/to/result.json",
  );
const revision = execFileSync("git", ["-C", source, "rev-parse", "HEAD"], {
  encoding: "utf8",
}).trim();
if (!/^[a-f0-9]{40}$/.test(revision))
  throw new Error("Expected a Git source checkout.");
const files = [
  "frontend/src/app/search-result/search-result.component.ts",
  "frontend/src/app/score-board/score-board.component.ts",
];
const temporary = mkdtempSync(path.join(tmpdir(), "scannator-benchmark-"));
try {
  const scope = path.join(temporary, "scope.json");
  const reportFile = path.join(temporary, "report.json");
  writeFileSync(
    scope,
    JSON.stringify({
      name: "OWASP Juice Shop static source benchmark",
      include: ["juice-shop.example.test"],
    }),
    { mode: 0o600 },
  );
  execFileSync(
    process.env.SCANNATOR_GO || "go",
    [
      "run",
      ".",
      "analyze",
      "--scope",
      scope,
      "--out",
      reportFile,
      ...files.map((file) => path.join(source, file)),
    ],
    { cwd: root, stdio: ["ignore", "ignore", "pipe"] },
  );
  const report = JSON.parse(readFileSync(reportFile, "utf8"));
  const indicators = report.findings.filter(
    (f) => f.rule === "source.dom-trust-bypass",
  );
  // Reviewed source locations, fixed independently of the extraction rule.
  if (revision !== "9fdb1f8f09d13bf12b18219ace3d8f7c3d77222f")
    throw new Error(
      "Use the documented benchmark revision; expected locations are revision-specific.",
    );
  const expected = [
    { file: files[0], lines: [113, 146] },
    { file: files[1], lines: [103] },
  ];
  const missing = expected.flatMap(({ file, lines }) =>
    lines
      .filter(
        (line) =>
          !indicators.some(
            (f) => f.artifact === path.basename(file) && f.line === line,
          ),
      )
      .map((line) => ({ file, line })),
  );
  const result = {
    schema: "scannator.benchmark.v1",
    source: "https://github.com/juice-shop/juice-shop",
    revision,
    method:
      "Offline review of two supplied source files. No application execution, target traffic or exploit validation.",
    provenance: files.map((file) => ({
      file,
      sha256: createHash("sha256")
        .update(readFileSync(path.join(source, file)))
        .digest("hex"),
    })),
    static_indicator_check: {
      expected: expected.reduce((sum, item) => sum + item.lines.length, 0),
      observed: indicators.length,
      missing,
    },
    observations: indicators.map(
      ({ rule, artifact, line, severity, verification }) => ({
        rule,
        artifact,
        line,
        severity,
        verification,
      }),
    ),
    coverage: [
      {
        class: "DOM trust-bypass API usage",
        result: "observed static indicators",
        verification: "not_verified",
      },
      {
        class: "DOM / reflected / stored XSS exploitability",
        result: "not assessed",
        verification: "not_verified",
      },
      {
        class: "SQL injection and authentication bypass",
        result: "not assessed",
        verification: "not_verified",
      },
      {
        class: "Access control, business logic and runtime behavior",
        result: "not assessed",
        verification: "not_verified",
      },
    ],
    limitations: [
      "A trust-bypass call may consume safe data; its presence alone is not a vulnerability.",
      "The scoreboard source is included as a context/control comparison, not as a verified flaw.",
      "This checks static indicator extraction only. It does not measure challenge completion, recall, precision or the percentage of Juice Shop vulnerabilities detected.",
    ],
    report_errors: report.errors || [],
  };
  writeFileSync(output, JSON.stringify(result, null, 2) + "\n", {
    mode: 0o600,
    flag: "wx",
  });
  console.log(JSON.stringify(result.static_indicator_check));
  if (missing.length || report.errors?.length) process.exitCode = 1;
} finally {
  rmSync(temporary, { recursive: true, force: true });
}
