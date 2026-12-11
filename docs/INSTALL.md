# Install and run Scannator

## Release archives

Use the project's GitHub Releases page. Each published release can contain CLI and desktop archives for:

| Platform | Architecture          | Archive |
| -------- | --------------------- | ------- |
| macOS    | Apple Silicon / arm64 | ZIP     |
| macOS    | Intel / x64           | ZIP     |
| Windows  | x64                   | ZIP     |
| Linux    | x64                   | TAR.GZ  |

CI builds these platforms natively. A local macOS build does not establish that the Windows desktop works; check that release's CI results.

Verify the archive against its matching `.sha256` file. Extract the desktop archive and open Scannator. CLI archives contain the executable and license notices. These are portable archives, not an installer, DMG or MSI. Code signing/notarization is not configured by default; OS trust prompts may appear for unsigned builds. Linux may need the distribution's usual Electron runtime libraries.

## Build the CLI

Install Go 1.27+ from the official Go distribution.

```sh
go build -trimpath -o scannator .
./scannator version
./scannator serve --workspace ./workspace.json
```

On Windows, use `go build -trimpath -o scannator.exe .` and `.\scannator.exe`.

The dashboard binds only to `127.0.0.1`. Its startup URL contains a session credential; treat the URL as private. `Ctrl+C` stops the server. A fresh credential is generated on each start.

Without `--workspace`, the web workspace stays in process memory. Export JSON before closing. With `--workspace`, completed reports, triage and the latest 20 runs save to a bounded local history file. The desktop uses Electron's per-user application data directory automatically. Keep this file in a private directory; Unix mode is 0600, while Windows access control follows the destination directory.

A workspace can grow to 64 MiB; older unselected runs are pruned as needed. Interrupted runs are marked after restart. Corrupt files are refused instead of silently overwritten.

## Build the desktop

Install Node 24+ and the Go toolchain:

```sh
npm ci --prefix desktop
npm run stage --prefix desktop
npm start --prefix desktop
```

To package and archive:

```sh
node scripts/build-cli.mjs
npm run stage --prefix desktop
npm run package --prefix desktop
node scripts/archive.mjs
```

Native builds go to `desktop/dist/`; archives and checksums go to `dist/`. Packaging replaces generated outputs of the same platform/version. `SCANNATOR_GO` can point to a specific Go executable. `SCANNATOR_SIGN_IDENTITY` optionally selects a configured macOS signing identity; notarization remains a maintainer step.

## Evidence workflow

1. Choose **Start analysis**.
2. Enter a project and explicitly included hostnames. `*.example.test` includes child hosts, not the base host. Exclusions take precedence.
3. Add saved evidence; optionally add a page context URL for relative references.
4. Follow **Live analysis**, then **Open findings**.
5. Expand a group and occurrence. Record decisions in **Audit & triage**.
6. Export from the top-right menu.

Limits: 256 files, 8 MiB each, 32 MiB total. Raw uploads are not written to temporary files. Unsupported/malformed artifacts and extraction limits produce visible coverage errors.

## CLI commands

Run `scannator help` for flags. Core commands are `init`, `scan`, `analyze`, `import`, `summary`, `report`, `triage`, `vulncheck`, `diff`, `serve`, `rules` and `checklist`.

```sh
./scannator triage --report report.json --id FINDING_ID \
  --status in_review --verification not_verified --note "Original evidence under review"
./scannator diff before.json after.json
```

Exit codes: 0 success; 1 invalid input/operational error; 2 an open finding meets `--fail-on`; 3 incomplete artifact coverage. Source patterns and imported findings are not verified by those exit codes.

Version 1 `dir`/`sub` commands and old report schemas are not supported.

## Run a real local Juice Shop check

Start an official Juice Shop instance bound to loopback, then choose **Start analysis → Local Juice Shop check**. Enter its root URL and optionally attach the instance's package manifest/lockfile or saved source. The check captures one real response, reads its HTML/headers/cookies and records actual module execution.

For example, the official image can run at a free local port:

```sh
docker run -d --name scannator-juice-shop-lab -p 127.0.0.1:3001:3000 bkimminich/juice-shop:v20.5.0
```

Enter `http://127.0.0.1:3001/`. Only loopback HTTP root URLs are accepted. This mode does not verify runtime XSS, injection or business-logic vulnerabilities.

**Tools & modules** shows capability readiness separately from use in the selected run. Unused modules explain what input was missing. Sample/imported workspaces are visibly labeled and do not pretend to have executed tools.
