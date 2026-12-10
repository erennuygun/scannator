# Release process

1. Update versions in desktop/sdk-bridge package files and lockfiles, then RELEASE_NOTES.md.
2. Review the exact commit, CI and security/dependency checks.
3. Tag the reviewed commit with its matching version, for example `v2.0.0-beta.1`.
4. Push the tag. CI builds native CLI/desktop archives on macOS arm64/x64, Windows x64 and Linux x64.
5. The workflow verifies SHA-256 files and creates a **draft** release. Review artifacts, smoke checks, licenses and signing before publishing.

Manual dispatch accepts an existing matching tag. Mismatched versions fail. Actions are SHA-pinned. CI artifacts expire after 14 days; published release assets have separate retention.

No signing secrets are stored here. macOS signing can use a configured local identity; notarization/Windows signing are not automated. Do not claim unsigned artifacts are OS-certified.

The SDK bridge is optional source tooling. Its dependencies/CLIs are not bundled. CLI archives include Apache/Go notices; Electron archives retain Electron/Chromium notices.

Feature-branch CI and PR merging do not publish a release.
