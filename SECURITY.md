# Security policy

Version 2.x is beta software. Report vulnerabilities through GitHub private vulnerability reporting when available. Otherwise contact the maintainer through the linked repository profile and request a private channel. Do not put credentials or private engagement evidence in public issues.

Include version, platform, component, expected security property and a minimal inert reproduction.

Security-sensitive areas are parser/import limits and redaction; loopback authentication and renderer isolation; file persistence/export escaping; AI consent, credentials, SDK tool restrictions and untrusted responses; dependencies and release integrity.

Scannator does not promise complete redaction/detection. Review notes, filenames and metadata before sharing. Treat reports, workspaces and startup URLs as private.

Evidence is data, never code to execute. There is no target scanning backend. AI must not verify findings or change triage. Active exploit workflows are outside the capability contract.

Maintainer checks reduce known risk; they do not certify a vulnerability-free release.
