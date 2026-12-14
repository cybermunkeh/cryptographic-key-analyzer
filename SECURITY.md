# Security Policy

## Scope

Cryptographic Key Analyzer parses untrusted local files and handles sensitive key material. Security reports are welcome for reproducible parser defects, unsafe file handling, sensitive-data exposure, or incorrect cryptographic findings.

## Private disclosure

Until a repository owner configures GitHub Security Advisories, do not send real private keys or secrets. Use GitHub's private vulnerability reporting if enabled on the published repository. Otherwise contact the repository owner through the verified contact shown on the repository profile. No contact address is configured in this pre-publication workspace.

Include the affected version/commit, operating system, minimal synthetic input, impact, and reproduction steps. Remove credentials, hostnames, and personal data. Please allow maintainers reasonable time to investigate before public disclosure.

## Handling

Do not test against systems or credentials you do not own or have permission to assess. Statistical irregularity is not by itself proof of a vulnerable key. The analyzer is not a secure-memory boundary; see README for erasure and parser coverage limits.
