# Cryptographic Key Analyzer

**Inspect cryptographic keys, certificates, VPN material, and embedded secrets locally—with explicit control over sensitive visualizations.**

[![CI](https://github.com/cybermunkeh/cryptographic-key-analyzer/actions/workflows/ci.yml/badge.svg)](https://github.com/cybermunkeh/cryptographic-key-analyzer/actions/workflows/ci.yml) ![Platform: Windows](https://img.shields.io/badge/platform-Windows-blue) ![Python 3.12](https://img.shields.io/badge/Python-3.12-blue) [![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)



## See it

![Cryptographic Key Analyzer showing the active binary visualization, bit map, and byte heatmap on synthetic test data](docs/assets/app-overview.png)

## Why this tool

Key material arrives in many containers: PEM and DER files, VPN configuration, SSH key lists, token formats, and application configuration. This Windows desktop tool brings content-based parsing, structural checks, batch comparisons, and interactive bit-level inspection into one local workflow. It complements specialist tools; it does not replace cryptographic review, certificate trust validation, or known-weak-key databases.

It runs without network features after dependencies are installed. Sensitive fields and plots stay masked until explicitly enabled. Parsers never resolve referenced files automatically.

## Features

- Content-driven, extensible parser registry for cryptographic files and embedded configuration values.
- RSA, ECC, Ed25519, and X25519 structural checks; RSA shared-factor comparison across imports; certificate and CSR inspection.
- VPN and SSH inventory, JWK/JWKS/JWT/JWE parsing, JKS entries, PPK, PVK/SNK and more; see [format coverage](README.de.md#formatabdeckung) / table below.
- Binary bitmaps (black=1, white=0), byte heatmaps, histograms, bit-position balance, FFT, autocorrelation, Hamming and correlation matrices.
- Batch duplicate and parameter comparison. Findings use severity labels, not a random-looking security score.
- CSPRNG and deliberately insecure test generators for controlled visual comparisons.
- Explicit JSON report export without raw key parameters or token claims.

### Supported format families

| Family | Coverage and limits |
|---|---|
| PEM, DER, PKCS#8, PKCS#12, X.509, CSR, PKCS#7/CMS | Structural key loading; certificate fields and CSR self-signature. CMS signatures are not verified; trust/revocation is not checked. |
| OpenSSH | Private/public keys, `authorized_keys`, `known_hosts`; unsupported key algorithms are marked. |
| WireGuard, OpenVPN, IPsec/strongSwan | WireGuard keys separated by role; OpenVPN embedded keys and Static key V1; common secrets and local file references. `tls-crypt-v2` remains encrypted/unsupported. |
| ZeroTier, Tailscale | ZeroTier type-0 component key checks; typed Tailscale keys and selected JSON states. No service state unsealing or identity trust validation. |
| PPK, OpenPGP, JKS/JCEKS, PVK/.NET SNK | PPK v2/v3 supported algorithms; OpenPGP RSA/NIST ECC extraction; Java stores; unencrypted RSA PVK/CAPI blobs. Some algorithms and encrypted PVK are unsupported. |
| JWK/JWKS, JWT/JWE, OTP, Kubernetes Secrets | Keys and signatures are separated; JWT/JWE signatures and claims are never verified. Kubernetes Base64 fields are parsed as encoded bytes once. |
| ENV, JSON, YAML, TOML, INI, HEX, Base64, binary | Bounded recursive field extraction. Field names and lengths do not prove algorithm or secret type. |

Unknown or incomplete inputs are marked `unclassified`, `unsupported`, `encrypted`, or `INCONCLUSIVE`; the analyzer does not invent parsed key material.

## Validation and statistics

RSA modulus/exponent, private parameter consistency, OpenSSL-validated key loading, and shared RSA factors are checked where available. ECC public points and keypair consistency are checked using `cryptography`. X25519 low-order points are screened through the library. Certificates expose validity dates, usages, and fingerprints. Certificate chains, revocation, CMS signatures, JWT signatures, OpenPGP trust and server acceptance are not checked.

Shannon/min-entropy estimates, byte chi-square, runs, serial correlation, repeated windows, and visual plots describe finite samples. They do **not** establish cryptographic strength. Serialization contains structured bytes and may violate IID test assumptions. No universal statistical security score is produced.

## Install and run (Windows)

1. Install Python 3.12.
2. Download or clone this repository.
3. Run `start.bat` (first run installs dependencies; internet is required for that step).

Or create a portable folder with `powershell -ExecutionPolicy Bypass -File .\build.ps1`. Launch `dist/CryptographicKeyAnalyzer/CryptographicKeyAnalyzer.exe`; ship the complete folder. No signed release is available yet.

## Quick start

1. Import several files, a directory, or drag files into the window.
2. Select objects to inspect structure and batch findings.
3. Keep sensitive plots masked until you deliberately enable them.
4. Choose a specific key component in **Source** to visualize parameters separately.
5. For a displayed external reference, use **Resolve references** and approve each local path individually.
6. Export a non-sensitive JSON report only when needed.

Generate disposable synthetic examples with `python generate_samples.py`; their sample password is `test-only`. Never use these fixtures as real credentials.

## Security and privacy

The application has no telemetry, cloud integration, clipboard operations, automatic persistence, temporary key files, or parser-initiated network access. UNC paths, mapped network drives, and linked paths are blocked. A reference is inspected only after a separate user prompt for that specific file. Export omits raw bytes and private parameters, but filenames and certificate identities may still identify people or systems.

On remove/close, mutable buffers are overwritten best-effort. Python, Qt, OpenSSL, Windows paging, crash dumps, and immutable string/byte copies prevent guarantees of secure erasure. Windows ACL security is not audited. This is not a hardened isolation boundary for hostile files.

## Practical limits

- 16 MiB per file; bounded objects, nesting, and expansion; memory budget is best-effort.
- Visualization truncates large inputs to documented display limits.
- Large imports and analyses run in the UI thread and may briefly block.
- OpenPGP coverage is partial; OpenVPN tls-crypt-v2 and encrypted PVK are not decrypted; Tailscale state support is format-dependent.
- Statistical checks are exploratory and do not determine key strength.

## Architecture

PySide6 desktop UI, `cryptography` for key primitives, NumPy/SciPy for bounded descriptive statistics, PyQtGraph for plots. Add trusted parser modules under `analyzer/parsers/` with `register(registry)`; plugin code is Python code and must be reviewed. Parser inputs are untrusted and bounded; parsers should not access paths or networks.

## Development

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m pytest -q
```

Please read [CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](SECURITY.md), and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md). The project license is not selected. Until an owner chooses one, do not assume permission to reuse or redistribute this source.

## Comparison

This project combines local multi-container inventory and visual inspection. It is not a replacement for existing specialist tools.

| Tool | Documented emphasis | Difference in scope |
|---|---|---|
| CrypTool 2 | Interactive cryptography and cryptanalysis learning workflows | Analyzer focuses on inspecting imported key/configuration files. |
| badkeys | Known cryptographic public-key weaknesses, using maintained vulnerability checks/blocklists | Analyzer offers broader local container parsing and visualization; badkeys is better suited to known-weak-public-key checks. |
| KeyVuln | Public-key vulnerability scanning | Specialist scanner; validate current supported checks against its project documentation. |
| KeyStore Explorer | Java keystore and certificate management, conversion and signing workflows | Analyzer focuses on read-only inspection and cross-format batch review. |
| OpenSSL | General-purpose cryptographic library and CLI operations | Analyzer adds a desktop inventory/visual layer; OpenSSL is more authoritative and broad at primitive operations. |
| NIST STS, PractRand, Dieharder | Statistical testing of random-number generator streams | Analyzer uses quick descriptive screens, not a substitute for these test suites or a cryptographic assessment. |

## Community

Good first contributions: a synthetic parser fixture, a bounded parser for a documented format, a reproducible UI defect, or a documentation correction. Do not include production key material in issues. See [Good First Issues](.github/ISSUE_TEMPLATE/good-first-issue.yml).

## Citation

See [CITATION.cff](CITATION.cff). Citation metadata is provisional until the maintainer selects an identity and license.


