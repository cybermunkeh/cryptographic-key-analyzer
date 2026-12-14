# Launch materials (drafts; do not auto-publish)

Project status: local preparation only. Replace `OWNER/REPOSITORY` placeholders after a maintainer creates and reviews the public repository. Mention the actual license only after selection. Do not claim universal support, proven security, or resistance to compromise.

## Show HN

**Title:** Show HN: Cryptographic Key Analyzer – local key and VPN file inspection with visualizations

I built a Windows desktop tool for inspecting key material spread across PEM/DER, SSH lists, WireGuard/OpenVPN configuration, JWK/JWT, stores, and application config. It can compare imported RSA moduli for shared factors and visualizes bytes and bits with plots kept masked by default. It runs locally and asks before reading any referenced file.

This is an inventory and structural-analysis tool, not a proof of key strength. Certificate trust, JWT signatures, and some proprietary/encrypted formats are out of scope. I would value feedback on parser coverage, threat boundaries, and which formats deserve better fixtures.

## Reddit: r/netsec

**Title:** Local key inventory experiment: RSA shared-factor checks and parser boundaries

I put together a local desktop analyzer that imports batches of key/config files and checks RSA modulus duplication/shared factors, alongside certificate metadata and interactive views. Scope is deliberately modest: statistics are descriptive, not a security score; the app does not check certificate revocation or JWT signatures. Synthetic-only demo and parser limitations: [repository]. Feedback on whether the audit findings are useful or misleading is welcome. Please do not send real key material.

## Reddit: r/cryptography

**Title:** Feedback wanted: visualizing serialized keys without treating entropy plots as strength proofs

The analyzer separates serialized material from selected parameters and includes bitmaps, histograms, FFT, and correlation views. Since key encodings contain structure, the plots can be misleading if treated as IID randomness tests. I am looking for critique of the sampling labels and algorithm-specific checks. [repository]

## Reddit: r/selfhosted

**Title:** A Windows desktop tool for offline key and VPN configuration inventory

This is a local GUI for reviewing key/config files, WireGuard/OpenVPN material, SSH lists, and certificate metadata. It has no service or server component. Dependencies need internet for first install; the analyzer itself has no network workflow. Sensitive plots are opt-in. Unsupported encrypted formats are labeled. [repository]

## Reddit: r/sysadmin

**Title:** How do you inventory mixed SSH, VPN, and certificate key files?

I built a desktop batch viewer for mixed key/config files with RSA duplicate/shared-factor checks and certificate expiration findings. It is not a CA validator and does not resolve referenced files without a per-file prompt. Looking for practical feedback on bulk inventory workflows. [repository]

## Reddit: r/opensource

**Title:** Seeking parser contributors for an offline cryptographic key analyzer

The parser registry accepts content-based parsers with bounded inputs and synthetic fixtures. The project still needs careful review; no license has been selected yet, so please do not redistribute until that is resolved. [repository]

## X / Twitter

I built a local Windows GUI to inspect mixed key, VPN and certificate files—with opt-in bitmaps, byte heatmaps and batch RSA shared-factor checks. Plots are descriptive, not proof of key strength. Parser limits and source: [repository]

## LinkedIn

I have been working on a desktop tool for security and infrastructure teams that need to inventory cryptographic material across SSH, VPN configuration, certificates, Java stores and application configuration. It combines content-based parsing, selected structural checks, batch comparison and interactive visualizations. Processing is local; referenced files require explicit approval. It does not replace certificate validation or specialist weak-key databases. Technical notes: [repository]

## Mastodon

A small local-first cryptographic key inventory tool: SSH/VPN/certificate formats, batch RSA factor checks, and opt-in bit visualizations. Statistics do not establish key strength; several trust/signature checks remain out of scope. Synthetic demo + limitations: [repository]

## DEV Community

**Title:** What a randomness bitmap can—and cannot—tell you about a cryptographic key

A practical walkthrough of parsing containers, choosing the parameter to display, and labeling descriptive plots without turning them into a strength score. Include only real app captures and synthetic data. Draft article: `marketing/visual-analysis-article.md`.

## GitHub Discussions

**Title:** Which key formats should the parser registry support next?

The current registry supports a broad but uneven set of containers. Please suggest one format at a time with a public spec link and a synthetic fixture. Avoid posting private keys, live tokens, or identifiable configuration.

## Articles and directory submissions

- `marketing/technical-launch-article.md`
- `marketing/visual-analysis-article.md`
- `marketing/rsa-weakness-article.md`
- `marketing/vpn-audit-article.md`
- Candidate directories: Awesome Security lists, OWASP tooling catalogs, GitHub topic lists, AlternativeTo, SourceForge, and security conference tool showcases. Check each site's current contribution rules and avoid unsolicited repetitive submissions.

## 30-day plan

- Days 1–3: choose license/maintainer identity; review security wording and synthetic demo; set up private vulnerability reporting.
- Days 4–7: publish source and Windows CI after owner approval; ask a small technical audience for parser/UI review.
- Days 8–14: publish one technical article with limitations; open bounded good-first issues; respond to feedback.
- Days 15–21: fix reproducible issues; add documented synthetic fixtures; cut a signed release only when signing is configured.
- Days 22–30: submit to a few relevant directories after checking rules; write a release note; review issues and roadmap.

No paid promotion, star requests, automated posting, or repeated cross-posting.
