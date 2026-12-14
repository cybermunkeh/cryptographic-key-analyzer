# Launch articles

## Technical launch article

Cryptographic material rarely stays in one file type. A VPN configuration may embed a key and certificate, an SSH host may have several authorized keys, and an application export may encode a key inside JSON or YAML. The analyzer provides one local desktop workflow to identify supported containers by content, separate parsed objects, and compare a selected batch.

Its strongest concrete checks are structural: RSA parameter consistency, duplicate moduli and shared factors, ECC point/keypair checks, certificate validity metadata, CSR self-signatures, and format-specific validation where implemented. Its plots show byte and bit patterns, but those patterns are not evidence of key strength. Signatures, certificate chains, revocation, server acceptance, and several partial formats remain explicitly outside its checks.

The parser registry lets contributors add a format with a detector, bounded parser, and synthetic fixture. External file references remain pending until the user approves each file. Sensitive plots are masked by default, exports exclude raw private parameters, and Python/Windows memory erasure cannot be guaranteed.

The project is prepared for review; a public repository and license remain to be selected by its owner.

## Visual analysis article

A bit bitmap can make repeated regions or obvious bias visible. The same image can also encourage a false conclusion: cryptographic keys are structured mathematical objects, and serialized encodings contain headers and parameters. IID assumptions often do not apply. A visually balanced key is not thereby secure, and an unusual plot is not automatically exploitable.

Use the analyzer to select a specific component, compare synthetic controls, inspect sample size, and form a question. Then use algorithm-specific checks and independent specialist tools to investigate. The plots are exploratory diagnostics, not a random-number certification test.

The interface masks material until the user opts in. Demo data should be generated synthetically, never copied from a real credential.

## Article: weak RSA keys

RSA review should focus on evidence tied to the algorithm. The analyzer reports modulus size and exponent, checks imported private parameters through established cryptographic libraries, detects identical moduli, and computes pairwise GCDs to find shared prime factors among imported RSA moduli. A shared factor is concrete evidence that the affected modulus can be factored.

This is not a comprehensive weak-key database. It does not identify every known defective generator, scan public services, or prove that a modulus is safe when no factor is found. For large inventories, use established specialized scanners and validate findings independently.

## Article: WireGuard and OpenVPN inventories

The parser separates WireGuard X25519 private/public values and preshared secrets. For OpenVPN it extracts supported embedded PEM and PKCS#12 material and parses Static key V1 into four slots. External key/certificate paths remain pending until individually approved. Wrapped tls-crypt-v2 is marked encrypted/unsupported.

An inventory can reveal duplicate bytes and help map files, but operational meaning depends on deployment context. The app does not connect to VPN services, inspect peer acceptance, or claim that a key is uncompromised.
