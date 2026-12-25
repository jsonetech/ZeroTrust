# Security Policy

## Supported Versions

Only the latest release on `main` receives security updates.

## Reporting a Vulnerability

Please do **not** open public GitHub issues for security vulnerabilities.

Report vulnerabilities privately via GitHub Security Advisories for
`jsonetech/ZeroTrust`, or email the maintainers with:

1. Affected verifier language(s) (`go`, `typescript`, `python`, `csharp`, `java`, `c`, `swift`).
2. Minimal reproduction bundle or checkpoint note (`checkpoint.note`, `policy.json`).
3. Expected vs. actual exit code and verdict output.

We aim to acknowledge reports within **72 hours** and provide an initial
assessment within **7 business days**.

## Security Guarantees & Boundaries

All seven verifiers enforce the canonical D2/C2SP wire contract:

- `0x01` log signature (`68B`): `key_id[4] || sig[64]` over `canonical_text` (`key_id` hashed over `pubkey[32]`).
- `0x04` Ed25519 cosignature (`76B`): `key_id[4] || timestamp_be[8] || sig[64]` over `cosignature/v1\ntime <ts>\n<body>`.
- `0x06` ML-DSA-44 cosignature (`2432B`): `key_id[4] || timestamp_be[8] || sig[2420]` over `cosignature/v1\ntime <ts>\n<body>`.
- Quorum B2 counts distinct operators **only after** cryptographic verification passes. `0x01` is never counted as a witness cosignature.
- Legacy `nexus-zt.tlog/v1/` notes fail closed with exit code `17`.
