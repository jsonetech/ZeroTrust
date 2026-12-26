# Third-Party Notices — ZeroTrust

`ZeroTrust` is licensed under the **Apache License, Version 2.0** (`LICENSE`).
Each language implementation keeps its external dependencies minimal and permissive:

| Language | Dependency | License | Purpose |
|---|---|---|---|
| Go | Go stdlib (`crypto/ed25519`, `crypto/mldsa`, `crypto/x509`) | BSD-3-Clause | Zero external runtime dependencies |
| TypeScript | Node.js stdlib (`node:crypto`) | MIT | Zero external runtime dependencies (`vitest` MIT dev-only) |
| Python | `cryptography` (optional for CMS/ML-DSA tests) | Apache-2.0 OR BSD-3-Clause | X.509 / CMS verification |
| C# | .NET BCL | MIT | Zero external runtime dependencies |
| Java | `org.bouncycastle:bcprov-jdk18on` | MIT (Bouncy Castle License) | Ed25519 / ML-DSA / CMS |
| Java | `com.fasterxml.jackson.core:jackson-databind` | Apache-2.0 | JSON parsing |
| C / Swift | `open-quantum-safe/liboqs` | MIT | ML-DSA-44 FIPS 204 |
| C / Swift | OpenSSL | Apache-2.0 | Ed25519 / CMS / X.509 |
