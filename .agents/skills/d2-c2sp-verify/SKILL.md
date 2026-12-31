---
name: d2-c2sp-verify
description: Run and audit ZeroTrust offline D2/C2SP checkpoint verifiers across all 7 languages (Go, TypeScript, Python, C#, Java, C, Swift), 7 MCP servers, and the 24-case shared vector manifest. Use when verifying checkpoints, debugging exit codes, or auditing cross-client parity.
license: Apache-2.0
---

# ZeroTrust D2/C2SP Offline Verification

## Ground-Truth Rules

1. **Strict A3 (never fail-open):** missing trust keys (`keysProvided == false`) must exit `17` (`FAIL` by default, or `UNVERIFIED` with `--allow-unverified`). Never accept `exit 0` without verified cryptographic quorum.
2. **Payload lengths (exact):**
   - `0x01` log signature: **68 bytes** (`key_id[4] || sig[64]`)
   - `0x04` Ed25519 witness cosignature: **76 bytes** (`key_id[4] || timestamp[8] || sig[64]`). Raw 64-byte payloads must fail with exit `4` (`SEC5`).
   - `0x06` ML-DSA-44 witness cosignature: **2432 bytes** (`key_id[4] || timestamp[8] || sig[2420]`, public key `1312` bytes).
3. **Distinct-operator quorum (B2):** deduplicate verified cosignatures by `witnesses[].operator`, never by `witness_id`.
4. **Shared vector manifest:** `testdata/vectors/manifest.json` contains **24 deterministic cases** (`T1–T11`, `A3_*`, `B1–B3`, `SEC1–SEC5`).

## Commands

```bash
# Regenerate vectors deterministically
go run ./tools/gen-vectors -seed <64-hex> -variants 1 -out testdata/vectors

# Windows cross-client verification
python tools/verify-all-clients.py --clients go,typescript,python,csharp,java

# Full 7-language verification on Linux / WSL2
python3 tools/verify-all-clients.py --clients go,typescript,python,csharp,java,c,swift
```

## MCP Security Rule

All 7 MCP servers (`mcp-server/`, `{typescript,python,csharp,java,c,swift}/mcp-server/`) are read-only and **fail-closed**: trust anchors must be passed at server startup (`--trusted-key` / `--trusted-policy`), never injected by the model.
