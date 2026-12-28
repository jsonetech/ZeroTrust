# ZeroTrust D2/C2SP MCP Server (C)

Read-only MCP (Model Context Protocol) server over stdio for offline D2/C2SP
verification. Exposes the C `d2note` library as three JSON-RPC 2.0 tools
with fail-closed trust semantics. No network access, no key injection from
the model.

## Build (Kali WSL2)

The parent `c/` library must build green first.

```sh
# Parent library (engine)
cmake -S c -B /tmp/d2note-c-build -GNinja
cmake --build /tmp/d2note-c-build
ctest --test-dir /tmp/d2note-c-build --output-on-failure

# MCP server
cmake -S c/mcp-server -B /tmp/d2mcp-c-build -GNinja
cmake --build /tmp/d2mcp-c-build
ctest --test-dir /tmp/d2mcp-c-build --output-on-failure
```

Dependencies (same as the parent library): OpenSSL, libsodium, liboqs 0.12.0
via pkg-config; CMake + Ninja.

## Run

```sh
/tmp/d2mcp-c-build/mcp_server --trusted-key HEX [--trusted-key HEX ...] \
    [--trusted-policy PATH] [--parse-only]
```

JSON-RPC 2.0, line-delimited, on stdin/stdout. Logs go to stderr only.

## Flags

| Flag | Description |
|---|---|
| `--trusted-key HEX` | (repeatable) 64-hex Ed25519 public key trusted by the server. **Receipt keys only.** |
| `--trusted-policy PATH` | JSON policy file (`receipt_keys`, `logs`, `witnesses`). |
| `--parse-only` | Parse flags and exit 0 (self-test). |

Invalid keys (non-hex, wrong length, all-zero) are rejected with `FAIL:` on
stderr and exit 2.

## Tools

| Tool | Description |
|---|---|
| `verify_d2` | Offline verification of a checkpoint bundle. Params: `bundle_dir` (required), `witness_keys_dir`, `policy_file`, `allow_unverified` (default false), `json` (default true). |
| `verify_evidence_pack` | Evidence pack verification with Ed25519 retention seal. Params: `pack_dir` (required), `policy_file`, `trust_keys_dir`, `allow_unverified`, `json`. |
| `explain_verdict` | Translate an exit code or status to plain text. Params: `exit_code` or `status` (one required). |

Exit codes: `0` OK, `2` usage, `3` read, `4` format, `10` crypto/integrity,
`17` quorum/trust-keys, `18` policy.

## Security (fail-closed)

- Trust anchors are configured only via server flags at startup; the model
  cannot inject keys through tool arguments.
- Without trusted keys, `verify_d2` and `verify_evidence_pack` never return
  `OK`/exit 0. `--allow-unverified` yields `UNVERIFIED` with a non-zero exit.
- Server `--trusted-key` anchors authenticate **retention seals only**; they
  never satisfy the witness quorum of `verify_d2` (2-of-3 distinct operators).
- Per-call `policy_file`/`witness_keys_dir`/`trust_keys_dir` merge on top of
  server anchors; invalid per-call sources are rejected without weakening the
  server's anchors.

## Tests

`tests/test_mcp_server.c` runs 126 unit tests covering the 9 mandated vector
groups (no-keys, allow-unverified, LogVkey policy, fabricated pack, tampered
manifest, fail-open guard, OK path with real Ed25519 signatures,
`explain_verdict`, and the full JSON-RPC layer). `tests/stdio_smoke.sh`
exercises the binary end-to-end over stdio.

## Notes

- `c/mcp-server/` sources the parent library directly (`../src/*.c` +
  `../include`); the engine is never duplicated.
- A latent negative-number parsing bug in the parent `json_mini.c` was found
  while testing JSON-RPC error codes (`-32600`/`-32601`/`-32700` read as 0).
  It was fixed in the parent library (`jm_value.is_neg`); positive-number
  behavior is unchanged and the parent tests stay green.
