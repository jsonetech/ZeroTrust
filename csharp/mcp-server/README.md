# ZeroTrust D2/C2SP MCP Server (C#)

MCP stdio server (JSON-RPC 2.0, line-delimited) exposing three **read-only**
tools for offline ZeroTrust D2/C2SP verification:

| Tool | Description |
|---|---|
| `verify_d2` | Offline verification of a checkpoint bundle (checkpoint.json, root.bin, checkpoint.note) |
| `verify_evidence_pack` | Evidence Pack verification with Ed25519 retention seal |
| `explain_verdict` | Human-readable explanation of an exit code or status |

All cryptographic verification is delegated to the existing
`D2Note.Verify` library (`csharp/src/`); no crypto is reimplemented here.

## Security (fail-closed)

- Trust anchors are configured **only** through server startup flags; the model
  can never inject keys through tool arguments.
- `--trusted-key HEX` (repeatable): Ed25519 public key, 64 hex chars, 32 bytes,
  non-zero.
- `--trusted-policy PATH`: JSON policy (`receipt_keys`, `logs`, `witnesses`).
- Without trusted keys, `verify_d2` returns FAIL/UNVERIFIED with exit 17 and
  `verify_evidence_pack` returns FAIL/UNVERIFIED with exit 18/10 — **never
  OK/0**.

## Run

```sh
# from the repository root (Windows / .NET 11)
dotnet run --project csharp/mcp-server -- --trusted-key <64-hex> [--trusted-key <64-hex>] [--trusted-policy policy.json]

# flag self-test
dotnet run --project csharp/mcp-server -- --parse-only
```

The server speaks line-delimited JSON-RPC 2.0 on stdin/stdout; logs go to
stderr only. Protocol version `2024-11-05`; serverInfo
`zerotrust-d2-mcp`/`0.1.0`.

## Tests

The test project lives in `tests/` (its own directory, so it owns its `obj/`):

```sh
dotnet test csharp/mcp-server/tests/D2Note.McpServer.Tests.csproj
```

39 tests cover the 5 mandatory negative vectors, the OK case,
`explain_verdict`, the fail-closed trust rules, the JSON-RPC protocol layer,
and the startup flag parsing — mirroring `python/mcp-server/test_mcp_server.py`.
