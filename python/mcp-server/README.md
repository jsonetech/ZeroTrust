# ZeroTrust D2/C2SP MCP Server (Python)

MCP stdio server (JSON-RPC 2.0, line-delimited) exposing the ZeroTrust D2/C2SP
offline verifier as three read-only tools. Mirrors the Go (`mcp-server/`) and
TypeScript (`typescript/mcp-server/`) servers using the existing Python
`d2note` library as the verification engine (stdlib-only protocol layer, no
MCP SDK dependency).

## Tools

| Tool                | Purpose                                                              |
| ------------------- | -------------------------------------------------------------------- |
| `verify_d2`         | Offline verification of a checkpoint bundle (D2/C2SP note)            |
| `verify_evidence_pack` | Evidence pack verification with the Ed25519 retention seal        |
| `explain_verdict`   | Human-readable explanation of an exit code or status                 |

## Run

```bash
cd python/mcp-server
python main.py [--trusted-key HEX]... [--trusted-policy PATH] [--parse-only]
```

- `--trusted-key HEX` — trusted Ed25519 public key (64 hex chars, 32 bytes,
  non-zero). Repeatable. Server-side anchor: the model can never inject keys
  through tool arguments.
- `--trusted-policy PATH` — trusted JSON policy file (`receipt_keys`, `logs`,
  `witnesses`).
- `--parse-only` — parse flags and exit 0 (self-test).

## Smoke test

```bash
cd python/mcp-server
echo '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}' | python main.py
```

Expected response:

```json
{"jsonrpc": "2.0", "id": 1, "result": {"protocolVersion": "2024-11-05", "capabilities": {"tools": {}}, "serverInfo": {"name": "zerotrust-d2-mcp", "version": "0.1.0"}}}
```

## Security (fail-closed)

- Trusted keys are configured only via server startup flags, never via tool
  arguments.
- Without trusted keys (and without per-call `policy_file` /
  `witness_keys_dir` / `trust_keys_dir` sources), `verify_d2` returns
  FAIL/UNVERIFIED exit 17 and `verify_evidence_pack` returns FAIL/UNVERIFIED
  exit 18 — never `ok: true` / exit 0.
- With `allow_unverified: true` and no keys, the status is UNVERIFIED with a
  non-zero exit code.
- Keys provided but no cosignature verifying → FAIL 17 (fail-open is
  impossible).

## Tests

```bash
cd python
python -m pytest mcp-server/test_mcp_server.py -v   # MCP server suite only
python -m pytest -v                                   # full Python suite
```

The suite covers the 5 mandatory negative vectors, the OK case,
`explain_verdict`, the fail-closed rules, the JSON-RPC protocol layer, and the
startup flag parsing, using real Ed25519 signatures.
