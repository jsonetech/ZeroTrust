# d2note-mcp-server (Java)

MCP stdio server (JSON-RPC 2.0) exposing the ZeroTrust D2/C2SP offline
verifier as three **read-only** tools:

| Tool | Description |
|---|---|
| `verify_d2` | Offline D2/C2SP verification over a checkpoint bundle (`checkpoint.json`, `root.bin`, `checkpoint.note`). |
| `verify_evidence_pack` | Evidence Pack verification with Ed25519 retention seal. |
| `explain_verdict` | Translates an exit code or status into human-readable language. |

All cryptographic verification is delegated to the existing
`d2note-verify` library (`java/`); nothing is reimplemented here.

## Security (fail-closed)

- Trust anchors are configured **only through server startup flags**, never
  injected from the model via tool arguments.
- Without trusted keys, `verify_d2` and `verify_evidence_pack` return
  `UNVERIFIED`/`FAIL` with a non-zero exit code, **never `OK`/0**.
- Server `--trusted-key` anchors are **receipt keys**: they authenticate
  retention seals but never satisfy the witness cosignature quorum, so
  `verify_d2` reaching `OK`/0 always requires witness keys from a policy
  file or witness-keys directory.
- Fail-open is impossible: keys provided but none verifying is `FAIL 17`
  even with `allow_unverified=true`.

## Startup flags

```
--trusted-key HEX      Trusted Ed25519 public key (64 hex chars, 32 bytes,
                       non-zero). Repeatable.
--trusted-policy PATH  Trusted JSON policy file (receipt_keys, logs, witnesses).
--parse-only           Parse flags and exit 0 (self-test).
-h, --help             Show help and exit.
```

Invalid flags exit with code 2 and a `FAIL:` line on stderr.

## Build and test (Kali WSL2, OpenJDK 21, Maven)

The MCP server is a standalone Maven module that depends on the
`d2note-verify` library, so install the library first (its tests run too):

```bash
cd java && mvn install -B          # library: 31/31 tests
cd java/mcp-server && mvn test -B # MCP server tests
```

`mvn package` produces a shaded, runnable jar at
`target/d2note-mcp-server-0.1.0.jar`.

## Run

```bash
java -jar target/d2note-mcp-server-0.1.0.jar \
    --trusted-key <64-hex-Ed25519-pubkey> \
    --trusted-policy /path/to/policy.json
```

The server speaks line-delimited JSON-RPC 2.0 on stdin/stdout. Logs go to
stderr only. Output is UTF-8 without BOM.

Example handshake:

```json
{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}
```

```json
{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2024-11-05","capabilities":{"tools":{}},"serverInfo":{"name":"zerotrust-d2-mcp","version":"0.1.0"}}}
```

## Exit codes (shared verifier contract)

`0` OK · `2` usage · `3` read error · `4` format error · `10` crypto/integrity ·
`17` quorum/trust keys · `18` policy violation.
