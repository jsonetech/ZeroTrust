# Swift MCP Server — ZeroTrust D2/C2SP Verifier

MCP (Model Context Protocol) stdio server for the ZeroTrust D2/C2SP offline
verifier, written in Swift. It exposes three **read-only** tools over
line-delimited JSON-RPC 2.0 on stdin/stdout (logs go to stderr, no BOM):

| Tool | Description |
|---|---|
| `verify_d2` | Offline D2/C2SP verification over a checkpoint bundle (`checkpoint.json`, `root.bin`, `checkpoint.note`). Fail-closed: without trusted keys the result is never `OK`/0. |
| `verify_evidence_pack` | Verify an Auditor Evidence Pack with its Ed25519 retention seal. Fail-closed. |
| `explain_verdict` | Translate an exit code or status into human-readable language. |

All cryptographic verification is delegated to the existing `D2Note`
library in the parent `swift/` package; nothing is reimplemented here.

## Package layout (decision)

This is a **separate SwiftPM package** nested at `swift/mcp-server/` that
depends on the parent package through a local path dependency:

```swift
dependencies: [.package(path: "../")],
// ...
.product(name: "D2Note", package: "swift")
```

SwiftPM derives the identity of a path dependency from the path's basename,
so the product references use `package: "swift"` (the parent directory
name), not the parent manifest's `name`. This layout keeps all MCP server
sources under `swift/mcp-server/` without modifying the parent
`Package.swift`. The parent package ignores this directory entirely (its
targets live under `Sources/` and `Tests/`), so both packages build
independently.

```
swift/mcp-server/
├── Package.swift
├── Sources/
│   ├── D2NoteMcpServer/          # server library (used by tests + CLI)
│   │   ├── ServerConfig.swift    # startup flags + server trust anchors
│   │   ├── PolicySources.swift   # manual trust-anchor merge (see trap note)
│   │   ├── ToolSpecs.swift        # tools/list schemas
│   │   ├── Tools.swift           # verify_d2 / verify_evidence_pack / explain_verdict
│   │   ├── JsonRpc.swift         # JSON-RPC 2.0 layer + stdio serve loop
│   │   └── ServerMain.swift      # run(args:) entry (help / --parse-only / serve)
│   ├── D2NoteMcpServerCLI/       # executable wrapper (main.swift)
│   └── CSodiumFixtures/          # systemLibrary: libsodium bindings (TESTS ONLY)
├── Tests/
│   └── D2NoteMcpServerTests/
│       ├── Fixtures.swift        # real Ed25519 fixtures (seeded libsodium keypairs)
│       └── McpServerTests.swift  # the 9 mandated vector groups + protocol tests
└── stdio_smoke.sh                # end-to-end smoke against the binary
```

`CSodiumFixtures` exists only so the test target can *generate* real
Ed25519 signatures (`crypto_sign_seed_keypair` / `crypto_sign_detached`)
for fixtures, mirroring the C/Java/TypeScript/Python test suites. The
server itself never signs anything and does not link this target.

## Server trust configuration (startup flags)

- `--trusted-key HEX` (repeatable): 64-hex Ed25519 public keys. These are
  **receipt-key anchors only** — they authenticate retention seals but
  NEVER satisfy the witness cosignature quorum of `verify_d2`. Keys are
  configured server-side only; the model can never inject keys through
  tool arguments.
- `--trusted-policy PATH`: JSON policy file (`receipt_keys`, `logs`,
  `witnesses`).
- `--parse-only`: parse flags and exit 0 (self-test).
- `-h`, `--help`: usage.
- Invalid keys (non-hex, wrong length, all-zero) or unknown flags print
  `FAIL:` to stderr and exit 2.

Per-call `policy_file` / `witness_keys_dir` / `trust_keys_dir` arguments
merge ON TOP of the server anchors; invalid or unreadable per-call sources
are ignored and can never weaken the server anchors (fail-closed).

### Known trap: `Policy.mergeWitnessKeys` drops receipt keys

The D2Note library's `Policy.mergeWitnessKeys` rebuilds the merged policy
without copying `receiptKeys`, silently discarding server receipt anchors.
`PolicySources` therefore performs the witness-dir merge **manually**
(preserving server receipt keys + policy file keys + per-call witness
keys), the same approach already used by the Java (`PolicySources.java`)
and C (`policy.c`) MCP servers.

## Building and testing (Kali WSL2)

Swift 6.4.4 at `/opt/swift-6.4.4/usr/bin/swift`, `liboqs 0.12.0` /
`libsodium` via `PKG_CONFIG_PATH=/usr/local/lib/pkgconfig`.

```sh
# Parent verifier library tests (must stay green)
cd swift && PKG_CONFIG_PATH=/usr/local/lib/pkgconfig \
  /opt/swift-6.4.4/usr/bin/swift test --scratch-path /tmp/d2note-swift-build-644

# MCP server tests (unit + protocol + serve loop)
cd swift/mcp-server && PKG_CONFIG_PATH=/usr/local/lib/pkgconfig \
  /opt/swift-6.4.4/usr/bin/swift test --scratch-path /tmp/d2mcp-swift-build-644

# Build the executable and run the stdio smoke test
cd swift/mcp-server && PKG_CONFIG_PATH=/usr/local/lib/pkgconfig \
  /opt/swift-6.4.4/usr/bin/swift build --scratch-path /tmp/d2mcp-swift-build-644
sh stdio_smoke.sh /tmp/d2mcp-swift-build-644/out/Products/Debug-linux-x86_64/zerotrust-d2-mcp
```

## Running

```sh
zerotrust-d2-mcp [--trusted-key HEX]... [--trusted-policy PATH]
```

The server then speaks line-delimited JSON-RPC 2.0 on stdin/stdout, e.g.:

```json
{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}
{"jsonrpc":"2.0","id":2,"method":"tools/list"}
{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"verify_d2","arguments":{"bundle_dir":"/path/to/bundle","witness_keys_dir":"/path/to/keys"}}}
```

`initialize` answers `protocolVersion 2024-11-05`, `capabilities.tools`,
and `serverInfo {name: "zerotrust-d2-mcp", version: "0.1.0"}`.
Notifications (`notifications/*`, `initialized`, requests without an
`id`) are silenced. Protocol errors: parse error → `-32700`, invalid
request → `-32600`, unknown method/tool → `-32601`.

## Fail-closed rules (mirrors the Go/C/Java siblings)

- No trusted keys anywhere → `verify_d2` fails with exit 17 (`FAIL`, or
  `UNVERIFIED` with `allow_unverified`), never `OK`/0.
- `verify_evidence_pack` without trust keys → exit 18, never `OK`/0.
- Policy `LogVkey` declared for the origin but the note lacks a log
  signature → exit 18.
- Fabricated/tampered evidence packs → exit 10 or 18, never 0.
- Server `--trusted-key` anchors alone can never satisfy the witness
  quorum: a valid note with 2 real cosignatures but no witness keys still
  exits 17.
