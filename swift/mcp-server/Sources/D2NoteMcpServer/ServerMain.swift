// SPDX-License-Identifier: Apache-2.0
import Foundation

/// Executable entry point logic, reusable by the CLI and by tests.
public enum McpServerMain {
    public static let usage = """
    usage: zerotrust-d2-mcp [--trusted-key HEX]... [--trusted-policy PATH] [--parse-only]

    MCP stdio server (JSON-RPC 2.0) for ZeroTrust D2/C2SP offline verification.

    Flags:
      --trusted-key HEX      Trusted Ed25519 public key (64 hex chars, 32 bytes,
                             non-zero). Repeatable. Receipt key: authenticates
                             retention seals; never satisfies the witness quorum.
      --trusted-policy PATH  Trusted JSON policy file (receipt_keys, logs,
                             witnesses).
      --parse-only           Parse flags and exit 0 (self-test).
      -h, --help             Show this help and exit.

    Security (fail-closed):
      Without trusted keys or --trusted-policy, verify_d2 and
      verify_evidence_pack return UNVERIFIED/FAIL (exit 17/18), never OK/0.
      Trusted keys are configured only via server startup flags, never
      injected from the model.
    """

    /// Run the server from raw command-line arguments (excluding argv[0]
    /// handling done by the caller). Returns the process exit code.
    public static func run(args: [String]) -> Int32 {
        let config = ServerConfig()
        let startup = ServerConfig.parseArguments(args, into: config)
        guard startup.ok else {
            return 2
        }
        if startup.help {
            FileHandle.standardError.write(Data((usage + "\n").utf8))
            return 0
        }
        if startup.parseOnly {
            FileHandle.standardError.write(Data("parse-only OK: trusted_keys=\(config.trustedKeys.count), trusted_policy=\(config.trustedPolicy != nil ? "loaded" : "none")\n".utf8))
            return 0
        }
        let server = McpServer(config: config)
        server.serve(input: .standardInput, output: .standardOutput)
        return 0
    }
}
