// SPDX-License-Identifier: Apache-2.0
package com.jsonetech.d2note.mcp;

import com.jsonetech.d2note.Policy;
import com.jsonetech.d2note.Quorum;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;

/**
 * MCP stdio server (JSON-RPC 2.0) for ZeroTrust D2/C2SP offline verification.
 *
 * <p>Run: {@code java -jar d2note-mcp-server.jar [--trusted-key HEX]...
 * [--trusted-policy PATH] [--parse-only]}
 *
 * <p>Stdout carries JSON-RPC only; logs go to stderr. No BOM, UTF-8.
 */
public final class Program {
    private static final String USAGE = """
        usage: d2note-mcp-server [--trusted-key HEX]... [--trusted-policy PATH] [--parse-only]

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
        """;

    private Program() {}

    public static void main(String[] args) {
        System.exit(run(args));
    }

    public static int run(String[] args) {
        ServerFlags.ParsedFlags flags;
        try {
            flags = ServerFlags.parseServerArgs(args);
        } catch (IllegalArgumentException e) {
            System.err.println("FAIL: " + e.getMessage());
            return Quorum.EXIT_USAGE;
        }

        if (flags.helpRequested) {
            System.out.print(USAGE);
            return 0;
        }

        Policy trustedPolicy = null;
        if (flags.trustedPolicyPath != null) {
            try {
                trustedPolicy = Policy.load(Path.of(flags.trustedPolicyPath));
            } catch (Exception e) {
                System.err.println(
                    "FAIL: cannot load --trusted-policy '" + flags.trustedPolicyPath + "': " + e.getMessage());
                return Quorum.EXIT_USAGE;
            }
        }

        ServerConfig.apply(flags.trustedKeys, trustedPolicy, flags.trustedPolicyPath);

        if (flags.parseOnly) {
            System.out.println("parse-only OK: trusted_keys=" + flags.trustedKeys.size()
                + ", trusted_policy=" + (flags.trustedPolicyPath != null ? flags.trustedPolicyPath : "none"));
            return 0;
        }

        BufferedReader in = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.UTF_8));
        PrintStream out = new PrintStream(System.out, true, StandardCharsets.UTF_8);
        try {
            JsonRpc.serve(in, out);
        } catch (Exception e) {
            System.err.println("MCP server error: " + e.getMessage());
            return 1;
        }
        return 0;
    }
}
