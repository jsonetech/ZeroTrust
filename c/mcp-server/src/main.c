/* SPDX-License-Identifier: Apache-2.0 */
/* Entry point of the MCP stdio server. The JSON-RPC handling lives in
   server.c (library code linked by both this executable and the tests). */
#include "mcpd2_server.h"
#include "mcpd2_policy.h"

#include <stdbool.h>
#include <stdio.h>

static void print_usage(void) {
    fputs("usage: mcp_server [--trusted-key HEX]... [--trusted-policy PATH] [--parse-only]\n"
          "\n"
          "MCP stdio server (JSON-RPC 2.0) for ZeroTrust D2/C2SP offline verification.\n"
          "\n"
          "Flags:\n"
          "  --trusted-key HEX      Trusted Ed25519 public key (64 hex chars, 32 bytes,\n"
          "                         non-zero). Repeatable. Receipt key: authenticates\n"
          "                         retention seals; never satisfies the witness quorum.\n"
          "  --trusted-policy PATH  Trusted JSON policy file (receipt_keys, logs,\n"
          "                         witnesses).\n"
          "  --parse-only           Parse flags and exit 0 (self-test).\n"
          "  -h, --help             Show this help and exit.\n"
          "\n"
          "Security (fail-closed):\n"
          "  Without trusted keys or --trusted-policy, verify_d2 and\n"
          "  verify_evidence_pack return UNVERIFIED/FAIL (exit 17/18), never OK/0.\n"
          "  Trusted keys are configured only via server startup flags, never\n"
          "  injected from the model.\n",
          stderr);
}

int main(int argc, char **argv) {
    bool parse_only = false;
    bool help = false;
    if (!mcp_parse_startup(argc, argv, &parse_only, &help)) {
        return 2;
    }
    if (help) {
        print_usage();
        return 0;
    }
    if (parse_only) {
        fprintf(stderr, "parse-only OK: trusted_keys=%zu, trusted_policy=%s\n", g_trusted_keys_len,
                g_trusted_policy ? "loaded" : "none");
        return 0;
    }
    return mcp_serve(stdin, stdout);
}
