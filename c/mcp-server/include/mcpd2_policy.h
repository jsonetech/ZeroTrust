/* SPDX-License-Identifier: Apache-2.0 */
#ifndef MCPD2_POLICY_H
#define MCPD2_POLICY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "d2note/policy.h"

/* Server-side trust anchors, configured ONLY through startup flags
   (--trusted-key, --trusted-policy). The model can never inject keys
   through tool arguments.
   --trusted-key anchors are receipt keys: they authenticate retention
   seals but never satisfy the witness cosignature quorum of verify_d2. */
#define MCP_MAX_TRUSTED_KEYS 128

extern uint8_t *g_trusted_keys[MCP_MAX_TRUSTED_KEYS];
extern size_t g_trusted_keys_len;
extern d2note_policy_t *g_trusted_policy;

/* Reset the whole server trust configuration (used by main and tests). */
void mcp_server_config_reset(void);

/* Parse server startup flags:
     --trusted-key HEX      (repeatable, also --trusted-key=HEX;
                             64 hex chars = 32 bytes, non-zero)
     --trusted-policy PATH  (JSON with receipt_keys, logs, witnesses)
     --parse-only           (self-test flag; main() exits 0 after parsing)
     -h, --help             (usage; main() exits 0)
   Returns false (and prints "FAIL: ..." to stderr) on invalid flags or an
   unloadable --trusted-policy. On success the anchors are stored in the
   globals above. */
bool mcp_parse_startup(int argc, char **argv, bool *parse_only_out, bool *help_out);

/* Build the effective policy for one tool call: startup anchors
   (g_trusted_policy + g_trusted_keys merged as receipt keys) plus the
   optional per-call policy_file / witness keys dirs. Invalid or unreadable
   per-call sources are IGNORED so the server anchors still apply:
   ignoring sources can never produce OK/0 (fail-closed is preserved).
   Witness key dirs are merged in place; d2note_policy_merge_witness_dir
   preserves receipt keys, so server anchors survive the merge.
   Returns false only on out-of-memory. *out_policy may be NULL when no
   anchor exists anywhere; the caller frees it with d2note_policy_free(). */
bool mcp_build_call_policy(const char *policy_file,
                           const char *witness_keys_dir,
                           const char *trust_keys_dir,
                           d2note_policy_t **out_policy,
                           bool *keys_provided);

#endif
