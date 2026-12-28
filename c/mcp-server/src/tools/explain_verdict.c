/* SPDX-License-Identifier: Apache-2.0 */
#include "mcpd2_tools.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char *explain_status(const char *status, int exit_code) {
    if (strcmp(status, "OK") == 0) {
        return "OK: verification succeeded. The D2/C2SP checkpoint is signed and verified against trusted keys.";
    }
    if (strcmp(status, "UNVERIFIED") == 0) {
        return "UNVERIFIED: no trusted keys available, or --allow-unverified was used without full verification. Never treated as OK/0 without trusted keys.";
    }
    if (strcmp(status, "FAIL") == 0) {
        static char buf[256];
        if (exit_code >= 0) {
            snprintf(buf, sizeof(buf), "FAIL: verification failed (exit code %d). See error details.", exit_code);
        } else {
            snprintf(buf, sizeof(buf), "FAIL: verification failed (exit code unknown). See error details.");
        }
        return buf;
    }
    if (strcmp(status, "WARNING") == 0) {
        return "WARNING: legacy status, replaced by UNVERIFIED in the current version.";
    }
    static char buf[256];
    snprintf(buf, sizeof(buf), "Unknown status: %s", status);
    return buf;
}

static const char *explain_exit_code(int code) {
    switch (code) {
        case 0:
            return "OK (0): verification succeeded; the checkpoint is valid and signed.";
        case 2:
            return "Usage error (2): invalid command line arguments.";
        case 3:
            return "Read error (3): a bundle file or directory could not be read.";
        case 4:
            return "Format error (4): checkpoint.note, checkpoint.json, root.bin, or non-canonical base64.";
        case 10:
            return "Cryptographic/integrity error (10): invalid log signature, root mismatch, or invalid retention seal.";
        case 17:
            return "Insufficient quorum / missing trust keys (17): fewer than 2 verified cosignatures, same operator, fail-open with provided keys, or no trusted keys (legacy). Never OK/0 without trusted keys.";
        case 18:
            return "Policy violation (18): LogVkey declared but log signature missing; retention seal not trusted by policy.";
        default: {
            static char buf[128];
            snprintf(buf, sizeof(buf), "Unknown exit code: %d", code);
            return buf;
        }
    }
}

int mcp_tool_explain_verdict(const jm_value_t *args, char **out_text) {
    *out_text = NULL;

    const jm_value_t *status_node = jm_obj_get(args, "status");
    const jm_value_t *code_node = jm_obj_get(args, "exit_code");

    /* Present-but-wrong-typed arguments are param errors (mirrors Java). */
    bool has_status = status_node != NULL && status_node->type != 0 /* JM_NULL */;
    bool has_code = code_node != NULL && code_node->type != 0 /* JM_NULL */;
    if (has_status && status_node->type != JM_STRING) {
        *out_text = strdup("explain_verdict: status must be a string");
        return MCP_TOOL_PARAM;
    }
    if (has_code && (code_node->type != JM_NUMBER || !code_node->is_uint || code_node->uint_val > 0x7FFFFFFFu)) {
        *out_text = strdup("explain_verdict: exit_code must be an integer");
        return MCP_TOOL_PARAM;
    }
    if (!has_status && !has_code) {
        *out_text = strdup("explain_verdict requires exit_code or status");
        return MCP_TOOL_PARAM;
    }

    const char *status = has_status ? status_node->str_val : NULL;
    int exit_code = has_code ? (int)code_node->uint_val : -1;

    if (status && status[0]) {
        *out_text = strdup(explain_status(status, exit_code));
        return MCP_TOOL_OK;
    }
    if (!has_code) {
        *out_text = strdup("Unknown status: (empty)");
        return MCP_TOOL_OK;
    }
    *out_text = strdup(explain_exit_code(exit_code));
    return MCP_TOOL_OK;
}
