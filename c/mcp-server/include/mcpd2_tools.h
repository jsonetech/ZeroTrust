/* SPDX-License-Identifier: Apache-2.0 */
#ifndef MCPD2_TOOLS_H
#define MCPD2_TOOLS_H

#include <stdbool.h>
#include <stddef.h>

#include "d2note/json_mini.h"

/* Tool execution status. The verification exit code (0/2/3/4/10/17/18)
   travels INSIDE the JSON payload, not in the return value. */
#define MCP_TOOL_OK    0 /* payload produced; isError:false */
#define MCP_TOOL_PARAM 1 /* invalid or missing arguments; isError:true */

/* verify_d2: offline D2/C2SP verification over a checkpoint bundle.
   Fail-closed: without trusted keys the payload is FAIL/UNVERIFIED with a
   non-zero exit code, never ok:true / exit_code 0.
   On MCP_TOOL_OK, *out_text is a malloc()ed JSON payload string shaped as
   {"ok":..,"status":..,"exit_code":..,"message":..,"details":{..}}.
   On MCP_TOOL_PARAM, *out_text is a malloc()ed plain error message. */
int mcp_tool_verify_d2(const jm_value_t *args, char **out_text);

/* verify_evidence_pack: verify an Auditor Evidence Pack with its Ed25519
   retention seal. Same payload contract as verify_d2. */
int mcp_tool_verify_evidence_pack(const jm_value_t *args, char **out_text);

/* explain_verdict: translate an exit code or status into human-readable
   text (plain text, not JSON). */
int mcp_tool_explain_verdict(const jm_value_t *args, char **out_text);

/* Run one tool by name with parsed JSON-RPC params (used by server.c).
   Returns the mcp_tool status; *out_text follows the contracts above.
   Returns -1 when `tool_name` is not a registered tool. */
int mcp_run_tool(const char *tool_name, const jm_value_t *arguments, char **out_text);

#endif
