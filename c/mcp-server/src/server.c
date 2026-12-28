/* SPDX-License-Identifier: Apache-2.0 */
/* MCP stdio server (line-delimited JSON-RPC 2.0) for ZeroTrust D2/C2SP
   offline verification. Stdout carries JSON-RPC only; logs go to stderr.
   No BOM, UTF-8. */
#include "mcpd2_server.h"
#include "mcpd2_json.h"
#include "mcpd2_policy.h"
#include "mcpd2_tools.h"

#include "d2note/json_mini.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MCP_PARSE_ERROR      -32700
#define MCP_INVALID_REQUEST  -32600
#define MCP_METHOD_NOT_FOUND -32601
#define MCP_INVALID_PARAMS   -32602
#define MCP_INTERNAL_ERROR   -32603

static const char *MCP_PROTOCOL_VERSION = "2024-11-05";
static const char *MCP_SERVER_NAME = "zerotrust-d2-mcp";
static const char *MCP_SERVER_VERSION = "0.1.0";

/* ------------------------------------------------------------------ */
/* Tool schemas (tools/list).                                          */
/* ------------------------------------------------------------------ */

#define TOOL_SPEC_VERIFY_D2 \
    "{\"name\":\"verify_d2\",\"description\":\"Offline D2/C2SP verification over a " \
    "checkpoint bundle. Fail-closed: without trusted keys the result is never OK/0.\"," \
    "\"inputSchema\":{\"type\":\"object\",\"properties\":{" \
    "\"bundle_dir\":{\"type\":\"string\",\"description\":\"Bundle directory (contains " \
    "checkpoint.json, root.bin, checkpoint.note)\"}," \
    "\"witness_keys_dir\":{\"type\":\"string\",\"description\":\"Directory with .hex " \
    "witness public key files (optional)\"}," \
    "\"policy_file\":{\"type\":\"string\",\"description\":\"Additional JSON policy file " \
    "(optional; merged with the server trusted keys)\"}," \
    "\"allow_unverified\":{\"type\":\"boolean\",\"description\":\"If true and no keys " \
    "exist, returns UNVERIFIED (non-zero exit) instead of FAIL\",\"default\":false}," \
    "\"json\":{\"type\":\"boolean\",\"description\":\"Always true: output is structured " \
    "JSON\",\"default\":true}},\"required\":[\"bundle_dir\"]}}"

#define TOOL_SPEC_VERIFY_EVIDENCE_PACK \
    "{\"name\":\"verify_evidence_pack\",\"description\":\"Verify an Auditor Evidence Pack " \
    "with its Ed25519 retention seal. Fail-closed.\"," \
    "\"inputSchema\":{\"type\":\"object\",\"properties\":{" \
    "\"pack_dir\":{\"type\":\"string\",\"description\":\"Evidence pack directory (contains " \
    "manifest.json) or path to the manifest file\"}," \
    "\"policy_file\":{\"type\":\"string\",\"description\":\"JSON policy file with " \
    "receipt_keys (optional; merged with the server trusted keys)\"}," \
    "\"trust_keys_dir\":{\"type\":\"string\",\"description\":\"Directory with .hex trusted " \
    "public key files (optional)\"}," \
    "\"allow_unverified\":{\"type\":\"boolean\",\"description\":\"If true and no trusted " \
    "keys exist, returns UNVERIFIED (non-zero exit)\",\"default\":false}," \
    "\"json\":{\"type\":\"boolean\",\"description\":\"Always true: output is structured " \
    "JSON\",\"default\":true}},\"required\":[\"pack_dir\"]}}"

#define TOOL_SPEC_EXPLAIN_VERDICT \
    "{\"name\":\"explain_verdict\",\"description\":\"Translate a ZeroTrust exit code or " \
    "status into human-readable language.\"," \
    "\"inputSchema\":{\"type\":\"object\",\"properties\":{" \
    "\"exit_code\":{\"type\":\"integer\",\"description\":\"Exit code of verify-d2 / " \
    "verify-evidence-pack\"}," \
    "\"status\":{\"type\":\"string\",\"description\":\"Status: OK, UNVERIFIED, FAIL\"}}," \
    "\"oneOf\":[{\"required\":[\"exit_code\"]},{\"required\":[\"status\"]}]}}"

/* ------------------------------------------------------------------ */
/* Response builders.                                                  */
/* ------------------------------------------------------------------ */

/* Serialize the request id member back to JSON text ("null", number or
   quoted string). Positive integer ids round-trip exactly. */
static void id_to_json(const jm_value_t *id_val, char *out, size_t out_cap) {
    if (!id_val) { snprintf(out, out_cap, "null"); return; }
    switch (id_val->type) {
        case JM_NUMBER:
            if (id_val->is_uint) {
                snprintf(out, out_cap, "%llu", (unsigned long long)id_val->uint_val);
            } else if (id_val->is_neg) {
                snprintf(out, out_cap, "-%lld", (long long)id_val->uint_val);
            } else {
                /* floats/overflowed values are not preserved; emit null. */
                snprintf(out, out_cap, "null");
            }
            return;
        case JM_STRING: {
            mcp_json_t j;
            mcp_json_init(&j);
            mcp_json_put_string(&j, id_val->str_val ? id_val->str_val : "");
            if (j.buf) snprintf(out, out_cap, "%s", j.buf);
            else snprintf(out, out_cap, "null");
            mcp_json_free(&j);
            return;
        }
        default:
            snprintf(out, out_cap, "null");
            return;
    }
}

static char *error_response_text(const char *id_json, int code, const char *message) {
    mcp_json_t j;
    mcp_json_init(&j);
    mcp_json_puts(&j, "{\"jsonrpc\":\"2.0\",\"id\":");
    mcp_json_puts(&j, id_json);
    mcp_json_puts(&j, ",\"error\":{\"code\":");
    mcp_json_put_int64(&j, code);
    mcp_json_puts(&j, ",\"message\":");
    mcp_json_put_string(&j, message);
    mcp_json_puts(&j, "}}");
    char *out = j.buf ? j.buf : strdup("{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32603,\"message\":\"internal\"}}");
    j.buf = NULL;
    mcp_json_free(&j);
    return out;
}

static char *result_response_text(const char *id_json, const char *result_json) {
    mcp_json_t j;
    mcp_json_init(&j);
    mcp_json_puts(&j, "{\"jsonrpc\":\"2.0\",\"id\":");
    mcp_json_puts(&j, id_json);
    mcp_json_puts(&j, ",\"result\":");
    mcp_json_puts(&j, result_json && result_json[0] ? result_json : "{}");
    mcp_json_putc(&j, '}');
    char *out = j.buf ? j.buf : strdup("{\"jsonrpc\":\"2.0\",\"id\":null,\"result\":{}}");
    j.buf = NULL;
    mcp_json_free(&j);
    return out;
}

/* MCP tool result: {"content":[{"type":"text","text":TEXT}],"isError":BOOL} */
static char *content_result_text(const char *text, bool is_error) {
    mcp_json_t j;
    mcp_json_init(&j);
    mcp_json_puts(&j, "{\"content\":[{\"type\":\"text\",\"text\":");
    mcp_json_put_string(&j, text ? text : "");
    mcp_json_puts(&j, "}],\"isError\":");
    mcp_json_put_bool(&j, is_error);
    mcp_json_putc(&j, '}');
    char *out = j.buf ? j.buf : strdup("{}");
    j.buf = NULL;
    mcp_json_free(&j);
    return out;
}

static char *initialize_result_text(void) {
    mcp_json_t j;
    mcp_json_init(&j);
    mcp_json_puts(&j, "{\"protocolVersion\":");
    mcp_json_put_string(&j, MCP_PROTOCOL_VERSION);
    mcp_json_puts(&j, ",\"capabilities\":{\"tools\":{}},\"serverInfo\":{\"name\":");
    mcp_json_put_string(&j, MCP_SERVER_NAME);
    mcp_json_puts(&j, ",\"version\":");
    mcp_json_put_string(&j, MCP_SERVER_VERSION);
    mcp_json_puts(&j, "}}");
    char *out = j.buf ? j.buf : strdup("{}");
    j.buf = NULL;
    mcp_json_free(&j);
    return out;
}

static char *tools_list_result_text(void) {
    mcp_json_t j;
    mcp_json_init(&j);
    mcp_json_puts(&j, "{\"tools\":[");
    mcp_json_puts(&j, TOOL_SPEC_VERIFY_D2);
    mcp_json_putc(&j, ',');
    mcp_json_puts(&j, TOOL_SPEC_VERIFY_EVIDENCE_PACK);
    mcp_json_putc(&j, ',');
    mcp_json_puts(&j, TOOL_SPEC_EXPLAIN_VERDICT);
    mcp_json_puts(&j, "]}");
    char *out = j.buf ? j.buf : strdup("{\"tools\":[]}");
    j.buf = NULL;
    mcp_json_free(&j);
    return out;
}

/* ------------------------------------------------------------------ */
/* Tool dispatch (tools/call).                                          */
/* ------------------------------------------------------------------ */

int mcp_run_tool(const char *tool_name, const jm_value_t *arguments, char **out_text) {
    if (!tool_name) return -1;
    if (strcmp(tool_name, "verify_d2") == 0) {
        return mcp_tool_verify_d2(arguments, out_text);
    }
    if (strcmp(tool_name, "verify_evidence_pack") == 0) {
        return mcp_tool_verify_evidence_pack(arguments, out_text);
    }
    if (strcmp(tool_name, "explain_verdict") == 0) {
        return mcp_tool_explain_verdict(arguments, out_text);
    }
    return -1;
}

static char *handle_tools_call(const jm_value_t *params, const char *id_json) {
    const jm_value_t *name_node = jm_obj_get(params, "name");
    const char *tool_name = (name_node && name_node->type == JM_STRING && name_node->str_val)
                                ? name_node->str_val
                                : "";
    const jm_value_t *arguments = jm_obj_get(params, "arguments");
    if (arguments && arguments->type != JM_OBJECT) arguments = NULL;

    char *text = NULL;
    int rc = mcp_run_tool(tool_name, arguments, &text);
    if (rc < 0) {
        char msg[256];
        snprintf(msg, sizeof(msg), "unknown tool: %s", tool_name);
        char *resp = error_response_text(id_json, MCP_METHOD_NOT_FOUND, msg);
        free(text);
        return resp;
    }
    char *content = content_result_text(text, rc == MCP_TOOL_PARAM);
    free(text);
    char *resp = result_response_text(id_json, content);
    free(content);
    return resp;
}

/* ------------------------------------------------------------------ */
/* One message.                                                         */
/* ------------------------------------------------------------------ */

char *mcp_handle_message(const char *line) {
    if (!line) return NULL;

    size_t len = strlen(line);
    jm_value_t *root = jm_parse(line, len);
    if (!root) {
        return error_response_text("null", MCP_PARSE_ERROR, "Parse error");
    }
    if (root->type != JM_OBJECT) {
        jm_free(root);
        return error_response_text("null", MCP_INVALID_REQUEST, "Invalid Request");
    }

    const jm_value_t *id_val = jm_obj_get(root, "id");
    bool has_id = (id_val != NULL);
    char id_json[512];
    id_to_json(id_val, id_json, sizeof(id_json));

    const jm_value_t *jsonrpc_val = jm_obj_get(root, "jsonrpc");
    const jm_value_t *method_val = jm_obj_get(root, "method");
    if (!jsonrpc_val || jsonrpc_val->type != JM_STRING || strcmp(jsonrpc_val->str_val, "2.0") != 0 ||
        !method_val || method_val->type != JM_STRING) {
        jm_free(root);
        return error_response_text(has_id ? id_json : "null", MCP_INVALID_REQUEST, "Invalid Request");
    }

    const char *method = method_val->str_val;

    /* Notifications never get a response. */
    if (strcmp(method, "initialized") == 0 || strncmp(method, "notifications/", 14) == 0 || !has_id) {
        jm_free(root);
        return NULL;
    }

    const jm_value_t *params = jm_obj_get(root, "params");
    if (params && params->type != JM_OBJECT) params = NULL;

    char *response = NULL;
    if (strcmp(method, "initialize") == 0) {
        char *result = initialize_result_text();
        response = result_response_text(id_json, result);
        free(result);
    } else if (strcmp(method, "ping") == 0) {
        response = result_response_text(id_json, "{}");
    } else if (strcmp(method, "tools/list") == 0) {
        char *result = tools_list_result_text();
        response = result_response_text(id_json, result);
        free(result);
    } else if (strcmp(method, "tools/call") == 0) {
        response = handle_tools_call(params ? params : (const jm_value_t *)root, id_json);
    } else {
        char msg[256];
        snprintf(msg, sizeof(msg), "Method not found: %s", method);
        response = error_response_text(id_json, MCP_METHOD_NOT_FOUND, msg);
    }

    jm_free(root);
    return response;
}

/* ------------------------------------------------------------------ */
/* Serve loop.                                                         */
/* ------------------------------------------------------------------ */

static void trim(char *s) {
    size_t n = strlen(s);
    while (n > 0 && (s[n - 1] == '\n' || s[n - 1] == '\r' || s[n - 1] == ' ' || s[n - 1] == '\t')) s[--n] = '\0';
    size_t start = 0;
    while (s[start] == ' ' || s[start] == '\t') start++;
    if (start > 0) memmove(s, s + start, n - start + 1);
}

int mcp_serve(FILE *in, FILE *out) {
    char *line = NULL;
    size_t cap = 0;
    ssize_t n;
    while ((n = getline(&line, &cap, in)) != -1) {
        trim(line);
        if (line[0] == '\0') continue;
        char *response = mcp_handle_message(line);
        if (response) {
            fputs(response, out);
            fputc('\n', out);
            fflush(out);
            free(response);
        }
    }
    free(line);
    return 0;
}
