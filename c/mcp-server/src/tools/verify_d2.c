/* SPDX-License-Identifier: Apache-2.0 */
#include "mcpd2_tools.h"
#include "mcpd2_policy.h"
#include "mcpd2_json.h"

#include "d2note/bundle.h"
#include "d2note/crypto.h"
#include "d2note/json_mini.h"
#include "d2note/parser.h"
#include "d2note/policy.h"
#include "d2note/quorum.h"

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static char *read_file_all(const char *path, size_t *out_len) {
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    if (fseek(f, 0, SEEK_END) != 0) { fclose(f); return NULL; }
    long sz = ftell(f);
    if (sz < 0) { fclose(f); return NULL; }
    rewind(f);
    char *buf = (char *)malloc((size_t)sz + 1);
    if (!buf) { fclose(f); return NULL; }
    if (fread(buf, 1, (size_t)sz, f) != (size_t)sz) { free(buf); fclose(f); return NULL; }
    fclose(f);
    buf[sz] = '\0';
    *out_len = (size_t)sz;
    return buf;
}

static bool is_lowercase_hex64(const char *s) {
    if (!s || strlen(s) != 64) return false;
    for (size_t i = 0; i < 64; i++) {
        char c = s[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
    }
    return true;
}

/* Transfer ownership of the JSON buffer to *out_text. */
static void json_take(mcp_json_t *j, char **out_text) {
    *out_text = j->buf ? j->buf : strdup("");
    j->buf = NULL;
    mcp_json_free(j);
}

/* {"ok":false,"status":"FAIL","exit_code":N,"message":M,
   "details":{"ok":false,"status":"FAIL","exit_code":N,
              "cosignatures":0,"verified":0,"message":M}} */
static char *d2_fail(int exit_code, const char *message) {
    mcp_json_t d;
    mcp_json_init(&d);
    mcp_json_put_begin_object(&d);
    mcp_json_put_member_bool(&d, "ok", false);
    mcp_json_put_member_string(&d, "status", "FAIL");
    mcp_json_put_member_uint(&d, "exit_code", (unsigned int)exit_code);
    mcp_json_put_member_size(&d, "cosignatures", 0);
    mcp_json_put_member_size(&d, "verified", 0);
    mcp_json_put_member_string(&d, "message", message);
    mcp_json_put_end_object(&d);

    mcp_json_t j;
    mcp_json_init(&j);
    mcp_json_put_begin_object(&j);
    mcp_json_put_member_bool(&j, "ok", false);
    mcp_json_put_member_string(&j, "status", "FAIL");
    mcp_json_put_member_uint(&j, "exit_code", (unsigned int)exit_code);
    mcp_json_put_member_string(&j, "message", message);
    mcp_json_put_member_raw(&j, "details", d.buf ? d.buf : "{}");
    mcp_json_put_end_object(&j);
    mcp_json_free(&d);

    char *out = NULL;
    json_take(&j, &out);
    return out;
}

/* Verdict payload with the full details object (mirrors the Java Tools
   result shape: ok, status, exit_code, message, details). */
static char *d2_verdict_payload(const d2note_verdict_t *v, const d2note_note_t *note,
                                const d2note_bundle_result_t *bundle, const char *message) {
    mcp_json_t j;
    mcp_json_init(&j);
    mcp_json_put_begin_object(&j);
    mcp_json_put_member_bool(&j, "ok", v->ok);
    mcp_json_put_member_string(&j, "status", v->status ? v->status : "FAIL");
    mcp_json_put_member_uint(&j, "exit_code", (unsigned int)v->exit_code);
    mcp_json_put_member_string(&j, "message", message);

    mcp_json_t d;
    mcp_json_init(&d);
    mcp_json_put_begin_object(&d);
    mcp_json_put_member_bool(&d, "ok", v->ok);
    mcp_json_put_member_string(&d, "status", v->status ? v->status : "FAIL");
    mcp_json_put_member_uint(&d, "exit_code", (unsigned int)v->exit_code);
    if (note) {
        mcp_json_put_member_string(&d, "origin", note->origin);
        mcp_json_put_member_size(&d, "tree_size", (size_t)note->tree_size);
        char root_hex[65];
        d2note_hex_encode(note->root, 32, root_hex);
        mcp_json_put_member_string(&d, "root", root_hex);
    }
    mcp_json_put_member_size(&d, "cosignatures", v->cosignatures);
    mcp_json_put_member_size(&d, "verified", v->verified);
    mcp_json_put_member_bool(&d, "legacy", v->legacy);
    mcp_json_put_member_bool(&d, "log_verified", v->log_verified);
    if (bundle) {
        mcp_json_put_member_bool(&d, "merkle_verified", bundle->merkle_verified);
        mcp_json_put_member_bool(&d, "receipt_verified", bundle->receipt_verified);
        mcp_json_put_member_string(&d, "tsa_status", bundle->tsa_status ? bundle->tsa_status : "absent");
    }
    mcp_json_put_member_string(&d, "message", message);
    mcp_json_put_end_object(&d);

    mcp_json_put_member_raw(&j, "details", d.buf ? d.buf : "{}");
    mcp_json_put_end_object(&j);
    mcp_json_free(&d);

    char *out = NULL;
    json_take(&j, &out);
    return out;
}

static const char *arg_string(const jm_value_t *args, const char *key) {
    const jm_value_t *v = jm_obj_get(args, key);
    return (v && v->type == JM_STRING && v->str_val) ? v->str_val : NULL;
}

static bool arg_bool(const jm_value_t *args, const char *key) {
    const jm_value_t *v = jm_obj_get(args, key);
    return v && v->type == JM_BOOL && v->bool_val;
}

int mcp_tool_verify_d2(const jm_value_t *args, char **out_text) {
    *out_text = NULL;
    const char *bundle_dir = arg_string(args, "bundle_dir");
    const char *witness_keys_dir = arg_string(args, "witness_keys_dir");
    const char *policy_file = arg_string(args, "policy_file");
    bool allow_unverified = arg_bool(args, "allow_unverified");
    (void)arg_bool(args, "json"); /* accepted for schema compatibility; output is always structured */

    if (!bundle_dir || bundle_dir[0] == '\0') {
        *out_text = strdup("verify_d2 requires bundle_dir (string)");
        return MCP_TOOL_PARAM;
    }

    d2note_policy_t *policy = NULL;
    bool keys_provided = false;
    if (!mcp_build_call_policy(policy_file, witness_keys_dir, NULL, &policy, &keys_provided)) {
        *out_text = d2_fail(4, "out of memory building policy");
        return MCP_TOOL_OK;
    }

    char path[1024];

    /* checkpoint.json */
    snprintf(path, sizeof(path), "%s/checkpoint.json", bundle_dir);
    size_t cp_len = 0;
    char *cp_raw = read_file_all(path, &cp_len);
    if (!cp_raw) {
        d2note_policy_free(policy);
        *out_text = d2_fail(3, "checkpoint.json not readable");
        return MCP_TOOL_OK;
    }
    jm_value_t *cp = jm_parse(cp_raw, cp_len);
    free(cp_raw);
    if (!cp || cp->type != JM_OBJECT) {
        jm_free(cp);
        d2note_policy_free(policy);
        *out_text = d2_fail(4, "checkpoint.json must be a JSON object");
        return MCP_TOOL_OK;
    }
    const jm_value_t *r = jm_obj_get(cp, "root");
    const jm_value_t *ts = jm_obj_get(cp, "tree_size");
    const jm_value_t *li = jm_obj_get(cp, "leaf_index");
    if (!r || r->type != JM_STRING || !is_lowercase_hex64(r->str_val) ||
        !ts || ts->type != JM_NUMBER || !ts->is_uint ||
        !li || li->type != JM_NUMBER || !li->is_uint) {
        jm_free(cp);
        d2note_policy_free(policy);
        *out_text = d2_fail(4, "checkpoint.json root must be 64 lowercase hex characters and tree_size/leaf_index must be integers");
        return MCP_TOOL_OK;
    }
    uint64_t tree_size_json = ts->uint_val;
    uint64_t leaf_index_json = li->uint_val;
    jm_free(cp);

    /* root.bin */
    snprintf(path, sizeof(path), "%s/root.bin", bundle_dir);
    size_t rb_len = 0;
    char *rb = read_file_all(path, &rb_len);
    if (!rb) {
        d2note_policy_free(policy);
        *out_text = d2_fail(3, "root.bin not readable");
        return MCP_TOOL_OK;
    }
    if (rb_len != 32) {
        free(rb);
        d2note_policy_free(policy);
        *out_text = d2_fail(4, "root.bin must be exactly 32 bytes");
        return MCP_TOOL_OK;
    }
    uint8_t root_bin[32];
    memcpy(root_bin, rb, 32);
    free(rb);

    /* checkpoint.note */
    snprintf(path, sizeof(path), "%s/checkpoint.note", bundle_dir);
    size_t note_len = 0;
    char *note_text = read_file_all(path, &note_len);
    if (!note_text) {
        d2note_policy_free(policy);
        *out_text = d2_fail(3, "checkpoint.note not readable");
        return MCP_TOOL_OK;
    }

    d2note_note_t *note = NULL;
    char err[512] = "";
    if (!d2note_parse_and_process(note_text, note_len, policy, &note, err, sizeof(err))) {
        free(note_text);
        d2note_policy_free(policy);
        int code = d2note_classify_error(err);
        *out_text = d2_fail(code, err);
        return MCP_TOOL_OK;
    }
    free(note_text);

    if (note->is_legacy) {
        char msg[512];
        snprintf(msg, sizeof(msg), "legacy origin %s is not witnessed (D2 not applicable)", note->origin);
        d2note_note_free(note);
        d2note_policy_free(policy);
        *out_text = d2_fail(D2NOTE_EXIT_QUORUM, msg);
        return MCP_TOOL_OK;
    }

    /* root vs root.bin / tree_size / leaf_index */
    if (memcmp(note->root, root_bin, 32) != 0) {
        d2note_note_free(note);
        d2note_policy_free(policy);
        *out_text = d2_fail(D2NOTE_EXIT_CRYPTO, "checkpoint.note root differs from root.bin");
        return MCP_TOOL_OK;
    }
    if (note->tree_size != tree_size_json) {
        char msg[512];
        snprintf(msg, sizeof(msg), "checkpoint.note tree_size %" PRIu64 " differs from checkpoint.json %" PRIu64,
                 note->tree_size, tree_size_json);
        d2note_note_free(note);
        d2note_policy_free(policy);
        *out_text = d2_fail(D2NOTE_EXIT_CRYPTO, msg);
        return MCP_TOOL_OK;
    }
    if (leaf_index_json >= tree_size_json) {
        char msg[512];
        snprintf(msg, sizeof(msg), "checkpoint.json leaf_index %" PRIu64 " must be less than tree_size %" PRIu64,
                 leaf_index_json, tree_size_json);
        d2note_note_free(note);
        d2note_policy_free(policy);
        *out_text = d2_fail(D2NOTE_EXIT_FORMAT, msg);
        return MCP_TOOL_OK;
    }

    /* Bundle artifacts (Merkle inclusion + receipt + TSA) with the merged
       trusted receipt keys. */
    size_t nkeys = 0;
    uint8_t **tkeys = policy ? d2note_policy_trusted_receipt_keys(policy, &nkeys) : NULL;
    d2note_bundle_result_t bundle_res;
    int b_code = d2note_verify_bundle_artifacts(bundle_dir, leaf_index_json, tree_size_json, note->root,
                                                (const uint8_t **)tkeys, nkeys, &bundle_res, err, sizeof(err));
    free(tkeys);
    if (b_code != 0) {
        d2note_note_free(note);
        d2note_policy_free(policy);
        *out_text = d2_fail(b_code, err);
        return MCP_TOOL_OK;
    }

    /* Witness cosignature quorum. */
    d2note_verdict_t verdict = d2note_verify_quorum(note, policy, note->log_signature_verified,
                                                    keys_provided, allow_unverified);
    *out_text = d2_verdict_payload(&verdict, note, &bundle_res, verdict.message);

    d2note_note_free(note);
    d2note_policy_free(policy);
    return MCP_TOOL_OK;
}
