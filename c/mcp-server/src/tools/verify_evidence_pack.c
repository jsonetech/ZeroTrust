/* SPDX-License-Identifier: Apache-2.0 */
#include "mcpd2_tools.h"
#include "mcpd2_policy.h"
#include "mcpd2_json.h"

#include "d2note/evidence_pack.h"
#include "d2note/json_mini.h"
#include "d2note/policy.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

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

static bool is_dir(const char *path) {
    struct stat st;
    return stat(path, &st) == 0 && S_ISDIR(st.st_mode);
}

static const char *arg_string(const jm_value_t *args, const char *key) {
    const jm_value_t *v = jm_obj_get(args, key);
    return (v && v->type == JM_STRING && v->str_val) ? v->str_val : NULL;
}

static bool arg_bool(const jm_value_t *args, const char *key) {
    const jm_value_t *v = jm_obj_get(args, key);
    return v && v->type == JM_BOOL && v->bool_val;
}

static void json_take(mcp_json_t *j, char **out_text) {
    *out_text = j->buf ? j->buf : strdup("");
    j->buf = NULL;
    mcp_json_free(j);
}

/* Error payload mirroring the Java evFail shape. */
static char *ev_fail(int exit_code, const char *errors[], size_t errors_len) {
    char message[1024] = "";
    size_t pos = 0;
    for (size_t i = 0; i < errors_len && pos + 2 < sizeof(message); i++) {
        int n = snprintf(message + pos, sizeof(message) - pos, "%s%s", i ? "; " : "", errors[i]);
        if (n < 0) break;
        pos += (size_t)n;
    }

    mcp_json_t d;
    mcp_json_init(&d);
    mcp_json_put_begin_object(&d);
    mcp_json_put_member_bool(&d, "ok", false);
    mcp_json_put_member_string(&d, "status", "FAIL");
    mcp_json_put_member_uint(&d, "exit_code", (unsigned int)exit_code);
    mcp_json_put_member_string(&d, "systemId", "");
    mcp_json_put_member_string(&d, "systemVersion", "");
    mcp_json_put_member_string(&d, "retentionClass", "");
    mcp_json_put_member_size(&d, "complianceCount", 0);
    mcp_json_put_member_size(&d, "envelopeCount", 0);
    mcp_json_put_member_size(&d, "testReportCount", 0);
    mcp_json_put_member_size(&d, "outOfEnvelopeCount", 0);
    mcp_json_put_member_string(&d, "retentionSealReceiptId", "");
    mcp_json_put_member_raw(&d, "warnings", "[]");

    mcp_json_t ea;
    mcp_json_init(&ea);
    mcp_json_put_begin_array(&ea);
    for (size_t i = 0; i < errors_len; i++) {
        if (i) mcp_json_put_member_sep(&ea);
        mcp_json_put_string(&ea, errors[i]);
    }
    mcp_json_put_end_array(&ea);
    mcp_json_put_member_raw(&d, "errors", ea.buf ? ea.buf : "[]");
    mcp_json_free(&ea);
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

/* Verdict payload: ok, status, exit_code, message, details{...}. */
static char *ev_verdict_payload(const d2_evidence_verdict_t *v) {
    char details_msg[1024] = "";
    size_t pos = 0;
    if (v->errors_len > 0) {
        for (size_t i = 0; i < v->errors_len; i++) {
            int n = snprintf(details_msg + pos, sizeof(details_msg) - pos, "%s%s", i ? "; " : "", v->errors[i]);
            if (n < 0 || (size_t)n >= sizeof(details_msg) - pos) break;
            pos += (size_t)n;
        }
    } else if (v->warnings_len > 0) {
        for (size_t i = 0; i < v->warnings_len; i++) {
            int n = snprintf(details_msg + pos, sizeof(details_msg) - pos, "%s%s", i ? "; " : "", v->warnings[i]);
            if (n < 0 || (size_t)n >= sizeof(details_msg) - pos) break;
            pos += (size_t)n;
        }
    } else {
        snprintf(details_msg, sizeof(details_msg), "%s", v->status);
    }

    char message[1024];
    if (v->ok) {
        snprintf(message, sizeof(message), "OK: evidence pack verified (%s@%s)", v->system_id, v->system_version);
    } else if (v->status[0] == 'U') { /* UNVERIFIED */
        snprintf(message, sizeof(message), "UNVERIFIED: %.990s", details_msg);
    } else {
        snprintf(message, sizeof(message), "FAIL: %.990s", details_msg);
    }

    mcp_json_t d;
    mcp_json_init(&d);
    mcp_json_put_begin_object(&d);
    mcp_json_put_member_bool(&d, "ok", v->ok);
    mcp_json_put_member_string(&d, "status", v->status);
    mcp_json_put_member_uint(&d, "exit_code", (unsigned int)v->exit_code);
    mcp_json_put_member_string(&d, "systemId", v->system_id);
    mcp_json_put_member_string(&d, "systemVersion", v->system_version);
    mcp_json_put_member_string(&d, "retentionClass", v->retention_class);
    mcp_json_put_member_size(&d, "complianceCount", v->compliance_count);
    mcp_json_put_member_size(&d, "envelopeCount", v->envelope_count);
    mcp_json_put_member_size(&d, "testReportCount", v->test_report_count);
    mcp_json_put_member_size(&d, "outOfEnvelopeCount", v->out_of_envelope_count);
    mcp_json_put_member_string(&d, "retentionSealReceiptId", v->retention_seal_receipt_id);

    mcp_json_t wa;
    mcp_json_init(&wa);
    mcp_json_put_begin_array(&wa);
    for (size_t i = 0; i < v->warnings_len; i++) {
        if (i) mcp_json_put_member_sep(&wa);
        mcp_json_put_string(&wa, v->warnings[i]);
    }
    mcp_json_put_end_array(&wa);
    mcp_json_put_member_raw(&d, "warnings", wa.buf ? wa.buf : "[]");
    mcp_json_free(&wa);

    mcp_json_t ea;
    mcp_json_init(&ea);
    mcp_json_put_begin_array(&ea);
    for (size_t i = 0; i < v->errors_len; i++) {
        if (i) mcp_json_put_member_sep(&ea);
        mcp_json_put_string(&ea, v->errors[i]);
    }
    mcp_json_put_end_array(&ea);
    mcp_json_put_member_raw(&d, "errors", ea.buf ? ea.buf : "[]");
    mcp_json_free(&ea);

    mcp_json_put_member_string(&d, "message", message);
    mcp_json_put_end_object(&d);

    mcp_json_t j;
    mcp_json_init(&j);
    mcp_json_put_begin_object(&j);
    mcp_json_put_member_bool(&j, "ok", v->ok);
    mcp_json_put_member_string(&j, "status", v->status);
    mcp_json_put_member_uint(&j, "exit_code", (unsigned int)v->exit_code);
    mcp_json_put_member_string(&j, "message", message);
    mcp_json_put_member_raw(&j, "details", d.buf ? d.buf : "{}");
    mcp_json_put_end_object(&j);
    mcp_json_free(&d);

    char *out = NULL;
    json_take(&j, &out);
    return out;
}

int mcp_tool_verify_evidence_pack(const jm_value_t *args, char **out_text) {
    *out_text = NULL;
    const char *pack_dir = arg_string(args, "pack_dir");
    const char *policy_file = arg_string(args, "policy_file");
    const char *trust_keys_dir = arg_string(args, "trust_keys_dir");
    bool allow_unverified = arg_bool(args, "allow_unverified");
    (void)arg_bool(args, "json"); /* accepted for schema compatibility */

    if (!pack_dir || pack_dir[0] == '\0') {
        *out_text = strdup("verify_evidence_pack requires pack_dir (string)");
        return MCP_TOOL_PARAM;
    }

    d2note_policy_t *policy = NULL;
    bool keys_provided = false;
    if (!mcp_build_call_policy(policy_file, NULL, trust_keys_dir, &policy, &keys_provided)) {
        *out_text = ev_fail(4, (const char *[]){"out of memory building policy"}, 1);
        return MCP_TOOL_OK;
    }

    bool dir = is_dir(pack_dir);
    char *raw = NULL;
    size_t raw_len = 0;
    if (dir) {
        const char *names[2] = { "manifest.json", "evidence-pack.json" };
        for (int k = 0; k < 2; k++) {
            char full[1024];
            snprintf(full, sizeof(full), "%s/%s", pack_dir, names[k]);
            raw = read_file_all(full, &raw_len);
            if (raw) break;
        }
        if (!raw) {
            d2note_policy_free(policy);
            *out_text = ev_fail(3, (const char *[]){"manifest.json not found in evidence pack directory"}, 1);
            return MCP_TOOL_OK;
        }
    } else {
        raw = read_file_all(pack_dir, &raw_len);
        if (!raw) {
            d2note_policy_free(policy);
            char msg[1024];
            snprintf(msg, sizeof(msg), "evidence pack not readable: %s", pack_dir);
            *out_text = ev_fail(3, (const char *[]){ msg }, 1);
            return MCP_TOOL_OK;
        }
    }

    /* A separate retentionSeal.json in the pack directory takes priority over
       any seal embedded in the wrapper. Build the effective JSON the strict
       verifier consumes:
         - bare manifest  -> {"manifest":<whole file bytes>,"retentionSeal":<file>}
         - wrapped {"manifest":{..},"retentionSeal":{..}} -> keep the exact
           manifest bytes, replace the seal with the file's.
       The seal signs the EXACT manifest bytes, so they must be carried over
       byte for byte (no re-serialization). */
    char *effective = raw;
    size_t effective_len = raw_len;
    bool effective_allocated = false;
    if (dir) {
        char seal_path[1024];
        snprintf(seal_path, sizeof(seal_path), "%s/retentionSeal.json", pack_dir);
        size_t seal_len = 0;
        char *seal_raw = read_file_all(seal_path, &seal_len);
        if (seal_raw) {
            /* Exact bytes covered by the seal: the manifest member of a
               wrapper, or the whole file when the manifest is bare. */
            char *manifest_bytes = NULL;
            size_t manifest_len = d2_extract_manifest_bytes(raw, raw_len, &manifest_bytes);
            if (manifest_len == 0 || !manifest_bytes) {
                manifest_bytes = raw;
                manifest_len = raw_len;
            }
            size_t need = 16 + manifest_len + 20 + seal_len + 4;
            char *built = (char *)malloc(need);
            if (built) {
                effective_len = (size_t)snprintf(built, need, "{\"manifest\":%.*s,\"retentionSeal\":%.*s}",
                                                 (int)manifest_len, manifest_bytes,
                                                 (int)seal_len, seal_raw);
                effective = built;
                effective_allocated = true;
            }
            if (manifest_bytes != raw) free(manifest_bytes);
            free(seal_raw);
        }
    }

    size_t nkeys = 0;
    uint8_t **tkeys = policy ? d2note_policy_trusted_receipt_keys(policy, &nkeys) : NULL;

    d2_evidence_verdict_t v;
    d2_verify_evidence_pack_strict(effective, effective_len, (const uint8_t **)tkeys, nkeys,
                                   allow_unverified, &v);
    if (effective_allocated) free(effective);
    else free(raw);
    free(tkeys);

    *out_text = ev_verdict_payload(&v);
    d2note_policy_free(policy);
    return MCP_TOOL_OK;
}
