/* SPDX-License-Identifier: Apache-2.0 */
/* Tests for the C MCP server (stdio JSON-RPC 2.0), mirroring the Java MCP
   server tests: the 9 mandated vector groups, the OK cases, explain_verdict,
   the fail-closed trust rules, the startup flag parsing, and the trust-anchor
   merge. All cosignatures and retention seals are real Ed25519 signatures
   generated with libsodium from deterministic seeds (SHA-256 of fixed
   labels), exactly like the Java/TypeScript/Python fixtures. */
#include "mcpd2_server.h"
#include "mcpd2_policy.h"
#include "mcpd2_tools.h"

#include "d2note/crypto.h"
#include "d2note/json_mini.h"
#include "d2note/policy.h"

#include <sodium.h>

#include <dirent.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

/* ------------------------------------------------------------------ */
/* Counters and assertions.                                            */
/* ------------------------------------------------------------------ */

static int g_passed = 0, g_failed = 0;

static void pass(const char *id) {
    printf("PASS: %s\n", id);
    g_passed++;
}

static void fail(const char *id, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    printf("FAIL: %s: ", id);
    vprintf(fmt, ap);
    printf("\n");
    va_end(ap);
    g_failed++;
}

static void expect_int(const char *id, long long got, long long want) {
    if (got == want) pass(id);
    else fail(id, "got %lld want %lld", got, want);
}

static void expect_int_in(const char *id, long long got, const long long *want, size_t n) {
    for (size_t i = 0; i < n; i++) {
        if (got == want[i]) { pass(id); return; }
    }
    fail(id, "got %lld, want one of %lld..", got, want[0]);
}

static void expect_str(const char *id, const char *got, const char *want) {
    if (got && strcmp(got, want) == 0) pass(id);
    else fail(id, "got '%s' want '%s'", got ? got : "(null)", want);
}

static void expect_contains(const char *id, const char *got, const char *want_sub) {
    if (got && strstr(got, want_sub)) pass(id);
    else fail(id, "expected to contain '%s', got '%s'", want_sub, got ? got : "(null)");
}

static void expect_bool(const char *id, bool got, bool want) {
    if (got == want) pass(id);
    else fail(id, "got %s want %s", got ? "true" : "false", want ? "true" : "false");
}

static void expect_true(const char *id, bool cond) { expect_bool(id, cond, true); }
static void expect_false(const char *id, bool cond) { expect_bool(id, cond, false); }

/* ------------------------------------------------------------------ */
/* JSON helpers.                                                       */
/* ------------------------------------------------------------------ */

static const jm_value_t *jget(const jm_value_t *obj, const char *key) {
    return jm_obj_get(obj, key);
}

static long long jnum(const jm_value_t *obj, const char *key) {
    const jm_value_t *v = jm_obj_get(obj, key);
    if (!v || v->type != JM_NUMBER) return -1;
    long long val = (long long)v->uint_val;
    return v->is_neg ? -val : val;
}

static const char *jstr(const jm_value_t *obj, const char *key) {
    const jm_value_t *v = jm_obj_get(obj, key);
    return (v && v->type == JM_STRING && v->str_val) ? v->str_val : NULL;
}

static bool jbool(const jm_value_t *obj, const char *key) {
    const jm_value_t *v = jm_obj_get(obj, key);
    return v && v->type == JM_BOOL && v->bool_val;
}

/* First string item of a JSON array. */
static const char *jarray_str(const jm_value_t *arr, size_t index) {
    if (!arr || arr->type != JM_ARRAY || index >= arr->items_len) return NULL;
    const jm_value_t *item = arr->items[index];
    return (item && item->type == JM_STRING && item->str_val) ? item->str_val : NULL;
}

/* ------------------------------------------------------------------ */
/* Filesystem helpers.                                                 */
/* ------------------------------------------------------------------ */

static char g_tmp_root[256];

static void make_dir(const char *path) {
    mkdir(path, 0755);
}

static void write_file(const char *path, const void *data, size_t len) {
    FILE *f = fopen(path, "wb");
    if (!f) { fail("write_file", "cannot open %s", path); return; }
    fwrite(data, 1, len, f);
    fclose(f);
}

static void write_text(const char *path, const char *text) {
    write_file(path, text, strlen(text));
}

static void rm_tree(const char *path) {
    DIR *d = opendir(path);
    if (d) {
        struct dirent *ent;
        while ((ent = readdir(d)) != NULL) {
            if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) continue;
            char full[1024];
            snprintf(full, sizeof(full), "%s/%s", path, ent->d_name);
            struct stat st;
            if (stat(full, &st) == 0 && S_ISDIR(st.st_mode)) rm_tree(full);
            else remove(full);
        }
        closedir(d);
    }
    rmdir(path);
}

/* Absolute path of a fixture (bare names live under g_tmp_root). */
static const char *abs_path(char *buf, size_t cap, const char *name) {
    if (name[0] == '/') snprintf(buf, cap, "%s", name);
    else snprintf(buf, cap, "%s/%s", g_tmp_root, name);
    return buf;
}

/* ------------------------------------------------------------------ */
/* Deterministic-key fixtures (mirrors the Java Fixtures class).        */
/* ------------------------------------------------------------------ */

#define FIX_ORIGIN "zt-checkpoint-log/v1"
#define FIX_TS 1700000000ULL

static uint8_t g_root_bin[32]; /* hex "0123456789abcdef" repeated 4 times */
static char g_root_hex[65];
static char g_root_b64[64];

static uint8_t g_seed_w1[32]; /* SHA-256("test-witness-w1") */
static uint8_t g_seed_w2[32]; /* SHA-256("test-witness-w2") */
static uint8_t g_pk_w1[32];
static uint8_t g_pk_w2[32];
static char g_pk_w1_hex[65];
static char g_pk_w2_hex[65];

static size_t b64_encode(const uint8_t *data, size_t len, char *out) {
    static const char tbl[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t o = 0;
    for (size_t i = 0; i < len; i += 3) {
        uint32_t v = (uint32_t)data[i] << 16;
        if (i + 1 < len) v |= (uint32_t)data[i + 1] << 8;
        if (i + 2 < len) v |= (uint32_t)data[i + 2];
        out[o++] = tbl[(v >> 18) & 63];
        out[o++] = tbl[(v >> 12) & 63];
        out[o++] = (i + 1 < len) ? tbl[(v >> 6) & 63] : '=';
        out[o++] = (i + 2 < len) ? tbl[v & 63] : '=';
    }
    out[o] = '\0';
    return o;
}

static void seed_from_label(uint8_t seed[32], const char *label) {
    crypto_hash_sha256(seed, (const unsigned char *)label, (unsigned long long)strlen(label));
}

static void fixtures_init(void) {
    static const uint8_t pattern[8] = { 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef };
    for (int i = 0; i < 32; i++) g_root_bin[i] = pattern[i % 8];
    d2note_hex_encode(g_root_bin, 32, g_root_hex);
    b64_encode(g_root_bin, 32, g_root_b64);

    seed_from_label(g_seed_w1, "test-witness-w1");
    seed_from_label(g_seed_w2, "test-witness-w2");
    uint8_t sk[64];
    crypto_sign_seed_keypair(g_pk_w1, sk, g_seed_w1);
    crypto_sign_seed_keypair(g_pk_w2, sk, g_seed_w2);
    d2note_hex_encode(g_pk_w1, 32, g_pk_w1_hex);
    d2note_hex_encode(g_pk_w2, 32, g_pk_w2_hex);
}

/* Canonical note text: origin \n 3 \n root_b64 \n */
static size_t canonical_text(char *out, size_t cap, const char *origin) {
    return (size_t)snprintf(out, cap, "%s\n3\n%s\n", origin, g_root_b64);
}

/* Build one cosignature payload (76 B: key_id[4] || ts[8] || sig[64]). */
static void cosig_payload(uint8_t out[76], const char *wid, const uint8_t seed[32],
                          const char *canonical, size_t canon_len, bool corrupt) {
    uint8_t sk[64], pk[32];
    crypto_sign_seed_keypair(pk, sk, seed);
    uint8_t kid[4];
    d2note_derive_key_id(wid, strlen(wid), D2NOTE_TYPE_ED25519, pk, 32, kid);
    size_t msg_len = 0;
    uint8_t *msg = d2note_build_cosig_message(FIX_TS, (const uint8_t *)canonical, canon_len, &msg_len);
    unsigned long long siglen = 0;
    uint8_t sig[64];
    crypto_sign_detached(sig, &siglen, msg, (unsigned long long)msg_len, sk);
    free(msg);
    if (corrupt) sig[0] ^= 0xFF;
    memcpy(out, kid, 4);
    for (int i = 0; i < 8; i++) out[4 + i] = (uint8_t)((FIX_TS >> (56 - 8 * i)) & 0xFF);
    memcpy(out + 12, sig, 64);
}

enum { NOTE_ZERO, NOTE_REAL, NOTE_TAMPERED };

/* Build a D2 note with two cosignature lines for witnesses w1/w2. */
static char *build_note(const char *origin, int mode) {
    char canon[512];
    size_t canon_len = canonical_text(canon, sizeof(canon), origin);

    char b64s[2][256];
    const char *wids[2] = { "w1", "w2" };
    const uint8_t *seeds[2] = { g_seed_w1, g_seed_w2 };
    for (int w = 0; w < 2; w++) {
        uint8_t payload[76];
        if (mode == NOTE_ZERO) {
            memset(payload, 0, sizeof(payload));
        } else {
            cosig_payload(payload, wids[w], seeds[w], canon, canon_len, mode == NOTE_TAMPERED);
        }
        b64_encode(payload, 76, b64s[w]);
    }

    char *note = (char *)malloc(2048);
    if (!note) return NULL;
    snprintf(note, 2048, "%s\n3\n%s\n\n"
                         "\xe2\x80\x94 w1 %s\n"
                         "\xe2\x80\x94 w2 %s\n",
             origin, g_root_b64, b64s[0], b64s[1]);
    return note;
}

/* Bundle directory: checkpoint.json + root.bin + checkpoint.note. */
static void make_bundle(const char *dir, const char *note) {
    char base[1024];
    abs_path(base, sizeof(base), dir);
    make_dir(base);
    char path[1200];
    char cp[512];
    snprintf(cp, sizeof(cp), "{\"root\":\"%s\",\"tree_size\":3,\"leaf_index\":0}", g_root_hex);
    snprintf(path, sizeof(path), "%s/checkpoint.json", base);
    write_text(path, cp);
    snprintf(path, sizeof(path), "%s/root.bin", base);
    write_file(path, g_root_bin, 32);
    snprintf(path, sizeof(path), "%s/checkpoint.note", base);
    write_text(path, note);
}

/* Bare manifest fixture (single-line JSON, exactly the bytes the seal signs). */
static const char *MANIFEST_JSON =
    "{\"schemaVersion\":\"1.0\",\"system\":{\"systemId\":\"test-system\",\"version\":\"1.0\","
    "\"name\":\"Test System\",\"role\":\"provider\",\"riskTier\":\"minimal\","
    "\"retentionClass\":\"six_months\"},\"retention\":{\"systemId\":\"test-system\","
    "\"retentionClass\":\"six_months\",\"minRetainUntilUnix\":2000000000},"
    "\"retentionSealReceiptId\":\"seal-1\",\"complianceArticles\":[\"art.9\"],"
    "\"envelopes\":[],\"testReports\":[],\"exportedAtUnix\":1700000000}";

/* Real Ed25519 retention seal over the canonical manifest bytes. */
static char *seal_json_for(const uint8_t *manifest, size_t mlen, const uint8_t seed[32]) {
    uint8_t sk[64], pk[32];
    crypto_sign_seed_keypair(pk, sk, seed);

    uint8_t pub_hash[32];
    crypto_hash_sha256(pub_hash, pk, 32);
    char kid_hex[17];
    d2note_hex_encode(pub_hash, 8, kid_hex);

    uint8_t mhash[32];
    crypto_hash_sha256(mhash, manifest, (unsigned long long)mlen);
    char mhash_hex[65];
    d2note_hex_encode(mhash, 32, mhash_hex);

    static const char dom[] = "nexus-acp/receipt/v1.2"; /* sizeof includes the NUL */
    size_t msg_len = sizeof(dom) + mlen;
    uint8_t *msg = (uint8_t *)malloc(msg_len);
    if (!msg) return NULL;
    memcpy(msg, dom, sizeof(dom));
    memcpy(msg + sizeof(dom), manifest, mlen);
    unsigned long long siglen = 0;
    uint8_t sig[64];
    crypto_sign_detached(sig, &siglen, msg, (unsigned long long)msg_len, sk);
    free(msg);

    char pk_hex[65], sig_hex[129];
    d2note_hex_encode(pk, 32, pk_hex);
    d2note_hex_encode(sig, 64, sig_hex);

    char *seal = (char *)malloc(512);
    if (!seal) return NULL;
    snprintf(seal, 512,
             "{\"receiptId\":\"seal-1\",\"alg\":\"Ed25519\",\"kid\":\"%s\","
             "\"payloadSha256\":\"%s\",\"publicKeyHex\":\"%s\",\"signatureHex\":\"%s\"}",
             kid_hex, mhash_hex, pk_hex, sig_hex);
    return seal;
}

/* Write an evidence pack directory: manifest.json (+ optional retentionSeal.json). */
static void make_pack(const char *dir, const char *seal_json) {
    char base[1024];
    abs_path(base, sizeof(base), dir);
    make_dir(base);
    char path[1200];
    snprintf(path, sizeof(path), "%s/manifest.json", base);
    write_text(path, MANIFEST_JSON);
    if (seal_json) {
        snprintf(path, sizeof(path), "%s/retentionSeal.json", base);
        write_text(path, seal_json);
    }
}

static void write_keys_dir(const char *dir, const char *w1_hex, const char *w2_hex) {
    char base[1024];
    abs_path(base, sizeof(base), dir);
    make_dir(base);
    char path[1200];
    if (w1_hex) {
        snprintf(path, sizeof(path), "%s/w1.hex", base);
        write_text(path, w1_hex);
    }
    if (w2_hex) {
        snprintf(path, sizeof(path), "%s/w2.hex", base);
        write_text(path, w2_hex);
    }
}

/* ------------------------------------------------------------------ */
/* Server trust configuration helpers (ServerConfig equivalent).        */
/* ------------------------------------------------------------------ */

static void server_reset(void) {
    mcp_server_config_reset();
}

static void server_add_key(const uint8_t pub[32]) {
    if (g_trusted_keys_len >= MCP_MAX_TRUSTED_KEYS) return;
    uint8_t *copy = (uint8_t *)malloc(32);
    if (!copy) return;
    memcpy(copy, pub, 32);
    g_trusted_keys[g_trusted_keys_len++] = copy;
}

/* ------------------------------------------------------------------ */
/* Tool-level helpers.                                                 */
/* ------------------------------------------------------------------ */

/* Parse a fixture arguments JSON object (never NULL on the happy path). */
static jm_value_t *args_from(const char *json) {
    jm_value_t *v = jm_parse(json, strlen(json));
    if (!v) fail("args_from", "fixture args JSON invalid: %s", json);
    return v;
}

/* Run a tool and parse its JSON payload. want_rc: expected tool status.
   Returns the parsed payload (caller frees) or NULL. */
static jm_value_t *run_tool(int (*fn)(const jm_value_t *, char **), const char *args_json,
                            const char *id, int want_rc) {
    char *text = NULL;
    int rc = fn(args_json ? args_from(args_json) : NULL, &text);
    if (rc != want_rc) {
        fail(id, "tool status got %d want %d (text: %s)", rc, want_rc, text ? text : "(null)");
        free(text);
        return NULL;
    }
    jm_value_t *payload = jm_parse(text, strlen(text));
    if (!payload) {
        fail(id, "payload is not JSON: %s", text ? text : "(null)");
        free(text);
        return NULL;
    }
    free(text);
    return payload;
}

static void expect_payload(const char *id, jm_value_t *p, bool ok, const char *status, long long exit_code) {
    if (!p) return;
    char sub[128];
    snprintf(sub, sizeof(sub), "%s_ok", id);
    expect_bool(sub, jbool(p, "ok"), ok);
    snprintf(sub, sizeof(sub), "%s_status", id);
    expect_str(sub, jstr(p, "status"), status);
    snprintf(sub, sizeof(sub), "%s_exit", id);
    expect_int(sub, jnum(p, "exit_code"), exit_code);
    jm_free(p);
}

/* ------------------------------------------------------------------ */
/* JSON-RPC helpers.                                                   */
/* ------------------------------------------------------------------ */

static jm_value_t *rpc(const char *line, const char *id) {
    char *resp = mcp_handle_message(line);
    if (!resp) {
        fail(id, "expected a response, got notification/NULL");
        return NULL;
    }
    jm_value_t *root = jm_parse(resp, strlen(resp));
    if (!root) {
        fail(id, "response is not JSON: %s", resp);
        free(resp);
        return NULL;
    }
    free(resp);
    return root;
}

static void expect_rpc_null(const char *id, const char *line) {
    char *resp = mcp_handle_message(line);
    if (!resp) pass(id);
    else {
        fail(id, "expected no response, got: %s", resp);
        free(resp);
    }
}

static void expect_rpc_error(const char *id, const char *line, long long code) {
    jm_value_t *root = rpc(line, id);
    if (!root) return;
    char sub[128];
    snprintf(sub, sizeof(sub), "%s_code", id);
    expect_int(sub, jnum(jget(root, "error"), "code"), code);
    jm_free(root);
}

/* Parse result.content[0].text of a tools/call response. On success sets
   *is_error and *text_out (malloc) and returns the response root. */
static jm_value_t *rpc_content(jm_value_t *root, const char *id, bool *is_error, char **text_out) {
    *text_out = NULL;
    const jm_value_t *result = jget(root, "result");
    if (!result || result->type != JM_OBJECT) {
        fail(id, "missing result object");
        return NULL;
    }
    *is_error = jbool(result, "isError");
    const jm_value_t *content = jget(result, "content");
    if (!content || content->type != JM_ARRAY || content->items_len < 1) {
        fail(id, "missing content array");
        return NULL;
    }
    const jm_value_t *item = content->items[0];
    const char *text = jstr(item, "text");
    if (!text) {
        fail(id, "missing content[0].text");
        return NULL;
    }
    if (strcmp(jstr(item, "type") ? jstr(item, "type") : "", "text") != 0) {
        fail(id, "content[0].type is not 'text'");
        return NULL;
    }
    *text_out = strdup(text);
    return root;
}

static jm_value_t *rpc_tool_payload(const char *id, const char *line, bool *is_error) {
    jm_value_t *root = rpc(line, id);
    if (!root) return NULL;
    char *text = NULL;
    if (!rpc_content(root, id, is_error, &text)) {
        jm_free(root);
        return NULL;
    }
    jm_value_t *payload = jm_parse(text, strlen(text));
    if (!payload) {
        fail(id, "content text is not a JSON payload: %s", text);
        free(text);
        jm_free(root);
        return NULL;
    }
    free(text);
    jm_free(root);
    return payload;
}

/* ------------------------------------------------------------------ */
/* Group 1: no trusted keys + valid note with cosignatures -> exit 17. */
/* ------------------------------------------------------------------ */

static void test_group1_no_keys_exit17(void) {
    server_reset();
    char *note = build_note(FIX_ORIGIN, NOTE_ZERO);
    make_bundle("bundle_g1", note);
    free(note);
    char dir[1024];
    abs_path(dir, sizeof(dir), "bundle_g1");
    char args[1200];
    snprintf(args, sizeof(args), "{\"bundle_dir\":\"%s\"}", dir);

    jm_value_t *p = run_tool(mcp_tool_verify_d2, args, "g1_run", MCP_TOOL_OK);
    expect_payload("g1", p, false, "FAIL", 17);
}

/* Group 2: allow_unverified without trusted keys -> UNVERIFIED, exit 17. */
static void test_group2_allow_unverified(void) {
    server_reset();

    char *note = build_note(FIX_ORIGIN, NOTE_ZERO);
    make_bundle("bundle_g2", note);
    free(note);
    char dir[1024];
    abs_path(dir, sizeof(dir), "bundle_g2");
    char args[1200];
    snprintf(args, sizeof(args), "{\"bundle_dir\":\"%s\",\"allow_unverified\":true}", dir);
    jm_value_t *p = run_tool(mcp_tool_verify_d2, args, "g2_d2_run", MCP_TOOL_OK);
    expect_payload("g2_d2", p, false, "UNVERIFIED", 17);

    /* Evidence pack: allow_unverified with no keys -> UNVERIFIED 18. */
    make_pack("pack_g2", NULL);
    char pack[1024];
    abs_path(pack, sizeof(pack), "pack_g2");
    snprintf(args, sizeof(args), "{\"pack_dir\":\"%s\",\"allow_unverified\":true}", pack);
    p = run_tool(mcp_tool_verify_evidence_pack, args, "g2_pack_run", MCP_TOOL_OK);
    expect_payload("g2_pack", p, false, "UNVERIFIED", 18);
}

/* Group 3: policy LogVkey for origin, note lacks log signature -> exit 18. */
static void test_group3_logvkey_exit18(void) {
    server_reset();

    static const char *LOGVKEY_ORIGIN = "custom-log/v1"; /* strlen == 13 */
    uint8_t kid[4];
    d2note_derive_key_id(LOGVKEY_ORIGIN, strlen(LOGVKEY_ORIGIN), D2NOTE_TYPE_LOG, g_pk_w1, 32, kid);
    char kid_hex[9];
    d2note_hex_encode(kid, 4, kid_hex);

    char policy_path[1024];
    abs_path(policy_path, sizeof(policy_path), "policy_g3.json");
    char policy[1024];
    snprintf(policy, sizeof(policy),
             "{\"logs\":[{\"origin\":\"%s\",\"key_id\":\"%s\",\"public_key\":\"%s\"}]}",
             LOGVKEY_ORIGIN, kid_hex, g_pk_w1_hex);
    write_text(policy_path, policy);

    char *note = build_note(LOGVKEY_ORIGIN, NOTE_ZERO);
    make_bundle("bundle_g3", note);
    free(note);

    char dir[1024];
    abs_path(dir, sizeof(dir), "bundle_g3");
    char args[1600];
    snprintf(args, sizeof(args), "{\"bundle_dir\":\"%.700s\",\"policy_file\":\"%.700s\"}", dir, policy_path);

    jm_value_t *p = run_tool(mcp_tool_verify_d2, args, "g3_run", MCP_TOOL_OK);
    expect_payload("g3", p, false, "FAIL", 18);
}

/* Group 4: fabricated evidence pack -> exit 10 or 18, never 0. */
static void test_group4_fabricated_pack(void) {
    server_reset();

    make_pack("pack_g4", NULL);
    char base[1024];
    abs_path(base, sizeof(base), "pack_g4");

    /* Fabricated seal: valid shape, trusted key id, but garbage kid/hash/signature. */
    char seal[512];
    snprintf(seal, sizeof(seal),
             "{\"receiptId\":\"seal-1\",\"alg\":\"Ed25519\","
             "\"kid\":\"0000000000000000\","
             "\"payloadSha256\":\"0000000000000000000000000000000000000000000000000000000000000000\","
             "\"publicKeyHex\":\"%s\","
             "\"signatureHex\":\"0000000000000000000000000000000000000000000000000000000000000000"
             "0000000000000000000000000000000000000000000000000000000000000000\"}",
             g_pk_w1_hex);
    char seal_path[1200];
    snprintf(seal_path, sizeof(seal_path), "%s/retentionSeal.json", base);
    write_text(seal_path, seal);

    write_keys_dir("keys_g4", g_pk_w1_hex, NULL);
    char keys[1024];
    abs_path(keys, sizeof(keys), "keys_g4");

    char args[2200];
    snprintf(args, sizeof(args), "{\"pack_dir\":\"%s\",\"trust_keys_dir\":\"%s\"}", base, keys);
    jm_value_t *p = run_tool(mcp_tool_verify_evidence_pack, args, "g4_run", MCP_TOOL_OK);
    if (p) {
        long long code = jnum(p, "exit_code");
        const long long allowed[] = { 10, 18 };
        expect_int_in("g4_exit_never_zero", code, allowed, 2);
        expect_false("g4_not_ok", jbool(p, "ok"));
        jm_free(p);
    }
}

/* Group 5: tampered manifest (one byte modified after sealing) -> exit 10. */
static void test_group5_tampered_manifest(void) {
    server_reset();

    make_pack("pack_g5", NULL);
    char base[1024];
    abs_path(base, sizeof(base), "pack_g5");

    char *seal = seal_json_for((const uint8_t *)MANIFEST_JSON, strlen(MANIFEST_JSON), g_seed_w1);
    char seal_path[1200];
    snprintf(seal_path, sizeof(seal_path), "%s/retentionSeal.json", base);
    write_text(seal_path, seal);
    free(seal);

    /* Flip one byte of the sealed manifest: "art.9" -> "art.8". */
    char manifest[2048];
    snprintf(manifest, sizeof(manifest), "%s", MANIFEST_JSON);
    char *hit = strstr(manifest, "art.9");
    if (!hit) {
        fail("g5_fixture", "manifest fixture must contain \"art.9\"");
        return;
    }
    hit[4] = '8';
    char manifest_path[1200];
    snprintf(manifest_path, sizeof(manifest_path), "%s/manifest.json", base);
    write_text(manifest_path, manifest);

    write_keys_dir("keys_g5", g_pk_w1_hex, NULL);
    char keys[1024];
    abs_path(keys, sizeof(keys), "keys_g5");

    char args[2200];
    snprintf(args, sizeof(args), "{\"pack_dir\":\"%s\",\"trust_keys_dir\":\"%s\"}", base, keys);
    jm_value_t *p = run_tool(mcp_tool_verify_evidence_pack, args, "g5_run", MCP_TOOL_OK);
    expect_payload("g5", p, false, "FAIL", 10);
}

/* Group 6: OK cases -> exit 0, ok true. */
static void test_group6_ok_cases(void) {
    server_reset();

    /* 6a: real cosignatures + matching witness keys dir -> OK/0. */
    char *note = build_note(FIX_ORIGIN, NOTE_REAL);
    make_bundle("bundle_g6", note);
    free(note);
    write_keys_dir("keys_g6", g_pk_w1_hex, g_pk_w2_hex);
    char dir[1024], keys[1024];
    abs_path(dir, sizeof(dir), "bundle_g6");
    abs_path(keys, sizeof(keys), "keys_g6");

    char args[2200];
    snprintf(args, sizeof(args), "{\"bundle_dir\":\"%s\",\"witness_keys_dir\":\"%s\"}", dir, keys);
    jm_value_t *p = run_tool(mcp_tool_verify_d2, args, "g6a_run", MCP_TOOL_OK);
    expect_payload("g6a", p, true, "OK", 0);

    /* 6b: per-call policy file with matching witnesses -> OK/0, verified == 2. */
    char policy_path[1024];
    abs_path(policy_path, sizeof(policy_path), "policy_g6.json");
    char policy[1200];
    snprintf(policy, sizeof(policy),
             "{\"witnesses\":[{\"name\":\"w1\",\"operator\":\"org-a\",\"vkey\":\"%s\"},"
             "{\"name\":\"w2\",\"operator\":\"org-b\",\"vkey\":\"%s\"}]}",
             g_pk_w1_hex, g_pk_w2_hex);
    write_text(policy_path, policy);
    snprintf(args, sizeof(args), "{\"bundle_dir\":\"%s\",\"policy_file\":\"%s\"}", dir, policy_path);
    p = run_tool(mcp_tool_verify_d2, args, "g6b_run", MCP_TOOL_OK);
    if (p) {
        expect_bool("g6b_ok", jbool(p, "ok"), true);
        expect_str("g6b_status", jstr(p, "status"), "OK");
        expect_int("g6b_exit", jnum(p, "exit_code"), 0);
        const jm_value_t *details = jget(p, "details");
        expect_int("g6b_verified_2", jnum(details, "verified"), 2);
        jm_free(p);
    }

    /* 6c: real retention seal + matching trust keys dir -> OK/0. */
    make_pack("pack_g6", NULL);
    char base[1024];
    abs_path(base, sizeof(base), "pack_g6");
    char *seal = seal_json_for((const uint8_t *)MANIFEST_JSON, strlen(MANIFEST_JSON), g_seed_w1);
    char seal_path[1200];
    snprintf(seal_path, sizeof(seal_path), "%s/retentionSeal.json", base);
    write_text(seal_path, seal);
    free(seal);
    write_keys_dir("keys_g6pack", g_pk_w1_hex, NULL);
    char pack_keys[1024];
    abs_path(pack_keys, sizeof(pack_keys), "keys_g6pack");

    snprintf(args, sizeof(args), "{\"pack_dir\":\"%s\",\"trust_keys_dir\":\"%s\"}", base, pack_keys);
    p = run_tool(mcp_tool_verify_evidence_pack, args, "g6c_run", MCP_TOOL_OK);
    expect_payload("g6c", p, true, "OK", 0);

    /* 6d: server-side --trusted-key anchors authenticate the seal with no
       per-call trust source -> OK/0. */
    server_reset();
    server_add_key(g_pk_w1);
    snprintf(args, sizeof(args), "{\"pack_dir\":\"%s\"}", base);
    p = run_tool(mcp_tool_verify_evidence_pack, args, "g6d_run", MCP_TOOL_OK);
    expect_payload("g6d", p, true, "OK", 0);
}

/* Group 7: fail-open guard and trust-anchor rules. */
static void test_group7_fail_open_guard(void) {
    server_reset();

    /* 7a: keys provided but no cosignature verifies -> FAIL 17 even with
       allow_unverified=true (A3 fail-open guard). */
    char *note = build_note(FIX_ORIGIN, NOTE_TAMPERED);
    make_bundle("bundle_g7", note);
    free(note);
    write_keys_dir("keys_g7", g_pk_w1_hex, g_pk_w2_hex);
    char dir[1024], keys[1024];
    abs_path(dir, sizeof(dir), "bundle_g7");
    abs_path(keys, sizeof(keys), "keys_g7");

    char args[2200];
    snprintf(args, sizeof(args),
             "{\"bundle_dir\":\"%s\",\"witness_keys_dir\":\"%s\",\"allow_unverified\":true}", dir, keys);
    jm_value_t *p = run_tool(mcp_tool_verify_d2, args, "g7a_run", MCP_TOOL_OK);
    expect_payload("g7a", p, false, "FAIL", 17);

    /* 7b: server --trusted-key anchors are receipt keys, never cosignature
       witnesses: alone they can never make verify_d2 return OK/0. */
    server_reset();
    server_add_key(g_pk_w1);
    note = build_note(FIX_ORIGIN, NOTE_REAL);
    make_bundle("bundle_g7b", note);
    free(note);
    char dir7b[1024];
    abs_path(dir7b, sizeof(dir7b), "bundle_g7b");
    snprintf(args, sizeof(args), "{\"bundle_dir\":\"%s\"}", dir7b);
    p = run_tool(mcp_tool_verify_d2, args, "g7b_run", MCP_TOOL_OK);
    expect_payload("g7b", p, false, "FAIL", 17);

    /* 7c: invalid per-call policy file is ignored; fail-closed is preserved. */
    server_reset();
    char bad_policy[1024];
    abs_path(bad_policy, sizeof(bad_policy), "bad_policy_g7.json");
    write_text(bad_policy, "this is not json");
    note = build_note(FIX_ORIGIN, NOTE_ZERO);
    make_bundle("bundle_g7c", note);
    free(note);
    char dir7c[1024];
    abs_path(dir7c, sizeof(dir7c), "bundle_g7c");
    snprintf(args, sizeof(args), "{\"bundle_dir\":\"%s\",\"policy_file\":\"%s\"}", dir7c, bad_policy);
    p = run_tool(mcp_tool_verify_d2, args, "g7c_run", MCP_TOOL_OK);
    expect_payload("g7c", p, false, "FAIL", 17);

    /* 7d: legacy origin -> exit 17. */
    server_reset();
    note = build_note("nexus-zt.tlog/v1/legacy", NOTE_ZERO);
    make_bundle("bundle_g7d", note);
    free(note);
    char dir7d[1024];
    abs_path(dir7d, sizeof(dir7d), "bundle_g7d");
    snprintf(args, sizeof(args), "{\"bundle_dir\":\"%s\"}", dir7d);
    p = run_tool(mcp_tool_verify_d2, args, "g7d_run", MCP_TOOL_OK);
    expect_payload("g7d", p, false, "FAIL", 17);

    /* 7e: regression - witness-dir merge must not drop server receipt keys
       (d2note_policy_merge_witness_dir merges in place, so anchors survive). */
    server_reset();
    server_add_key(g_pk_w1);
    write_keys_dir("keys_g7e", NULL, g_pk_w2_hex);
    char keys7e[1024];
    abs_path(keys7e, sizeof(keys7e), "keys_g7e");
    d2note_policy_t *policy = NULL;
    bool keys_provided = false;
    if (!mcp_build_call_policy(NULL, keys7e, NULL, &policy, &keys_provided)) {
        fail("g7e_build", "mcp_build_call_policy failed");
        return;
    }
    expect_true("g7e_keys_provided", keys_provided);
    if (policy) {
        bool witness_w2 = false;
        for (size_t i = 0; i < policy->witnesses_len; i++) {
            if (strcmp(policy->witnesses[i].name, "w2") == 0) witness_w2 = true;
        }
        expect_true("g7e_witness_merged", witness_w2);
        size_t nkeys = 0;
        uint8_t **tkeys = d2note_policy_trusted_receipt_keys(policy, &nkeys);
        bool has_w1 = false;
        for (size_t i = 0; i < nkeys; i++) {
            if (memcmp(tkeys[i], g_pk_w1, 32) == 0) has_w1 = true;
        }
        for (size_t i = 0; i < nkeys; i++) free(tkeys[i]);
        free(tkeys);
        expect_true("g7e_server_receipt_key_survives", has_w1);
        d2note_policy_free(policy);
    }

    /* 7f: missing bundle_dir -> param error (isError path). */
    server_reset();
    char *text = NULL;
    int rc = mcp_tool_verify_d2(NULL, &text);
    expect_int("g7f_status", rc, MCP_TOOL_PARAM);
    expect_contains("g7f_message", text ? text : "", "bundle_dir");
    free(text);
}

/* Extra tool-level edge cases from the Java suite. */
static void test_tool_edges(void) {
    server_reset();

    /* Unreadable bundle -> exit 3. */
    char args[1200];
    snprintf(args, sizeof(args), "{\"bundle_dir\":\"%s/does-not-exist\"}", g_tmp_root);
    jm_value_t *p = run_tool(mcp_tool_verify_d2, args, "edge_d2_read_run", MCP_TOOL_OK);
    expect_payload("edge_d2_read", p, false, "FAIL", 3);

    /* Empty evidence pack dir (no manifest.json) -> exit 3. */
    char empty_dir[1024];
    abs_path(empty_dir, sizeof(empty_dir), "empty_pack");
    make_dir(empty_dir);
    snprintf(args, sizeof(args), "{\"pack_dir\":\"%s\"}", empty_dir);
    p = run_tool(mcp_tool_verify_evidence_pack, args, "edge_pack_read_run", MCP_TOOL_OK);
    expect_payload("edge_pack_read", p, false, "FAIL", 3);

    /* Evidence pack with a valid seal but no trust keys anywhere -> exit 18. */
    make_pack("pack_edge", NULL);
    char *seal = seal_json_for((const uint8_t *)MANIFEST_JSON, strlen(MANIFEST_JSON), g_seed_w1);
    char seal_path[1200];
    snprintf(seal_path, sizeof(seal_path), "%s/pack_edge/retentionSeal.json", g_tmp_root);
    write_text(seal_path, seal);
    free(seal);
    char base[1024];
    abs_path(base, sizeof(base), "pack_edge");
    snprintf(args, sizeof(args), "{\"pack_dir\":\"%s\"}", base);
    p = run_tool(mcp_tool_verify_evidence_pack, args, "edge_pack_no_keys_run", MCP_TOOL_OK);
    expect_payload("edge_pack_no_keys", p, false, "FAIL", 18);

    /* Missing pack_dir -> param error. */
    char *text = NULL;
    int rc = mcp_tool_verify_evidence_pack(NULL, &text);
    expect_int("edge_pack_param_status", rc, MCP_TOOL_PARAM);
    expect_contains("edge_pack_param_message", text ? text : "", "pack_dir");
    free(text);
}

/* ------------------------------------------------------------------ */
/* Group 8: explain_verdict.                                           */
/* ------------------------------------------------------------------ */

static void explain_one(const char *id, const char *args_json, const char *want_sub) {
    jm_value_t *args = args_from(args_json);
    char *text = NULL;
    int rc = mcp_tool_explain_verdict(args, &text);
    jm_free(args);
    if (rc != MCP_TOOL_OK) {
        fail(id, "explain_verdict status got %d want %d", rc, MCP_TOOL_OK);
        free(text);
        return;
    }
    expect_contains(id, text ? text : "", want_sub);
    free(text);
}

static void test_group8_explain_verdict(void) {
    server_reset();

    explain_one("g8_code_0", "{\"exit_code\":0}", "0");
    explain_one("g8_code_10", "{\"exit_code\":10}", "10");
    explain_one("g8_code_17", "{\"exit_code\":17}", "17");
    explain_one("g8_code_18", "{\"exit_code\":18}", "18");
    explain_one("g8_status_unverified", "{\"status\":\"UNVERIFIED\"}", "UNVERIFIED");
    explain_one("g8_status_ok", "{\"status\":\"OK\"}", "OK");
    explain_one("g8_status_fail", "{\"status\":\"FAIL\"}", "FAIL");
    explain_one("g8_unknown_status", "{\"status\":\"WEIRD\"}", "Unknown status");

    /* Missing input -> param error. */
    char *text = NULL;
    int rc = mcp_tool_explain_verdict(args_from("{}"), &text);
    expect_int("g8_missing_status", rc, MCP_TOOL_PARAM);
    expect_contains("g8_missing_message", text ? text : "", "requires");
    free(text);
}

/* ------------------------------------------------------------------ */
/* Group 9: JSON-RPC protocol layer.                                   */
/* ------------------------------------------------------------------ */

static void test_group9_protocol(void) {
    server_reset();

    /* initialize */
    {
        jm_value_t *root = rpc("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{}}",
                               "g9_initialize");
        if (root) {
            expect_int("g9_initialize_id", jnum(root, "id"), 1);
            const jm_value_t *result = jget(root, "result");
            expect_str("g9_initialize_protocol", jstr(result, "protocolVersion"), "2024-11-05");
            const jm_value_t *tools = jget(jget(result, "capabilities"), "tools");
            expect_true("g9_initialize_capabilities", tools && tools->type == JM_OBJECT);
            expect_str("g9_initialize_server_name", jstr(jget(result, "serverInfo"), "name"), "zerotrust-d2-mcp");
            expect_str("g9_initialize_server_version", jstr(jget(result, "serverInfo"), "version"), "0.1.0");
            jm_free(root);
        }
    }

    /* notifications silenced */
    expect_rpc_null("g9_notification_initialized",
                    "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}");
    expect_rpc_null("g9_notification_initialized_plain", "{\"jsonrpc\":\"2.0\",\"method\":\"initialized\"}");
    expect_rpc_null("g9_notification_no_id", "{\"jsonrpc\":\"2.0\",\"method\":\"no/such/method\"}");

    /* ping -> {} */
    {
        jm_value_t *root = rpc("{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"ping\"}", "g9_ping");
        if (root) {
            const jm_value_t *result = jget(root, "result");
            expect_true("g9_ping_result_object", result && result->type == JM_OBJECT);
            expect_int("g9_ping_result_empty", result ? (long long)result->members_len : -1, 0);
            jm_free(root);
        }
    }

    /* tools/list -> 3 tools with schemas */
    {
        jm_value_t *root = rpc("{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/list\"}", "g9_tools_list");
        if (root) {
            const jm_value_t *tools = jget(jget(root, "result"), "tools");
            expect_true("g9_tools_list_array", tools && tools->type == JM_ARRAY);
            if (tools && tools->type == JM_ARRAY) {
                expect_int("g9_tools_list_count", (long long)tools->items_len, 3);
                expect_str("g9_tools_list_name_0", jstr(tools->items[0], "name"), "verify_d2");
                expect_str("g9_tools_list_name_1", jstr(tools->items[1], "name"), "verify_evidence_pack");
                expect_str("g9_tools_list_name_2", jstr(tools->items[2], "name"), "explain_verdict");
                for (size_t i = 0; i < tools->items_len; i++) {
                    char id[64];
                    const jm_value_t *schema = jget(tools->items[i], "inputSchema");
                    snprintf(id, sizeof(id), "g9_tool_%zu_schema_object", i);
                    expect_str(id, jstr(schema, "type"), "object");
                    snprintf(id, sizeof(id), "g9_tool_%zu_described", i);
                    expect_true(id, jstr(tools->items[i], "description") != NULL &&
                                       jstr(tools->items[i], "description")[0] != '\0');
                }
                const jm_value_t *req0 = jget(jget(tools->items[0], "inputSchema"), "required");
                expect_str("g9_tools_list_required_0", jarray_str(req0, 0), "bundle_dir");
                const jm_value_t *req1 = jget(jget(tools->items[1], "inputSchema"), "required");
                expect_str("g9_tools_list_required_1", jarray_str(req1, 0), "pack_dir");
            }
            jm_free(root);
        }
    }

    /* protocol errors */
    expect_rpc_error("g9_unknown_method",
                     "{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"no/such/method\"}", -32601);
    {
        jm_value_t *root = rpc("this is not json", "g9_parse_error");
        if (root) {
            expect_int("g9_parse_error_code", jnum(jget(root, "error"), "code"), -32700);
            const jm_value_t *idv = jget(root, "id");
            expect_true("g9_parse_error_id_null", idv != NULL && idv->type == JM_NULL);
            jm_free(root);
        }
    }
    expect_rpc_error("g9_invalid_request_no_jsonrpc", "{\"id\":5,\"method\":\"initialize\"}", -32600);
    expect_rpc_error("g9_invalid_request_not_object", "[1,2,3]", -32600);

    /* tools/call: verify_d2 fail-closed over the full JSON-RPC path. */
    {
        char *note = build_note(FIX_ORIGIN, NOTE_ZERO);
        make_bundle("bundle_g9", note);
        free(note);
        char dir[1024];
        abs_path(dir, sizeof(dir), "bundle_g9");
        char line[2400];
        snprintf(line, sizeof(line),
                 "{\"jsonrpc\":\"2.0\",\"id\":6,\"method\":\"tools/call\","
                 "\"params\":{\"name\":\"verify_d2\",\"arguments\":{\"bundle_dir\":\"%s\"}}}",
                 dir);
        bool is_error = true;
        jm_value_t *payload = rpc_tool_payload("g9_call_d2", line, &is_error);
        expect_false("g9_call_d2_not_is_error", is_error);
        if (payload) {
            expect_false("g9_call_d2_ok", jbool(payload, "ok"));
            expect_int("g9_call_d2_exit", jnum(payload, "exit_code"), 17);
            jm_free(payload);
        }
        /* the request id is echoed back */
        jm_value_t *root = rpc(line, "g9_call_d2_id");
        if (root) {
            expect_int("g9_call_d2_id_echo", jnum(root, "id"), 6);
            jm_free(root);
        }
    }

    /* tools/call: verify_evidence_pack fail-closed -> exit 18. */
    {
        make_pack("pack_g9", NULL);
        char base[1024];
        abs_path(base, sizeof(base), "pack_g9");
        char line[2400];
        snprintf(line, sizeof(line),
                 "{\"jsonrpc\":\"2.0\",\"id\":10,\"method\":\"tools/call\","
                 "\"params\":{\"name\":\"verify_evidence_pack\",\"arguments\":{\"pack_dir\":\"%s\"}}}",
                 base);
        bool is_error = true;
        jm_value_t *payload = rpc_tool_payload("g9_call_pack", line, &is_error);
        expect_false("g9_call_pack_not_is_error", is_error);
        if (payload) {
            expect_int("g9_call_pack_exit", jnum(payload, "exit_code"), 18);
            expect_false("g9_call_pack_ok", jbool(payload, "ok"));
            jm_free(payload);
        }
    }

    /* tools/call: unknown tool -> -32601. */
    {
        char line[512];
        snprintf(line, sizeof(line),
                 "{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"tools/call\","
                 "\"params\":{\"name\":\"nope\",\"arguments\":{}}}");
        expect_rpc_error("g9_call_unknown_tool", line, -32601);
    }

    /* tools/call: missing required param -> isError true. */
    {
        char line[512];
        snprintf(line, sizeof(line),
                 "{\"jsonrpc\":\"2.0\",\"id\":8,\"method\":\"tools/call\","
                 "\"params\":{\"name\":\"verify_d2\",\"arguments\":{}}}");
        jm_value_t *root = rpc(line, "g9_call_missing_param");
        if (root) {
            bool is_error = false;
            char *text = NULL;
            if (rpc_content(root, "g9_call_missing_param", &is_error, &text)) {
                expect_true("g9_call_missing_is_error", is_error);
                expect_contains("g9_call_missing_message", text ? text : "", "bundle_dir");
            }
            free(text);
            jm_free(root);
        }
    }

    /* tools/call: explain_verdict returns plain text (not JSON). */
    {
        char line[512];
        snprintf(line, sizeof(line),
                 "{\"jsonrpc\":\"2.0\",\"id\":9,\"method\":\"tools/call\","
                 "\"params\":{\"name\":\"explain_verdict\",\"arguments\":{\"exit_code\":17}}}");
        jm_value_t *root = rpc(line, "g9_call_explain");
        if (root) {
            bool is_error = true;
            char *text = NULL;
            if (rpc_content(root, "g9_call_explain", &is_error, &text)) {
                expect_false("g9_call_explain_not_is_error", is_error);
                expect_contains("g9_call_explain_text", text ? text : "", "17");
                jm_value_t *bad = jm_parse(text, strlen(text));
                expect_true("g9_call_explain_plain_text", bad == NULL);
                if (bad) jm_free(bad);
            }
            free(text);
            jm_free(root);
        }
    }

    /* serve end-to-end: ping + notification silenced + blank + bad json -> 2 responses. */
    {
        FILE *in = tmpfile();
        FILE *out = tmpfile();
        if (!in || !out) {
            fail("g9_serve", "tmpfile failed");
            if (in) fclose(in);
            if (out) fclose(out);
            return;
        }
        fputs("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}\n", in);
        fputs("{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n", in);
        fputs("\n", in);
        fputs("bad json\n", in);
        rewind(in);
        mcp_serve(in, out);
        fclose(in);
        rewind(out);

        char *all = NULL;
        size_t cap = 0;
        size_t len = 0;
        int c;
        while ((c = fgetc(out)) != EOF) {
            if (len + 2 > cap) {
                cap = cap ? cap * 2 : 256;
                all = (char *)realloc(all, cap);
            }
            all[len++] = (char)c;
        }
        fclose(out);
        if (!all) {
            fail("g9_serve", "no output");
            free(all);
            return;
        }
        all[len] = '\0';

        int lines = 0;
        for (size_t i = 0; i < len; i++) {
            if (all[i] == '\n') lines++;
        }
        expect_int("g9_serve_two_responses", lines, 2);

        /* first response: ping result {} */
        char *first = all;
        char *nl = strchr(all, '\n');
        if (nl) *nl = '\0';
        jm_value_t *r1 = jm_parse(first, strlen(first));
        if (r1) {
            const jm_value_t *result = jget(r1, "result");
            expect_true("g9_serve_ping_result", result && result->type == JM_OBJECT);
            jm_free(r1);
        } else {
            fail("g9_serve_ping_result", "first line is not JSON: %s", first);
        }

        /* second response: parse error -32700 */
        char *second = nl ? nl + 1 : (char *)"";
        char *nl2 = strchr(second, '\n');
        if (nl2) *nl2 = '\0';
        jm_value_t *r2 = jm_parse(second, strlen(second));
        if (r2) {
            expect_int("g9_serve_parse_error", jnum(jget(r2, "error"), "code"), -32700);
            jm_free(r2);
        } else {
            fail("g9_serve_parse_error", "second line is not JSON: %s", second);
        }

        /* stdout must start with raw JSON, not a UTF-8 BOM */
        expect_true("g9_serve_no_bom",
                    !((unsigned char)all[0] == 0xEF && (unsigned char)all[1] == 0xBB && (unsigned char)all[2] == 0xBF));
        free(all);
    }
}

/* ------------------------------------------------------------------ */
/* Startup flags.                                                     */
/* ------------------------------------------------------------------ */

static void test_startup_flags(void) {
    server_reset();

    /* Roundtrip: two keys (both --flag VALUE and --flag=VALUE forms). */
    {
        char w1_arg[128], w2_arg[128];
        snprintf(w1_arg, sizeof(w1_arg), "%s", g_pk_w1_hex);
        snprintf(w2_arg, sizeof(w2_arg), "--trusted-key=%s", g_pk_w2_hex);
        char *argv[] = { (char *)"mcp_server", (char *)"--trusted-key", w1_arg, w2_arg,
                         (char *)"--parse-only", NULL };
        bool parse_only = false, help = false;
        if (!mcp_parse_startup(5, argv, &parse_only, &help)) {
            fail("flags_roundtrip", "parse failed");
        } else {
            expect_int("flags_roundtrip_count", (long long)g_trusted_keys_len, 2);
            expect_true("flags_roundtrip_parse_only", parse_only);
            expect_true("flags_roundtrip_key0", memcmp(g_trusted_keys[0], g_pk_w1, 32) == 0);
            expect_true("flags_roundtrip_key1", memcmp(g_trusted_keys[1], g_pk_w2, 32) == 0);
        }
        server_reset();
    }

    /* Rejections: non-hex, zero key, missing value, unknown flag. */
    {
        char *argv1[] = { (char *)"mcp_server", (char *)"--trusted-key", (char *)"zzzz", NULL };
        bool po = false, hp = false;
        expect_false("flags_reject_non_hex", mcp_parse_startup(3, argv1, &po, &hp));
        server_reset();
    }
    {
        char zeros[65];
        memset(zeros, '0', 64);
        zeros[64] = '\0';
        char *argv2[] = { (char *)"mcp_server", (char *)"--trusted-key", zeros, NULL };
        bool po = false, hp = false;
        expect_false("flags_reject_zero_key", mcp_parse_startup(3, argv2, &po, &hp));
        server_reset();
    }
    {
        char *argv3[] = { (char *)"mcp_server", (char *)"--trusted-key", NULL };
        bool po = false, hp = false;
        expect_false("flags_reject_missing_value", mcp_parse_startup(2, argv3, &po, &hp));
        server_reset();
    }
    {
        char *argv4[] = { (char *)"mcp_server", (char *)"--nope", NULL };
        bool po = false, hp = false;
        expect_false("flags_reject_unknown", mcp_parse_startup(2, argv4, &po, &hp));
        server_reset();
    }

    /* --help. */
    {
        char *argv[] = { (char *)"mcp_server", (char *)"--help", NULL };
        bool po = false, hp = false;
        expect_true("flags_help_ok", mcp_parse_startup(2, argv, &po, &hp));
        expect_true("flags_help_flag", hp);
        server_reset();
    }

    /* --trusted-policy loads the policy into the server configuration. */
    {
        char policy_path[1024];
        abs_path(policy_path, sizeof(policy_path), "policy_flags.json");
        char policy[512];
        snprintf(policy, sizeof(policy), "{\"receipt_keys\":[\"%s\"]}", g_pk_w1_hex);
        write_text(policy_path, policy);
        char *argv[] = { (char *)"mcp_server", (char *)"--trusted-policy", policy_path, NULL };
        bool po = false, hp = false;
        if (!mcp_parse_startup(3, argv, &po, &hp)) {
            fail("flags_policy_load", "parse failed");
        } else {
            expect_true("flags_policy_loaded", g_trusted_policy != NULL);
            d2note_policy_t *call_policy = NULL;
            bool keys_provided = false;
            if (mcp_build_call_policy(NULL, NULL, NULL, &call_policy, &keys_provided)) {
                expect_true("flags_policy_keys_provided", keys_provided);
                if (call_policy) {
                    size_t nkeys = 0;
                    uint8_t **tkeys = d2note_policy_trusted_receipt_keys(call_policy, &nkeys);
                    bool found = false;
                    for (size_t i = 0; i < nkeys; i++) {
                        if (memcmp(tkeys[i], g_pk_w1, 32) == 0) found = true;
                    }
                    for (size_t i = 0; i < nkeys; i++) free(tkeys[i]);
                    free(tkeys);
                    expect_true("flags_policy_key_in_call_policy", found);
                    d2note_policy_free(call_policy);
                }
            }
        }
        server_reset();
    }
}

/* ------------------------------------------------------------------ */
/* main.                                                               */
/* ------------------------------------------------------------------ */

int main(void) {
    if (sodium_init() < 0) {
        fprintf(stderr, "FAIL: cannot initialize libsodium\n");
        return 1;
    }
    fixtures_init();

    char tmpl[] = "/tmp/mcpd2_test_XXXXXX";
    if (!mkdtemp(tmpl)) {
        fprintf(stderr, "FAIL: cannot create tmp dir\n");
        return 1;
    }
    snprintf(g_tmp_root, sizeof(g_tmp_root), "%s", tmpl);

    test_group1_no_keys_exit17();
    test_group2_allow_unverified();
    test_group3_logvkey_exit18();
    test_group4_fabricated_pack();
    test_group5_tampered_manifest();
    test_group6_ok_cases();
    test_group7_fail_open_guard();
    test_tool_edges();
    test_group8_explain_verdict();
    test_group9_protocol();
    test_startup_flags();

    server_reset();
    rm_tree(g_tmp_root);

    printf("\n%d passed, %d failed\n", g_passed, g_failed);
    return g_failed == 0 ? 0 : 1;
}
