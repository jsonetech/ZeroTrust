#include "d2note/crypto.h"
#include "d2note/json_mini.h"
#include "d2note/parser.h"
#include "d2note/policy.h"
#include "d2note/quorum.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static char *read_all(const char *path, size_t *out_len) {
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    rewind(f);
    char *buf = (char *)malloc((size_t)sz + 1);
    if (!buf) { fclose(f); return NULL; }
    size_t got = fread(buf, 1, (size_t)sz, f);
    fclose(f);
    if (got != (size_t)sz) { free(buf); return NULL; }
    buf[sz] = '\0';
    *out_len = (size_t)sz;
    return buf;
}

static bool policy_from_jm(const jm_value_t *obj, d2note_policy_t **out, char *err, size_t err_cap) {
    if (!obj || obj->type == JM_NULL) { *out = NULL; return true; }
    /* Re-serialize via helper: build JSON? Instead parse from manifest directly using a mini builder. */
    size_t cap = 16384;
    char *buf = (char *)malloc(cap);
    if (!buf) return false;
    size_t pos = 0;

    pos += (size_t)snprintf(buf + pos, cap - pos, "{\"policy_version\":1,\"logs\":[");
    const jm_value_t *logs = jm_obj_get(obj, "logs");
    if (logs && logs->type == JM_ARRAY) {
        for (size_t i = 0; i < logs->items_len; i++) {
            const jm_value_t *it = logs->items[i];
            pos += (size_t)snprintf(buf + pos, cap - pos, "%s{\"origin\":\"%s\",\"key_id\":\"%s\",\"public_key\":\"%s\"}",
                i ? "," : "",
                jm_obj_get(it, "origin")->str_val,
                jm_obj_get(it, "key_id")->str_val,
                jm_obj_get(it, "public_key")->str_val);
        }
    }
    pos += (size_t)snprintf(buf + pos, cap - pos, "],\"witnesses\":[");
    const jm_value_t *wits = jm_obj_get(obj, "witnesses");
    if (wits && wits->type == JM_ARRAY) {
        for (size_t i = 0; i < wits->items_len; i++) {
            const jm_value_t *it = wits->items[i];
            pos += (size_t)snprintf(buf + pos, cap - pos, "%s{\"name\":\"%s\",\"operator\":\"%s\",\"vkey\":\"%s\"}",
                i ? "," : "",
                jm_obj_get(it, "name")->str_val,
                jm_obj_get(it, "operator")->str_val,
                jm_obj_get(it, "vkey")->str_val);
        }
    }
    pos += (size_t)snprintf(buf + pos, cap - pos, "]}");
    bool ok = d2note_policy_parse_json(buf, pos, out, err, err_cap);
    free(buf);
    return ok;
}

int main(int argc, char **argv) {
    const char *manifest_path = (argc > 1) ? argv[1] : "../testdata/vectors/manifest.json";
    size_t len = 0;
    char *raw = read_all(manifest_path, &len);
    if (!raw) {
        fprintf(stderr, "FAIL: cannot read manifest %s\n", manifest_path);
        return 1;
    }
    jm_value_t *root = jm_parse(raw, len);
    free(raw);
    if (!root || root->type != JM_OBJECT) {
        fprintf(stderr, "FAIL: cannot parse manifest JSON\n");
        return 1;
    }

    int failed = 0;
    int passed = 0;

    /* Check ML-DSA-44 key_id and base64 C2SP (S1) */
    const jm_value_t *keys = jm_obj_get(root, "keys");
    const char *ml_hex = jm_obj_get(keys, "witness_ml_pub_hex")->str_val;
    const char *ml_kid_want = jm_obj_get(keys, "witness_ml_key_id_hex")->str_val;
    uint8_t *ml_pub = NULL;
    size_t ml_pub_len = 0;
    if (!d2note_decode_witness_pubkey(ml_hex, &ml_pub, &ml_pub_len) || ml_pub_len != D2NOTE_MLDSA44_PUBKEY_SIZE) {
        fprintf(stderr, "FAIL: ml pubkey decode\n");
        failed++;
    } else {
        uint8_t kid[4];
        char kid_hex[9];
        d2note_derive_key_id("w-mldsa", 7, 0x06, ml_pub, ml_pub_len, kid);
        d2note_hex_encode(kid, 4, kid_hex);
        if (strcmp(kid_hex, ml_kid_want) != 0) {
            fprintf(stderr, "FAIL: ml key_id mismatch: got %s want %s\n", kid_hex, ml_kid_want);
            failed++;
        } else {
            printf("PASS: key_id_and_mldsa44_pubkey\n");
            passed++;
        }
        free(ml_pub);
    }

    const jm_value_t *cases = jm_obj_get(root, "cases");
    for (size_t i = 0; i < cases->items_len; i++) {
        const jm_value_t *tc = cases->items[i];
        const char *id = jm_obj_get(tc, "id")->str_val;
        const jm_value_t *nt = jm_obj_get(tc, "note_text");
        bool keys_provided = jm_obj_get(tc, "keys_provided")->bool_val;
        bool expect_ok = jm_obj_get(tc, "expect_ok")->bool_val;
        const char *expect_status = jm_obj_get(tc, "expect_status")->str_val;
        int expect_exit = (int)jm_obj_get(tc, "expect_exit")->uint_val;

        char err[512] = "";
        d2note_policy_t *policy = NULL;
        if (!policy_from_jm(jm_obj_get(tc, "policy"), &policy, err, sizeof(err))) {
            fprintf(stderr, "FAIL: %s: policy parse error: %s\n", id, err);
            failed++;
            continue;
        }

        d2note_note_t *note = NULL;
        if (!d2note_parse_and_process(nt->str_val, nt->str_len, policy, &note, err, sizeof(err))) {
            int got_exit = d2note_classify_error(err);
            if (!expect_ok && strcmp(expect_status, "FAIL") == 0 && got_exit == expect_exit) {
                printf("PASS: %s\n", id);
                passed++;
            } else {
                fprintf(stderr, "FAIL: %s: parse error '%s' (exit %d, want ok=%d status=%s exit=%d)\n",
                        id, err, got_exit, expect_ok, expect_status, expect_exit);
                failed++;
            }
            d2note_policy_free(policy);
            continue;
        }

        if (note->is_legacy) {
            if (!expect_ok && expect_exit == D2NOTE_EXIT_QUORUM) {
                printf("PASS: %s\n", id);
                passed++;
            } else {
                fprintf(stderr, "FAIL: %s: unexpected legacy\n", id);
                failed++;
            }
            d2note_note_free(note);
            d2note_policy_free(policy);
            continue;
        }

        bool allow_unverified = false;
        const jm_value_t *auv = jm_obj_get(tc, "allow_unverified");
        if (auv && auv->type == JM_BOOL) allow_unverified = auv->bool_val;

        d2note_verdict_t v = d2note_verify_quorum(note, policy, note->log_signature_verified, keys_provided, allow_unverified);
        if (v.ok == expect_ok && strcmp(v.status, expect_status) == 0 && v.exit_code == expect_exit) {
            printf("PASS: %s\n", id);
            passed++;
        } else {
            fprintf(stderr, "FAIL: %s: got ok=%d status=%s exit=%d msg=%s; want ok=%d status=%s exit=%d\n",
                    id, v.ok, v.status, v.exit_code, v.message, expect_ok, expect_status, expect_exit);
            failed++;
        }

        d2note_note_free(note);
        d2note_policy_free(policy);
    }

    jm_free(root);
    printf("\nSummary: %d passed, %d failed\n", passed, failed);
    return failed == 0 ? 0 : 1;
}
