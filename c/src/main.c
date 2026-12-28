#include "d2note/bundle.h"
#include "d2note/crypto.h"
#include "d2note/json_mini.h"
#include "d2note/parser.h"
#include "d2note/policy.h"
#include "d2note/quorum.h"

#include <inttypes.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static char *read_file(const char *path, size_t *out_len) {
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    if (fseek(f, 0, SEEK_END) != 0) { fclose(f); return NULL; }
    long sz = ftell(f);
    if (sz < 0) { fclose(f); return NULL; }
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

static void print_json_escaped(const char *s) {
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        switch (*p) {
            case '"':  fputs("\\\"", stdout); break;
            case '\\': fputs("\\\\", stdout); break;
            case '\b': fputs("\\b", stdout);  break;
            case '\f': fputs("\\f", stdout);  break;
            case '\n': fputs("\\n", stdout);  break;
            case '\r': fputs("\\r", stdout);  break;
            case '\t': fputs("\\t", stdout);  break;
            default:
                if (*p < 0x20) {
                    fprintf(stdout, "\\u%04x", *p);
                } else {
                    fputc(*p, stdout);
                }
        }
    }
}

static bool is_lowercase_hex64(const char *s, size_t len) {
    if (len != 64) return false;
    for (size_t i = 0; i < 64; i++) {
        char c = s[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
    }
    return true;
}

static void print_verdict(const d2note_verdict_t *v, bool json_out, const d2note_note_t *note, const d2note_bundle_result_t *bundle) {
    if (json_out) {
        char root_hex[65] = "";
        if (note && !note->is_legacy) d2note_hex_encode(note->root, 32, root_hex);
        fputs("{\n  \"ok\": ", stdout);
        fputs(v->ok ? "true" : "false", stdout);
        fputs(",\n  \"status\": \"", stdout);
        print_json_escaped(v->status ? v->status : "FAIL");
        fprintf(stdout, "\",\n  \"exit_code\": %d,\n", v->exit_code);
        if (note && note->origin) {
            fputs("  \"origin\": \"", stdout);
            print_json_escaped(note->origin);
            fputs("\",\n", stdout);
        }
        if (note && !note->is_legacy) {
            fprintf(stdout, "  \"tree_size\": %" PRIu64 ",\n", note->tree_size);
        }
        fprintf(stdout,
                "  \"cosignatures\": %zu,\n"
                "  \"verified\": %zu,\n"
                "  \"legacy\": %s,\n"
                "  \"log_verified\": %s,\n",
                v->cosignatures,
                v->verified,
                v->legacy ? "true" : "false",
                v->log_verified ? "true" : "false");
        if (bundle) {
            fprintf(stdout,
                    "  \"merkle_verified\": %s,\n"
                    "  \"receipt_verified\": %s,\n"
                    "  \"tsa_status\": \"%s\",\n",
                    bundle->merkle_verified ? "true" : "false",
                    bundle->receipt_verified ? "true" : "false",
                    bundle->tsa_status ? bundle->tsa_status : "absent");
        }
        fprintf(stdout, "  \"root\": \"%s\",\n  \"message\": \"", root_hex);
        print_json_escaped(v->message);
        fputs("\"\n}\n", stdout);
    } else if (v->ok) {
        printf("%s\n", v->message);
    } else {
        fprintf(stderr, "FAIL: %s\n", v->message);
    }
}

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "FAIL: usage: verify-d2 <bundle-dir> [witness-keys-dir] [--policy <file>] [--trust-keys <dir>] [--allow-unverified] [--json] | verify-d2 --note <file> [--witness-keys <dir>] [--policy <file>] [--trust-keys <dir>] [--allow-unverified] [--json]\n");
        return D2NOTE_EXIT_USAGE;
    }

    const char *bundle_dir = NULL;
    const char *note_file = NULL;
    const char *witness_keys_dir = NULL;
    const char *trust_keys_dir = NULL;
    const char *policy_file = NULL;
    bool json_out = false;
    bool allow_unverified = false;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "verify") == 0) continue;
        if (strcmp(argv[i], "--policy") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "FAIL: --policy requires a file path\n"); return D2NOTE_EXIT_USAGE; }
            policy_file = argv[++i];
        } else if (strcmp(argv[i], "--note") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "FAIL: --note requires a file path\n"); return D2NOTE_EXIT_USAGE; }
            note_file = argv[++i];
        } else if (strcmp(argv[i], "--witness-keys") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "FAIL: --witness-keys requires a directory path\n"); return D2NOTE_EXIT_USAGE; }
            witness_keys_dir = argv[++i];
        } else if (strcmp(argv[i], "--trust-keys") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "FAIL: --trust-keys requires a directory path\n"); return D2NOTE_EXIT_USAGE; }
            trust_keys_dir = argv[++i];
        } else if (strcmp(argv[i], "--allow-unverified") == 0) {
            allow_unverified = true;
        } else if (strcmp(argv[i], "--json") == 0) {
            json_out = true;
        } else if (argv[i][0] == '-') {
            fprintf(stderr, "FAIL: unknown flag: %s\n", argv[i]);
            return D2NOTE_EXIT_USAGE;
        } else if (!bundle_dir && !note_file) {
            bundle_dir = argv[i];
        } else if (!witness_keys_dir) {
            witness_keys_dir = argv[i];
        } else {
            fprintf(stderr, "FAIL: unexpected positional argument: %s\n", argv[i]);
            return D2NOTE_EXIT_USAGE;
        }
    }

    if (!bundle_dir && !note_file) {
        fprintf(stderr, "FAIL: must specify <bundle-dir> or --note <file>\n");
        return D2NOTE_EXIT_USAGE;
    }

    char err[512] = "";
    d2note_policy_t *policy = NULL;
    if (policy_file) {
        if (!d2note_policy_load(policy_file, &policy, err, sizeof(err))) {
            int code = strstr(err, "not readable") ? D2NOTE_EXIT_READ : D2NOTE_EXIT_FORMAT;
            d2note_verdict_t v = { .ok = false, .status = "FAIL", .exit_code = code };
            snprintf(v.message, sizeof(v.message), "%s", err);
            print_verdict(&v, json_out, NULL, NULL);
            return v.exit_code;
        }
    }

    uint8_t root_bin[32];
    bool has_bundle = false;
    uint64_t tree_size_json = 0, leaf_index_json = 0;
    char *note_text = NULL;
    size_t note_len = 0;

    if (bundle_dir) {
        char path[1024];
        snprintf(path, sizeof(path), "%s/checkpoint.json", bundle_dir);
        size_t cp_len = 0;
        char *cp_raw = read_file(path, &cp_len);
        if (!cp_raw) {
            d2note_policy_free(policy);
            fprintf(stderr, "FAIL: checkpoint.json not readable\n");
            return D2NOTE_EXIT_READ;
        }
        jm_value_t *cp = jm_parse(cp_raw, cp_len);
        free(cp_raw);
        if (!cp || cp->type != JM_OBJECT) {
            jm_free(cp);
            d2note_policy_free(policy);
            fprintf(stderr, "FAIL: checkpoint.json invalid JSON\n");
            return D2NOTE_EXIT_FORMAT;
        }
        const jm_value_t *r = jm_obj_get(cp, "root");
        const jm_value_t *ts = jm_obj_get(cp, "tree_size");
        const jm_value_t *li = jm_obj_get(cp, "leaf_index");
        if (!r || r->type != JM_STRING || !is_lowercase_hex64(r->str_val, r->str_len) || !ts || !ts->is_uint || !li || !li->is_uint) {
            jm_free(cp);
            d2note_policy_free(policy);
            fprintf(stderr, "FAIL: checkpoint.json invalid fields\n");
            return D2NOTE_EXIT_FORMAT;
        }
        tree_size_json = ts->uint_val;
        leaf_index_json = li->uint_val;
        jm_free(cp);

        snprintf(path, sizeof(path), "%s/root.bin", bundle_dir);
        size_t rb_len = 0;
        char *rb = read_file(path, &rb_len);
        if (!rb) {
            d2note_policy_free(policy);
            fprintf(stderr, "FAIL: root.bin not readable\n");
            return D2NOTE_EXIT_READ;
        }
        if (rb_len != 32) {
            free(rb);
            d2note_policy_free(policy);
            fprintf(stderr, "FAIL: root.bin must be exactly 32 bytes\n");
            return D2NOTE_EXIT_FORMAT;
        }
        memcpy(root_bin, rb, 32);
        free(rb);
        has_bundle = true;

        if (note_file) {
            note_text = read_file(note_file, &note_len);
        } else {
            snprintf(path, sizeof(path), "%s/checkpoint.note", bundle_dir);
            note_text = read_file(path, &note_len);
        }
    } else {
        note_text = read_file(note_file, &note_len);
    }

    if (!note_text) {
        d2note_policy_free(policy);
        fprintf(stderr, "FAIL: checkpoint.note not readable\n");
        return D2NOTE_EXIT_READ;
    }

    bool keys_provided = (policy != NULL);
    if (witness_keys_dir) {
        if (!d2note_policy_merge_witness_dir(&policy, witness_keys_dir, err, sizeof(err))) {
            free(note_text);
            d2note_policy_free(policy);
            fprintf(stderr, "FAIL: %s\n", err);
            return D2NOTE_EXIT_READ;
        }
        keys_provided = true;
    }
    if (trust_keys_dir) {
        if (!d2note_policy_merge_witness_dir(&policy, trust_keys_dir, err, sizeof(err))) {
            free(note_text);
            d2note_policy_free(policy);
            fprintf(stderr, "FAIL: %s\n", err);
            return D2NOTE_EXIT_READ;
        }
        keys_provided = true;
    }

    d2note_note_t *note = NULL;
    if (!d2note_parse_and_process(note_text, note_len, policy, &note, err, sizeof(err))) {
        free(note_text);
        d2note_policy_free(policy);
        d2note_verdict_t v = { .ok = false, .status = "FAIL", .exit_code = d2note_classify_error(err) };
        snprintf(v.message, sizeof(v.message), "%s", err);
        print_verdict(&v, json_out, NULL, NULL);
        return v.exit_code;
    }
    free(note_text);

    if (note->is_legacy) {
        d2note_verdict_t v = { .ok = false, .status = "FAIL", .exit_code = D2NOTE_EXIT_QUORUM, .legacy = true };
        snprintf(v.message, sizeof(v.message), "legacy origin %s is not witnessed (D2 not applicable)", note->origin);
        print_verdict(&v, json_out, note, NULL);
        d2note_note_free(note);
        d2note_policy_free(policy);
        return v.exit_code;
    }

    d2note_bundle_result_t bundle_res;
    const d2note_bundle_result_t *bundle_ptr = NULL;
    if (has_bundle) {
        if (memcmp(note->root, root_bin, 32) != 0) {
            d2note_verdict_t v = { .ok = false, .status = "FAIL", .exit_code = D2NOTE_EXIT_CRYPTO };
            snprintf(v.message, sizeof(v.message), "checkpoint.note root differs from root.bin");
            print_verdict(&v, json_out, note, NULL);
            d2note_note_free(note);
            d2note_policy_free(policy);
            return v.exit_code;
        }
        if (note->tree_size != tree_size_json) {
            d2note_verdict_t v = { .ok = false, .status = "FAIL", .exit_code = D2NOTE_EXIT_CRYPTO };
            snprintf(v.message, sizeof(v.message), "checkpoint.note tree_size %" PRIu64 " differs from checkpoint.json %" PRIu64, note->tree_size, tree_size_json);
            print_verdict(&v, json_out, note, NULL);
            d2note_note_free(note);
            d2note_policy_free(policy);
            return v.exit_code;
        }
        if (leaf_index_json >= tree_size_json) {
            d2note_verdict_t v = { .ok = false, .status = "FAIL", .exit_code = D2NOTE_EXIT_FORMAT };
            snprintf(v.message, sizeof(v.message), "checkpoint.json leaf_index %" PRIu64 " must be less than tree_size %" PRIu64, leaf_index_json, tree_size_json);
            print_verdict(&v, json_out, note, NULL);
            d2note_note_free(note);
            d2note_policy_free(policy);
            return v.exit_code;
        }
        size_t nkeys = 0;
        uint8_t **tkeys = policy ? d2note_policy_trusted_receipt_keys(policy, &nkeys) : NULL;
        int b_code = d2note_verify_bundle_artifacts(bundle_dir, leaf_index_json, tree_size_json, note->root,
                                                    (const uint8_t **)tkeys, nkeys, &bundle_res, err, sizeof(err));
        free(tkeys);
        if (b_code != 0) {
            d2note_verdict_t v = { .ok = false, .status = "FAIL", .exit_code = b_code };
            snprintf(v.message, sizeof(v.message), "%s", err);
            print_verdict(&v, json_out, note, NULL);
            d2note_note_free(note);
            d2note_policy_free(policy);
            return v.exit_code;
        }
        bundle_ptr = &bundle_res;
    }

    d2note_verdict_t verdict = d2note_verify_quorum(note, policy, note->log_signature_verified, keys_provided, allow_unverified);
    print_verdict(&verdict, json_out, note, bundle_ptr);
    d2note_note_free(note);
    d2note_policy_free(policy);
    return verdict.exit_code;
}
