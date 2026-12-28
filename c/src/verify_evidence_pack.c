/* SPDX-License-Identifier: Apache-2.0 */
#include "d2note/evidence_pack.h"
#include "d2note/policy.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

static bool is_dir(const char *path) {
    struct stat st;
    return stat(path, &st) == 0 && S_ISDIR(st.st_mode);
}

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
    putchar('"');
    for (const char *p = s; *p; p++) {
        if (*p == '"' || *p == '\\') { putchar('\\'); putchar(*p); }
        else if (*p == '\n') fputs("\\n", stdout);
        else if (*p == '\r') fputs("\\r", stdout);
        else if (*p == '\t') fputs("\\t", stdout);
        else putchar(*p);
    }
    putchar('"');
}

int main(int argc, char **argv) {
    bool json_out = false;
    const char *path = NULL;
    const char *policy_file = NULL;
    const char *trust_keys_dir = NULL;
    bool allow_unverified = false;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--json") == 0) {
            json_out = true;
        } else if (strcmp(argv[i], "--policy") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "FAIL: --policy requires a file path\n"); return 2; }
            policy_file = argv[++i];
        } else if (strcmp(argv[i], "--trust-keys") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "FAIL: --trust-keys requires a directory path\n"); return 2; }
            trust_keys_dir = argv[++i];
        } else if (strcmp(argv[i], "--allow-unverified") == 0) {
            allow_unverified = true;
        } else if (argv[i][0] == '-') {
            fprintf(stderr, "FAIL: unknown flag: %s\n", argv[i]);
            return 2;
        } else if (!path) {
            path = argv[i];
        } else {
            fprintf(stderr, "FAIL: unexpected argument: %s\n", argv[i]);
            return 2;
        }
    }
    if (!path) {
        fprintf(stderr, "usage: verify-evidence-pack <pack-dir|manifest.json> [--policy <file>] [--trust-keys <dir>] [--allow-unverified] [--json]\n");
        return 2;
    }

    d2note_policy_t *policy = NULL;
    char err[512] = "";
    if (policy_file) {
        if (!d2note_policy_load(policy_file, &policy, err, sizeof(err))) {
            int code = strstr(err, "not readable") ? 3 : 4;
            fprintf(stderr, "FAIL: %s\n", err);
            return code;
        }
    }
    if (trust_keys_dir) {
        if (!d2note_policy_merge_witness_dir(&policy, trust_keys_dir, err, sizeof(err))) {
            d2note_policy_free(policy);
            fprintf(stderr, "FAIL: %s\n", err);
            return 3;
        }
    }
    size_t nkeys = 0;
    const uint8_t **tkeys = policy ? d2note_policy_trusted_receipt_keys(policy, &nkeys) : NULL;

    bool dir = is_dir(path);
    char *raw = NULL;
    size_t raw_len = 0;
    if (dir) {
        const char *names[2] = { "manifest.json", "evidence-pack.json" };
        for (int k = 0; k < 2; k++) {
            char full[1024];
            snprintf(full, sizeof(full), "%s/%s", path, names[k]);
            raw = read_file(full, &raw_len);
            if (raw) break;
        }
        if (!raw) {
            d2note_policy_free(policy);
            free((void *)tkeys);
            fprintf(stderr, "FAIL: manifest.json not found in evidence pack directory\n");
            return 3;
        }
    } else {
        raw = read_file(path, &raw_len);
        if (!raw) {
            d2note_policy_free(policy);
            free((void *)tkeys);
            fprintf(stderr, "FAIL: read manifest: %s\n", path);
            return 3;
        }
    }

    /* Build the effective JSON: if a separate retentionSeal.json exists in a pack directory,
       it takes priority over any retentionSeal embedded in the wrapper. */
    char *effective = raw;
    size_t effective_len = raw_len;
    bool effective_allocated = false;
    if (dir) {
        char seal_path[1024];
        snprintf(seal_path, sizeof(seal_path), "%s/retentionSeal.json", path);
        size_t seal_len = 0;
        char *seal_raw = read_file(seal_path, &seal_len);
        if (seal_raw) {
            char *manifest_bytes = NULL;
            size_t manifest_len = d2_extract_manifest_bytes(raw, raw_len, &manifest_bytes);
            if (manifest_len > 0 && manifest_bytes) {
                size_t need = 2 + 12 + manifest_len + 1 + 17 + seal_len + 2 + 1;
                effective = (char *)malloc(need);
                if (effective) {
                    effective_allocated = true;
                    effective_len = snprintf(effective, need,
                        "{\"manifest\":%.*s,\"retentionSeal\":%.*s}",
                        (int)manifest_len, manifest_bytes,
                        (int)seal_len, seal_raw);
                }
                free(manifest_bytes);
            }
            free(seal_raw);
        }
    }

    d2_evidence_verdict_t v;
    int rc = d2_verify_evidence_pack_strict(effective, effective_len, tkeys, nkeys, allow_unverified, &v);
    if (effective_allocated) free(effective);
    else free(raw);
    free((void *)tkeys);

    if (json_out) {
        printf("{\n  \"ok\": %s,\n  \"status\": \"%s\",\n  \"exit_code\": %d,\n",
               v.ok ? "true" : "false", v.status ? v.status : "FAIL", v.exit_code);
        printf("  \"systemId\": "); print_json_escaped(v.system_id);
        printf(",\n  \"systemVersion\": "); print_json_escaped(v.system_version);
        printf(",\n  \"retentionClass\": "); print_json_escaped(v.retention_class);
        printf(",\n  \"complianceCount\": %zu,\n  \"envelopeCount\": %zu,\n", v.compliance_count, v.envelope_count);
        printf("  \"testReportCount\": %zu,\n  \"outOfEnvelopeCount\": %zu,\n", v.test_report_count, v.out_of_envelope_count);
        printf("  \"retentionSealReceiptId\": "); print_json_escaped(v.retention_seal_receipt_id);
        printf(",\n  \"warnings\": [");
        for (size_t i = 0; i < v.warnings_len; i++) { if (i) putchar(','); print_json_escaped(v.warnings[i]); }
        printf("],\n  \"errors\": [");
        for (size_t i = 0; i < v.errors_len; i++) { if (i) putchar(','); print_json_escaped(v.errors[i]); }
        printf("]\n}\n");
    } else if (v.ok) {
        printf("OK: %s@%s (%zu articles, %zu envelopes, %zu reports, %zu drift warnings)\n",
               v.system_id, v.system_version, v.compliance_count,
               v.envelope_count, v.test_report_count, v.out_of_envelope_count);
    } else {
        fprintf(stderr, "FAIL:");
        for (size_t i = 0; i < v.errors_len; i++) fprintf(stderr, " %s;", v.errors[i]);
        fputc('\n', stderr);
    }
    d2note_policy_free(policy);
    return v.exit_code;
}
