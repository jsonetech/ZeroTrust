/* SPDX-License-Identifier: Apache-2.0 */
#include "mcpd2_policy.h"

#include "d2note/crypto.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

uint8_t *g_trusted_keys[MCP_MAX_TRUSTED_KEYS];
size_t g_trusted_keys_len = 0;
d2note_policy_t *g_trusted_policy = NULL;

void mcp_server_config_reset(void) {
    for (size_t i = 0; i < g_trusted_keys_len; i++) {
        free(g_trusted_keys[i]);
        g_trusted_keys[i] = NULL;
    }
    g_trusted_keys_len = 0;
    d2note_policy_free(g_trusted_policy);
    g_trusted_policy = NULL;
}

static bool is_hex64(const char *s) {
    if (!s) return false;
    if (strlen(s) != 64) return false;
    for (size_t i = 0; i < 64; i++) {
        char c = s[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))) return false;
    }
    return true;
}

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

static void strip_ws(char *dst, const char *src) {
    size_t o = 0;
    for (const char *p = src; *p; p++) {
        char c = *p;
        if (c != ' ' && c != '\t' && c != '\r' && c != '\n') dst[o++] = c;
    }
    dst[o] = '\0';
}

static bool add_trusted_key_hex(const char *hex) {
    if (g_trusted_keys_len >= MCP_MAX_TRUSTED_KEYS) return false;
    char clean[128];
    strip_ws(clean, hex);
    if (!is_hex64(clean)) return false;
    uint8_t *key = NULL;
    size_t key_len = 0;
    if (!d2note_hex_decode(clean, &key, &key_len) || key_len != 32) { free(key); return false; }
    if (d2note_is_zero_key(key, 32)) { free(key); return false; }
    for (size_t i = 0; i < g_trusted_keys_len; i++) {
        if (memcmp(g_trusted_keys[i], key, 32) == 0) { free(key); return true; }
    }
    g_trusted_keys[g_trusted_keys_len++] = key;
    return true;
}

static bool load_trusted_policy_file(const char *path) {
    char err[512] = "";
    size_t len = 0;
    char *raw = read_file_all(path, &len);
    if (!raw) {
        fprintf(stderr, "FAIL: cannot load --trusted-policy '%s': not readable\n", path);
        return false;
    }
    d2note_policy_t *p = NULL;
    if (!d2note_policy_parse_json(raw, len, &p, err, sizeof(err))) {
        free(raw);
        fprintf(stderr, "FAIL: cannot load --trusted-policy '%s': %s\n", path, err);
        return false;
    }
    free(raw);
    d2note_policy_free(g_trusted_policy);
    g_trusted_policy = p;
    return true;
}

bool mcp_parse_startup(int argc, char **argv, bool *parse_only_out, bool *help_out) {
    *parse_only_out = false;
    *help_out = false;

    for (int i = 1; i < argc; i++) {
        const char *arg = argv[i];
        if (strcmp(arg, "--parse-only") == 0) {
            *parse_only_out = true;
        } else if (strcmp(arg, "-h") == 0 || strcmp(arg, "--help") == 0) {
            *help_out = true;
        } else if (strcmp(arg, "--trusted-key") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "FAIL: --trusted-key requires a 64-hex Ed25519 public key\n");
                return false;
            }
            if (!add_trusted_key_hex(argv[++i])) {
                fprintf(stderr, "FAIL: invalid --trusted-key '%s' (must be 64 hex chars, 32 bytes, non-zero)\n", argv[i]);
                return false;
            }
        } else if (strncmp(arg, "--trusted-key=", 14) == 0) {
            if (!add_trusted_key_hex(arg + 14)) {
                fprintf(stderr, "FAIL: invalid --trusted-key '%s' (must be 64 hex chars, 32 bytes, non-zero)\n", arg + 14);
                return false;
            }
        } else if (strcmp(arg, "--trusted-policy") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "FAIL: --trusted-policy requires a file path\n");
                return false;
            }
            if (!load_trusted_policy_file(argv[++i])) return false;
        } else if (strncmp(arg, "--trusted-policy=", 17) == 0) {
            if (arg[17] == '\0') {
                fprintf(stderr, "FAIL: --trusted-policy requires a file path\n");
                return false;
            }
            if (!load_trusted_policy_file(arg + 17)) return false;
        } else {
            fprintf(stderr, "FAIL: unknown flag: %s\n", arg);
            return false;
        }
    }
    return true;
}

/* Append a malloc()ed 32-byte copy of `key` to p->receipt_keys unless present. */
static bool policy_add_receipt_key(d2note_policy_t *p, const uint8_t *key) {
    for (size_t i = 0; i < p->receipt_keys_len; i++) {
        if (memcmp(p->receipt_keys[i], key, 32) == 0) return true;
    }
    uint8_t **nrk = (uint8_t **)realloc(p->receipt_keys, (p->receipt_keys_len + 1) * sizeof(uint8_t *));
    if (!nrk) return false;
    uint8_t *copy = (uint8_t *)malloc(32);
    if (!copy) return false;
    memcpy(copy, key, 32);
    nrk[p->receipt_keys_len] = copy;
    p->receipt_keys = nrk;
    p->receipt_keys_len++;
    return true;
}

/* Deep-copy `src` into a freshly allocated policy. */
static d2note_policy_t *policy_clone(const d2note_policy_t *src) {
    d2note_policy_t *p = (d2note_policy_t *)calloc(1, sizeof(d2note_policy_t));
    if (!p) return NULL;
    if (!src) return p;

    if (src->logs_len > 0) {
        p->logs = (d2note_log_vkey_t *)calloc(src->logs_len, sizeof(d2note_log_vkey_t));
        if (!p->logs) { d2note_policy_free(p); return NULL; }
        for (size_t i = 0; i < src->logs_len; i++) {
            const char *origin = src->logs[i].origin ? src->logs[i].origin : "";
            size_t n = strlen(origin);
            p->logs[i].origin = (char *)malloc(n + 1);
            if (!p->logs[i].origin) { d2note_policy_free(p); return NULL; }
            memcpy(p->logs[i].origin, origin, n + 1);
            memcpy(p->logs[i].key_id, src->logs[i].key_id, 4);
            memcpy(p->logs[i].public_key, src->logs[i].public_key, 32);
        }
        p->logs_len = src->logs_len;
    }

    if (src->witnesses_len > 0) {
        p->witnesses = (d2note_witness_policy_t *)calloc(src->witnesses_len, sizeof(d2note_witness_policy_t));
        if (!p->witnesses) { d2note_policy_free(p); return NULL; }
        for (size_t i = 0; i < src->witnesses_len; i++) {
            const char *name = src->witnesses[i].name ? src->witnesses[i].name : "";
            const char *op = src->witnesses[i].operator_id ? src->witnesses[i].operator_id : "";
            size_t nn = strlen(name), on = strlen(op);
            p->witnesses[i].name = (char *)malloc(nn + 1);
            p->witnesses[i].operator_id = (char *)malloc(on + 1);
            p->witnesses[i].public_key = (uint8_t *)malloc(src->witnesses[i].public_key_len);
            if (!p->witnesses[i].name || !p->witnesses[i].operator_id || !p->witnesses[i].public_key) {
                d2note_policy_free(p);
                return NULL;
            }
            memcpy(p->witnesses[i].name, name, nn + 1);
            memcpy(p->witnesses[i].operator_id, op, on + 1);
            memcpy(p->witnesses[i].public_key, src->witnesses[i].public_key, src->witnesses[i].public_key_len);
            p->witnesses[i].public_key_len = src->witnesses[i].public_key_len;
        }
        p->witnesses_len = src->witnesses_len;
    }

    if (src->receipt_keys_len > 0) {
        p->receipt_keys = (uint8_t **)calloc(src->receipt_keys_len, sizeof(uint8_t *));
        if (!p->receipt_keys) { d2note_policy_free(p); return NULL; }
        for (size_t i = 0; i < src->receipt_keys_len; i++) {
            if (!policy_add_receipt_key(p, src->receipt_keys[i])) { d2note_policy_free(p); return NULL; }
        }
    }
    return p;
}

/* Move logs, witnesses and receipt keys from `fp` into `p` (ownership
   transfer), deduplicating receipt keys. */
static bool policy_absorb(d2note_policy_t *p, d2note_policy_t *fp) {
    if (fp->logs_len > 0) {
        d2note_log_vkey_t *nl = (d2note_log_vkey_t *)realloc(
            p->logs, (p->logs_len + fp->logs_len) * sizeof(d2note_log_vkey_t));
        if (!nl) return false;
        p->logs = nl;
        for (size_t i = 0; i < fp->logs_len; i++) {
            p->logs[p->logs_len] = fp->logs[i];
            fp->logs[i].origin = NULL;
            p->logs_len++;
        }
        free(fp->logs);
        fp->logs = NULL;
        fp->logs_len = 0;
    }
    if (fp->witnesses_len > 0) {
        d2note_witness_policy_t *nw = (d2note_witness_policy_t *)realloc(
            p->witnesses, (p->witnesses_len + fp->witnesses_len) * sizeof(d2note_witness_policy_t));
        if (!nw) return false;
        p->witnesses = nw;
        for (size_t i = 0; i < fp->witnesses_len; i++) {
            p->witnesses[p->witnesses_len] = fp->witnesses[i];
            fp->witnesses[i].name = NULL;
            fp->witnesses[i].operator_id = NULL;
            fp->witnesses[i].public_key = NULL;
            fp->witnesses[i].public_key_len = 0;
            p->witnesses_len++;
        }
        free(fp->witnesses);
        fp->witnesses = NULL;
        fp->witnesses_len = 0;
    }
    for (size_t i = 0; i < fp->receipt_keys_len; i++) {
        if (!policy_add_receipt_key(p, fp->receipt_keys[i])) return false;
        free(fp->receipt_keys[i]);
        fp->receipt_keys[i] = NULL;
    }
    free(fp->receipt_keys);
    fp->receipt_keys = NULL;
    fp->receipt_keys_len = 0;
    return true;
}

bool mcp_build_call_policy(const char *policy_file,
                           const char *witness_keys_dir,
                           const char *trust_keys_dir,
                           d2note_policy_t **out_policy,
                           bool *keys_provided) {
    *out_policy = NULL;
    *keys_provided = false;

    bool any_source = (g_trusted_policy != NULL) || (g_trusted_keys_len > 0) ||
                      (policy_file && policy_file[0]) ||
                      (witness_keys_dir && witness_keys_dir[0]) ||
                      (trust_keys_dir && trust_keys_dir[0]);
    if (!any_source) return true;

    d2note_policy_t *p = policy_clone(g_trusted_policy);
    if (!p) return false;

    /* Server --trusted-key anchors are receipt keys only: they authenticate
       retention seals but never satisfy the witness cosignature quorum. */
    for (size_t i = 0; i < g_trusted_keys_len; i++) {
        if (!policy_add_receipt_key(p, g_trusted_keys[i])) {
            d2note_policy_free(p);
            return false;
        }
    }

    /* Optional per-call policy file. Invalid files are ignored so the
       server-side anchors still apply (fail-closed is preserved). */
    if (policy_file && policy_file[0]) {
        char err[512] = "";
        d2note_policy_t *fp = NULL;
        if (d2note_policy_load(policy_file, &fp, err, sizeof(err))) {
            bool ok = policy_absorb(p, fp);
            d2note_policy_free(fp);
            if (!ok) { d2note_policy_free(p); return false; }
        } else {
            fprintf(stderr, "MCP: ignoring invalid per-call policy file: %s\n", err);
        }
    }

    /* Optional per-call witness/trust key dirs. d2note_policy_merge_witness_dir
       merges in place and preserves receipt keys, so server anchors survive.
       Unreadable dirs are ignored. */
    const char *dirs[2] = { witness_keys_dir, trust_keys_dir };
    for (int d = 0; d < 2; d++) {
        if (!dirs[d] || !dirs[d][0]) continue;
        char err[512] = "";
        if (!d2note_policy_merge_witness_dir(&p, dirs[d], err, sizeof(err))) {
            fprintf(stderr, "MCP: ignoring unreadable per-call keys dir: %s\n", err);
        }
    }

    *keys_provided = (p->receipt_keys_len > 0) || (p->logs_len > 0) || (p->witnesses_len > 0);
    if (!*keys_provided) {
        d2note_policy_free(p);
        return true; /* no anchor anywhere: NULL policy, fail-closed */
    }
    *out_policy = p;
    return true;
}
