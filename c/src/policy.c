#include "d2note/policy.h"
#include "d2note/crypto.h"
#include "d2note/json_mini.h"

#include <dirent.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static char *dup_str(const char *s) {
    size_t n = strlen(s);
    char *d = (char *)malloc(n + 1);
    if (!d) return NULL;
    memcpy(d, s, n + 1);
    return d;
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
    size_t got = fread(buf, 1, (size_t)sz, f);
    fclose(f);
    if (got != (size_t)sz) { free(buf); return NULL; }
    buf[sz] = '\0';
    *out_len = (size_t)sz;
    return buf;
}

void d2note_policy_free(d2note_policy_t *p) {
    if (!p) return;
    for (size_t i = 0; i < p->logs_len; i++) {
        free(p->logs[i].origin);
    }
    free(p->logs);
    for (size_t i = 0; i < p->witnesses_len; i++) {
        free(p->witnesses[i].name);
        free(p->witnesses[i].operator_id);
        free(p->witnesses[i].public_key);
    }
    free(p->witnesses);
    for (size_t i = 0; i < p->receipt_keys_len; i++) {
        free(p->receipt_keys[i]);
    }
    free(p->receipt_keys);
    free(p);
}

bool d2note_policy_parse_json(const char *raw, size_t len, d2note_policy_t **out, char *err_buf, size_t err_cap) {
    jm_value_t *root = jm_parse(raw, len);
    if (!root || root->type != JM_OBJECT) {
        jm_free(root);
        snprintf(err_buf, err_cap, "policy JSON invalid");
        return false;
    }

    d2note_policy_t *p = (d2note_policy_t *)calloc(1, sizeof(d2note_policy_t));
    if (!p) { jm_free(root); return false; }

    const jm_value_t *logs = jm_obj_get(root, "logs");
    if (logs && logs->type == JM_ARRAY && logs->items_len > 0) {
        p->logs = (d2note_log_vkey_t *)calloc(logs->items_len, sizeof(d2note_log_vkey_t));
        if (!p->logs) { d2note_policy_free(p); jm_free(root); return false; }
        for (size_t i = 0; i < logs->items_len; i++) {
            const jm_value_t *item = logs->items[i];
            const jm_value_t *orig = jm_obj_get(item, "origin");
            const jm_value_t *kid = jm_obj_get(item, "key_id");
            const jm_value_t *pk = jm_obj_get(item, "public_key");
            if (!orig || orig->type != JM_STRING || !kid || kid->type != JM_STRING || !pk || pk->type != JM_STRING) {
                snprintf(err_buf, err_cap, "invalid log entry in policy");
                d2note_policy_free(p);
                jm_free(root);
                return false;
            }
            uint8_t *kid_bytes = NULL;
            size_t kid_len = 0;
            if (!d2note_hex_decode(kid->str_val, &kid_bytes, &kid_len) || kid_len != 4) {
                free(kid_bytes);
                snprintf(err_buf, err_cap, "log key_id for %s must be 4 hex bytes", orig->str_val);
                d2note_policy_free(p);
                jm_free(root);
                return false;
            }
            memcpy(p->logs[i].key_id, kid_bytes, 4);
            free(kid_bytes);

            if (!d2note_decode_pubkey32(pk->str_val, p->logs[i].public_key)) {
                snprintf(err_buf, err_cap, "log public_key for %s invalid", orig->str_val);
                d2note_policy_free(p);
                jm_free(root);
                return false;
            }
            if (d2note_is_zero_key(p->logs[i].public_key, 32)) {
                snprintf(err_buf, err_cap, "log public_key for %s must not be all zeros", orig->str_val);
                d2note_policy_free(p);
                jm_free(root);
                return false;
            }
            uint8_t expected_kid[4];
            d2note_derive_key_id(orig->str_val, strlen(orig->str_val), D2NOTE_TYPE_LOG, p->logs[i].public_key, 32, expected_kid);
            if (!d2note_key_id_equal(p->logs[i].key_id, expected_kid)) {
                snprintf(err_buf, err_cap, "log key_id for %s does not match public_key", orig->str_val);
                d2note_policy_free(p);
                jm_free(root);
                return false;
            }
            for (size_t j = 0; j < p->logs_len; j++) {
                if (strcmp(p->logs[j].origin, orig->str_val) == 0) {
                    snprintf(err_buf, err_cap, "duplicate log origin: %s", orig->str_val);
                    d2note_policy_free(p);
                    jm_free(root);
                    return false;
                }
            }
            p->logs[i].origin = dup_str(orig->str_val);
            p->logs_len++;
        }
    }

    const jm_value_t *wits = jm_obj_get(root, "witnesses");
    if (wits && wits->type == JM_ARRAY && wits->items_len > 0) {
        p->witnesses = (d2note_witness_policy_t *)calloc(wits->items_len, sizeof(d2note_witness_policy_t));
        if (!p->witnesses) { d2note_policy_free(p); jm_free(root); return false; }
        for (size_t i = 0; i < wits->items_len; i++) {
            const jm_value_t *item = wits->items[i];
            const jm_value_t *name = jm_obj_get(item, "name");
            const jm_value_t *op = jm_obj_get(item, "operator");
            const jm_value_t *vkey = jm_obj_get(item, "vkey");
            if (!name || name->type != JM_STRING || !op || op->type != JM_STRING || !vkey || vkey->type != JM_STRING) {
                snprintf(err_buf, err_cap, "invalid witness entry in policy");
                d2note_policy_free(p);
                jm_free(root);
                return false;
            }
            uint8_t *pk_bytes = NULL;
            size_t pk_len = 0;
            if (!d2note_decode_witness_pubkey(vkey->str_val, &pk_bytes, &pk_len)) {
                snprintf(err_buf, err_cap, "witness vkey for %s invalid", name->str_val);
                d2note_policy_free(p);
                jm_free(root);
                return false;
            }
            if (d2note_is_zero_key(pk_bytes, pk_len)) {
                free(pk_bytes);
                snprintf(err_buf, err_cap, "witness vkey for %s must not be all zeros", name->str_val);
                d2note_policy_free(p);
                jm_free(root);
                return false;
            }
            for (size_t j = 0; j < p->witnesses_len; j++) {
                if (strcmp(p->witnesses[j].name, name->str_val) == 0) {
                    free(pk_bytes);
                    snprintf(err_buf, err_cap, "duplicate witness name: %s", name->str_val);
                    d2note_policy_free(p);
                    jm_free(root);
                    return false;
                }
                if (p->witnesses[j].public_key_len == pk_len &&
                    memcmp(p->witnesses[j].public_key, pk_bytes, pk_len) == 0) {
                    free(pk_bytes);
                    snprintf(err_buf, err_cap, "duplicate witness public key for %s", name->str_val);
                    d2note_policy_free(p);
                    jm_free(root);
                    return false;
                }
            }
            p->witnesses[i].name = dup_str(name->str_val);
            p->witnesses[i].operator_id = dup_str(op->str_val);
            p->witnesses[i].public_key = pk_bytes;
            p->witnesses[i].public_key_len = pk_len;
            p->witnesses_len++;
        }
    }

    const jm_value_t *rk = jm_obj_get(root, "receipt_keys");
    if (rk && rk->type == JM_ARRAY && rk->items_len > 0) {
        p->receipt_keys = (uint8_t **)calloc(rk->items_len, sizeof(uint8_t *));
        if (!p->receipt_keys) { d2note_policy_free(p); jm_free(root); return false; }
        for (size_t i = 0; i < rk->items_len; i++) {
            const jm_value_t *item = rk->items[i];
            if (!item || item->type != JM_STRING) {
                snprintf(err_buf, err_cap, "invalid receipt_keys entry");
                d2note_policy_free(p);
                jm_free(root);
                return false;
            }
            uint8_t pk[32];
            if (!d2note_decode_pubkey32(item->str_val, pk)) {
                snprintf(err_buf, err_cap, "invalid receipt_keys entry: %s", item->str_val);
                d2note_policy_free(p);
                jm_free(root);
                return false;
            }
            if (d2note_is_zero_key(pk, 32)) {
                snprintf(err_buf, err_cap, "invalid receipt_keys entry: zero key");
                d2note_policy_free(p);
                jm_free(root);
                return false;
            }
            uint8_t *copy = (uint8_t *)malloc(32);
            if (!copy) { d2note_policy_free(p); jm_free(root); return false; }
            memcpy(copy, pk, 32);
            p->receipt_keys[i] = copy;
            p->receipt_keys_len++;
        }
    }

    jm_free(root);
    *out = p;
    return true;
}

uint8_t **d2note_policy_trusted_receipt_keys(const d2note_policy_t *p, size_t *out_len) {
    if (!p || !out_len) return NULL;
    /* Dedup 32-byte non-zero keys: receipt_keys, then log, then witness keys. */
    size_t cap = p->receipt_keys_len + p->logs_len + p->witnesses_len;
    uint8_t **out = (uint8_t **)calloc(cap ? cap : 1, sizeof(uint8_t *));
    if (!out) return NULL;
    size_t n = 0;
    for (size_t i = 0; i < p->receipt_keys_len; i++) {
        const uint8_t *pk = p->receipt_keys[i];
        if (d2note_is_zero_key(pk, 32)) continue;
        bool dup = false;
        for (size_t j = 0; j < n; j++) { if (memcmp(out[j], pk, 32) == 0) { dup = true; break; } }
        if (dup) continue;
        uint8_t *copy = (uint8_t *)malloc(32);
        if (!copy) continue;
        memcpy(copy, pk, 32);
        out[n++] = copy;
    }
    for (size_t i = 0; i < p->logs_len; i++) {
        const uint8_t *pk = p->logs[i].public_key;
        if (d2note_is_zero_key(pk, 32)) continue;
        bool dup = false;
        for (size_t j = 0; j < n; j++) { if (memcmp(out[j], pk, 32) == 0) { dup = true; break; } }
        if (dup) continue;
        uint8_t *copy = (uint8_t *)malloc(32);
        if (!copy) continue;
        memcpy(copy, pk, 32);
        out[n++] = copy;
    }
    for (size_t i = 0; i < p->witnesses_len; i++) {
        const uint8_t *pk = p->witnesses[i].public_key;
        if (d2note_is_zero_key(pk, 32)) continue;
        bool dup = false;
        for (size_t j = 0; j < n; j++) { if (memcmp(out[j], pk, 32) == 0) { dup = true; break; } }
        if (dup) continue;
        uint8_t *copy = (uint8_t *)malloc(32);
        if (!copy) continue;
        memcpy(copy, pk, 32);
        out[n++] = copy;
    }
    *out_len = n;
    return out;
}

bool d2note_policy_load(const char *path, d2note_policy_t **out, char *err_buf, size_t err_cap) {
    size_t len = 0;
    char *raw = read_file_all(path, &len);
    if (!raw) {
        snprintf(err_buf, err_cap, "policy not readable: %s", path);
        return false;
    }
    bool ok = d2note_policy_parse_json(raw, len, out, err_buf, err_cap);
    free(raw);
    return ok;
}

bool d2note_policy_merge_witness_dir(d2note_policy_t **policy_io, const char *dir_path, char *err_buf, size_t err_cap) {
    DIR *dir = opendir(dir_path);
    if (!dir) {
        snprintf(err_buf, err_cap, "witness-keys/ not readable: %s", dir_path);
        return false;
    }
    if (!*policy_io) {
        *policy_io = (d2note_policy_t *)calloc(1, sizeof(d2note_policy_t));
    }
    d2note_policy_t *p = *policy_io;

    struct dirent *ent;
    while ((ent = readdir(dir)) != NULL) {
        size_t nlen = strlen(ent->d_name);
        if (nlen <= 4 || strcmp(ent->d_name + nlen - 4, ".hex") != 0) continue;

        char wid[256];
        size_t wlen = nlen - 4;
        if (wlen >= sizeof(wid)) continue;
        memcpy(wid, ent->d_name, wlen);
        wid[wlen] = '\0';

        if (d2note_policy_witness_by_name(p, wid) != NULL) continue;

        char full[1024];
        snprintf(full, sizeof(full), "%s/%s", dir_path, ent->d_name);
        size_t flen = 0;
        char *raw = read_file_all(full, &flen);
        if (!raw) continue;

        /* Strip CR/LF and whitespace */
        char *clean = (char *)malloc(flen + 1);
        if (!clean) { free(raw); continue; }
        size_t o = 0;
        for (size_t i = 0; i < flen; i++) {
            char c = raw[i];
            if (c != '\r' && c != '\n' && c != ' ' && c != '\t') clean[o++] = c;
        }
        clean[o] = '\0';
        free(raw);

        uint8_t *pk = NULL;
        size_t pk_len = 0;
        if (!d2note_decode_witness_pubkey(clean, &pk, &pk_len)) {
            free(clean);
            continue;
        }
        free(clean);

        d2note_witness_policy_t *nw = (d2note_witness_policy_t *)realloc(
            p->witnesses, (p->witnesses_len + 1) * sizeof(d2note_witness_policy_t));
        if (!nw) { free(pk); continue; }
        p->witnesses = nw;
        p->witnesses[p->witnesses_len].name = dup_str(wid);
        p->witnesses[p->witnesses_len].operator_id = dup_str(wid);
        p->witnesses[p->witnesses_len].public_key = pk;
        p->witnesses[p->witnesses_len].public_key_len = pk_len;
        p->witnesses_len++;
    }

    closedir(dir);
    return true;
}

const d2note_log_vkey_t *d2note_policy_log_for_origin(const d2note_policy_t *p, const char *origin) {
    if (!p) return NULL;
    for (size_t i = 0; i < p->logs_len; i++) {
        if (strcmp(p->logs[i].origin, origin) == 0) return &p->logs[i];
    }
    return NULL;
}

const char *d2note_policy_operator_for_witness(const d2note_policy_t *p, const char *wid) {
    if (!p) return "";
    for (size_t i = 0; i < p->witnesses_len; i++) {
        if (strcmp(p->witnesses[i].name, wid) == 0) return p->witnesses[i].operator_id;
    }
    return "";
}

const d2note_witness_policy_t *d2note_policy_witness_by_name(const d2note_policy_t *p, const char *wid) {
    if (!p) return NULL;
    for (size_t i = 0; i < p->witnesses_len; i++) {
        if (strcmp(p->witnesses[i].name, wid) == 0) return &p->witnesses[i];
    }
    return NULL;
}
