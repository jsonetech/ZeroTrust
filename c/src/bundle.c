#include "d2note/bundle.h"
#include "d2note/crypto.h"
#include "d2note/json_mini.h"
#include "d2note/quorum.h"
#include "d2note/tsa.h"

#include <ctype.h>
#include <dirent.h>
#include <openssl/evp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

static bool sha256_prefixed(uint8_t prefix, const uint8_t *a, size_t alen, const uint8_t *b, size_t blen, uint8_t out[32]) {
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (!ctx) return false;
    unsigned int dlen = 0;
    bool ok = EVP_DigestInit_ex(ctx, EVP_sha256(), NULL) == 1 &&
              EVP_DigestUpdate(ctx, &prefix, 1) == 1 &&
              (alen == 0 || EVP_DigestUpdate(ctx, a, alen) == 1) &&
              (blen == 0 || EVP_DigestUpdate(ctx, b, blen) == 1) &&
              EVP_DigestFinal_ex(ctx, out, &dlen) == 1 &&
              dlen == 32;
    EVP_MD_CTX_free(ctx);
    return ok;
}

static bool sha256_raw(const uint8_t *data, size_t len, uint8_t out[32]) {
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (!ctx) return false;
    unsigned int dlen = 0;
    bool ok = EVP_DigestInit_ex(ctx, EVP_sha256(), NULL) == 1 &&
              (len == 0 || EVP_DigestUpdate(ctx, data, len) == 1) &&
              EVP_DigestFinal_ex(ctx, out, &dlen) == 1 &&
              dlen == 32;
    EVP_MD_CTX_free(ctx);
    return ok;
}

static bool is_lower_hex_n(const char *s, size_t expected) {
    if (!s || strlen(s) != expected) return false;
    for (size_t i = 0; i < expected; i++) {
        char c = s[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
    }
    return true;
}

static bool file_exists(const char *path) {
    struct stat st;
    return stat(path, &st) == 0 && S_ISREG(st.st_mode);
}

static uint8_t *read_all_bytes(const char *path, size_t *out_len) {
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    if (fseek(f, 0, SEEK_END) != 0) { fclose(f); return NULL; }
    long sz = ftell(f);
    if (sz < 0) { fclose(f); return NULL; }
    rewind(f);
    uint8_t *buf = (uint8_t *)malloc((size_t)sz + 1);
    if (!buf) { fclose(f); return NULL; }
    size_t got = (sz == 0) ? 0 : fread(buf, 1, (size_t)sz, f);
    fclose(f);
    if (got != (size_t)sz) { free(buf); return NULL; }
    buf[sz] = '\0';
    *out_len = (size_t)sz;
    return buf;
}

bool d2note_verify_inclusion_rfc9162(
    const uint8_t *leaf, size_t leaf_len,
    uint64_t leaf_index, uint64_t tree_size,
    const uint8_t *proof, size_t proof_count,
    const uint8_t expected_root[32]
) {
    if (tree_size == 0 || leaf_index >= tree_size) return false;
    uint8_t r[32];
    if (!sha256_prefixed(0x00, leaf, leaf_len, NULL, 0, r)) return false;
    uint64_t fn = leaf_index;
    uint64_t sn = tree_size - 1;
    for (size_t i = 0; i < proof_count; i++) {
        if (sn == 0) return false;
        const uint8_t *p = proof + (i * 32);
        uint8_t next[32];
        if ((fn & 1ULL) == 1ULL || fn == sn) {
            if (!sha256_prefixed(0x01, p, 32, r, 32, next)) return false;
            memcpy(r, next, 32);
            while (fn != 0 && (fn & 1ULL) == 0ULL) {
                fn >>= 1;
                sn >>= 1;
            }
        } else {
            if (!sha256_prefixed(0x01, r, 32, p, 32, next)) return false;
            memcpy(r, next, 32);
        }
        fn >>= 1;
        sn >>= 1;
    }
    return sn == 0 && memcmp(r, expected_root, 32) == 0;
}

static bool parse_proof(const char *raw, uint8_t **out_proof, size_t *out_count) {
    size_t cap = 16, count = 0;
    uint8_t *arr = (uint8_t *)malloc(cap * 32);
    if (!arr) return false;
    const char *p = raw;
    while (*p) {
        const char *eol = p;
        while (*eol && *eol != '\n' && *eol != '\r') eol++;
        const char *s = p;
        const char *e = eol;
        while (s < e && (*s == ' ' || *s == '\t')) s++;
        while (e > s && (e[-1] == ' ' || e[-1] == '\t')) e--;
        if (e > s) {
            size_t len = (size_t)(e - s);
            if (len != 64) { free(arr); return false; }
            char hex65[65];
            memcpy(hex65, s, 64);
            hex65[64] = '\0';
            if (!is_lower_hex_n(hex65, 64)) { free(arr); return false; }
            uint8_t *decoded = NULL;
            size_t dlen = 0;
            if (!d2note_hex_decode(hex65, &decoded, &dlen) || dlen != 32) {
                free(decoded);
                free(arr);
                return false;
            }
            if (count == cap) {
                cap *= 2;
                uint8_t *tmp = (uint8_t *)realloc(arr, cap * 32);
                if (!tmp) { free(decoded); free(arr); return false; }
                arr = tmp;
            }
            memcpy(arr + count * 32, decoded, 32);
            free(decoded);
            count++;
        }
        p = eol;
        while (*p == '\n' || *p == '\r') p++;
    }
    *out_proof = arr;
    *out_count = count;
    return true;
}

int d2note_verify_bundle_artifacts(
    const char *bundle_dir,
    uint64_t leaf_index, uint64_t tree_size,
    const uint8_t expected_root[32],
    const uint8_t **trusted_keys, size_t trusted_keys_len,
    d2note_bundle_result_t *out,
    char *err, size_t err_cap
) {
    out->merkle_verified = false;
    out->receipt_verified = false;
    out->tsa_status = "absent";

    char env_path[1024], rec_path[1024], leaf_path[1024], proof_path[1024];
    snprintf(env_path, sizeof(env_path), "%s/receipt.envelope.json", bundle_dir);
    snprintf(rec_path, sizeof(rec_path), "%s/receipt.canonical.json", bundle_dir);
    snprintf(leaf_path, sizeof(leaf_path), "%s/receipt.leaf.canonical.json", bundle_dir);
    snprintf(proof_path, sizeof(proof_path), "%s/inclusion-proof.txt", bundle_dir);

    bool has_env = file_exists(env_path);
    bool has_rec = file_exists(rec_path);
    bool has_leaf = file_exists(leaf_path);
    bool has_proof = file_exists(proof_path);

    uint8_t *rebuilt = NULL;
    size_t rebuilt_len = 0;

    if (has_env || has_rec) {
        if (!(has_env && has_rec)) {
            snprintf(err, err_cap, "bundle must contain both receipt.envelope.json and receipt.canonical.json");
            return D2NOTE_EXIT_FORMAT;
        }
        size_t env_len = 0, rec_len = 0;
        uint8_t *env_raw = read_all_bytes(env_path, &env_len);
        uint8_t *rec_raw = read_all_bytes(rec_path, &rec_len);
        if (!env_raw || !rec_raw) {
            free(env_raw); free(rec_raw);
            snprintf(err, err_cap, "receipt files not readable");
            return D2NOTE_EXIT_READ;
        }
        jm_value_t *env = jm_parse((const char *)env_raw, env_len);
        free(env_raw);
        if (!env || env->type != JM_OBJECT) {
            jm_free(env); free(rec_raw);
            snprintf(err, err_cap, "receipt.envelope.json invalid JSON");
            return D2NOTE_EXIT_FORMAT;
        }
        const jm_value_t *alg = jm_obj_get(env, "alg");
        const jm_value_t *kid = jm_obj_get(env, "kid");
        const jm_value_t *ph  = jm_obj_get(env, "payloadSha256");
        const jm_value_t *pk  = jm_obj_get(env, "publicKeyHex");
        const jm_value_t *sig = jm_obj_get(env, "signatureHex");
        if (!alg || alg->type != JM_STRING || strcmp(alg->str_val, "Ed25519") != 0 ||
            !kid || kid->type != JM_STRING || !is_lower_hex_n(kid->str_val, 16) ||
            !ph  || ph->type  != JM_STRING || !is_lower_hex_n(ph->str_val, 64) ||
            !pk  || pk->type  != JM_STRING || !is_lower_hex_n(pk->str_val, 64) ||
            !sig || sig->type != JM_STRING || !is_lower_hex_n(sig->str_val, 128)) {
            jm_free(env); free(rec_raw);
            snprintf(err, err_cap, "receipt.envelope.json invalid or malformed fields");
            return D2NOTE_EXIT_FORMAT;
        }
        uint8_t digest[32];
        char digest_hex[65];
        sha256_raw(rec_raw, rec_len, digest);
        d2note_hex_encode(digest, 32, digest_hex);
        if (strcmp(digest_hex, ph->str_val) != 0) {
            jm_free(env); free(rec_raw);
            snprintf(err, err_cap, "receipt.canonical.json hash differs from envelope payloadSha256");
            return D2NOTE_EXIT_CRYPTO;
        }
        uint8_t *pub_bytes = NULL, *sig_bytes = NULL;
        size_t pub_len = 0, sig_len = 0;
        if (!d2note_hex_decode(pk->str_val, &pub_bytes, &pub_len) || pub_len != 32 || d2note_is_zero_key(pub_bytes, 32)) {
            free(pub_bytes); free(sig_bytes); jm_free(env); free(rec_raw);
            snprintf(err, err_cap, "receipt.envelope.json publicKeyHex is invalid or all-zero");
            return D2NOTE_EXIT_CRYPTO;
        }
        if (trusted_keys_len == 0) {
            free(pub_bytes); free(sig_bytes); jm_free(env); free(rec_raw);
            snprintf(err, err_cap, "receipt.envelope.json publicKeyHex cannot be verified: no trust keys provided (--policy receipt_keys/logs or --witness-keys)");
            return D2NOTE_EXIT_POLICY;
        }
        bool trusted = false;
        for (size_t ti = 0; ti < trusted_keys_len; ti++) {
            if (trusted_keys[ti] && memcmp(trusted_keys[ti], pub_bytes, 32) == 0) { trusted = true; break; }
        }
        if (!trusted) {
            free(pub_bytes); free(sig_bytes); jm_free(env); free(rec_raw);
            snprintf(err, err_cap, "receipt.envelope.json publicKeyHex is not trusted by policy or witness-keys");
            return D2NOTE_EXIT_POLICY;
        }
        if (!d2note_hex_decode(sig->str_val, &sig_bytes, &sig_len) || sig_len != 64) {
            free(pub_bytes); free(sig_bytes); jm_free(env); free(rec_raw);
            snprintf(err, err_cap, "receipt.envelope.json signatureHex decode failed");
            return D2NOTE_EXIT_CRYPTO;
        }
        uint8_t pk_digest[32];
        char expected_kid[65];
        sha256_raw(pub_bytes, 32, pk_digest);
        d2note_hex_encode(pk_digest, 8, expected_kid);
        if (strcmp(expected_kid, kid->str_val) != 0) {
            free(pub_bytes); free(sig_bytes); jm_free(env); free(rec_raw);
            snprintf(err, err_cap, "receipt.envelope.json kid differs from SHA-256(publicKey)[:8]");
            return D2NOTE_EXIT_CRYPTO;
        }
        static const char domain[] = "nexus-acp/receipt/v1.2";
        size_t dom_len = sizeof(domain); /* includes trailing NUL */
        uint8_t *msg = (uint8_t *)malloc(dom_len + rec_len);
        if (!msg) {
            free(pub_bytes); free(sig_bytes); jm_free(env); free(rec_raw);
            snprintf(err, err_cap, "out of memory");
            return D2NOTE_EXIT_CRYPTO;
        }
        memcpy(msg, domain, dom_len);
        memcpy(msg + dom_len, rec_raw, rec_len);
        bool sig_ok = d2note_verify_ed25519(pub_bytes, 32, msg, dom_len + rec_len, sig_bytes, 64);
        free(msg); free(pub_bytes); free(sig_bytes);
        if (!sig_ok) {
            jm_free(env); free(rec_raw);
            snprintf(err, err_cap, "receipt Ed25519 signature invalid");
            return D2NOTE_EXIT_CRYPTO;
        }
        char prefix[512], suffix[256];
        int plen = snprintf(prefix, sizeof(prefix),
            "{\"alg\":\"%s\",\"kid\":\"%s\",\"payloadSha256\":\"%s\",\"publicKeyHex\":\"%s\",\"receipt\":",
            alg->str_val, kid->str_val, ph->str_val, pk->str_val);
        int slen = snprintf(suffix, sizeof(suffix), ",\"signatureHex\":\"%s\"}", sig->str_val);
        rebuilt_len = (size_t)plen + rec_len + (size_t)slen;
        rebuilt = (uint8_t *)malloc(rebuilt_len);
        if (rebuilt) {
            memcpy(rebuilt, prefix, (size_t)plen);
            memcpy(rebuilt + plen, rec_raw, rec_len);
            memcpy(rebuilt + plen + rec_len, suffix, (size_t)slen);
        }
        jm_free(env);
        free(rec_raw);
        out->receipt_verified = true;
    }

    if (has_leaf || has_proof) {
        if (!has_proof) {
            free(rebuilt);
            snprintf(err, err_cap, "bundle has receipt.leaf.canonical.json without inclusion-proof.txt");
            return D2NOTE_EXIT_FORMAT;
        }
        uint8_t *leaf_bytes = NULL;
        size_t leaf_len = 0;
        bool own_leaf = false;
        if (has_leaf) {
            leaf_bytes = read_all_bytes(leaf_path, &leaf_len);
            if (!leaf_bytes) {
                free(rebuilt);
                snprintf(err, err_cap, "receipt.leaf.canonical.json not readable");
                return D2NOTE_EXIT_READ;
            }
            own_leaf = true;
            if (rebuilt && (rebuilt_len != leaf_len || memcmp(rebuilt, leaf_bytes, leaf_len) != 0)) {
                free(leaf_bytes); free(rebuilt);
                snprintf(err, err_cap, "rebuilt canonical receipt leaf differs from receipt.leaf.canonical.json");
                return D2NOTE_EXIT_CRYPTO;
            }
        } else if (rebuilt) {
            leaf_bytes = rebuilt;
            leaf_len = rebuilt_len;
        } else {
            snprintf(err, err_cap, "bundle has inclusion-proof.txt without receipt.leaf.canonical.json or receipt envelope");
            return D2NOTE_EXIT_FORMAT;
        }
        size_t proof_raw_len = 0;
        uint8_t *proof_raw = read_all_bytes(proof_path, &proof_raw_len);
        if (!proof_raw) {
            if (own_leaf) free(leaf_bytes);
            free(rebuilt);
            snprintf(err, err_cap, "inclusion-proof.txt not readable");
            return D2NOTE_EXIT_READ;
        }
        uint8_t *proof = NULL;
        size_t proof_count = 0;
        bool parsed = parse_proof((const char *)proof_raw, &proof, &proof_count);
        free(proof_raw);
        if (!parsed) {
            if (own_leaf) free(leaf_bytes);
            free(rebuilt);
            snprintf(err, err_cap, "inclusion-proof.txt contains non-64-char lowercase hex sibling");
            return D2NOTE_EXIT_FORMAT;
        }
        bool ok = d2note_verify_inclusion_rfc9162(leaf_bytes, leaf_len, leaf_index, tree_size, proof, proof_count, expected_root);
        free(proof);
        if (own_leaf) free(leaf_bytes);
        if (!ok) {
            free(rebuilt);
            snprintf(err, err_cap, "Merkle inclusion proof verification failed");
            return D2NOTE_EXIT_CRYPTO;
        }
        out->merkle_verified = true;
    }

    free(rebuilt);

    const char *tsa_status = "absent";
    int tsa_rc = d2note_verify_bundle_tsa_tokens(bundle_dir, expected_root, 32, &tsa_status, err, err_cap);
    if (tsa_rc != 0) {
        return tsa_rc;
    }
    out->tsa_status = tsa_status;

    return 0;
}
