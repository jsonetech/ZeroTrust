/* SPDX-License-Identifier: Apache-2.0 */
#include "d2note/evidence_pack.h"
#include "d2note/json_mini.h"
#include "d2note/crypto.h"

#include <openssl/evp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void copy_str(char *dst, size_t cap, const char *src) {
    if (!cap) return;
    if (!src) { dst[0] = '\0'; return; }
    size_t n = strlen(src);
    if (n >= cap) n = cap - 1;
    memcpy(dst, src, n);
    dst[n] = '\0';
}

static void add_msg(char list[][192], size_t max_items, size_t *len, const char *msg) {
    if (*len < max_items) {
        copy_str(list[*len], 192, msg);
        (*len)++;
    }
}

static const char *jm_str(const jm_value_t *obj, const char *key) {
    const jm_value_t *v = jm_obj_get(obj, key);
    return (v && v->type == JM_STRING && v->str_val) ? v->str_val : "";
}

static uint64_t jm_u64(const jm_value_t *obj, const char *key) {
    const jm_value_t *v = jm_obj_get(obj, key);
    return (v && v->type == JM_NUMBER && v->is_uint) ? v->uint_val : 0;
}

static bool is_blank(const char *s) {
    if (!s || !*s) return true;
    for (const char *p = s; *p; p++) {
        if (*p != ' ' && *p != '\t' && *p != '\r' && *p != '\n') return false;
    }
    return true;
}

static bool in_list(const char *s, const char *const *list, size_t count) {
    for (size_t i = 0; i < count; i++) {
        if (strcmp(s, list[i]) == 0) return true;
    }
    return false;
}

static bool is_ws(char c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n'; }

static bool is_lower_hex_n(const char *s, size_t expected) {
    if (!s || strlen(s) != expected) return false;
    for (size_t i = 0; i < expected; i++) {
        char c = s[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
    }
    return true;
}

/* ------------------------------------------------------------------ */
/* Exact manifest-byte extraction (the bytes the retentionSeal signs). */
/* ------------------------------------------------------------------ */

/* Find "\"manifest\"" then return the exact byte span of its object value. */
size_t d2_extract_manifest_bytes(const char *raw, size_t len, char **out) {
    const char *needle = "\"manifest\"";
    size_t nlen = strlen(needle);
    size_t idx = (size_t)-1;
    for (size_t i = 0; i + nlen <= len; i++) {
        if (memcmp(raw + i, needle, nlen) == 0) { idx = i; break; }
    }
    if (idx == (size_t)-1) return 0;
    size_t i = idx + nlen;
    while (i < len && is_ws(raw[i])) i++;
    if (i >= len || raw[i] != ':') return 0;
    i++;
    while (i < len && is_ws(raw[i])) i++;
    if (i >= len || raw[i] != '{') return 0;
    size_t start = i;
    size_t depth = 0;
    bool in_string = false;
    bool escaped = false;
    for (; i < len; i++) {
        char c = raw[i];
        if (in_string) {
            if (escaped) { escaped = false; }
            else if (c == '\\') { escaped = true; }
            else if (c == '"') { in_string = false; }
            continue;
        }
        if (c == '"') { in_string = true; }
        else if (c == '{') { depth++; }
        else if (c == '}') {
            depth--;
            if (depth == 0) {
                size_t clen = i + 1 - start;
                char *buf = (char *)malloc(clen + 1);
                if (!buf) return 0;
                memcpy(buf, raw + start, clen);
                buf[clen] = '\0';
                *out = buf;
                return clen;
            }
        }
    }
    return 0;
}

/* ------------------------------------------------------------------ */
/* Shape validation (fail-closed, no seal crypto).                    */
/* ------------------------------------------------------------------ */

static const char *const VALID_ROLES[] = { "provider", "deployer", "component_vendor", "rebrander_art25" };
static const char *const VALID_TIERS[] = { "prohibited", "high_risk_annex_i", "high_risk_annex_iii", "limited_art50", "minimal" };
static const char *const VALID_RET[] = { "six_months", "six_years", "ten_years" };

static bool verify_shape_from_root(const jm_value_t *manifest, d2_evidence_verdict_t *out) {
    memset(out, 0, sizeof(*out));
    if (!manifest || manifest->type != JM_OBJECT) {
        add_msg(out->errors, 24, &out->errors_len, "invalid evidence pack manifest");
        return false;
    }

    const jm_value_t *system = jm_obj_get(manifest, "system");
    const jm_value_t *retention = jm_obj_get(manifest, "retention");
    const jm_value_t *envelopes = jm_obj_get(manifest, "envelopes");
    const jm_value_t *reports = jm_obj_get(manifest, "testReports");
    const jm_value_t *articles = jm_obj_get(manifest, "complianceArticles");

    const char *schema_version = jm_str(manifest, "schemaVersion");
    const char *sys_id = jm_str(system, "systemId");
    const char *sys_ver = jm_str(system, "version");
    const char *sys_name = jm_str(system, "name");
    const char *role = jm_str(system, "role");
    const char *risk_tier = jm_str(system, "riskTier");
    const char *sys_ret = jm_str(system, "retentionClass");
    const char *ret_sys_id = jm_str(retention, "systemId");
    const char *ret_class = jm_str(retention, "retentionClass");
    const char *seal_id = jm_str(manifest, "retentionSealReceiptId");
    uint64_t exported_at = jm_u64(manifest, "exportedAtUnix");
    uint64_t min_retain = jm_u64(retention, "minRetainUntilUnix");

    copy_str(out->system_id, sizeof(out->system_id), sys_id);
    copy_str(out->system_version, sizeof(out->system_version), sys_ver);
    copy_str(out->retention_class, sizeof(out->retention_class), ret_class);
    copy_str(out->retention_seal_receipt_id, sizeof(out->retention_seal_receipt_id), seal_id);

    if (is_blank(schema_version)) {
        add_msg(out->errors, 24, &out->errors_len, "missing schemaVersion");
    } else if (strcmp(schema_version, "1.0") != 0) {
        add_msg(out->errors, 24, &out->errors_len, "unsupported schemaVersion (expected \"1.0\")");
    }
    if (is_blank(sys_id)) add_msg(out->errors, 24, &out->errors_len, "missing system.systemId");
    if (is_blank(sys_ver)) add_msg(out->errors, 24, &out->errors_len, "missing system.version");
    if (is_blank(sys_name)) add_msg(out->errors, 24, &out->errors_len, "missing system.name");
    if (!in_list(role, VALID_ROLES, 4)) add_msg(out->errors, 24, &out->errors_len, "invalid system.role");
    if (!in_list(risk_tier, VALID_TIERS, 5)) add_msg(out->errors, 24, &out->errors_len, "invalid system.riskTier");
    if (!in_list(sys_ret, VALID_RET, 3)) add_msg(out->errors, 24, &out->errors_len, "invalid system.retentionClass");

    const jm_value_t *assess = jm_obj_get(system, "assessment6_3");
    if (assess && assess->type == JM_OBJECT) {
        const jm_value_t *pf = jm_obj_get(assess, "performsProfiling");
        const char *ex = jm_str(assess, "exemption");
        if (pf && pf->type == JM_BOOL && pf->bool_val && !is_blank(ex) && strcmp(ex, "none") != 0) {
            add_msg(out->errors, 24, &out->errors_len, "profiling excludes Art. 6(3) exemption");
        }
    }
    const jm_value_t *bd = jm_obj_get(system, "blockedDeploy");
    bool blocked = bd && bd->type == JM_BOOL && bd->bool_val;
    if (strcmp(risk_tier, "prohibited") == 0 && !blocked) {
        add_msg(out->errors, 24, &out->errors_len, "prohibited system must set blockedDeploy=true");
    }

    if (strcmp(ret_sys_id, sys_id) != 0) {
        add_msg(out->errors, 24, &out->errors_len, "retention.systemId does not match system.systemId");
    }
    if (!in_list(ret_class, VALID_RET, 3)) {
        add_msg(out->errors, 24, &out->errors_len, "invalid retention.retentionClass");
    }
    if (min_retain < exported_at) {
        add_msg(out->errors, 24, &out->errors_len, "retention.minRetainUntilUnix precedes exportedAtUnix");
    }
    if (is_blank(seal_id)) {
        add_msg(out->errors, 24, &out->errors_len, "missing retentionSealReceiptId");
    }

    if (!articles || articles->type != JM_ARRAY || articles->items_len == 0) {
        add_msg(out->errors, 24, &out->errors_len, "missing complianceArticles");
    } else {
        out->compliance_count = articles->items_len;
        for (size_t i = 0; i < articles->items_len; i++) {
            const jm_value_t *a = articles->items[i];
            if (!a || a->type != JM_STRING || is_blank(a->str_val)) {
                add_msg(out->errors, 24, &out->errors_len, "empty entry in complianceArticles");
                continue;
            }
            for (size_t j = 0; j < i; j++) {
                const jm_value_t *prev = articles->items[j];
                if (prev && prev->type == JM_STRING && prev->str_val && strcmp(prev->str_val, a->str_val) == 0) {
                    add_msg(out->errors, 24, &out->errors_len, "duplicate entry in complianceArticles");
                    break;
                }
            }
        }
    }

    const char *env_ids[64];
    size_t env_ids_len = 0;
    if (envelopes && envelopes->type == JM_ARRAY) {
        out->envelope_count = envelopes->items_len;
        for (size_t i = 0; i < envelopes->items_len; i++) {
            const jm_value_t *env = envelopes->items[i];
            if (!env || env->type != JM_OBJECT) {
                add_msg(out->errors, 24, &out->errors_len, "invalid change envelope entry");
                continue;
            }
            const jm_value_t *payload = jm_obj_get(env, "payload");
            const char *eid = jm_str(payload, "envelopeId");
            const char *rid = jm_str(env, "receiptId");
            if (is_blank(eid) || is_blank(rid)) {
                add_msg(out->errors, 24, &out->errors_len, "change envelope missing receiptId or envelopeId");
                continue;
            }
            if (strcmp(jm_str(payload, "systemId"), sys_id) != 0) {
                add_msg(out->errors, 24, &out->errors_len, "change envelope belongs to different systemId");
            }
            if (env_ids_len < 64) env_ids[env_ids_len++] = eid;
        }
    }

    if (reports && reports->type == JM_ARRAY) {
        out->test_report_count = reports->items_len;
        for (size_t i = 0; i < reports->items_len; i++) {
            const jm_value_t *rep = reports->items[i];
            if (!rep || rep->type != JM_OBJECT) {
                add_msg(out->errors, 24, &out->errors_len, "invalid test report entry");
                continue;
            }
            const jm_value_t *payload = jm_obj_get(rep, "payload");
            const char *sid = jm_str(payload, "suiteId");
            const char *rid = jm_str(rep, "receiptId");
            if (is_blank(sid) || is_blank(rid)) {
                add_msg(out->errors, 24, &out->errors_len, "test report missing receiptId or suiteId");
                continue;
            }
            if (strcmp(jm_str(payload, "systemId"), sys_id) != 0) {
                add_msg(out->errors, 24, &out->errors_len, "test report belongs to different systemId");
            }
            const char *env_ref = jm_str(payload, "envelopeId");
            if (!is_blank(env_ref) && !in_list(env_ref, env_ids, env_ids_len)) {
                add_msg(out->warnings, 16, &out->warnings_len, "test report references unknown envelopeId");
            }
            const jm_value_t *we = jm_obj_get(payload, "withinEnvelope");
            if (we && we->type == JM_BOOL && !we->bool_val) {
                out->out_of_envelope_count++;
                add_msg(out->warnings, 16, &out->warnings_len, "test report breached change envelope");
            }
        }
    }

    out->ok = (out->errors_len == 0);
    return out->ok;
}

bool d2_verify_evidence_pack_json(const char *json, size_t len, d2_evidence_verdict_t *out) {
    jm_value_t *root = jm_parse(json, len);
    if (!root || root->type != JM_OBJECT) {
        if (out) { memset(out, 0, sizeof(*out)); add_msg(out->errors, 24, &out->errors_len, "invalid evidence pack JSON"); }
        jm_free(root);
        return false;
    }
    const jm_value_t *manifest = jm_obj_get(root, "manifest");
    if (!manifest || manifest->type != JM_OBJECT) manifest = root;
    bool ok = verify_shape_from_root(manifest, out);
    jm_free(root);
    return ok;
}

/* ------------------------------------------------------------------ */
/* Retention seal cryptographic verification.                         */
/* ------------------------------------------------------------------ */

static bool sha256_raw(const uint8_t *data, size_t len, uint8_t out[32]) {
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (!ctx) return false;
    unsigned int dlen = 0;
    bool ok = EVP_DigestInit_ex(ctx, EVP_sha256(), NULL) == 1 &&
              (len == 0 || EVP_DigestUpdate(ctx, data, len) == 1) &&
              EVP_DigestFinal_ex(ctx, out, &dlen) == 1 && dlen == 32;
    EVP_MD_CTX_free(ctx);
    return ok;
}

static void hex_encode(const uint8_t *bytes, size_t len, char *out) {
    static const char hex[] = "0123456789abcdef";
    for (size_t i = 0; i < len; i++) {
        out[i * 2]     = hex[(bytes[i] >> 4) & 0xF];
        out[i * 2 + 1] = hex[bytes[i] & 0xF];
    }
    out[len * 2] = '\0';
}

static bool hex_decode(const char *hex, uint8_t **out, size_t *out_len) {
    size_t n = strlen(hex);
    if (n % 2 != 0) return false;
    uint8_t *buf = (uint8_t *)malloc(n / 2);
    if (!buf) return false;
    for (size_t i = 0; i < n; i += 2) {
        int hi = -1, lo = -1;
        char c = hex[i];
        if (c >= '0' && c <= '9') hi = c - '0';
        else if (c >= 'a' && c <= 'f') hi = c - 'a' + 10;
        else { free(buf); return false; }
        c = hex[i + 1];
        if (c >= '0' && c <= '9') lo = c - '0';
        else if (c >= 'a' && c <= 'f') lo = c - 'a' + 10;
        else { free(buf); return false; }
        buf[i / 2] = (uint8_t)((hi << 4) | lo);
    }
    *out = buf;
    *out_len = n / 2;
    return true;
}

static bool parse_seal_from_jm(const jm_value_t *root, d2_evidence_seal_t *seal) {
    const jm_value_t *s = jm_obj_get(root, "retentionSeal");
    if (!s || s->type != JM_OBJECT) return false;
    copy_str(seal->receipt_id, sizeof(seal->receipt_id), jm_str(s, "receiptId"));
    copy_str(seal->alg, sizeof(seal->alg), jm_str(s, "alg"));
    copy_str(seal->kid, sizeof(seal->kid), jm_str(s, "kid"));
    copy_str(seal->payload_sha256, sizeof(seal->payload_sha256), jm_str(s, "payloadSha256"));
    copy_str(seal->public_key_hex, sizeof(seal->public_key_hex), jm_str(s, "publicKeyHex"));
    copy_str(seal->signature_hex, sizeof(seal->signature_hex), jm_str(s, "signatureHex"));
    return true;
}

int d2_verify_retention_seal(
    const char *manifest_canon, size_t canon_len,
    const d2_evidence_seal_t *seal,
    const uint8_t **trusted_keys, size_t trusted_keys_len,
    char *err_buf, size_t err_cap
) {
    if (trusted_keys_len == 0) {
        snprintf(err_buf, err_cap, "evidence pack requires trust keys (--policy receipt_keys/logs or --trust-keys)");
        return 18;
    }
    if (!seal) {
        snprintf(err_buf, err_cap, "missing signed retentionSeal: evidence pack cannot be authenticated");
        return 10;
    }
    if (strcmp(seal->alg, "Ed25519") != 0) {
        snprintf(err_buf, err_cap, "retentionSeal alg must be Ed25519");
        return 10;
    }
    if (!is_lower_hex_n(seal->public_key_hex, 64) ||
        !is_lower_hex_n(seal->kid, 16) ||
        !is_lower_hex_n(seal->payload_sha256, 64) ||
        !is_lower_hex_n(seal->signature_hex, 128)) {
        snprintf(err_buf, err_cap, "retentionSeal has invalid hex fields");
        return 10;
    }
    uint8_t *pub_key = NULL;
    size_t pub_len = 0;
    if (!hex_decode(seal->public_key_hex, &pub_key, &pub_len) || pub_len != 32 || d2note_is_zero_key(pub_key, 32)) {
        free(pub_key);
        snprintf(err_buf, err_cap, "retentionSeal publicKeyHex is invalid or all-zero");
        return 10;
    }
    bool trusted = false;
    for (size_t i = 0; i < trusted_keys_len; i++) {
        if (trusted_keys[i] && memcmp(trusted_keys[i], pub_key, 32) == 0) { trusted = true; break; }
    }
    if (!trusted) {
        free(pub_key);
        snprintf(err_buf, err_cap, "retentionSeal publicKeyHex is not trusted by policy or trust-keys");
        return 18;
    }
    uint8_t pk_digest[32];
    char expected_kid[17];
    sha256_raw(pub_key, 32, pk_digest);
    hex_encode(pk_digest, 8, expected_kid);
    if (strcmp(expected_kid, seal->kid) != 0) {
        free(pub_key);
        snprintf(err_buf, err_cap, "retentionSeal kid differs from SHA-256(publicKey)[:8]");
        return 10;
    }
    uint8_t mhash[32];
    char mhash_hex[65];
    sha256_raw((const uint8_t *)manifest_canon, canon_len, mhash);
    hex_encode(mhash, 32, mhash_hex);
    if (strcmp(mhash_hex, seal->payload_sha256) != 0) {
        free(pub_key);
        snprintf(err_buf, err_cap, "retentionSeal payloadSha256 differs from manifest hash");
        return 10;
    }
    uint8_t *sig = NULL;
    size_t sig_len = 0;
    if (!hex_decode(seal->signature_hex, &sig, &sig_len) || sig_len != 64) {
        free(pub_key); free(sig);
        snprintf(err_buf, err_cap, "retentionSeal signatureHex decode failed");
        return 10;
    }
    static const char domain[] = "nexus-acp/receipt/v1.2";
    size_t dom_len = sizeof(domain);
    uint8_t *msg = (uint8_t *)malloc(dom_len + canon_len);
    if (!msg) { free(pub_key); free(sig); snprintf(err_buf, err_cap, "out of memory"); return 10; }
    memcpy(msg, domain, dom_len);
    memcpy(msg + dom_len, manifest_canon, canon_len);
    bool sig_ok = d2note_verify_ed25519(pub_key, 32, msg, dom_len + canon_len, sig, 64);
    free(msg); free(pub_key); free(sig);
    if (!sig_ok) {
        snprintf(err_buf, err_cap, "retentionSeal Ed25519 signature invalid");
        return 10;
    }
    return 0;
}

/* ------------------------------------------------------------------ */
/* Strict verification: shape + seal crypto (A3-3).                   */
/* ------------------------------------------------------------------ */

int d2_verify_evidence_pack_strict(
    const char *json, size_t len,
    const uint8_t **trusted_keys, size_t trusted_keys_len,
    bool allow_unverified,
    d2_evidence_verdict_t *out
) {
    memset(out, 0, sizeof(*out));
    copy_str(out->status, sizeof(out->status), "FAIL");

    jm_value_t *root = jm_parse(json, len);
    if (!root || root->type != JM_OBJECT) {
        add_msg(out->errors, 24, &out->errors_len, "invalid evidence pack JSON");
        jm_free(root);
        out->exit_code = 4;
        return 4;
    }

    /* Exact manifest bytes (what the retentionSeal signs), kept alive for the seal check. */
    char *manifest_canon = NULL;
    size_t manifest_canon_len = 0;
    const jm_value_t *manifest_root = root;
    bool have_wrapper = jm_obj_get(root, "manifest") && jm_obj_get(root, "manifest")->type == JM_OBJECT;
    if (have_wrapper) {
        manifest_canon_len = d2_extract_manifest_bytes(json, len, &manifest_canon);
        if (manifest_canon_len == 0 || !manifest_canon) {
            add_msg(out->errors, 24, &out->errors_len, "invalid evidence pack manifest wrapper");
            jm_free(root);
            out->exit_code = 4;
            return 4;
        }
        jm_value_t *mroot = jm_parse(manifest_canon, manifest_canon_len);
        if (!mroot || mroot->type != JM_OBJECT) {
            free(manifest_canon);
            add_msg(out->errors, 24, &out->errors_len, "invalid evidence pack manifest");
            jm_free(root);
            jm_free(mroot);
            out->exit_code = 4;
            return 4;
        }
        manifest_root = mroot;
    }

    bool shape_ok = verify_shape_from_root(manifest_root, out);

    /* Retention seal. */
    d2_evidence_seal_t seal;
    memset(&seal, 0, sizeof(seal));
    bool have_seal = parse_seal_from_jm(root, &seal);
    if (have_seal && seal.receipt_id[0] != '\0' &&
        strcmp(seal.receipt_id, jm_str(manifest_root, "retentionSealReceiptId")) != 0) {
        add_msg(out->errors, 24, &out->errors_len, "retentionSeal receiptId does not match manifest retentionSealReceiptId");
    }

    char err_buf[512] = "";
    const char *canon_ptr = have_wrapper ? manifest_canon : json;
    size_t canon_len2 = have_wrapper ? manifest_canon_len : len;
    int seal_code = d2_verify_retention_seal(canon_ptr, canon_len2,
                                             have_seal ? &seal : NULL,
                                             trusted_keys, trusted_keys_len,
                                             err_buf, sizeof(err_buf));

    if (have_wrapper) {
        jm_value_t *mroot = (jm_value_t *)manifest_root;
        if (mroot != root) jm_free(mroot);
        free(manifest_canon);
    }

    if (seal_code != 0) {
        if (allow_unverified && (seal_code == 18 || strstr(err_buf, "missing signed retentionSeal"))) {
            copy_str(out->status, sizeof(out->status), "UNVERIFIED");
            out->exit_code = 18;
            char msg[700];
            snprintf(msg, sizeof(msg), "UNVERIFIED: %s (--allow-unverified)", err_buf);
            add_msg(out->errors, 24, &out->errors_len, msg);
        } else {
            copy_str(out->status, sizeof(out->status), "FAIL");
            out->exit_code = seal_code;
            add_msg(out->errors, 24, &out->errors_len, err_buf);
        }
    } else {
        if (!shape_ok) {
            copy_str(out->status, sizeof(out->status), "FAIL");
            out->exit_code = 4;
        } else {
            copy_str(out->status, sizeof(out->status), "OK");
            out->exit_code = 0;
        }
    }
    out->ok = (strcmp(out->status, "OK") == 0 && out->errors_len == 0);

    jm_free(root);
    return out->exit_code;
}
