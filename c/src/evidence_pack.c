/* SPDX-License-Identifier: Apache-2.0 */
#include "d2note/evidence_pack.h"
#include "d2note/json_mini.h"

#include <stdio.h>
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

bool d2_verify_evidence_pack_json(const char *json, size_t len, d2_evidence_verdict_t *out) {
    static const char *const VALID_ROLES[] = { "provider", "deployer", "component_vendor", "rebrander_art25" };
    static const char *const VALID_TIERS[] = { "prohibited", "high_risk_annex_i", "high_risk_annex_iii", "limited_art50", "minimal" };
    static const char *const VALID_RET[] = { "six_months", "six_years", "ten_years" };

    memset(out, 0, sizeof(*out));
    jm_value_t *root = jm_parse(json, len);
    if (!root || root->type != JM_OBJECT) {
        add_msg(out->errors, 24, &out->errors_len, "invalid evidence pack JSON");
        jm_free(root);
        return false;
    }

    const jm_value_t *manifest = jm_obj_get(root, "manifest");
    if (!manifest || manifest->type != JM_OBJECT) manifest = root;

    const char *schema_version = jm_str(manifest, "schemaVersion");
    if (is_blank(schema_version)) {
        add_msg(out->errors, 24, &out->errors_len, "missing schemaVersion");
        jm_free(root);
        return false;
    }
    if (strcmp(schema_version, "1.0") != 0) {
        add_msg(out->errors, 24, &out->errors_len, "unsupported schemaVersion (expected \"1.0\")");
    }

    const jm_value_t *system = jm_obj_get(manifest, "system");
    const jm_value_t *retention = jm_obj_get(manifest, "retention");
    const jm_value_t *envelopes = jm_obj_get(manifest, "envelopes");
    const jm_value_t *reports = jm_obj_get(manifest, "testReports");
    const jm_value_t *articles = jm_obj_get(manifest, "complianceArticles");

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
    jm_free(root);
    return out->ok;
}
