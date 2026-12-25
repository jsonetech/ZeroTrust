#include "d2note/parser.h"
#include "d2note/crypto.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static char *dup_str_n(const char *s, size_t n) {
    char *d = (char *)malloc(n + 1);
    if (!d) return NULL;
    memcpy(d, s, n);
    d[n] = '\0';
    return d;
}

static bool str_list_contains(char **list, size_t len, const char *s) {
    for (size_t i = 0; i < len; i++) {
        if (strcmp(list[i], s) == 0) return true;
    }
    return false;
}

static bool str_list_add(char ***list, size_t *len, const char *s) {
    if (str_list_contains(*list, *len, s)) return false;
    char **nl = (char **)realloc(*list, (*len + 1) * sizeof(char *));
    if (!nl) return false;
    *list = nl;
    (*list)[*len] = dup_str_n(s, strlen(s));
    (*len)++;
    return true;
}

static void str_list_free(char **list, size_t len) {
    for (size_t i = 0; i < len; i++) free(list[i]);
    free(list);
}

void d2note_note_free(d2note_note_t *n) {
    if (!n) return;
    free(n->origin);
    free(n->canonical_text);
    for (size_t i = 0; i < n->cosigs_len; i++) {
        free(n->cosigs[i].witness_id);
        free(n->cosigs[i].signature);
    }
    free(n->cosigs);
    free(n);
}

char *d2note_normalize_line_endings(const char *text, size_t len, size_t *out_len) {
    char *out = (char *)malloc(len + 1);
    if (!out) return NULL;
    size_t o = 0;
    for (size_t i = 0; i < len; i++) {
        if (text[i] == '\r') {
            if (i + 1 < len && text[i + 1] == '\n') i++;
            out[o++] = '\n';
        } else {
            out[o++] = text[i];
        }
    }
    out[o] = '\0';
    *out_len = o;
    return out;
}

static bool is_blank(const char *s) {
    while (*s) {
        if (!isspace((unsigned char)*s)) return false;
        s++;
    }
    return true;
}

bool d2note_parse_and_process(
    const char *text,
    size_t len,
    const d2note_policy_t *policy,
    d2note_note_t **out,
    char *err_buf,
    size_t err_cap
) {
    size_t nlen = 0;
    char *norm = d2note_normalize_line_endings(text, len, &nlen);
    if (!norm) return false;

    /* Split lines */
    char **lines = NULL;
    size_t lines_len = 0, lines_cap = 0;
    size_t start = 0;
    for (size_t i = 0; i <= nlen; i++) {
        if (i == nlen || norm[i] == '\n') {
            if (lines_len == lines_cap) {
                size_t ncap = lines_cap ? lines_cap * 2 : 16;
                char **nl = (char **)realloc(lines, ncap * sizeof(char *));
                if (!nl) { free(norm); str_list_free(lines, lines_len); return false; }
                lines = nl;
                lines_cap = ncap;
            }
            lines[lines_len++] = dup_str_n(norm + start, i - start);
            start = i + 1;
        }
    }
    free(norm);

    if (lines_len > 0 && lines[lines_len - 1][0] == '\0') {
        free(lines[lines_len - 1]);
        lines_len--;
    }

    if (lines_len < 3) {
        snprintf(err_buf, err_cap, "checkpoint.note is truncated");
        str_list_free(lines, lines_len);
        return false;
    }

    d2note_note_t *note = (d2note_note_t *)calloc(1, sizeof(d2note_note_t));
    if (!note) { str_list_free(lines, lines_len); return false; }

    const char *origin = lines[0];
    const char *ts_str = lines[1];
    const char *root_b64 = lines[2];

    if (strncmp(origin, "nexus-zt.tlog/v1/", 17) == 0) {
        note->is_legacy = true;
        note->origin = dup_str_n(origin, strlen(origin));
        str_list_free(lines, lines_len);
        *out = note;
        return true;
    }
    note->origin = dup_str_n(origin, strlen(origin));

    /* Validate tree_size u64 */
    size_t ts_len = strlen(ts_str);
    if (ts_len == 0) {
        snprintf(err_buf, err_cap, "checkpoint.note tree_size is empty");
        goto fail;
    }
    if (ts_len > 1 && ts_str[0] == '0') {
        snprintf(err_buf, err_cap, "checkpoint.note tree_size has leading zeros");
        goto fail;
    }
    uint64_t tree_size = 0;
    for (size_t i = 0; i < ts_len; i++) {
        if (ts_str[i] < '0' || ts_str[i] > '9') {
            snprintf(err_buf, err_cap, "checkpoint.note tree_size is not a decimal u64");
            goto fail;
        }
        uint64_t d = (uint64_t)(ts_str[i] - '0');
        if (tree_size > (UINT64_MAX - d) / 10) {
            snprintf(err_buf, err_cap, "checkpoint.note tree_size overflows u64");
            goto fail;
        }
        tree_size = tree_size * 10 + d;
    }
    note->tree_size = tree_size;

    uint8_t *root_bytes = NULL;
    size_t root_len = 0;
    if (!d2note_base64_decode_strict(root_b64, &root_bytes, &root_len)) {
        snprintf(err_buf, err_cap, "checkpoint.note root_b64 is not valid base64");
        goto fail;
    }
    if (root_len != 32) {
        free(root_bytes);
        snprintf(err_buf, err_cap, "checkpoint.note root_b64 does not decode to 32 bytes");
        goto fail;
    }
    memcpy(note->root, root_bytes, 32);
    free(root_bytes);

    size_t canon_len = strlen(origin) + 1 + ts_len + 1 + strlen(root_b64) + 1;
    note->canonical_text = (uint8_t *)malloc(canon_len + 1);
    if (!note->canonical_text) goto fail;
    snprintf((char *)note->canonical_text, canon_len + 1, "%s\n%s\n%s\n", origin, ts_str, root_b64);
    note->canonical_text_len = canon_len;

    if (lines_len > 3) {
        if (!is_blank(lines[3])) {
            snprintf(err_buf, err_cap, "checkpoint.note requires a blank line before the signature lines");
            goto fail;
        }

        char **seen_wit = NULL;
        size_t seen_wit_len = 0;
        char **seen_op = NULL;
        size_t seen_op_len = 0;
        char **verified_op = NULL;
        size_t verified_op_len = 0;
        bool seen_log_sig = false;

        for (size_t i = 4; i < lines_len; i++) {
            const char *line = lines[i];
            if (line[0] == '\0') {
                snprintf(err_buf, err_cap, "blank line inside signature section");
                str_list_free(seen_wit, seen_wit_len);
                str_list_free(seen_op, seen_op_len);
                str_list_free(verified_op, verified_op_len);
                goto fail;
            }
            /* Em-dash U+2014 in UTF-8 is E2 80 94, followed by space 0x20 */
            if (!(strlen(line) >= 4 &&
                  (unsigned char)line[0] == 0xE2 &&
                  (unsigned char)line[1] == 0x80 &&
                  (unsigned char)line[2] == 0x94 &&
                  line[3] == ' ')) {
                snprintf(err_buf, err_cap, "invalid D2 signature line '%s'", line);
                str_list_free(seen_wit, seen_wit_len);
                str_list_free(seen_op, seen_op_len);
                str_list_free(verified_op, verified_op_len);
                goto fail;
            }

            const char *rest = line + 4;
            const char *sp = strchr(rest, ' ');
            if (!sp) {
                snprintf(err_buf, err_cap, "invalid D2 signature line '%s'", line);
                str_list_free(seen_wit, seen_wit_len);
                str_list_free(seen_op, seen_op_len);
                str_list_free(verified_op, verified_op_len);
                goto fail;
            }
            char *wid = dup_str_n(rest, (size_t)(sp - rest));
            const char *b64 = sp + 1;
            if (!d2note_validate_witness_id(wid)) {
                free(wid);
                snprintf(err_buf, err_cap, "invalid D2 signature line '%s'", line);
                str_list_free(seen_wit, seen_wit_len);
                str_list_free(seen_op, seen_op_len);
                str_list_free(verified_op, verified_op_len);
                goto fail;
            }

            uint8_t *payload = NULL;
            size_t payload_len = 0;
            if (!d2note_base64_decode_strict(b64, &payload, &payload_len)) {
                snprintf(err_buf, err_cap, "signature payload of %s is not base64", wid);
                free(wid);
                str_list_free(seen_wit, seen_wit_len);
                str_list_free(seen_op, seen_op_len);
                str_list_free(verified_op, verified_op_len);
                goto fail;
            }

            uint8_t typ = 0;
            if (!d2note_classify_payload(payload_len, &typ)) {
                snprintf(err_buf, err_cap, "invalid D2 signature line '%s'", line);
                free(wid);
                free(payload);
                str_list_free(seen_wit, seen_wit_len);
                str_list_free(seen_op, seen_op_len);
                str_list_free(verified_op, verified_op_len);
                goto fail;
            }

            if (typ == D2NOTE_TYPE_LOG) {
                if (strcmp(wid, note->origin) != 0) {
                    snprintf(err_buf, err_cap, "log signature witness_id does not match origin");
                    free(wid);
                    free(payload);
                    str_list_free(seen_wit, seen_wit_len);
                    str_list_free(seen_op, seen_op_len);
                    str_list_free(verified_op, verified_op_len);
                    goto fail;
                }
                if (seen_log_sig) {
                    free(wid);
                    free(payload);
                    continue;
                }
                seen_log_sig = true;
                const uint8_t *kid = payload;
                const uint8_t *sig = payload + 4;
                if (policy) {
                    const d2note_log_vkey_t *lv = d2note_policy_log_for_origin(policy, note->origin);
                    if (!lv) {
                        snprintf(err_buf, err_cap, "log signature required but no log key declared in policy for origin %s", note->origin);
                        free(wid);
                        free(payload);
                        str_list_free(seen_wit, seen_wit_len);
                        str_list_free(seen_op, seen_op_len);
                        str_list_free(verified_op, verified_op_len);
                        goto fail;
                    }
                    uint8_t expected_kid[4];
                    d2note_derive_key_id(wid, strlen(wid), D2NOTE_TYPE_LOG, lv->public_key, 32, expected_kid);
                    if (!d2note_key_id_equal(kid, expected_kid)) {
                        snprintf(err_buf, err_cap, "log signature key_id mismatch for origin %s", note->origin);
                        free(wid);
                        free(payload);
                        str_list_free(seen_wit, seen_wit_len);
                        str_list_free(seen_op, seen_op_len);
                        str_list_free(verified_op, verified_op_len);
                        goto fail;
                    }
                    if (!d2note_verify_ed25519(lv->public_key, 32, note->canonical_text, note->canonical_text_len, sig, 64)) {
                        snprintf(err_buf, err_cap, "log signature invalid for origin %s", note->origin);
                        free(wid);
                        free(payload);
                        str_list_free(seen_wit, seen_wit_len);
                        str_list_free(seen_op, seen_op_len);
                        str_list_free(verified_op, verified_op_len);
                        goto fail;
                    }
                    note->log_signature_verified = true;
                }
                free(wid);
                free(payload);
            } else if (typ == D2NOTE_TYPE_ED25519) {
                if (!str_list_add(&seen_wit, &seen_wit_len, wid)) {
                    free(wid);
                    free(payload);
                    continue;
                }
                const char *declared_op = policy ? d2note_policy_operator_for_witness(policy, wid) : NULL;
                const char *op = (declared_op && declared_op[0] != '\0') ? declared_op : wid;
                str_list_add(&seen_op, &seen_op_len, op);

                const uint8_t *kid = payload;
                uint64_t ts = d2note_read_u64_be(payload + 4);
                const uint8_t *sig = payload + 12;
                size_t msg_len = 0;
                uint8_t *msg = d2note_build_cosig_message(ts, note->canonical_text, note->canonical_text_len, &msg_len);
                if (!msg) {
                    free(wid); free(payload);
                    str_list_free(seen_wit, seen_wit_len);
                    str_list_free(seen_op, seen_op_len);
                    str_list_free(verified_op, verified_op_len);
                    goto fail;
                }
                bool verified = false;
                const d2note_witness_policy_t *wp = d2note_policy_witness_by_name(policy, wid);
                if (wp) {
                    uint8_t expected_kid[4];
                    d2note_derive_key_id(wid, strlen(wid), D2NOTE_TYPE_ED25519, wp->public_key, wp->public_key_len, expected_kid);
                    if (!d2note_key_id_equal(kid, expected_kid)) {
                        snprintf(err_buf, err_cap, "cosignature key_id mismatch for %s", wid);
                        free(msg); free(wid); free(payload);
                        str_list_free(seen_wit, seen_wit_len);
                        str_list_free(seen_op, seen_op_len);
                        str_list_free(verified_op, verified_op_len);
                        goto fail;
                    }
                    verified = d2note_verify_ed25519(wp->public_key, wp->public_key_len, msg, msg_len, sig, 64);
                }
                free(msg);
                if (verified) str_list_add(&verified_op, &verified_op_len, op);

                d2note_cosignature_t *nc = (d2note_cosignature_t *)realloc(note->cosigs, (note->cosigs_len + 1) * sizeof(d2note_cosignature_t));
                if (nc) {
                    note->cosigs = nc;
                    memset(&nc[note->cosigs_len], 0, sizeof(d2note_cosignature_t));
                    nc[note->cosigs_len].witness_id = wid;
                    nc[note->cosigs_len].type = typ;
                    memcpy(nc[note->cosigs_len].key_id, kid, 4);
                    memcpy(nc[note->cosigs_len].timestamp, payload + 4, 8);
                    nc[note->cosigs_len].signature = (uint8_t *)malloc(64);
                    memcpy(nc[note->cosigs_len].signature, sig, 64);
                    nc[note->cosigs_len].signature_len = 64;
                    nc[note->cosigs_len].verified = verified;
                    note->cosigs_len++;
                } else {
                    free(wid);
                }
                free(payload);
            } else if (typ == D2NOTE_TYPE_MLDSA44) {
                if (!str_list_add(&seen_wit, &seen_wit_len, wid)) {
                    free(wid);
                    free(payload);
                    continue;
                }
                const char *declared_op = policy ? d2note_policy_operator_for_witness(policy, wid) : NULL;
                const char *op = (declared_op && declared_op[0] != '\0') ? declared_op : wid;
                str_list_add(&seen_op, &seen_op_len, op);

                const uint8_t *kid = payload;
                uint64_t ts = d2note_read_u64_be(payload + 4);
                const uint8_t *sig = payload + 12;
                size_t msg_len = 0;
                uint8_t *msg = d2note_build_cosig_message(ts, note->canonical_text, note->canonical_text_len, &msg_len);
                if (!msg) {
                    free(wid); free(payload);
                    str_list_free(seen_wit, seen_wit_len);
                    str_list_free(seen_op, seen_op_len);
                    str_list_free(verified_op, verified_op_len);
                    goto fail;
                }
                bool verified = false;
                const d2note_witness_policy_t *wp = d2note_policy_witness_by_name(policy, wid);
                if (wp) {
                    uint8_t expected_kid[4];
                    d2note_derive_key_id(wid, strlen(wid), D2NOTE_TYPE_MLDSA44, wp->public_key, wp->public_key_len, expected_kid);
                    if (!d2note_key_id_equal(kid, expected_kid)) {
                        snprintf(err_buf, err_cap, "cosignature key_id mismatch for %s", wid);
                        free(msg); free(wid); free(payload);
                        str_list_free(seen_wit, seen_wit_len);
                        str_list_free(seen_op, seen_op_len);
                        str_list_free(verified_op, verified_op_len);
                        goto fail;
                    }
                    verified = d2note_verify_mldsa44(wp->public_key, wp->public_key_len, msg, msg_len, sig, D2NOTE_MLDSA44_SIG_SIZE);
                }
                free(msg);
                if (verified) str_list_add(&verified_op, &verified_op_len, op);

                d2note_cosignature_t *nc = (d2note_cosignature_t *)realloc(note->cosigs, (note->cosigs_len + 1) * sizeof(d2note_cosignature_t));
                if (nc) {
                    note->cosigs = nc;
                    memset(&nc[note->cosigs_len], 0, sizeof(d2note_cosignature_t));
                    nc[note->cosigs_len].witness_id = wid;
                    nc[note->cosigs_len].type = typ;
                    memcpy(nc[note->cosigs_len].key_id, kid, 4);
                    memcpy(nc[note->cosigs_len].timestamp, payload + 4, 8);
                    nc[note->cosigs_len].signature = (uint8_t *)malloc(D2NOTE_MLDSA44_SIG_SIZE);
                    memcpy(nc[note->cosigs_len].signature, sig, D2NOTE_MLDSA44_SIG_SIZE);
                    nc[note->cosigs_len].signature_len = D2NOTE_MLDSA44_SIG_SIZE;
                    nc[note->cosigs_len].verified = verified;
                    note->cosigs_len++;
                } else {
                    free(wid);
                }
                free(payload);
            }
        }

        note->operators_distinct_count = seen_op_len;
        note->verified_operators_count = verified_op_len;
        str_list_free(seen_wit, seen_wit_len);
        str_list_free(seen_op, seen_op_len);
        str_list_free(verified_op, verified_op_len);
    }

    str_list_free(lines, lines_len);
    *out = note;
    return true;

fail:
    str_list_free(lines, lines_len);
    d2note_note_free(note);
    return false;
}

size_t d2note_distinct_cosignatures(const d2note_note_t *n) {
    return n->operators_distinct_count;
}

size_t d2note_verified_cosignatures(const d2note_note_t *n) {
    return n->verified_operators_count;
}
