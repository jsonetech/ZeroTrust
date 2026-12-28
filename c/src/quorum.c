#include "d2note/quorum.h"
#include "d2note/crypto.h"

#include <inttypes.h>
#include <stdio.h>
#include <string.h>

d2note_verdict_t d2note_verify_quorum(
    const d2note_note_t *note,
    const d2note_policy_t *policy,
    bool log_signature_verified,
    bool keys_provided,
    bool allow_unverified
) {
    d2note_verdict_t v;
    memset(&v, 0, sizeof(v));
    size_t cosigs = d2note_distinct_cosignatures(note);
    size_t verified = d2note_verified_cosignatures(note);
    v.cosignatures = cosigs;
    v.verified = verified;
    v.log_verified = log_signature_verified;

    char root_hex[65];
    d2note_hex_encode(note->root, 32, root_hex);

    if (policy && d2note_policy_log_for_origin(policy, note->origin) != NULL && !log_signature_verified) {
        v.ok = false;
        v.status = "FAIL";
        v.exit_code = D2NOTE_EXIT_POLICY;
        snprintf(v.message, sizeof(v.message), "log checkpoint signature required but not verified");
        return v;
    }

    if (cosigs >= 2 && verified == 0 && keys_provided) {
        v.ok = false;
        v.status = "FAIL";
        v.exit_code = D2NOTE_EXIT_QUORUM;
        snprintf(v.message, sizeof(v.message),
                 "at least 2 witness cosignatures must verify with witness-keys, verified 0 (keys provided but none verified)");
        return v;
    }

    if (cosigs >= 2 && verified >= 2) {
        v.ok = true;
        v.status = "OK";
        v.exit_code = D2NOTE_EXIT_OK;
        snprintf(v.message, sizeof(v.message),
                 "OK: checkpoint.note binds tree_size %" PRIu64 " and root %s (%zu cosignatures verified offline)",
                 note->tree_size, root_hex, verified);
        return v;
    }

    if (cosigs >= 2 && verified == 0) {
        if (allow_unverified) {
            v.ok = false;
            v.status = "UNVERIFIED";
            v.exit_code = D2NOTE_EXIT_QUORUM;
            snprintf(v.message, sizeof(v.message),
                     "UNVERIFIED: witness-keys absent: %zu cosignatures present, none verified (--allow-unverified)", cosigs);
            return v;
        }
        v.ok = false;
        v.status = "FAIL";
        v.exit_code = D2NOTE_EXIT_QUORUM;
        snprintf(v.message, sizeof(v.message),
                 "trust keys required: at least 2 witness cosignatures must verify with witness-keys or --policy keys (witness-keys absent)");
        return v;
    }

    if (cosigs >= 2 && verified >= 1) {
        v.ok = false;
        v.status = "FAIL";
        v.exit_code = D2NOTE_EXIT_QUORUM;
        snprintf(v.message, sizeof(v.message),
                 "at least 2 witness cosignatures must verify with witness-keys, verified %zu", verified);
        return v;
    }

    if (cosigs < 2) {
        if (!keys_provided && allow_unverified) {
            v.ok = false;
            v.status = "UNVERIFIED";
            v.exit_code = D2NOTE_EXIT_QUORUM;
            snprintf(v.message, sizeof(v.message),
                     "UNVERIFIED: witness-keys absent: %zu cosignatures present, none verified (--allow-unverified)", cosigs);
            return v;
        }
        if (!keys_provided) {
            v.ok = false;
            v.status = "FAIL";
            v.exit_code = D2NOTE_EXIT_QUORUM;
            snprintf(v.message, sizeof(v.message),
                     "trust keys required: provide witness-keys or --policy keys to verify checkpoint.note");
            return v;
        }
        v.ok = false;
        v.status = "FAIL";
        v.exit_code = D2NOTE_EXIT_QUORUM;
        snprintf(v.message, sizeof(v.message),
                 "checkpoint.note needs at least 2 witness cosignatures, found %zu", cosigs);
        return v;
    }

    v.ok = false;
    v.status = "FAIL";
    v.exit_code = D2NOTE_EXIT_QUORUM;
    snprintf(v.message, sizeof(v.message),
             "checkpoint.note verification failed");
    return v;
}

int d2note_classify_error(const char *msg) {
    if (strstr(msg, "log checkpoint signature required") || strstr(msg, "log signature required but no log key")) {
        return D2NOTE_EXIT_POLICY;
    }
    if (strstr(msg, "log signature invalid") || strstr(msg, "key_id mismatch") || strstr(msg, "root differs")) {
        return D2NOTE_EXIT_CRYPTO;
    }
    if (strstr(msg, "at least 2 witness cosignatures") || strstr(msg, "needs at least 2 witness cosignatures")) {
        return D2NOTE_EXIT_QUORUM;
    }
    if (strstr(msg, "invalid D2 signature line") || strstr(msg, "blank line") ||
        strstr(msg, "not base64") || strstr(msg, "does not match origin") ||
        strstr(msg, "requires a blank line") || strstr(msg, "truncated")) {
        return D2NOTE_EXIT_FORMAT;
    }
    return D2NOTE_EXIT_QUORUM;
}
