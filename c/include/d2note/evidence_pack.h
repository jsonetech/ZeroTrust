/* SPDX-License-Identifier: Apache-2.0 */
#ifndef D2NOTE_EVIDENCE_PACK_H
#define D2NOTE_EVIDENCE_PACK_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct {
    bool ok;
    char status[16];   /* "OK", "UNVERIFIED", "FAIL" */
    int exit_code;
    char system_id[128];
    char system_version[64];
    char retention_class[32];
    size_t compliance_count;
    size_t envelope_count;
    size_t test_report_count;
    size_t out_of_envelope_count;
    char retention_seal_receipt_id[128];
    char warnings[16][192];
    size_t warnings_len;
    char errors[24][192];
    size_t errors_len;
} d2_evidence_verdict_t;

/* Parsed retention seal fields. */
typedef struct {
    char receipt_id[128];
    char alg[16];
    char kid[17]; /* 16 hex chars + NUL: 16 truncated the kid and broke valid-seal verification */
    char payload_sha256[65];
    char public_key_hex[65];
    char signature_hex[129];
} d2_evidence_seal_t;

/* Exact manifest-byte extraction (the bytes the retentionSeal signs). */
size_t d2_extract_manifest_bytes(const char *raw, size_t len, char **out);

/* Shape-only validation (fail-closed, no seal crypto). */
bool d2_verify_evidence_pack_json(const char *json, size_t len, d2_evidence_verdict_t *out);

/* Cryptographic retentionSeal verification. Returns exit code (0/10/18), fills error. */
int d2_verify_retention_seal(
    const char *manifest_canon, size_t canon_len,
    const d2_evidence_seal_t *seal,
    const uint8_t **trusted_keys, size_t trusted_keys_len,
    char *err_buf, size_t err_cap
);

/* Strict verification: shape + seal crypto (A3-3). Returns exit code. */
int d2_verify_evidence_pack_strict(
    const char *json, size_t len,
    const uint8_t **trusted_keys, size_t trusted_keys_len,
    bool allow_unverified,
    d2_evidence_verdict_t *out
);

#endif
