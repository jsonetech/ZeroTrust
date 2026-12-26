/* SPDX-License-Identifier: Apache-2.0 */
#ifndef D2NOTE_EVIDENCE_PACK_H
#define D2NOTE_EVIDENCE_PACK_H

#include <stdbool.h>
#include <stddef.h>

typedef struct {
    bool ok;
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

bool d2_verify_evidence_pack_json(const char *json, size_t len, d2_evidence_verdict_t *out);

#endif
