/* SPDX-License-Identifier: Apache-2.0 */
#include "d2note/evidence_pack.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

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
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--json") == 0) json_out = true;
        else if (!path) path = argv[i];
        else {
            fprintf(stderr, "unexpected argument: %s\n", argv[i]);
            return 2;
        }
    }
    if (!path) {
        fprintf(stderr, "usage: verify-evidence-pack <manifest.json> [--json]\n");
        return 2;
    }
    FILE *f = fopen(path, "rb");
    if (!f) {
        fprintf(stderr, "FAIL: read manifest: %s\n", path);
        return 3;
    }
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (sz < 0) { fclose(f); return 3; }
    char *buf = malloc((size_t)sz + 1);
    if (!buf) { fclose(f); return 3; }
    size_t got = fread(buf, 1, (size_t)sz, f);
    fclose(f);
    buf[got] = '\0';

    d2_evidence_verdict_t v;
    bool ok = d2_verify_evidence_pack_json(buf, got, &v);
    free(buf);

    if (json_out) {
        printf("{\n  \"ok\": %s,\n  \"systemId\": ", ok ? "true" : "false");
        print_json_escaped(v.system_id);
        printf(",\n  \"systemVersion\": ");
        print_json_escaped(v.system_version);
        printf(",\n  \"retentionClass\": ");
        print_json_escaped(v.retention_class);
        printf(",\n  \"complianceCount\": %zu,\n  \"envelopeCount\": %zu,\n  \"testReportCount\": %zu,\n  \"outOfEnvelopeCount\": %zu,\n  \"retentionSealReceiptId\": ",
               v.compliance_count, v.envelope_count, v.test_report_count, v.out_of_envelope_count);
        print_json_escaped(v.retention_seal_receipt_id);
        printf(",\n  \"warnings\": [");
        for (size_t i = 0; i < v.warnings_len; i++) { if (i) putchar(','); print_json_escaped(v.warnings[i]); }
        printf("],\n  \"errors\": [");
        for (size_t i = 0; i < v.errors_len; i++) { if (i) putchar(','); print_json_escaped(v.errors[i]); }
        printf("]\n}\n");
    } else if (ok) {
        printf("OK: %s@%s (%zu articles, %zu envelopes, %zu reports, %zu drift warnings)\n",
               v.system_id, v.system_version, v.compliance_count,
               v.envelope_count, v.test_report_count, v.out_of_envelope_count);
    } else {
        fprintf(stderr, "FAIL:");
        for (size_t i = 0; i < v.errors_len; i++) fprintf(stderr, " %s;", v.errors[i]);
        fputc('\n', stderr);
    }
    return ok ? 0 : 4;
}
