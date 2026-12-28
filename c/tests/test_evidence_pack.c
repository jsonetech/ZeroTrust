/* SPDX-License-Identifier: Apache-2.0 */
#include "d2note/crypto.h"
#include "d2note/evidence_pack.h"
#include "d2note/json_mini.h"
#include "d2note/parser.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int passed = 0, failed = 0;
static char *read_all(const char *path, size_t *out_len) {
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    rewind(f);
    char *buf = (char *)malloc((size_t)sz + 1);
    if (!buf) { fclose(f); return NULL; }
    if (fread(buf, 1, (size_t)sz, f) != (size_t)sz) { free(buf); fclose(f); return NULL; }
    fclose(f);
    buf[sz] = '\0';
    *out_len = (size_t)sz;
    return buf;
}

static void expect(const char *id, int got, int want) {
    if (got == want) { printf("PASS: %s\n", id); passed++; }
    else { printf("FAIL: %s: got %d want %d\n", id, got, want); failed++; }
}

int main(int argc, char **argv) {
    const char *manifest_path = (argc > 1) ? argv[1] : "../testdata/vectors/manifest.json";
    size_t len = 0;
    char *raw = read_all(manifest_path, &len);
    if (!raw) { fprintf(stderr, "FAIL: cannot read manifest\n"); return 1; }

    /* ML-DSA-44 key_id and base64 C2SP (S1) */
    jm_value_t *root = jm_parse(raw, len);
    const jm_value_t *keys = jm_obj_get(root, "keys");
    const char *ml_hex = jm_obj_get(keys, "witness_ml_pub_hex")->str_val;
    uint8_t *ml_pub = NULL;
    size_t ml_pub_len = 0;
    if (d2note_decode_witness_pubkey(ml_hex, &ml_pub, &ml_pub_len) && ml_pub_len == D2NOTE_MLDSA44_PUBKEY_SIZE) {
        uint8_t kid[4];
        d2note_derive_key_id("w-mldsa", 7, 0x06, ml_pub, ml_pub_len, kid);
        char kid_hex[9];
        d2note_hex_encode(kid, 4, kid_hex);
        expect("key_id_and_mldsa44_pubkey", strcmp(kid_hex, jm_obj_get(keys, "witness_ml_key_id_hex")->str_val) == 0 ? 0 : 1, 0);
        free(ml_pub);
    }

    /* Strict evidence-pack: valid wrapped manifest with no trust keys -> exit 18 */
    d2_evidence_verdict_t v;
    int rc = d2_verify_evidence_pack_strict(raw, len, NULL, 0, false, &v);
    expect("evidence_pack_no_keys_fail", rc, 18);

    /* Strict: fabricated/invalid seal with NO trust keys -> fail-closed exit 18.
       d2_verify_retention_seal reports missing trust keys before any seal
       crypto, so the verdict is never OK/0 (matches the Java/Go MCP servers). */
    const char *bad_pack = "{\"manifest\":{\"schemaVersion\":\"1.0\",\"system\":{\"systemId\":\"s\",\"version\":\"1\",\"name\":\"n\",\"role\":\"provider\",\"riskTier\":\"minimal\",\"retentionClass\":\"six_months\",\"blockedDeploy\":false},\"retention\":{\"systemId\":\"s\",\"retentionClass\":\"six_months\",\"minRetainUntilUnix\":2000000000},\"envelopes\":[],\"testReports\":[],\"complianceArticles\":[\"EP-INVENTORY\"],\"retentionSealReceiptId\":\"r1\",\"exportedAtUnix\":1000},\"retentionSeal\":{\"alg\":\"Ed25519\",\"kid\":\"0000000000000000\",\"payloadSha256\":\"0000000000000000000000000000000000000000000000000000000000000000\",\"publicKeyHex\":\"0000000000000000000000000000000000000000000000000000000000000000\",\"signatureHex\":\"000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000\"}}";
    uint8_t *empty_keys[1] = { NULL };
    rc = d2_verify_evidence_pack_strict(bad_pack, strlen(bad_pack), (const uint8_t **)empty_keys, 0, false, &v);
    expect("evidence_pack_fabricated_seal_fail", rc, 18);

    printf("\n%d passed, %d failed\n", passed, failed);
    jm_free(root);
    free(raw);
    return failed == 0 ? 0 : 1;
}
