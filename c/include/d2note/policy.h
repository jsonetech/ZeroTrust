#ifndef D2NOTE_POLICY_H
#define D2NOTE_POLICY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct {
    char *origin;
    uint8_t key_id[4];
    uint8_t public_key[32];
} d2note_log_vkey_t;

typedef struct {
    char *name;
    char *operator_id;
    uint8_t *public_key;
    size_t public_key_len;
} d2note_witness_policy_t;

typedef struct {
    d2note_log_vkey_t *logs;
    size_t logs_len;
    d2note_witness_policy_t *witnesses;
    size_t witnesses_len;
    uint8_t **receipt_keys;
    size_t receipt_keys_len;
} d2note_policy_t;

void d2note_policy_free(d2note_policy_t *p);
bool d2note_policy_parse_json(const char *raw, size_t len, d2note_policy_t **out, char *err_buf, size_t err_cap);
bool d2note_policy_load(const char *path, d2note_policy_t **out, char *err_buf, size_t err_cap);
bool d2note_policy_merge_witness_dir(d2note_policy_t **policy_io, const char *dir_path, char *err_buf, size_t err_cap);

/* Ed25519 trust anchors for receipts and evidence-pack seals (receipt_keys + log/witness 32-byte keys). */
uint8_t **d2note_policy_trusted_receipt_keys(const d2note_policy_t *p, size_t *out_len);

const d2note_log_vkey_t *d2note_policy_log_for_origin(const d2note_policy_t *p, const char *origin);
const char *d2note_policy_operator_for_witness(const d2note_policy_t *p, const char *wid);
const d2note_witness_policy_t *d2note_policy_witness_by_name(const d2note_policy_t *p, const char *wid);

#endif
