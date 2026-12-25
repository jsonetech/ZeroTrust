#ifndef D2NOTE_PARSER_H
#define D2NOTE_PARSER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "d2note/policy.h"

typedef struct {
    char *witness_id;
    uint8_t type;
    uint8_t key_id[4];
    uint8_t timestamp[8];
    uint8_t *signature;
    size_t signature_len;
    bool verified;
} d2note_cosignature_t;

typedef struct {
    char *origin;
    uint64_t tree_size;
    uint8_t root[32];
    uint8_t *canonical_text;
    size_t canonical_text_len;
    bool log_signature_verified;
    d2note_cosignature_t *cosigs;
    size_t cosigs_len;
    bool is_legacy;
    size_t operators_distinct_count;
    size_t verified_operators_count;
} d2note_note_t;

void d2note_note_free(d2note_note_t *n);
char *d2note_normalize_line_endings(const char *text, size_t len, size_t *out_len);
bool d2note_parse_and_process(
    const char *text,
    size_t len,
    const d2note_policy_t *policy,
    d2note_note_t **out,
    char *err_buf,
    size_t err_cap
);
size_t d2note_distinct_cosignatures(const d2note_note_t *n);
size_t d2note_verified_cosignatures(const d2note_note_t *n);

#endif
