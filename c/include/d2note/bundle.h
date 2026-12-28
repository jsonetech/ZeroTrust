#ifndef D2NOTE_BUNDLE_H
#define D2NOTE_BUNDLE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct {
    bool merkle_verified;
    bool receipt_verified;
    const char *tsa_status; /* "absent" or "present_unverified" */
} d2note_bundle_result_t;

bool d2note_verify_inclusion_rfc9162(
    const uint8_t *leaf, size_t leaf_len,
    uint64_t leaf_index, uint64_t tree_size,
    const uint8_t *proof, size_t proof_count,
    const uint8_t expected_root[32]
);

int d2note_verify_bundle_artifacts(
    const char *bundle_dir,
    uint64_t leaf_index, uint64_t tree_size,
    const uint8_t expected_root[32],
    const uint8_t **trusted_keys, size_t trusted_keys_len,
    d2note_bundle_result_t *out,
    char *err, size_t err_cap
);

#endif
