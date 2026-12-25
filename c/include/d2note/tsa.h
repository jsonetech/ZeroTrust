#ifndef D2NOTE_TSA_H
#define D2NOTE_TSA_H

#include <stddef.h>
#include <stdint.h>

/* Verifies all token-*.tsr files in bundle_dir against expected_data (root.bin)
 * using roots.pem (and optional signer.pem).
 * Sets *status_out to "absent", "present_unverified", or "verified".
 * Returns 0 on success, or a D2NOTE_EXIT_* error code on failure. */
int d2note_verify_bundle_tsa_tokens(
    const char *bundle_dir,
    const uint8_t *expected_data,
    size_t expected_len,
    const char **status_out,
    char *err,
    size_t err_cap
);

#endif
