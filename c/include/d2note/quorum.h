#ifndef D2NOTE_QUORUM_H
#define D2NOTE_QUORUM_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "d2note/parser.h"
#include "d2note/policy.h"

#define D2NOTE_EXIT_OK      0
#define D2NOTE_EXIT_USAGE   2
#define D2NOTE_EXIT_READ    3
#define D2NOTE_EXIT_FORMAT  4
#define D2NOTE_EXIT_CRYPTO  10
#define D2NOTE_EXIT_QUORUM  17
#define D2NOTE_EXIT_POLICY  18

typedef struct {
    bool ok;
    const char *status; /* "OK", "UNVERIFIED", "FAIL" */
    int exit_code;
    size_t cosignatures;
    size_t verified;
    bool legacy;
    bool log_verified;
    char message[512];
} d2note_verdict_t;

d2note_verdict_t d2note_verify_quorum(
    const d2note_note_t *note,
    const d2note_policy_t *policy,
    bool log_signature_verified,
    bool keys_provided,
    bool allow_unverified
);

int d2note_classify_error(const char *msg);

#endif
