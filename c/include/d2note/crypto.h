#ifndef D2NOTE_CRYPTO_H
#define D2NOTE_CRYPTO_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define D2NOTE_ED25519_PUBKEY_SIZE   32
#define D2NOTE_ED25519_SIG_SIZE      64
#define D2NOTE_ED25519_PAYLOAD_SIZE  (4 + 8 + D2NOTE_ED25519_SIG_SIZE) /* 76 */
#define D2NOTE_LOG_PAYLOAD_SIZE      68
#define D2NOTE_MLDSA44_PUBKEY_SIZE   1312
#define D2NOTE_MLDSA44_SIG_SIZE      2420
#define D2NOTE_MLDSA44_PAYLOAD_SIZE  (4 + 8 + D2NOTE_MLDSA44_SIG_SIZE) /* 2432 */
#define D2NOTE_COSIG_DOMAIN          "cosignature/v1"

#define D2NOTE_TYPE_LOG     0x01
#define D2NOTE_TYPE_ED25519 0x04
#define D2NOTE_TYPE_MLDSA44 0x06

/* Computes key_id = SHA-256(name || 0x0A || type || public_key)[0:4]. */
bool d2note_derive_key_id(
    const char *name, size_t name_len,
    uint8_t typ,
    const uint8_t *public_key, size_t public_key_len,
    uint8_t key_id_out[4]
);

/* Constant-time 4-byte key_id equality check. */
bool d2note_key_id_equal(const uint8_t got[4], const uint8_t expected[4]);

/* Returns true if all bytes in pub are zero. */
bool d2note_is_zero_key(const uint8_t *pub, size_t len);

/* Builds C2SP cosignature message: "cosignature/v1\ntime <ts>\n" || canonical_text. */
uint8_t *d2note_build_cosig_message(
    uint64_t timestamp,
    const uint8_t *canonical_text, size_t canonical_len,
    size_t *out_len
);

/* Reads big-endian uint64 from 8 bytes. */
uint64_t d2note_read_u64_be(const uint8_t *bytes);

/* Strict RFC 4648 base64 decode (no whitespace, canonical padding). */
bool d2note_base64_decode_strict(const char *b64, uint8_t **out, size_t *out_len);

/* Hex decode into newly allocated buffer. */
bool d2note_hex_decode(const char *hex, uint8_t **out, size_t *out_len);

/* Hex encode bytes into caller-supplied buffer (needs len*2 + 1). */
void d2note_hex_encode(const uint8_t *bytes, size_t len, char *out);

/* Decodes a 32-byte Ed25519 public key from hex or base64 C2SP. */
bool d2note_decode_pubkey32(const char *val, uint8_t out[32]);

/* Decodes a witness public key (32 B Ed25519 or 1312 B ML-DSA-44) from hex or base64. */
bool d2note_decode_witness_pubkey(const char *val, uint8_t **out, size_t *out_len);

/* Classifies payload by length (68 -> 0x01, 64 -> 0x04, 2432 -> 0x06). */
bool d2note_classify_payload(size_t payload_len, uint8_t *type_out);

/* Validates witness_id is non-empty and contains no whitespace. */
bool d2note_validate_witness_id(const char *wid);

/* Constant-time Ed25519 verification via libsodium. */
bool d2note_verify_ed25519(
    const uint8_t *public_key, size_t public_key_len,
    const uint8_t *message, size_t message_len,
    const uint8_t *signature, size_t signature_len
);

/* FIPS 204 ML-DSA-44 verification via liboqs. */
bool d2note_verify_mldsa44(
    const uint8_t *public_key, size_t public_key_len,
    const uint8_t *message, size_t message_len,
    const uint8_t *signature, size_t signature_len
);

#endif
