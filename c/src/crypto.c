#include "d2note/crypto.h"
#include <inttypes.h>
#include <stdio.h>

#include <ctype.h>
#include <openssl/evp.h>
#include <sodium.h>
#include <oqs/oqs.h>
#include <stdlib.h>
#include <string.h>

static void ensure_sodium(void) {
    static bool initialized = false;
    if (!initialized) {
        if (sodium_init() >= 0) {
            initialized = true;
        }
    }
}

bool d2note_derive_key_id(
    const char *name, size_t name_len,
    uint8_t typ,
    const uint8_t *public_key, size_t public_key_len,
    uint8_t key_id_out[4]
) {
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (!ctx) return false;
    uint8_t digest[32];
    unsigned int dlen = 0;
    const uint8_t nl = 0x0A;
    bool ok = EVP_DigestInit_ex(ctx, EVP_sha256(), NULL) == 1 &&
              EVP_DigestUpdate(ctx, name, name_len) == 1 &&
              EVP_DigestUpdate(ctx, &nl, 1) == 1 &&
              EVP_DigestUpdate(ctx, &typ, 1) == 1 &&
              EVP_DigestUpdate(ctx, public_key, public_key_len) == 1 &&
              EVP_DigestFinal_ex(ctx, digest, &dlen) == 1 &&
              dlen == 32;
    EVP_MD_CTX_free(ctx);
    if (!ok) return false;
    memcpy(key_id_out, digest, 4);
    return true;
}

static int b64_val(unsigned char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

bool d2note_base64_decode_strict(const char *b64, uint8_t **out, size_t *out_len) {
    if (!b64) return false;
    size_t len = strlen(b64);
    if (len == 0 || (len % 4) != 0) return false;

    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)b64[i];
        if (isspace(c)) return false;
        if (c == '=') {
            if (i < len - 2) return false;
        } else if (b64_val(c) < 0) {
            return false;
        }
    }

    size_t pad = 0;
    if (b64[len - 1] == '=') pad++;
    if (b64[len - 2] == '=') pad++;
    if (pad == 2 && b64[len - 1] != '=') return false;

    size_t cap = (len / 4) * 3 - pad;
    uint8_t *buf = (uint8_t *)malloc(cap ? cap : 1);
    if (!buf) return false;

    size_t o = 0;
    for (size_t i = 0; i < len; i += 4) {
        int a = b64_val((unsigned char)b64[i]);
        int b = b64_val((unsigned char)b64[i + 1]);
        if (a < 0 || b < 0) { free(buf); return false; }

        int c = b64[i + 2] == '=' ? -2 : b64_val((unsigned char)b64[i + 2]);
        int d = b64[i + 3] == '=' ? -2 : b64_val((unsigned char)b64[i + 3]);
        if (c == -1 || d == -1) { free(buf); return false; }
        if (c == -2 && d != -2) { free(buf); return false; }
        if ((c == -2 || d == -2) && i + 4 != len) { free(buf); return false; }

        uint32_t v = ((uint32_t)a << 18) | ((uint32_t)b << 12) |
                     ((uint32_t)(c >= 0 ? c : 0) << 6) |
                     (uint32_t)(d >= 0 ? d : 0);

        buf[o++] = (uint8_t)((v >> 16) & 0xFF);
        if (c >= 0) {
            buf[o++] = (uint8_t)((v >> 8) & 0xFF);
        } else if ((b & 0x0F) != 0) {
            /* Non-canonical trailing bits */
            free(buf);
            return false;
        }
        if (d >= 0) {
            buf[o++] = (uint8_t)(v & 0xFF);
        } else if (c >= 0 && (c & 0x03) != 0) {
            free(buf);
            return false;
        }
    }

    *out = buf;
    *out_len = o;
    return true;
}

static int hex_nibble(unsigned char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

bool d2note_hex_decode(const char *hex, uint8_t **out, size_t *out_len) {
    if (!hex) return false;
    size_t len = strlen(hex);
    if ((len % 2) != 0) return false;
    size_t n = len / 2;
    uint8_t *buf = (uint8_t *)malloc(n ? n : 1);
    if (!buf) return false;
    for (size_t i = 0; i < n; i++) {
        int hi = hex_nibble((unsigned char)hex[2 * i]);
        int lo = hex_nibble((unsigned char)hex[2 * i + 1]);
        if (hi < 0 || lo < 0) { free(buf); return false; }
        buf[i] = (uint8_t)((hi << 4) | lo);
    }
    *out = buf;
    *out_len = n;
    return true;
}

void d2note_hex_encode(const uint8_t *bytes, size_t len, char *out) {
    static const char digits[] = "0123456789abcdef";
    for (size_t i = 0; i < len; i++) {
        out[2 * i] = digits[(bytes[i] >> 4) & 0x0F];
        out[2 * i + 1] = digits[bytes[i] & 0x0F];
    }
    out[2 * len] = '\0';
}

bool d2note_decode_pubkey32(const char *val, uint8_t out[32]) {
    uint8_t *buf = NULL;
    size_t len = 0;
    if (d2note_hex_decode(val, &buf, &len)) {
        if (len == D2NOTE_ED25519_PUBKEY_SIZE) {
            memcpy(out, buf, 32);
            free(buf);
            return true;
        }
        free(buf);
    }
    buf = NULL;
    len = 0;
    if (d2note_base64_decode_strict(val, &buf, &len)) {
        if (len == D2NOTE_ED25519_PUBKEY_SIZE) {
            memcpy(out, buf, 32);
            free(buf);
            return true;
        }
        free(buf);
    }
    return false;
}

bool d2note_decode_witness_pubkey(const char *val, uint8_t **out, size_t *out_len) {
    uint8_t *buf = NULL;
    size_t len = 0;
    if (d2note_hex_decode(val, &buf, &len)) {
        if (len == D2NOTE_ED25519_PUBKEY_SIZE || len == D2NOTE_MLDSA44_PUBKEY_SIZE) {
            *out = buf;
            *out_len = len;
            return true;
        }
        free(buf);
    }
    buf = NULL;
    len = 0;
    if (d2note_base64_decode_strict(val, &buf, &len)) {
        if (len == D2NOTE_ED25519_PUBKEY_SIZE || len == D2NOTE_MLDSA44_PUBKEY_SIZE) {
            *out = buf;
            *out_len = len;
            return true;
        }
        free(buf);
    }
    return false;
}

bool d2note_key_id_equal(const uint8_t got[4], const uint8_t expected[4]) {
    uint8_t diff = 0;
    for (int i = 0; i < 4; i++) diff |= (uint8_t)(got[i] ^ expected[i]);
    return diff == 0;
}

bool d2note_is_zero_key(const uint8_t *pub, size_t len) {
    uint8_t acc = 0;
    for (size_t i = 0; i < len; i++) acc |= pub[i];
    return acc == 0;
}

uint64_t d2note_read_u64_be(const uint8_t *bytes) {
    uint64_t v = 0;
    for (int i = 0; i < 8; i++) v = (v << 8) | (uint64_t)bytes[i];
    return v;
}

uint8_t *d2note_build_cosig_message(
    uint64_t timestamp,
    const uint8_t *canonical_text, size_t canonical_len,
    size_t *out_len
) {
    char prefix[64];
    int plen = snprintf(prefix, sizeof(prefix), "%s\ntime %" PRIu64 "\n", D2NOTE_COSIG_DOMAIN, timestamp);
    if (plen < 0 || (size_t)plen >= sizeof(prefix)) return NULL;
    size_t total = (size_t)plen + canonical_len;
    uint8_t *buf = (uint8_t *)malloc(total);
    if (!buf) return NULL;
    memcpy(buf, prefix, (size_t)plen);
    memcpy(buf + plen, canonical_text, canonical_len);
    *out_len = total;
    return buf;
}

bool d2note_classify_payload(size_t payload_len, uint8_t *type_out) {
    switch (payload_len) {
        case D2NOTE_LOG_PAYLOAD_SIZE:     *type_out = D2NOTE_TYPE_LOG;     return true;
        case D2NOTE_ED25519_PAYLOAD_SIZE: *type_out = D2NOTE_TYPE_ED25519; return true;
        case D2NOTE_MLDSA44_PAYLOAD_SIZE: *type_out = D2NOTE_TYPE_MLDSA44; return true;
        default: return false;
    }
}

bool d2note_validate_witness_id(const char *wid) {
    if (!wid || wid[0] == '\0') return false;
    for (const char *p = wid; *p; p++) {
        if (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') return false;
    }
    return true;
}

bool d2note_verify_ed25519(
    const uint8_t *public_key, size_t public_key_len,
    const uint8_t *message, size_t message_len,
    const uint8_t *signature, size_t signature_len
) {
    if (public_key_len != D2NOTE_ED25519_PUBKEY_SIZE || signature_len != D2NOTE_ED25519_SIG_SIZE) {
        return false;
    }
    ensure_sodium();
    return crypto_sign_verify_detached(signature, message, (unsigned long long)message_len, public_key) == 0;
}

bool d2note_verify_mldsa44(
    const uint8_t *public_key, size_t public_key_len,
    const uint8_t *message, size_t message_len,
    const uint8_t *signature, size_t signature_len
) {
    if (public_key_len != D2NOTE_MLDSA44_PUBKEY_SIZE || signature_len != D2NOTE_MLDSA44_SIG_SIZE) {
        return false;
    }
    OQS_SIG *sig = OQS_SIG_new(OQS_SIG_alg_ml_dsa_44);
    if (!sig) return false;
    OQS_STATUS rc = OQS_SIG_verify(sig, message, message_len, signature, signature_len, public_key);
    OQS_SIG_free(sig);
    return rc == OQS_SUCCESS;
}
