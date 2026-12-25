#define _GNU_SOURCE
#include "d2note/tsa.h"
#include "d2note/quorum.h"

#include <dirent.h>
#include <openssl/asn1.h>
#include <openssl/bio.h>
#include <openssl/pem.h>
#include <openssl/ts.h>
#include <openssl/x509.h>
#include <openssl/x509_vfy.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

static bool tsa_file_exists(const char *path) {
    struct stat st;
    return stat(path, &st) == 0 && S_ISREG(st.st_mode);
}

static bool load_pem_certs_into_store(const char *path, X509_STORE *store, STACK_OF(X509) *stack) {
    BIO *bio = BIO_new_file(path, "r");
    if (!bio) return false;
    int count = 0;
    while (true) {
        X509 *cert = PEM_read_bio_X509(bio, NULL, NULL, NULL);
        if (!cert) break;
        if (store) X509_STORE_add_cert(store, cert);
        if (stack) {
            X509_up_ref(cert);
            sk_X509_push(stack, cert);
        }
        X509_free(cert);
        count++;
    }
    BIO_free(bio);
    return count > 0;
}

static int verify_one_token(
    const char *tok_path,
    const uint8_t *expected_data,
    size_t expected_len,
    X509_STORE *store,
    STACK_OF(X509) *untrusted,
    char *err,
    size_t err_cap
) {
    BIO *bio = BIO_new_file(tok_path, "rb");
    if (!bio) {
        snprintf(err, err_cap, "cannot read TSA token");
        return D2NOTE_EXIT_READ;
    }
    TS_RESP *resp = d2i_TS_RESP_bio(bio, NULL);
    BIO_free(bio);
    if (!resp) {
        snprintf(err, err_cap, "TSA token is not valid DER TimeStampResp");
        return D2NOTE_EXIT_FORMAT;
    }
    TS_TST_INFO *info = TS_RESP_get_tst_info(resp);
    if (!info) {
        TS_STATUS_INFO *st = TS_RESP_get_status_info(resp);
        const ASN1_INTEGER *code = st ? TS_STATUS_INFO_get0_status(st) : NULL;
        long status = code ? ASN1_INTEGER_get(code) : -1;
        TS_RESP_free(resp);
        if (status != 0 && status != 1) {
            snprintf(err, err_cap, "TSA refused request with PKI status %ld", status);
            return D2NOTE_EXIT_CRYPTO;
        }
        snprintf(err, err_cap, "TSA response contains no timeStampToken");
        return D2NOTE_EXIT_FORMAT;
    }

    /* Validate certificate chain at token genTime rather than local wall clock. */
    const ASN1_GENERALIZEDTIME *gt = TS_TST_INFO_get_time(info);
    if (gt) {
        struct tm tm_gt;
        memset(&tm_gt, 0, sizeof(tm_gt));
        if (ASN1_TIME_to_tm(gt, &tm_gt) == 1) {
            time_t epoch = timegm(&tm_gt);
            X509_VERIFY_PARAM *param = X509_STORE_get0_param(store);
            if (param) {
                X509_VERIFY_PARAM_set_time(param, epoch);
            }
        }
    }

    TS_VERIFY_CTX *ctx = TS_VERIFY_CTX_new();
    if (!ctx) {
        TS_RESP_free(resp);
        snprintf(err, err_cap, "out of memory creating TS_VERIFY_CTX");
        return D2NOTE_EXIT_CRYPTO;
    }
    TS_VERIFY_CTX_add_flags(ctx, TS_VFY_SIGNATURE | TS_VFY_DATA | TS_VFY_VERSION);
    X509_STORE_up_ref(store);
    TS_VERIFY_CTX_set0_store(ctx, store);
    if (untrusted && sk_X509_num(untrusted) > 0) {
        TS_VERIFY_CTX_set0_certs(ctx, X509_chain_up_ref(untrusted));
    }
    BIO *data_bio = BIO_new_mem_buf(expected_data, (int)expected_len);
    TS_VERIFY_CTX_set0_data(ctx, data_bio);

    int ok = TS_RESP_verify_response(ctx, resp);
    TS_VERIFY_CTX_free(ctx);
    TS_RESP_free(resp);

    if (ok != 1) {
        snprintf(err, err_cap, "TSA token failed RFC 3161 CMS/X.509 verification");
        return D2NOTE_EXIT_CRYPTO;
    }
    return 0;
}

static int cmp_str(const void *a, const void *b) {
    return strcmp(*(const char *const *)a, *(const char *const *)b);
}

int d2note_verify_bundle_tsa_tokens(
    const char *bundle_dir,
    const uint8_t *expected_data,
    size_t expected_len,
    const char **status_out,
    char *err,
    size_t err_cap
) {
    *status_out = "absent";
    DIR *d = opendir(bundle_dir);
    if (!d) return 0;

    char *tokens[64];
    size_t n_tok = 0;
    struct dirent *ent;
    while ((ent = readdir(d)) != NULL && n_tok < 64) {
        size_t nlen = strlen(ent->d_name);
        if (nlen >= 10 && strncmp(ent->d_name, "token-", 6) == 0 && strcmp(ent->d_name + nlen - 4, ".tsr") == 0) {
            tokens[n_tok++] = strdup(ent->d_name);
        }
    }
    closedir(d);

    if (n_tok == 0) return 0;
    qsort(tokens, n_tok, sizeof(char *), cmp_str);

    char roots_path[1024];
    snprintf(roots_path, sizeof(roots_path), "%s/roots.pem", bundle_dir);
    if (!tsa_file_exists(roots_path)) {
        for (size_t i = 0; i < n_tok; i++) free(tokens[i]);
        *status_out = "present_unverified";
        return 0;
    }

    X509_STORE *store = X509_STORE_new();
    STACK_OF(X509) *untrusted = sk_X509_new_null();
    if (!store || !untrusted || !load_pem_certs_into_store(roots_path, store, NULL)) {
        if (store) X509_STORE_free(store);
        if (untrusted) sk_X509_pop_free(untrusted, X509_free);
        for (size_t i = 0; i < n_tok; i++) free(tokens[i]);
        snprintf(err, err_cap, "roots.pem invalid or unreadable");
        return D2NOTE_EXIT_FORMAT;
    }

    char signer_path[1024];
    snprintf(signer_path, sizeof(signer_path), "%s/signer.pem", bundle_dir);
    if (tsa_file_exists(signer_path)) {
        if (!load_pem_certs_into_store(signer_path, NULL, untrusted)) {
            X509_STORE_free(store);
            sk_X509_pop_free(untrusted, X509_free);
            for (size_t i = 0; i < n_tok; i++) free(tokens[i]);
            snprintf(err, err_cap, "signer.pem invalid or unreadable");
            return D2NOTE_EXIT_FORMAT;
        }
    }

    int rc = 0;
    for (size_t i = 0; i < n_tok; i++) {
        char tok_path[1024];
        snprintf(tok_path, sizeof(tok_path), "%s/%s", bundle_dir, tokens[i]);
        char sub_err[256] = "";
        rc = verify_one_token(tok_path, expected_data, expected_len, store, untrusted, sub_err, sizeof(sub_err));
        if (rc != 0) {
            snprintf(err, err_cap, "%s: %s", tokens[i], sub_err);
            break;
        }
    }

    X509_STORE_free(store);
    sk_X509_pop_free(untrusted, X509_free);
    for (size_t i = 0; i < n_tok; i++) free(tokens[i]);
    if (rc == 0) *status_out = "verified";
    return rc;
}
