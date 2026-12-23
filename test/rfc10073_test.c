/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/obj_mac.h>
#include "prov/rfc10073_sig.h"
#include "testutil.h"

#ifndef OPENSSL_NO_EC
static const unsigned char m[] = { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9 };
static const unsigned char ctx[] = { 0x08, 0x13, 0x06, 0x12, 0x05, 0x16, 0x26, 0x23 };

/* RFC 10073 Appendix D */
static const char *const mprime_hex[] = {
    "436f6d706f73697465416c676f726974686d5369676e61747572657332303235"
    "434f4d505349472d4d4c44534136352d45434453412d503235362d534841353132"
    "000f89ee1fcb7b0a4f7809d1267a029719004c5a5e5ec323a7c3523a20974f9a3f2"
    "02f56fadba4cd9e8d654ab9f2e96dc5c795ea176fa20ede8d854c342f903533",
    "436f6d706f73697465416c676f726974686d5369676e61747572657332303235"
    "434f4d505349472d4d4c44534136352d45434453412d503235362d534841353132"
    "0808130612051626230f89ee1fcb7b0a4f7809d1267a029719004c5a5e5ec323a7c"
    "3523a20974f9a3f202f56fadba4cd9e8d654ab9f2e96dc5c795ea176fa20ede8d85"
    "4c342f903533"
};

static int test_mprime(int with_ctx)
{
    const RFC10073_INFO *info = ossl_rfc10073_info_get(NID_ML_DSA_65_ECDSA_P256_SHA512);
    unsigned char ph[EVP_MAX_MD_SIZE], out[512];
    size_t ph_len = 0, out_len = 0;
    long expected_len = 0;
    unsigned char *expected = OPENSSL_hexstr2buf(mprime_hex[with_ctx], &expected_len);
    int ok = TEST_ptr(info)
        && TEST_ptr(expected)
        && TEST_true(EVP_Q_digest(NULL, ossl_rfc10073_info_ph_name(info), NULL,
            m, sizeof(m), ph, &ph_len))
        && TEST_true(ossl_rfc10073_build_mprime(info, with_ctx ? ctx : NULL,
            with_ctx ? sizeof(ctx) : 0, ph, ph_len, out, sizeof(out), &out_len))
        && TEST_mem_eq(out, out_len, expected, (size_t)expected_len);

    OPENSSL_free(expected);
    return ok;
}

static int test_mprime_bounds(void)
{
    const RFC10073_INFO *info = ossl_rfc10073_info_get(NID_ML_DSA_44_ECDSA_P256_SHA256);
    unsigned char context[256] = { 0 }, ph[32] = { 0 }, out[512];
    size_t max_len, out_len = 0;

    if (!TEST_ptr(info))
        return 0;
    max_len = ossl_rfc10073_info_max_mprime_size(info);
    return TEST_size_t_eq(ossl_rfc10073_info_ph_size(info), sizeof(ph))
        && TEST_true(ossl_rfc10073_build_mprime(info, context, 255,
            ph, sizeof(ph), out, max_len, &out_len))
        && TEST_size_t_eq(out_len, max_len)
        && TEST_false(ossl_rfc10073_build_mprime(info, context, sizeof(context),
            ph, sizeof(ph), out, sizeof(out), &out_len))
        && TEST_false(ossl_rfc10073_build_mprime(info, context, 255,
            ph, sizeof(ph) - 1, out, sizeof(out), &out_len))
        && TEST_false(ossl_rfc10073_build_mprime(info, context, 255,
            ph, sizeof(ph), out, max_len - 1, &out_len));
}
#endif

/* Order matches the recipe arguments */
static const int profile_nids[] = {
    NID_ML_DSA_44_Ed25519_SHA512,
    NID_ML_DSA_44_ECDSA_P256_SHA256,
    NID_ML_DSA_65_RSA3072_PSS_SHA512,
    NID_ML_DSA_65_ECDSA_P256_SHA512,
    NID_ML_DSA_65_Ed25519_SHA512,
    NID_ML_DSA_87_ECDSA_P384_SHA512
};

static int read_vector(BIO *file, const char *label, unsigned char **out,
    size_t *out_len)
{
    char *name = NULL, *header = NULL;
    long len = 0;
    int ok = TEST_true(PEM_read_bio(file, &name, &header, out, &len))
        && TEST_str_eq(name, label) && TEST_long_gt(len, 0);

    *out_len = len > 0 ? (size_t)len : 0;
    OPENSSL_free(name);
    OPENSSL_free(header);
    return ok;
}

static int test_raw_keys(int index)
{
    const RFC10073_INFO *info = ossl_rfc10073_info_get(profile_nids[index]);
    RFC10073_ALGS *algs = NULL;
    RFC10073_KEY *public_key = NULL, *private_key = NULL;
    BIO *file = NULL;
    unsigned char *pk = NULL, *sk = NULL, *out = NULL;
    size_t pk_len = 0, sk_len = 0, out_len = 0, capacity = 0;
    int ok = 0;

    if (info == NULL)
        return TEST_skip("Disabled profile %s", OBJ_nid2sn(profile_nids[index]));
    TEST_info("%s", OBJ_nid2sn(profile_nids[index]));
    if (!TEST_ptr(file = BIO_new_file(test_get_argument(index), "r"))
        || !read_vector(file, "RAW PUBLIC KEY", &pk, &pk_len)
        || !read_vector(file, "RAW PRIVATE KEY", &sk, &sk_len)
        || !TEST_ptr(algs = ossl_rfc10073_algs_new(NULL, "provider=default", info))
        || !TEST_ptr(public_key = ossl_rfc10073_key_from_public(algs, pk, pk_len))
        || !TEST_ptr(private_key = ossl_rfc10073_key_from_private(algs, sk, sk_len)))
        goto end;

    capacity = ossl_rfc10073_info_max_private_key_size(info);
    if (capacity < ossl_rfc10073_info_max_public_key_size(info))
        capacity = ossl_rfc10073_info_max_public_key_size(info);
    ok = TEST_ptr(out = OPENSSL_malloc(capacity))
        && TEST_true(ossl_rfc10073_key_encode_public(public_key, out, capacity, &out_len))
        && TEST_mem_eq(out, out_len, pk, pk_len)
        && TEST_true(ossl_rfc10073_key_encode_public(private_key, out, capacity, &out_len))
        && TEST_mem_eq(out, out_len, pk, pk_len)
        && TEST_true(ossl_rfc10073_key_encode_private(private_key, out, capacity, &out_len))
        && TEST_mem_eq(out, out_len, sk, sk_len)
        && TEST_false(ossl_rfc10073_key_encode_private(public_key, out, capacity, &out_len))
        && TEST_false(ossl_rfc10073_key_encode_private(private_key, out, sk_len - 1, &out_len))
        && TEST_false(ossl_rfc10073_key_encode_public(public_key, out, pk_len - 1, &out_len))
        && TEST_ptr_null(ossl_rfc10073_key_from_public(algs, pk, pk_len - 1))
        && TEST_ptr_null(ossl_rfc10073_key_from_private(algs, sk, sk_len - 1));
end:
    BIO_free(file);
    OPENSSL_free(pk);
    OPENSSL_clear_free(sk, sk_len);
    OPENSSL_clear_free(out, capacity);
    ossl_rfc10073_key_free(private_key);
    ossl_rfc10073_key_free(public_key);
    ossl_rfc10073_algs_free(algs);
    return ok;
}

static int test_generated_keys(int index)
{
    const RFC10073_INFO *info = ossl_rfc10073_info_get(profile_nids[index]);
    RFC10073_ALGS *algs = NULL;
    RFC10073_KEY *key = NULL, *public_key = NULL, *private_key = NULL;
    unsigned char *pk = NULL, *sk = NULL, *derived = NULL;
    size_t pk_len = 0, sk_len = 0, derived_len = 0;
    size_t pk_max, sk_max;
    int ok;

    if (info == NULL)
        return TEST_skip("Disabled profile %s", OBJ_nid2sn(profile_nids[index]));
    TEST_info("%s", OBJ_nid2sn(profile_nids[index]));
    pk_max = ossl_rfc10073_info_max_public_key_size(info);
    sk_max = ossl_rfc10073_info_max_private_key_size(info);
    ok = TEST_ptr(pk = OPENSSL_malloc(pk_max))
        && TEST_ptr(sk = OPENSSL_malloc(sk_max))
        && TEST_ptr(derived = OPENSSL_malloc(pk_max))
        && TEST_ptr(algs = ossl_rfc10073_algs_new(NULL, NULL, info))
        && TEST_ptr(key = ossl_rfc10073_key_generate(algs))
        && TEST_true(ossl_rfc10073_key_encode_public(key, pk, pk_max, &pk_len))
        && TEST_true(ossl_rfc10073_key_encode_private(key, sk, sk_max, &sk_len))
        && TEST_ptr(public_key = ossl_rfc10073_key_from_public(algs, pk, pk_len))
        && TEST_ptr(private_key = ossl_rfc10073_key_from_private(algs, sk, sk_len))
        && TEST_true(ossl_rfc10073_key_encode_public(private_key, derived, pk_max, &derived_len))
        && TEST_mem_eq(derived, derived_len, pk, pk_len);

    OPENSSL_free(pk);
    OPENSSL_clear_free(sk, sk_max);
    OPENSSL_free(derived);
    ossl_rfc10073_key_free(private_key);
    ossl_rfc10073_key_free(public_key);
    ossl_rfc10073_key_free(key);
    ossl_rfc10073_algs_free(algs);
    return ok;
}

int setup_tests(void)
{
#ifndef OPENSSL_NO_EC
    ADD_ALL_TESTS(test_mprime, 2);
    ADD_TEST(test_mprime_bounds);
#endif
    if (!TEST_size_t_eq(test_get_argument_count(), OSSL_NELEM(profile_nids)))
        return 0;
    ADD_ALL_TESTS(test_raw_keys, OSSL_NELEM(profile_nids));
    ADD_ALL_TESTS(test_generated_keys, OSSL_NELEM(profile_nids));
    return 1;
}
