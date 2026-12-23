/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#include <string.h>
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

/* Recipe argument order */
static const int profile_nids[] = {
    NID_ML_DSA_44_Ed25519_SHA512,
    NID_ML_DSA_44_ECDSA_P256_SHA256,
    NID_ML_DSA_65_RSA3072_PSS_SHA512,
    NID_ML_DSA_65_ECDSA_P256_SHA512,
    NID_ML_DSA_65_Ed25519_SHA512,
    NID_ML_DSA_87_ECDSA_P384_SHA512
};

static int profile_enabled(int nid)
{
    switch (nid) {
#ifndef OPENSSL_NO_ECX
    case NID_ML_DSA_44_Ed25519_SHA512:
    case NID_ML_DSA_65_Ed25519_SHA512:
        return 1;
#endif
#ifndef OPENSSL_NO_EC
    case NID_ML_DSA_44_ECDSA_P256_SHA256:
    case NID_ML_DSA_65_ECDSA_P256_SHA512:
    case NID_ML_DSA_87_ECDSA_P384_SHA512:
        return 1;
#endif
#ifndef OPENSSL_NO_RSA
    case NID_ML_DSA_65_RSA3072_PSS_SHA512:
        return 1;
#endif
    default:
        return 0;
    }
}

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

/* RFC 10073 Appendix E */
static const unsigned char vector_message[] = {
    "\x54\x68\x65\x20\x71\x75\x69\x63\x6b\x20\x62\x72\x6f\x77\x6e\x20"
    "\x66\x6f\x78\x20\x6a\x75\x6d\x70\x73\x20\x6f\x76\x65\x72\x20\x74"
    "\x68\x65\x20\x6c\x61\x7a\x79\x20\x64\x6f\x67\x2e"
};
static const unsigned char vector_context[] = {
    "\x54\x68\x65\x20\x6c\x65\x74\x68\x61\x72\x67\x69\x63\x2c\x20\x63"
    "\x6f\x6c\x6f\x72\x6c\x65\x73\x73\x20\x64\x6f\x67\x20\x73\x61\x74"
    "\x20\x62\x65\x6e\x65\x61\x74\x68\x20\x74\x68\x65\x20\x65\x6e\x65"
    "\x72\x67\x65\x74\x69\x63\x2c\x20\x73\x74\x61\x74\x69\x6f\x6e\x61"
    "\x72\x79\x20\x66\x6f\x78\x2e"
};

static int build_vector_mprime(const RFC10073_INFO *info, int with_ctx,
    unsigned char *out, size_t capacity, size_t *out_len)
{
    unsigned char ph[EVP_MAX_MD_SIZE];
    const unsigned char *context = NULL;
    size_t ph_len = 0, context_len = 0;

    if (with_ctx) {
        context = vector_context;
        context_len = sizeof(vector_context) - 1;
    }
    return TEST_true(EVP_Q_digest(NULL, ossl_rfc10073_info_ph_name(info), NULL,
               vector_message, sizeof(vector_message) - 1, ph, &ph_len))
        && TEST_true(ossl_rfc10073_build_mprime(info, context, context_len,
            ph, ph_len, out, capacity, out_len));
}

static int test_vector_signatures(BIO *file, const RFC10073_INFO *info,
    const RFC10073_ALGS *algs, const RFC10073_KEY *public_key,
    const RFC10073_KEY *private_key)
{
    unsigned char mprime[2][512];
    size_t mprime_len[2] = { 0, 0 };
    unsigned char *vector = NULL, *sig = NULL;
    size_t i, vector_len = 0, sig_len = 0;
    size_t capacity = ossl_rfc10073_info_max_sig_size(info);
    int ok = 0;

    if (!TEST_ptr(sig = OPENSSL_malloc(capacity))
        || !build_vector_mprime(info, 0, mprime[0], sizeof(mprime[0]), &mprime_len[0])
        || !build_vector_mprime(info, 1, mprime[1], sizeof(mprime[1]), &mprime_len[1]))
        goto end;
    for (i = 0; i < OSSL_NELEM(mprime); i++) {
        if (!read_vector(file, i == 0 ? "SIGNATURE" : "SIGNATURE WITH CONTEXT",
                &vector, &vector_len)
            || !TEST_true(ossl_rfc10073_verify(algs, public_key, mprime[i], mprime_len[i],
                vector, vector_len))
            || !TEST_false(ossl_rfc10073_verify(algs, public_key, mprime[1 - i],
                mprime_len[1 - i], vector, vector_len))
            || !TEST_false(ossl_rfc10073_verify(algs, public_key, mprime[i], mprime_len[i],
                vector, vector_len - 1))
            || !TEST_true(ossl_rfc10073_sign(algs, private_key, mprime[i], mprime_len[i],
                sig, capacity, &sig_len))
            || !TEST_true(ossl_rfc10073_verify(algs, public_key, mprime[i], mprime_len[i],
                sig, sig_len)))
            goto end;

        vector[0] ^= 1;
        if (!TEST_false(ossl_rfc10073_verify(algs, public_key, mprime[i], mprime_len[i],
                vector, vector_len)))
            goto end;
        vector[0] ^= 1;
        vector[vector_len - 1] ^= 1;
        if (!TEST_false(ossl_rfc10073_verify(algs, public_key, mprime[i], mprime_len[i],
                vector, vector_len)))
            goto end;
        OPENSSL_free(vector);
        vector = NULL;
    }

    /* Invalid M' prefix */
    mprime[0][0] ^= 1;
    if (!TEST_false(ossl_rfc10073_sign(algs, private_key, mprime[0], mprime_len[0],
            sig, capacity, &sig_len)))
        goto end;
    mprime[0][0] ^= 1;
    if (!TEST_false(ossl_rfc10073_sign(algs, private_key, mprime[0], mprime_len[0] - 1,
            sig, capacity, &sig_len)))
        goto end;
    ok = TEST_false(ossl_rfc10073_sign(algs, public_key, mprime[0], mprime_len[0],
             sig, capacity, &sig_len))
        && TEST_false(ossl_rfc10073_sign(algs, private_key, mprime[0], mprime_len[0],
            sig, 1, &sig_len));
end:
    OPENSSL_free(vector);
    OPENSSL_free(sig);
    return ok;
}

static int check_import_rejection(const RFC10073_ALGS *algs,
    unsigned char *pk, size_t pk_len, unsigned char *sk, size_t sk_len,
    int nid)
{
    RFC10073_KEY *key = NULL;
    int ok = 1;

#ifndef OPENSSL_NO_EC
    if (nid == NID_ML_DSA_44_ECDSA_P256_SHA256) {
        /* Change the curve OID */
        sk[sk_len - 1] ^= 1;
        key = ossl_rfc10073_key_from_private(algs, sk, sk_len);
        sk[sk_len - 1] ^= 1;
        ok = TEST_ptr_null(key);
        ossl_rfc10073_key_free(key);

        /* Off-curve public point */
        pk[pk_len - 1] ^= 1;
        key = ossl_rfc10073_key_from_public(algs, pk, pk_len);
        pk[pk_len - 1] ^= 1;
        ok = ok && TEST_ptr_null(key);
    }
#endif
#ifndef OPENSSL_NO_RSA
    if (nid == NID_ML_DSA_65_RSA3072_PSS_SHA512) {
        const size_t ml_dsa_pk_len = 1952;
        EVP_PKEY *small_rsa = EVP_PKEY_Q_keygen(NULL, NULL, "RSA", (size_t)2048);
        unsigned char *der = NULL, *raw = NULL;
        int der_len = 0;

        /* Corrupt the CRT coefficient */
        sk[sk_len - 1] ^= 1;
        key = ossl_rfc10073_key_from_private(algs, sk, sk_len);
        sk[sk_len - 1] ^= 1;
        ok = TEST_ptr_null(key);
        ossl_rfc10073_key_free(key);
        key = NULL;

        if (ok && TEST_ptr(small_rsa) && TEST_size_t_gt(pk_len, ml_dsa_pk_len)
            && TEST_int_gt(der_len = i2d_PublicKey(small_rsa, &der), 0)
            && TEST_ptr(raw = OPENSSL_malloc(ml_dsa_pk_len + (size_t)der_len))) {
            memcpy(raw, pk, ml_dsa_pk_len);
            memcpy(raw + ml_dsa_pk_len, der, (size_t)der_len);
            key = ossl_rfc10073_key_from_public(algs, raw, ml_dsa_pk_len + (size_t)der_len);
            ok = TEST_ptr_null(key);
        } else {
            ok = 0;
        }
        OPENSSL_free(raw);
        OPENSSL_free(der);
        EVP_PKEY_free(small_rsa);
    }
#endif
    ossl_rfc10073_key_free(key);
    return ok;
}

static int check_generated_signature(const RFC10073_INFO *info,
    const RFC10073_ALGS *algs, const RFC10073_KEY *public_key,
    const RFC10073_KEY *private_key, int index)
{
    RFC10073_ALGS *other_algs = NULL;
    unsigned char mprime[512], *sig = NULL;
    size_t mprime_len = 0, sig_len = 0, capacity = ossl_rfc10073_info_max_sig_size(info);
    size_t i;
    int ok = TEST_ptr(sig = OPENSSL_malloc(capacity))
        && build_vector_mprime(info, 1, mprime, sizeof(mprime), &mprime_len)
        && TEST_true(ossl_rfc10073_sign(algs, private_key, mprime, mprime_len,
            sig, capacity, &sig_len))
        && TEST_true(ossl_rfc10073_verify(algs, public_key, mprime, mprime_len,
            sig, sig_len));

    for (i = 0; ok && i < OSSL_NELEM(profile_nids); i++) {
        const RFC10073_INFO *other = ossl_rfc10073_info_get(profile_nids[i]);
        size_t other_mprime_len = 0;

        if (other == NULL || i == (size_t)index)
            continue;
        ok = TEST_ptr(other_algs = ossl_rfc10073_algs_new(NULL, NULL, other))
            && build_vector_mprime(other, 1, mprime, sizeof(mprime), &other_mprime_len)
            && TEST_false(ossl_rfc10073_sign(other_algs, private_key, mprime,
                other_mprime_len, sig, capacity, &sig_len))
            && TEST_false(ossl_rfc10073_verify(other_algs, public_key, mprime,
                other_mprime_len, sig, sig_len));
        break;
    }
    ossl_rfc10073_algs_free(other_algs);
    OPENSSL_free(sig);
    return ok;
}

static int test_raw_keys_and_signatures(int index)
{
    const int nid = profile_nids[index];
    const RFC10073_INFO *info = ossl_rfc10073_info_get(nid);
    RFC10073_ALGS *algs = NULL;
    RFC10073_KEY *public_key = NULL, *private_key = NULL;
    BIO *file = NULL;
    const char *fixture = test_get_argument(index);
    unsigned char *pk = NULL, *sk = NULL, *out = NULL;
    size_t pk_len = 0, sk_len = 0, out_len = 0, capacity = 0;
    int ok = 0;

    if (!profile_enabled(nid))
        return TEST_skip("Disabled profile %s", OBJ_nid2sn(nid));
    TEST_info("%s", OBJ_nid2sn(nid));
    if (!TEST_ptr(info))
        return 0;
    if (!TEST_ptr(file = BIO_new_file(fixture, "r"))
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
        && TEST_ptr_null(ossl_rfc10073_key_from_private(algs, sk, sk_len - 1))
        && check_import_rejection(algs, pk, pk_len, sk, sk_len, nid)
        && test_vector_signatures(file, info, algs, public_key, private_key);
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
    const int nid = profile_nids[index];
    const RFC10073_INFO *info = ossl_rfc10073_info_get(nid);
    RFC10073_ALGS *algs = NULL;
    RFC10073_KEY *key = NULL, *public_key = NULL, *private_key = NULL;
    unsigned char *pk = NULL, *sk = NULL, *derived = NULL;
    size_t pk_len = 0, sk_len = 0, derived_len = 0;
    size_t pk_max, sk_max;
    int ok;

    if (!profile_enabled(nid))
        return TEST_skip("Disabled profile %s", OBJ_nid2sn(nid));
    TEST_info("%s", OBJ_nid2sn(nid));
    if (!TEST_ptr(info))
        return 0;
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

    ossl_rfc10073_algs_free(algs);
    algs = NULL;
    ok = ok
        && TEST_ptr(algs = ossl_rfc10073_algs_new(NULL, "provider=default", info))
        && check_generated_signature(info, algs, public_key, private_key, index);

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
    ADD_ALL_TESTS(test_raw_keys_and_signatures, OSSL_NELEM(profile_nids));
    ADD_ALL_TESTS(test_generated_keys, OSSL_NELEM(profile_nids));
    return 1;
}
