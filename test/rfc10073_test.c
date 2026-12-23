/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#include <openssl/evp.h>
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

int setup_tests(void)
{
#ifndef OPENSSL_NO_EC
    ADD_ALL_TESTS(test_mprime, 2);
    ADD_TEST(test_mprime_bounds);
#endif
    return 1;
}
