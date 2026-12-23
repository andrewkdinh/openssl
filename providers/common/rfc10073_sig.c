/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#include <string.h>
#include <openssl/obj_mac.h>
#include "prov/rfc10073_sig.h"

#define MAX_CONTEXT_SIZE 255
#define ML_DSA_SEED_SIZE 32

/* DER INTEGERs may need a leading zero */
#define RSA3072_DER_INTEGER_MAX (4 + 384 + 1)
#define RSA3072_PUBLIC_MAX (4 + 2 * RSA3072_DER_INTEGER_MAX)
#define RSA3072_PRIVATE_MAX (4 + 3 + 8 * RSA3072_DER_INTEGER_MAX)

static const unsigned char prefix[] = "CompositeAlgorithmSignatures2025";

struct rfc10073_info_st {
    int nid;
    const char *label;
    const char *ph_name;
    size_t ph_size;
    const char *ml_dsa_name;
    size_t ml_dsa_public_size;
    size_t ml_dsa_sig_size;
    const char *trad_key_name;
    const char *trad_sig_name;
    const char *trad_digest;
    const char *group_name;
    size_t rsa_bits;
    size_t trad_public_max;
    size_t trad_private_max;
    size_t trad_sig_max;
};

static const RFC10073_INFO profiles[] = {
#ifndef OPENSSL_NO_ECX
    { NID_ML_DSA_44_Ed25519_SHA512, "COMPSIG-MLDSA44-Ed25519-SHA512",
        "SHA512", 64, "ML-DSA-44", 1312, 2420, "ED25519", "ED25519",
        NULL, NULL, 0, 32, 32, 64 },
#endif
#ifndef OPENSSL_NO_EC
    { NID_ML_DSA_44_ECDSA_P256_SHA256, "COMPSIG-MLDSA44-ECDSA-P256-SHA256",
        "SHA256", 32, "ML-DSA-44", 1312, 2420, "EC", "ECDSA",
        "SHA256", "prime256v1", 0, 65, 51, 72 },
#endif
#ifndef OPENSSL_NO_RSA
    { NID_ML_DSA_65_RSA3072_PSS_SHA512, "COMPSIG-MLDSA65-RSA3072-PSS-SHA512",
        "SHA512", 64, "ML-DSA-65", 1952, 3309, "RSA", "RSA",
        "SHA256", NULL, 3072, RSA3072_PUBLIC_MAX, RSA3072_PRIVATE_MAX, 384 },
#endif
#ifndef OPENSSL_NO_EC
    { NID_ML_DSA_65_ECDSA_P256_SHA512, "COMPSIG-MLDSA65-ECDSA-P256-SHA512",
        "SHA512", 64, "ML-DSA-65", 1952, 3309, "EC", "ECDSA",
        "SHA256", "prime256v1", 0, 65, 51, 72 },
#endif
#ifndef OPENSSL_NO_ECX
    { NID_ML_DSA_65_Ed25519_SHA512, "COMPSIG-MLDSA65-Ed25519-SHA512",
        "SHA512", 64, "ML-DSA-65", 1952, 3309, "ED25519", "ED25519",
        NULL, NULL, 0, 32, 32, 64 },
#endif
#ifndef OPENSSL_NO_EC
    { NID_ML_DSA_87_ECDSA_P384_SHA512, "COMPSIG-MLDSA87-ECDSA-P384-SHA512",
        "SHA512", 64, "ML-DSA-87", 2592, 4627, "EC", "ECDSA",
        "SHA384", "secp384r1", 0, 97, 64, 104 },
#endif
    { NID_undef, NULL }
};

const RFC10073_INFO *ossl_rfc10073_info_get(int nid)
{
    const RFC10073_INFO *info;

    for (info = profiles; info->nid != NID_undef; info++)
        if (info->nid == nid)
            return info;
    return NULL;
}

const char *ossl_rfc10073_info_ph_name(const RFC10073_INFO *info)
{
    return info->ph_name;
}

size_t ossl_rfc10073_info_ph_size(const RFC10073_INFO *info)
{
    return info->ph_size;
}

size_t ossl_rfc10073_info_max_mprime_size(const RFC10073_INFO *info)
{
    return sizeof(prefix) - 1 + strlen(info->label) + 1 + MAX_CONTEXT_SIZE
        + info->ph_size;
}

size_t ossl_rfc10073_info_max_sig_size(const RFC10073_INFO *info)
{
    return info->ml_dsa_sig_size + info->trad_sig_max;
}

size_t ossl_rfc10073_info_max_public_key_size(const RFC10073_INFO *info)
{
    return info->ml_dsa_public_size + info->trad_public_max;
}

size_t ossl_rfc10073_info_max_private_key_size(const RFC10073_INFO *info)
{
    return ML_DSA_SEED_SIZE + info->trad_private_max;
}

int ossl_rfc10073_build_mprime(const RFC10073_INFO *info,
    const unsigned char *ctx, size_t ctx_len,
    const unsigned char *ph, size_t ph_len,
    unsigned char *out, size_t out_size, size_t *out_len)
{
    size_t prefix_len = sizeof(prefix) - 1;
    size_t label_len = strlen(info->label);
    size_t len;

    if (ctx_len > MAX_CONTEXT_SIZE || (ctx == NULL && ctx_len != 0)
        || ph == NULL || ph_len != info->ph_size || out == NULL
        || out_len == NULL)
        return 0;

    len = prefix_len + label_len + 1 + ctx_len + ph_len;
    if (out_size < len)
        return 0;

    memcpy(out, prefix, prefix_len);
    out += prefix_len;
    memcpy(out, info->label, label_len);
    out += label_len;
    *out++ = (unsigned char)ctx_len;
    if (ctx_len != 0)
        memcpy(out, ctx, ctx_len);
    memcpy(out + ctx_len, ph, ph_len);
    *out_len = len;
    return 1;
}
