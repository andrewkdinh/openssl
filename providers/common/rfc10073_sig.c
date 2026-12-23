/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#include <string.h>
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#include <openssl/param_build.h>
#include <openssl/rand.h>
#include "crypto/asn1_dsa.h"
#include "crypto/evp.h"
#include "internal/der.h"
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

struct rfc10073_algs_st {
    const RFC10073_INFO *info;
    OSSL_LIB_CTX *libctx;
    char *propq;
    EVP_MD *trad_md;
    EVP_KEYMGMT *ml_dsa_keymgmt;
    EVP_KEYMGMT *trad_keymgmt;
    EVP_SIGNATURE *ml_dsa_sig;
    EVP_SIGNATURE *trad_sig;
};

struct rfc10073_key_st {
    const RFC10073_INFO *info;
    EVP_PKEY *ml_dsa;
    EVP_PKEY *trad;
    unsigned char seed[ML_DSA_SEED_SIZE];
    int has_private;
};

RFC10073_ALGS *ossl_rfc10073_algs_new(OSSL_LIB_CTX *libctx, const char *propq,
    const RFC10073_INFO *info)
{
    RFC10073_ALGS *algs = OPENSSL_zalloc(sizeof(*algs));

    if (algs == NULL)
        return NULL;
    algs->info = info;
    algs->libctx = libctx;
    if ((propq != NULL && (algs->propq = OPENSSL_strdup(propq)) == NULL)
        || (info->trad_digest != NULL
            && (algs->trad_md = EVP_MD_fetch(libctx, info->trad_digest, propq)) == NULL)
        || (algs->ml_dsa_keymgmt = EVP_KEYMGMT_fetch(libctx, info->ml_dsa_name, propq)) == NULL
        || (algs->trad_keymgmt = EVP_KEYMGMT_fetch(libctx, info->trad_key_name, propq)) == NULL
        || (algs->ml_dsa_sig = EVP_SIGNATURE_fetch(libctx, info->ml_dsa_name, propq)) == NULL
        || (algs->trad_sig = EVP_SIGNATURE_fetch(libctx, info->trad_sig_name, propq)) == NULL) {
        ossl_rfc10073_algs_free(algs);
        return NULL;
    }
    return algs;
}

void ossl_rfc10073_algs_free(RFC10073_ALGS *algs)
{
    if (algs == NULL)
        return;
    EVP_MD_free(algs->trad_md);
    EVP_KEYMGMT_free(algs->ml_dsa_keymgmt);
    EVP_KEYMGMT_free(algs->trad_keymgmt);
    EVP_SIGNATURE_free(algs->ml_dsa_sig);
    EVP_SIGNATURE_free(algs->trad_sig);
    OPENSSL_free(algs->propq);
    OPENSSL_free(algs);
}

void ossl_rfc10073_key_free(RFC10073_KEY *key)
{
    if (key == NULL)
        return;
    EVP_PKEY_free(key->ml_dsa);
    EVP_PKEY_free(key->trad);
    OPENSSL_clear_free(key, sizeof(*key));
}

static EVP_PKEY *import_key(EVP_KEYMGMT *keymgmt, int selection,
    const OSSL_PARAM params[])
{
    EVP_PKEY *pkey = EVP_PKEY_new();

    if (pkey != NULL
        && evp_keymgmt_util_fromdata(pkey, keymgmt, selection, params) == NULL) {
        EVP_PKEY_free(pkey);
        pkey = NULL;
    }
    return pkey;
}

/* RSA key generation requires a callback */
static int generate_continue(const OSSL_PARAM params[], void *arg)
{
    return 1;
}

static EVP_PKEY *generate_key(EVP_KEYMGMT *keymgmt, const OSSL_PARAM params[])
{
    void *genctx = evp_keymgmt_gen_init(keymgmt, EVP_PKEY_KEYPAIR, params);
    EVP_PKEY *pkey;

    if (genctx == NULL)
        return NULL;
    pkey = EVP_PKEY_new();
    if (pkey != NULL && evp_keymgmt_util_gen(pkey, keymgmt, genctx, generate_continue, NULL) == NULL) {
        EVP_PKEY_free(pkey);
        pkey = NULL;
    }
    evp_keymgmt_gen_cleanup(keymgmt, genctx);
    return pkey;
}

static EVP_PKEY *ml_dsa_from_bytes(const RFC10073_ALGS *algs,
    const unsigned char *in, size_t in_len, int private)
{
    OSSL_PARAM params[3];
    size_t n = 0;

    params[n++] = OSSL_PARAM_construct_octet_string(
        private ? OSSL_PKEY_PARAM_ml_dsa_seed : OSSL_PKEY_PARAM_PUB_KEY,
        (void *)in, in_len);
    if (algs->propq != NULL)
        params[n++] = OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_PROPERTIES,
            algs->propq, 0);
    params[n] = OSSL_PARAM_construct_end();
    return import_key(algs->ml_dsa_keymgmt,
        private ? EVP_PKEY_KEYPAIR : EVP_PKEY_PUBLIC_KEY, params);
}

RFC10073_KEY *ossl_rfc10073_key_generate(const RFC10073_ALGS *algs)
{
    const RFC10073_INFO *info = algs->info;
    RFC10073_KEY *key = OPENSSL_zalloc(sizeof(*key));
    OSSL_PARAM params[2];
    size_t n = 0, rsa_bits = info->rsa_bits;

    if (key == NULL)
        return NULL;
    key->info = info;
    if (info->group_name != NULL)
        params[n++] = OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME,
            (char *)info->group_name, 0);
    else if (rsa_bits != 0)
        params[n++] = OSSL_PARAM_construct_size_t(OSSL_PKEY_PARAM_RSA_BITS, &rsa_bits);
    params[n] = OSSL_PARAM_construct_end();

    if (RAND_priv_bytes_ex(algs->libctx, key->seed, sizeof(key->seed), 0) <= 0
        || (key->ml_dsa = ml_dsa_from_bytes(algs, key->seed, sizeof(key->seed), 1)) == NULL
        || (key->trad = generate_key(algs->trad_keymgmt, params)) == NULL) {
        ossl_rfc10073_key_free(key);
        return NULL;
    }
    key->has_private = 1;
    return key;
}

#if !defined(OPENSSL_NO_EC) || !defined(OPENSSL_NO_RSA)
static int get_der_value(PACKET *in, unsigned int expected, PACKET *value)
{
    unsigned int tag;
    size_t len, before, length_bytes = 1;

    if (!PACKET_get_1(in, &tag) || tag != expected)
        return 0;
    before = PACKET_remaining(in);
    if (!ossl_decode_der_length(in, value))
        return 0;
    len = PACKET_remaining(value);
    if (len >= 256)
        length_bytes = 3;
    else if (len >= 128)
        length_bytes = 2;
    return before - PACKET_remaining(in) - len == length_bytes;
}

static int get_der_sequence(PACKET *seq, const unsigned char *in, size_t in_len)
{
    PACKET der;

    return PACKET_buf_init(&der, in, in_len)
        && get_der_value(&der, DER_F_CONSTRUCTED | DER_P_SEQUENCE, seq)
        && PACKET_remaining(&der) == 0;
}
#endif

#ifndef OPENSSL_NO_EC
static const unsigned char p256_oid[] = { 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce,
    0x3d, 0x03, 0x01, 0x07 };
static const unsigned char p384_oid[] = { 0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22 };

static const unsigned char *curve_oid(const RFC10073_INFO *info, size_t *len)
{
    if (strcmp(info->group_name, "secp384r1") == 0) {
        *len = sizeof(p384_oid);
        return p384_oid;
    }
    *len = sizeof(p256_oid);
    return p256_oid;
}

/**
 * @brief Import an RFC 10073 EC component, deriving the public part on private import.
 * @param algs prepared algorithms for the profile
 * @param in encoded EC key
 * @param in_len length of the encoded key
 * @param private whether to import a private key
 * @returns imported key or NULL on failure
 */
static EVP_PKEY *ec_from_bytes(const RFC10073_ALGS *algs, const unsigned char *in,
    size_t in_len, int private)
{
    const RFC10073_INFO *info = algs->info;
    OSSL_PARAM_BLD *builder = NULL;
    OSSL_PARAM *params = NULL;
    BIGNUM *scalar = NULL;
    EVP_PKEY *pkey = NULL;
    size_t oid_len;
    const unsigned char *oid = curve_oid(info, &oid_len);
    PACKET seq, version, octets, curve;

    if (private) {
        if (!get_der_sequence(&seq, in, in_len)
            || !get_der_value(&seq, DER_P_INTEGER, &version)
            || PACKET_remaining(&version) != 1 || *PACKET_data(&version) != 1
            || !get_der_value(&seq, DER_P_OCTET_STRING, &octets)
            || PACKET_remaining(&octets) != (info->trad_public_max - 1) / 2
            || !get_der_value(&seq, DER_C_CONTEXT | DER_F_CONSTRUCTED, &curve)
            || !PACKET_equal(&curve, oid, oid_len) || PACKET_remaining(&seq) != 0)
            goto end;
        scalar = BN_secure_new();
        if (scalar == NULL
            || BN_bin2bn(PACKET_data(&octets),
                   (int)PACKET_remaining(&octets), scalar)
                == NULL)
            goto end;
    } else if (in_len != info->trad_public_max || in[0] != 0x04) {
        goto end;
    }

    if ((builder = OSSL_PARAM_BLD_new()) != NULL
        && OSSL_PARAM_BLD_push_utf8_string(builder, OSSL_PKEY_PARAM_GROUP_NAME,
            info->group_name, 0)
        && (private
                ? OSSL_PARAM_BLD_push_BN(builder, OSSL_PKEY_PARAM_PRIV_KEY, scalar)
                : OSSL_PARAM_BLD_push_octet_string(builder, OSSL_PKEY_PARAM_PUB_KEY, in, in_len))
        && (params = OSSL_PARAM_BLD_to_param(builder)) != NULL)
        pkey = import_key(algs->trad_keymgmt,
            private ? EVP_PKEY_KEYPAIR : EVP_PKEY_PUBLIC_KEY, params);
end:
    OSSL_PARAM_free(params);
    OSSL_PARAM_BLD_free(builder);
    BN_clear_free(scalar);
    return pkey;
}

static int write_ec_private(WPACKET *pkt, const RFC10073_KEY *key)
{
    unsigned char octets[48];
    int len = (int)(key->info->trad_public_max - 1) / 2;
    size_t oid_len;
    const unsigned char *oid = curve_oid(key->info, &oid_len);
    BIGNUM *scalar = BN_secure_new();
    int ok = scalar != NULL
        && EVP_PKEY_get_bn_param(key->trad, OSSL_PKEY_PARAM_PRIV_KEY, &scalar)
        && BN_bn2binpad(scalar, octets, len) == len
        && ossl_DER_w_begin_sequence(pkt, DER_NO_CONTEXT)
        && ossl_DER_w_precompiled(pkt, 0, oid, oid_len)
        && ossl_DER_w_octet_string(pkt, DER_NO_CONTEXT, octets, (size_t)len)
        && ossl_DER_w_uint32(pkt, DER_NO_CONTEXT, 1)
        && ossl_DER_w_end_sequence(pkt, DER_NO_CONTEXT);

    BN_clear_free(scalar);
    OPENSSL_cleanse(octets, sizeof(octets));
    return ok;
}
#endif

#ifndef OPENSSL_NO_RSA
static const char *const rsa_params[] = {
    OSSL_PKEY_PARAM_RSA_N, OSSL_PKEY_PARAM_RSA_E, OSSL_PKEY_PARAM_RSA_D,
    OSSL_PKEY_PARAM_RSA_FACTOR1, OSSL_PKEY_PARAM_RSA_FACTOR2,
    OSSL_PKEY_PARAM_RSA_EXPONENT1, OSSL_PKEY_PARAM_RSA_EXPONENT2,
    OSSL_PKEY_PARAM_RSA_COEFFICIENT1
};

static EVP_PKEY *rsa_from_bytes(const RFC10073_ALGS *algs, const unsigned char *in,
    size_t in_len, int private)
{
    BIGNUM *values[OSSL_NELEM(rsa_params)] = { NULL };
    size_t i, n = private ? OSSL_NELEM(rsa_params) : 2;
    OSSL_PARAM_BLD *builder = NULL;
    OSSL_PARAM *params = NULL;
    EVP_PKEY *pkey = NULL;
    PACKET seq, version;

    if (!get_der_sequence(&seq, in, in_len)
        || (private && (!get_der_value(&seq, DER_P_INTEGER, &version) || PACKET_remaining(&version) != 1 || *PACKET_data(&version) != 0))
        || (builder = OSSL_PARAM_BLD_new()) == NULL)
        goto end;
    for (i = 0; i < n; i++) {
        PACKET integer, remaining = seq;

        values[i] = i < 2 ? BN_new() : BN_secure_new();
        if (values[i] == NULL
            || !get_der_value(&remaining, DER_P_INTEGER, &integer)
            || PACKET_remaining(&integer) > algs->info->rsa_bits / 8 + 1
            || !ossl_decode_der_integer(&seq, values[i])
            || !OSSL_PARAM_BLD_push_BN(builder, rsa_params[i], values[i]))
            goto end;
    }
    if (PACKET_remaining(&seq) == 0
        && (size_t)BN_num_bits(values[0]) == algs->info->rsa_bits
        && (params = OSSL_PARAM_BLD_to_param(builder)) != NULL)
        pkey = import_key(algs->trad_keymgmt,
            private ? EVP_PKEY_KEYPAIR : EVP_PKEY_PUBLIC_KEY, params);
end:
    OSSL_PARAM_free(params);
    OSSL_PARAM_BLD_free(builder);
    for (i = 0; i < n; i++)
        BN_clear_free(values[i]);
    return pkey;
}

static int write_rsa_key(WPACKET *pkt, const RFC10073_KEY *key, int private)
{
    size_t i = private ? OSSL_NELEM(rsa_params) : 2;
    BIGNUM *value = BN_secure_new();
    int ok = value != NULL && ossl_DER_w_begin_sequence(pkt, DER_NO_CONTEXT);

    /* Write DER fields in reverse order */
    while (ok && i > 0) {
        i--;
        ok = EVP_PKEY_get_bn_param(key->trad, rsa_params[i], &value)
            && ossl_DER_w_bn(pkt, DER_NO_CONTEXT, value);
    }
    if (ok)
        ok = (!private || ossl_DER_w_uint32(pkt, DER_NO_CONTEXT, 0))
            && ossl_DER_w_end_sequence(pkt, DER_NO_CONTEXT);
    BN_clear_free(value);
    return ok;
}
#endif

static EVP_PKEY *trad_from_bytes(const RFC10073_ALGS *algs,
    const unsigned char *in, size_t in_len, int private)
{
    const RFC10073_INFO *info = algs->info;
    OSSL_PARAM params[2];
    size_t expected_len = private ? info->trad_private_max : info->trad_public_max;

#ifndef OPENSSL_NO_RSA
    if (info->rsa_bits != 0)
        return rsa_from_bytes(algs, in, in_len, private);
#endif
#ifndef OPENSSL_NO_EC
    if (info->group_name != NULL)
        return ec_from_bytes(algs, in, in_len, private);
#endif
    if (in_len != expected_len)
        return NULL;

    params[0] = OSSL_PARAM_construct_octet_string(
        private ? OSSL_PKEY_PARAM_PRIV_KEY : OSSL_PKEY_PARAM_PUB_KEY,
        (void *)in, in_len);
    params[1] = OSSL_PARAM_construct_end();
    return import_key(algs->trad_keymgmt,
        private ? EVP_PKEY_KEYPAIR : EVP_PKEY_PUBLIC_KEY, params);
}

/* Validate the imported traditional key pair */
static int check_trad_pair(const RFC10073_ALGS *algs, EVP_PKEY *pkey)
{
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(algs->libctx, pkey, algs->propq);
    int ok = ctx != NULL && EVP_PKEY_pairwise_check(ctx) > 0;

    EVP_PKEY_CTX_free(ctx);
    return ok;
}

static RFC10073_KEY *key_from_bytes(const RFC10073_ALGS *algs,
    const unsigned char *in, size_t in_len, int private)
{
    const RFC10073_INFO *info = algs->info;
    size_t ml_dsa_len = private ? ML_DSA_SEED_SIZE : info->ml_dsa_public_size;
    size_t trad_max = private ? info->trad_private_max : info->trad_public_max;
    RFC10073_KEY *key;

    if (in == NULL || in_len <= ml_dsa_len || in_len - ml_dsa_len > trad_max)
        return NULL;
    key = OPENSSL_zalloc(sizeof(*key));
    if (key == NULL)
        return NULL;
    key->info = info;
    key->trad = trad_from_bytes(algs, in + ml_dsa_len, in_len - ml_dsa_len, private);
    if (key->trad == NULL || (private && !check_trad_pair(algs, key->trad))
        || (key->ml_dsa = ml_dsa_from_bytes(algs, in, ml_dsa_len, private)) == NULL) {
        ossl_rfc10073_key_free(key);
        return NULL;
    }
    if (private)
        memcpy(key->seed, in, sizeof(key->seed));
    key->has_private = private;
    return key;
}

RFC10073_KEY *ossl_rfc10073_key_from_public(const RFC10073_ALGS *algs,
    const unsigned char *in, size_t in_len)
{
    return key_from_bytes(algs, in, in_len, 0);
}

RFC10073_KEY *ossl_rfc10073_key_from_private(const RFC10073_ALGS *algs,
    const unsigned char *in, size_t in_len)
{
    return key_from_bytes(algs, in, in_len, 1);
}

static int encode_trad(const RFC10073_KEY *key, unsigned char *out,
    size_t capacity, size_t *len, int private)
{
    const RFC10073_INFO *info = key->info;
    const char *param;
    size_t expected_len;

#if !defined(OPENSSL_NO_RSA) || !defined(OPENSSL_NO_EC)
    if (info->rsa_bits != 0 || (private && info->group_name != NULL)) {
        WPACKET pkt;
        int ok = 0;

        if (!WPACKET_init_der(&pkt, out, capacity))
            return 0;
#ifndef OPENSSL_NO_RSA
        if (info->rsa_bits != 0)
            ok = write_rsa_key(&pkt, key, private);
#endif
#ifndef OPENSSL_NO_EC
        if (private && info->group_name != NULL)
            ok = write_ec_private(&pkt, key);
#endif
        ok = ok && WPACKET_finish(&pkt) && WPACKET_get_total_written(&pkt, len);
        WPACKET_cleanup(&pkt);
        if (ok)
            memmove(out, out + capacity - *len, *len);
        return ok;
    }
#endif

    if (private) {
        param = OSSL_PKEY_PARAM_PRIV_KEY;
        expected_len = info->trad_private_max;
    } else {
        param = OSSL_PKEY_PARAM_PUB_KEY;
        if (info->group_name != NULL)
            param = OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY;
        expected_len = info->trad_public_max;
    }
    return EVP_PKEY_get_octet_string_param(key->trad, param, out, capacity, len)
        && *len == expected_len;
}

static int encode_key(const RFC10073_KEY *key, unsigned char *out,
    size_t out_size, size_t *out_len, int private)
{
    const RFC10073_INFO *info = key->info;
    size_t ml_dsa_len = private ? ML_DSA_SEED_SIZE : info->ml_dsa_public_size;
    size_t capacity = private ? info->trad_private_max : info->trad_public_max;
    size_t trad_len = 0, pub_len = 0;
    unsigned char *trad;
    int ok;

    if (out == NULL || out_len == NULL || out_size <= ml_dsa_len
        || (private && !key->has_private))
        return 0;
    trad = OPENSSL_malloc(capacity);
    if (trad == NULL)
        return 0;
    ok = encode_trad(key, trad, capacity, &trad_len, private)
        && out_size - ml_dsa_len >= trad_len
        && (private || (EVP_PKEY_get_octet_string_param(key->ml_dsa, OSSL_PKEY_PARAM_PUB_KEY, out, ml_dsa_len, &pub_len) && pub_len == ml_dsa_len));
    if (ok) {
        if (private)
            memcpy(out, key->seed, ml_dsa_len);
        memcpy(out + ml_dsa_len, trad, trad_len);
        *out_len = ml_dsa_len + trad_len;
    }
    OPENSSL_clear_free(trad, capacity);
    return ok;
}

int ossl_rfc10073_key_encode_public(const RFC10073_KEY *key,
    unsigned char *out, size_t out_size, size_t *out_len)
{
    return encode_key(key, out, out_size, out_len, 0);
}

int ossl_rfc10073_key_encode_private(const RFC10073_KEY *key,
    unsigned char *out, size_t out_size, size_t *out_len)
{
    return encode_key(key, out, out_size, out_len, 1);
}
