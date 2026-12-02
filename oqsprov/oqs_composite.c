// SPDX-License-Identifier: Apache-2.0 AND MIT

/*
 * Composite signatures of draft-ietf-lamps-pq-composite-sigs-19, as key
 * management, signature, encoders and decoders of oqsprovider.
 *
 * Contract shared with the Go implementation in fabric-lib-go/bccsp/composite:
 *   M'        = Prefix || Label || len(ctx) || ctx || PH(M)
 *   signature = PQ signature over M' with Label as context || DER ECDSA
 *               signature of TraditionalHash(M')
 *   public    = PQ public key || uncompressed EC point, in the BIT STRING
 *   private   = PQ private key (the 32-byte seed for ML-DSA) || ECPrivateKey
 *               without publicKey, in the PKCS #8 OCTET STRING
 * The AlgorithmIdentifier has no parameters.
 */

#include "oqs_composite.h"

#ifdef OQS_COMPOSITE

#include <openssl/asn1.h>
#include <openssl/bn.h>
#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/core_object.h>
#include <openssl/crypto.h>
#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/objects.h>
#include <openssl/params.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/ssl.h>
#include <string.h>

#include "oqs_prov.h"

#define COMPOSITE_PREFIX "CompositeAlgorithmSignatures2025"
#define COMPOSITE_PREFIX_LEN (sizeof(COMPOSITE_PREFIX) - 1)
#define COMPOSITE_MAX_CTX 255
#define COMPOSITE_MAX_OID 16
#define COMPOSITE_MAX_LABEL 64
#define COMPOSITE_MAX_PH 64

typedef struct {
    const char *name;
    const char *oid;
    const char *label;
    const char *pq_name;
    int pq_seed;
    size_t pq_pk_len;
    size_t pq_sk_len;
    size_t pq_sig_len;
    const char *ph;
    size_t ph_len;
    const char *curve;
    const char *trad_md;
    size_t ec_point_len;
    size_t ec_scalar_len;
    size_t ec_sig_max;
    unsigned int code_point;
    unsigned int secbits;
} COMPOSITE_ALG;

#define P256 "P-256", "SHA256", 65, 32, 72
#define P384 "P-384", "SHA384", 97, 48, 104

/* Same order as OQS_COMPOSITE_ALGS. code_point is the private-use TLS 1.3
 * SignatureScheme; peers that disagree on it fail to negotiate the pair without
 * naming the cause. */
static const COMPOSITE_ALG composite_algs[] = {
    {"mldsa44_ecdsa_p256_sha256", "1.3.6.1.5.5.7.6.40",
     "COMPSIG-MLDSA44-ECDSA-P256-SHA256", "ML-DSA-44", 1, 1312, 32, 2420,
     "SHA256", 32, P256, 0xfe40, 128},
    {"mldsa65_ecdsa_p384_sha512", "1.3.6.1.5.5.7.6.46",
     "COMPSIG-MLDSA65-ECDSA-P384-SHA512", "ML-DSA-65", 1, 1952, 32, 3309,
     "SHA512", 64, P384, 0xfe41, 192},
    {"mldsa87_ecdsa_p384_sha512", "1.3.6.1.5.5.7.6.49",
     "COMPSIG-MLDSA87-ECDSA-P384-SHA512", "ML-DSA-87", 1, 2592, 32, 4627,
     "SHA512", 64, P384, 0xfe42, 256},
    {"slhdsa_sha2_128s_ecdsa_p256_sha256", "1.3.6.1.4.1.32473.1.1",
     "COMPSIG-SLHDSA-SHA2-128S-ECDSA-P256-SHA256", "SLH-DSA-SHA2-128s", 0, 32,
     64, 7856, "SHA256", 32, P256, 0xfe43, 128},
    {"slhdsa_sha2_128f_ecdsa_p256_sha256", "1.3.6.1.4.1.32473.1.2",
     "COMPSIG-SLHDSA-SHA2-128F-ECDSA-P256-SHA256", "SLH-DSA-SHA2-128f", 0, 32,
     64, 17088, "SHA256", 32, P256, 0xfe44, 128},
    {"slhdsa_sha2_192s_ecdsa_p384_sha512", "1.3.6.1.4.1.32473.1.3",
     "COMPSIG-SLHDSA-SHA2-192S-ECDSA-P384-SHA512", "SLH-DSA-SHA2-192s", 0, 48,
     96, 16224, "SHA512", 64, P384, 0xfe45, 192},
    {"slhdsa_sha2_192f_ecdsa_p384_sha512", "1.3.6.1.4.1.32473.1.4",
     "COMPSIG-SLHDSA-SHA2-192F-ECDSA-P384-SHA512", "SLH-DSA-SHA2-192f", 0, 48,
     96, 35664, "SHA512", 64, P384, 0xfe46, 192},
    {"slhdsa_sha2_256s_ecdsa_p384_sha512", "1.3.6.1.4.1.32473.1.5",
     "COMPSIG-SLHDSA-SHA2-256S-ECDSA-P384-SHA512", "SLH-DSA-SHA2-256s", 0, 64,
     128, 29792, "SHA512", 64, P384, 0xfe47, 256},
    {"slhdsa_sha2_256f_ecdsa_p384_sha512", "1.3.6.1.4.1.32473.1.6",
     "COMPSIG-SLHDSA-SHA2-256F-ECDSA-P384-SHA512", "SLH-DSA-SHA2-256f", 0, 64,
     128, 49856, "SHA512", 64, P384, 0xfe48, 256},
};

#undef P256
#undef P384

typedef struct {
    OSSL_LIB_CTX *libctx;
    const COMPOSITE_ALG *alg;
    EVP_PKEY *pq;
    EVP_PKEY *ec;
    unsigned char *pub;
    size_t publen;
    unsigned char *priv;
    size_t privlen;
} COMPOSITE_KEY;

static const COMPOSITE_ALG *composite_alg_by_name(const char *name) {
    size_t i;

    for (i = 0; i < OSSL_NELEM(composite_algs); i++)
        if (strcmp(composite_algs[i].name, name) == 0)
            return &composite_algs[i];
    return NULL;
}

static OSSL_LIB_CTX *provctx_libctx(void *provctx) {
    return provctx == NULL ? NULL : ((PROV_OQS_CTX *)provctx)->libctx;
}

/* ---------------------------------------------------------------- DER --- */

static size_t der_len_size(size_t len) {
    if (len < 0x80)
        return 1;
    if (len < 0x100)
        return 2;
    if (len < 0x10000)
        return 3;
    return 4;
}

static size_t der_tlv_size(size_t len) { return 1 + der_len_size(len) + len; }

/* Writes the tag and the length of a TLV whose value has len bytes, which must
 * be below 2^24, and returns the position of the value. */
static unsigned char *der_put_header(unsigned char *p, unsigned char tag,
                                     size_t len) {
    size_t n = der_len_size(len);

    *p++ = tag;
    if (n == 1) {
        *p++ = (unsigned char)len;
        return p;
    }
    *p++ = (unsigned char)(0x80 | (n - 1));
    while (--n > 0)
        *p++ = (unsigned char)(len >> (8 * (n - 1)));
    return p;
}

/* Reads a TLV of the given tag at *p, sets val and len to its value and moves
 * *p past it. Long-form lengths of up to three bytes are accepted. */
static int der_get(const unsigned char **p, const unsigned char *end,
                   unsigned char tag, const unsigned char **val, size_t *len) {
    const unsigned char *q = *p;
    size_t l, n;

    if (end - q < 2 || *q != tag)
        return 0;
    q++;
    l = *q++;
    if (l & 0x80) {
        n = l & 0x7f;
        if (n == 0 || n > 3 || (size_t)(end - q) < n)
            return 0;
        for (l = 0; n > 0; n--)
            l = (l << 8) | *q++;
    }
    if ((size_t)(end - q) < l)
        return 0;
    *val = q;
    *len = l;
    *p = q + l;
    return 1;
}

static int oid_content(const COMPOSITE_ALG *alg, unsigned char *buf) {
    return a2d_ASN1_OBJECT(buf, COMPOSITE_MAX_OID, alg->oid, -1);
}

/* Writes the AlgorithmIdentifier of alg, a SEQUENCE with the OID and no
 * parameters, into buf when it is not NULL, and returns its size or 0. */
static size_t algorithm_identifier(const COMPOSITE_ALG *alg,
                                   unsigned char *buf) {
    unsigned char oid[COMPOSITE_MAX_OID];
    int oidlen = oid_content(alg, oid);
    size_t inner;
    unsigned char *p;

    if (oidlen <= 0)
        return 0;
    inner = der_tlv_size(oidlen);
    if (buf != NULL) {
        p = der_put_header(buf, 0x30, inner);
        p = der_put_header(p, 0x06, oidlen);
        memcpy(p, oid, oidlen);
    }
    return der_tlv_size(inner);
}

/* Parses an AlgorithmIdentifier at *p and reports whether it is the OID of alg
 * with no parameters. */
static int algorithm_identifier_is(const COMPOSITE_ALG *alg,
                                   const unsigned char **p,
                                   const unsigned char *end) {
    unsigned char oid[COMPOSITE_MAX_OID];
    int oidlen = oid_content(alg, oid);
    const unsigned char *seq, *val, *q;
    size_t seqlen, len;

    if (oidlen <= 0 || !der_get(p, end, 0x30, &seq, &seqlen))
        return 0;
    q = seq;
    if (!der_get(&q, seq + seqlen, 0x06, &val, &len))
        return 0;
    return q == seq + seqlen && len == (size_t)oidlen &&
           memcmp(val, oid, len) == 0;
}

/* ---------------------------------------------------------- components --- */

static EVP_PKEY *pkey_fromdata(OSSL_LIB_CTX *libctx, const char *name,
                               int selection, OSSL_PARAM params[]) {
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(libctx, name, NULL);
    EVP_PKEY *pkey = NULL;

    if (ctx == NULL || EVP_PKEY_fromdata_init(ctx) <= 0 ||
        EVP_PKEY_fromdata(ctx, &pkey, selection, params) <= 0)
        pkey = NULL;
    EVP_PKEY_CTX_free(ctx);
    return pkey;
}

static EVP_PKEY *pq_from_public(const COMPOSITE_KEY *key,
                                const unsigned char *pk) {
    OSSL_PARAM params[] = {OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PUB_KEY,
                                                   (void *)pk,
                                                   key->alg->pq_pk_len),
                           OSSL_PARAM_END};

    return pkey_fromdata(key->libctx, key->alg->pq_name, EVP_PKEY_PUBLIC_KEY,
                         params);
}

static EVP_PKEY *pq_from_private(const COMPOSITE_KEY *key,
                                 const unsigned char *sk) {
    OSSL_PARAM params[] = {
        OSSL_PARAM_octet_string(key->alg->pq_seed ? OSSL_PKEY_PARAM_ML_DSA_SEED
                                                  : OSSL_PKEY_PARAM_PRIV_KEY,
                                (void *)sk, key->alg->pq_sk_len),
        OSSL_PARAM_END};

    return pkey_fromdata(key->libctx, key->alg->pq_name, EVP_PKEY_KEYPAIR,
                         params);
}

static EVP_PKEY *ec_from_public(const COMPOSITE_KEY *key,
                                const unsigned char *point, size_t len) {
    OSSL_PARAM params[] = {
        OSSL_PARAM_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME,
                               (char *)key->alg->curve, 0),
        OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PUB_KEY, (void *)point, len),
        OSSL_PARAM_END};

    return pkey_fromdata(key->libctx, "EC", EVP_PKEY_PUBLIC_KEY, params);
}

static int ec_curve_is(const COMPOSITE_KEY *key, EVP_PKEY *ec) {
    char group[64];

    return EVP_PKEY_is_a(ec, "EC") &&
           EVP_PKEY_get_utf8_string_param(ec, OSSL_PKEY_PARAM_GROUP_NAME, group,
                                          sizeof(group), NULL) &&
           OBJ_sn2nid(group) == EC_curve_nist2nid(key->alg->curve);
}

/* Decodes the ECPrivateKey of a composite private key. The public key is
 * computed when the encoding omits it, and the curve must be the pair's. */
static EVP_PKEY *ec_from_private(const COMPOSITE_KEY *key,
                                 const unsigned char *der, size_t len) {
    const unsigned char *p = der;
    EVP_PKEY *ec =
        d2i_PrivateKey_ex(EVP_PKEY_EC, NULL, &p, (long)len, key->libctx, NULL);

    if (ec != NULL && (p != der + len || !ec_curve_is(key, ec))) {
        EVP_PKEY_free(ec);
        ec = NULL;
    }
    return ec;
}

/* Encodes the ECPrivateKey of RFC 5915 without the publicKey field: version 1,
 * the scalar padded to the curve size, and the named curve. */
static int ec_private_der(const COMPOSITE_KEY *key, unsigned char **out,
                          size_t *outlen) {
    const ASN1_OBJECT *obj = OBJ_nid2obj(EC_curve_nist2nid(key->alg->curve));
    const unsigned char *curve = OBJ_get0_data(obj);
    size_t curvelen = OBJ_length(obj);
    BIGNUM *d = NULL;
    size_t scalar = key->alg->ec_scalar_len, params, inner;
    unsigned char *buf = NULL, *p;
    int ok = 0;

    *outlen = 0;
    if (curve == NULL || curvelen == 0 ||
        !EVP_PKEY_get_bn_param(key->ec, OSSL_PKEY_PARAM_PRIV_KEY, &d))
        goto end;
    params = der_tlv_size(curvelen);
    inner = 3 + der_tlv_size(scalar) + der_tlv_size(params);
    *outlen = der_tlv_size(inner);
    if ((buf = OPENSSL_malloc(*outlen)) == NULL)
        goto end;
    p = der_put_header(buf, 0x30, inner);
    *p++ = 0x02;
    *p++ = 0x01;
    *p++ = 0x01;
    p = der_put_header(p, 0x04, scalar);
    if (BN_bn2binpad(d, p, (int)scalar) != (int)scalar)
        goto end;
    p += scalar;
    p = der_put_header(p, 0xa0, params);
    p = der_put_header(p, 0x06, curvelen);
    memcpy(p, curve, curvelen);
    *out = buf;
    buf = NULL;
    ok = 1;
end:
    BN_clear_free(d);
    OPENSSL_clear_free(buf, *outlen);
    return ok;
}

/* ----------------------------------------------------------------- key --- */

static COMPOSITE_KEY *composite_key_new(OSSL_LIB_CTX *libctx,
                                        const COMPOSITE_ALG *alg) {
    COMPOSITE_KEY *key = OPENSSL_zalloc(sizeof(*key));

    if (key != NULL) {
        key->libctx = libctx;
        key->alg = alg;
    }
    return key;
}

static void composite_key_free(void *vkey) {
    COMPOSITE_KEY *key = vkey;

    if (key == NULL)
        return;
    EVP_PKEY_free(key->pq);
    EVP_PKEY_free(key->ec);
    OPENSSL_free(key->pub);
    OPENSSL_clear_free(key->priv, key->privlen);
    OPENSSL_free(key);
}

/* Fills the raw public key, and the raw private key when the components hold
 * private keys, from key->pq and key->ec. */
static int composite_key_encode(COMPOSITE_KEY *key, int with_private) {
    const COMPOSITE_ALG *alg = key->alg;
    size_t pqlen = 0, eclen = 0, ecsklen = 0;
    unsigned char *ecsk = NULL;

    key->publen = alg->pq_pk_len + alg->ec_point_len;
    if ((key->pub = OPENSSL_malloc(key->publen)) == NULL ||
        !EVP_PKEY_get_octet_string_param(key->pq, OSSL_PKEY_PARAM_PUB_KEY,
                                         key->pub, alg->pq_pk_len, &pqlen) ||
        pqlen != alg->pq_pk_len ||
        !EVP_PKEY_get_octet_string_param(
            key->ec, OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY, key->pub + pqlen,
            alg->ec_point_len, &eclen) ||
        eclen != alg->ec_point_len || key->pub[pqlen] != 0x04)
        return 0;
    if (!with_private)
        return 1;
    if (!ec_private_der(key, &ecsk, &ecsklen))
        return 0;
    key->privlen = alg->pq_sk_len + ecsklen;
    if ((key->priv = OPENSSL_malloc(key->privlen)) == NULL ||
        !EVP_PKEY_get_octet_string_param(key->pq,
                                         alg->pq_seed
                                             ? OSSL_PKEY_PARAM_ML_DSA_SEED
                                             : OSSL_PKEY_PARAM_PRIV_KEY,
                                         key->priv, alg->pq_sk_len, &pqlen) ||
        pqlen != alg->pq_sk_len) {
        OPENSSL_clear_free(ecsk, ecsklen);
        return 0;
    }
    memcpy(key->priv + pqlen, ecsk, ecsklen);
    OPENSSL_clear_free(ecsk, ecsklen);
    return 1;
}

/* Loads a key from its raw encodings. With priv, the public key is derived from
 * it and must equal pub when pub is also given. */
static int composite_key_set(COMPOSITE_KEY *key, const unsigned char *pub,
                             size_t publen, const unsigned char *priv,
                             size_t privlen) {
    const COMPOSITE_ALG *alg = key->alg;

    if (priv != NULL) {
        if (privlen <= alg->pq_sk_len ||
            (key->pq = pq_from_private(key, priv)) == NULL ||
            (key->ec = ec_from_private(key, priv + alg->pq_sk_len,
                                       privlen - alg->pq_sk_len)) == NULL ||
            !composite_key_encode(key, 1))
            return 0;
        return pub == NULL ||
               (publen == key->publen && memcmp(pub, key->pub, publen) == 0);
    }
    if (pub == NULL || publen != alg->pq_pk_len + alg->ec_point_len ||
        (key->pq = pq_from_public(key, pub)) == NULL ||
        (key->ec = ec_from_public(key, pub + alg->pq_pk_len,
                                  alg->ec_point_len)) == NULL)
        return 0;
    return composite_key_encode(key, 0);
}

static COMPOSITE_KEY *composite_key_generate(OSSL_LIB_CTX *libctx,
                                             const COMPOSITE_ALG *alg) {
    COMPOSITE_KEY *key = composite_key_new(libctx, alg);
    EVP_PKEY_CTX *ctx = NULL;

    if (key == NULL)
        return NULL;
    if ((ctx = EVP_PKEY_CTX_new_from_name(libctx, alg->pq_name, NULL)) ==
            NULL ||
        EVP_PKEY_keygen_init(ctx) <= 0 || EVP_PKEY_keygen(ctx, &key->pq) <= 0)
        goto err;
    EVP_PKEY_CTX_free(ctx);
    if ((ctx = EVP_PKEY_CTX_new_from_name(libctx, "EC", NULL)) == NULL ||
        EVP_PKEY_keygen_init(ctx) <= 0 ||
        EVP_PKEY_CTX_set_group_name(ctx, alg->curve) <= 0 ||
        EVP_PKEY_keygen(ctx, &key->ec) <= 0 || !composite_key_encode(key, 1))
        goto err;
    EVP_PKEY_CTX_free(ctx);
    return key;
err:
    EVP_PKEY_CTX_free(ctx);
    composite_key_free(key);
    return NULL;
}

/* ------------------------------------------------------------- keymgmt --- */

typedef struct {
    OSSL_LIB_CTX *libctx;
    const COMPOSITE_ALG *alg;
} COMPOSITE_GEN_CTX;

static int composite_has(const void *vkey, int selection) {
    const COMPOSITE_KEY *key = vkey;

    if (key == NULL)
        return 0;
    if ((selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) && key->pub == NULL)
        return 0;
    if ((selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) && key->priv == NULL)
        return 0;
    return 1;
}

static int composite_match(const void *va, const void *vb, int selection) {
    const COMPOSITE_KEY *a = va, *b = vb;

    if (a->alg != b->alg)
        return 0;
    if (selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY)
        return a->priv != NULL && b->priv != NULL && a->privlen == b->privlen &&
               CRYPTO_memcmp(a->priv, b->priv, a->privlen) == 0;
    if (selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY)
        return a->pub != NULL && b->pub != NULL && a->publen == b->publen &&
               memcmp(a->pub, b->pub, a->publen) == 0;
    return 1;
}

static void *composite_dup(const void *vsrc, int selection) {
    const COMPOSITE_KEY *src = vsrc;
    COMPOSITE_KEY *key = composite_key_new(src->libctx, src->alg);
    int with_private = (selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) != 0;

    if (key == NULL)
        return NULL;
    if (src->pub != NULL &&
        !composite_key_set(key, src->pub, src->publen,
                           with_private ? src->priv : NULL,
                           with_private ? src->privlen : 0)) {
        composite_key_free(key);
        return NULL;
    }
    return key;
}

/* Imports the raw "pub" and "priv" octet strings of the composite encoding.
 * Without the private key selection, "priv" is ignored. */
static int composite_import(void *vkey, int selection,
                            const OSSL_PARAM params[]) {
    COMPOSITE_KEY *key = vkey;
    const OSSL_PARAM *ppub, *ppriv = NULL;
    const void *pub = NULL, *priv = NULL;
    size_t publen = 0, privlen = 0;

    if (key == NULL || key->pub != NULL ||
        (selection & OSSL_KEYMGMT_SELECT_KEYPAIR) == 0)
        return 0;
    ppub = OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_PUB_KEY);
    if (selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY)
        ppriv = OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_PRIV_KEY);
    if (ppub != NULL && !OSSL_PARAM_get_octet_string_ptr(ppub, &pub, &publen))
        return 0;
    if (ppriv != NULL &&
        !OSSL_PARAM_get_octet_string_ptr(ppriv, &priv, &privlen))
        return 0;
    return composite_key_set(key, pub, publen, priv, privlen);
}

static const OSSL_PARAM composite_key_types[] = {
    OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PUB_KEY, NULL, 0),
    OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PRIV_KEY, NULL, 0), OSSL_PARAM_END};

static const OSSL_PARAM *composite_key_types_fn(int selection) {
    return (selection & OSSL_KEYMGMT_SELECT_KEYPAIR) ? composite_key_types
                                                     : NULL;
}

static int composite_export(void *vkey, int selection, OSSL_CALLBACK *cb,
                            void *cbarg) {
    COMPOSITE_KEY *key = vkey;
    OSSL_PARAM params[3];
    int n = 0;

    if (key == NULL || cb == NULL)
        return 0;
    if ((selection & OSSL_KEYMGMT_SELECT_KEYPAIR) && key->pub != NULL)
        params[n++] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY,
                                                        key->pub, key->publen);
    if ((selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) && key->priv != NULL)
        params[n++] = OSSL_PARAM_construct_octet_string(
            OSSL_PKEY_PARAM_PRIV_KEY, key->priv, key->privlen);
    params[n] = OSSL_PARAM_construct_end();
    return cb(params, cbarg);
}

static int composite_get_params(void *vkey, OSSL_PARAM params[]) {
    COMPOSITE_KEY *key = vkey;
    const COMPOSITE_ALG *alg = key->alg;
    OSSL_PARAM *p;

    if ((p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_BITS)) != NULL &&
        !OSSL_PARAM_set_int(p, (int)(8 * (alg->pq_pk_len + alg->ec_point_len))))
        return 0;
    if ((p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_SECURITY_BITS)) !=
            NULL &&
        !OSSL_PARAM_set_int(p, (int)alg->secbits))
        return 0;
    if ((p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_MAX_SIZE)) != NULL &&
        !OSSL_PARAM_set_int(p, (int)(alg->pq_sig_len + alg->ec_sig_max)))
        return 0;
    if ((p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_DEFAULT_DIGEST)) !=
            NULL &&
        !OSSL_PARAM_set_utf8_string(p, SN_undef))
        return 0;
    if ((p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_MANDATORY_DIGEST)) !=
            NULL &&
        !OSSL_PARAM_set_utf8_string(p, SN_undef))
        return 0;
    if ((p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY)) !=
            NULL &&
        (key->pub == NULL ||
         !OSSL_PARAM_set_octet_string(p, key->pub, key->publen)))
        return 0;
    if ((p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_PUB_KEY)) != NULL &&
        (key->pub == NULL ||
         !OSSL_PARAM_set_octet_string(p, key->pub, key->publen)))
        return 0;
    if ((p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_PRIV_KEY)) != NULL &&
        (key->priv == NULL ||
         !OSSL_PARAM_set_octet_string(p, key->priv, key->privlen)))
        return 0;
    return 1;
}

static const OSSL_PARAM *composite_gettable_params(void *provctx) {
    static const OSSL_PARAM gettable[] = {
        OSSL_PARAM_int(OSSL_PKEY_PARAM_BITS, NULL),
        OSSL_PARAM_int(OSSL_PKEY_PARAM_SECURITY_BITS, NULL),
        OSSL_PARAM_int(OSSL_PKEY_PARAM_MAX_SIZE, NULL),
        OSSL_PARAM_utf8_string(OSSL_PKEY_PARAM_DEFAULT_DIGEST, NULL, 0),
        OSSL_PARAM_utf8_string(OSSL_PKEY_PARAM_MANDATORY_DIGEST, NULL, 0),
        OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY, NULL, 0),
        OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PUB_KEY, NULL, 0),
        OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PRIV_KEY, NULL, 0),
        OSSL_PARAM_END};

    return gettable;
}

/* Takes over the key a decoder passed by reference. */
static void *composite_load(const void *reference, size_t reference_sz) {
    COMPOSITE_KEY *key = NULL;

    if (reference_sz != sizeof(key))
        return NULL;
    key = *(COMPOSITE_KEY **)reference;
    *(COMPOSITE_KEY **)reference = NULL;
    return key;
}

static void composite_gen_cleanup(void *genctx) { OPENSSL_free(genctx); }

static void *composite_gen(void *vgen, OSSL_CALLBACK *cb, void *cbarg) {
    COMPOSITE_GEN_CTX *gen = vgen;

    return gen == NULL ? NULL : composite_key_generate(gen->libctx, gen->alg);
}

static int composite_gen_set_params(void *genctx, const OSSL_PARAM params[]) {
    return 1;
}

static const OSSL_PARAM *composite_gen_settable_params(void *genctx,
                                                       void *provctx) {
    static const OSSL_PARAM settable[] = {OSSL_PARAM_END};

    return settable;
}

static void *composite_new_for(void *provctx, const char *name) {
    return composite_key_new(provctx_libctx(provctx),
                             composite_alg_by_name(name));
}

static void *composite_gen_init_for(void *provctx, int selection,
                                    const OSSL_PARAM params[],
                                    const char *name) {
    COMPOSITE_GEN_CTX *gen;

    if ((selection & OSSL_KEYMGMT_SELECT_KEYPAIR) == 0 ||
        (gen = OPENSSL_zalloc(sizeof(*gen))) == NULL)
        return NULL;
    gen->libctx = provctx_libctx(provctx);
    gen->alg = composite_alg_by_name(name);
    return gen;
}

#define COMPOSITE_KEYMGMT(name, alias, oid)                                    \
    static void *composite_new_##name(void *provctx) {                         \
        return composite_new_for(provctx, #name);                              \
    }                                                                          \
    static void *composite_gen_init_##name(void *provctx, int selection,       \
                                           const OSSL_PARAM params[]) {        \
        return composite_gen_init_for(provctx, selection, params, #name);      \
    }                                                                          \
    static const char *composite_operation_name_##name(int operation_id) {     \
        return #name;                                                          \
    }                                                                          \
    const OSSL_DISPATCH oqs_composite_##name##_keymgmt_functions[] = {         \
        {OSSL_FUNC_KEYMGMT_NEW, (void (*)(void))composite_new_##name},         \
        {OSSL_FUNC_KEYMGMT_FREE, (void (*)(void))composite_key_free},          \
        {OSSL_FUNC_KEYMGMT_DUP, (void (*)(void))composite_dup},                \
        {OSSL_FUNC_KEYMGMT_HAS, (void (*)(void))composite_has},                \
        {OSSL_FUNC_KEYMGMT_MATCH, (void (*)(void))composite_match},            \
        {OSSL_FUNC_KEYMGMT_IMPORT, (void (*)(void))composite_import},          \
        {OSSL_FUNC_KEYMGMT_IMPORT_TYPES,                                       \
         (void (*)(void))composite_key_types_fn},                              \
        {OSSL_FUNC_KEYMGMT_EXPORT, (void (*)(void))composite_export},          \
        {OSSL_FUNC_KEYMGMT_EXPORT_TYPES,                                       \
         (void (*)(void))composite_key_types_fn},                              \
        {OSSL_FUNC_KEYMGMT_GET_PARAMS, (void (*)(void))composite_get_params},  \
        {OSSL_FUNC_KEYMGMT_GETTABLE_PARAMS,                                    \
         (void (*)(void))composite_gettable_params},                           \
        {OSSL_FUNC_KEYMGMT_GEN_INIT,                                           \
         (void (*)(void))composite_gen_init_##name},                           \
        {OSSL_FUNC_KEYMGMT_GEN_SET_PARAMS,                                     \
         (void (*)(void))composite_gen_set_params},                            \
        {OSSL_FUNC_KEYMGMT_GEN_SETTABLE_PARAMS,                                \
         (void (*)(void))composite_gen_settable_params},                       \
        {OSSL_FUNC_KEYMGMT_GEN, (void (*)(void))composite_gen},                \
        {OSSL_FUNC_KEYMGMT_GEN_CLEANUP,                                        \
         (void (*)(void))composite_gen_cleanup},                               \
        {OSSL_FUNC_KEYMGMT_LOAD, (void (*)(void))composite_load},              \
        {OSSL_FUNC_KEYMGMT_QUERY_OPERATION_NAME,                               \
         (void (*)(void))composite_operation_name_##name},                     \
        {0, NULL}};

OQS_COMPOSITE_ALGS(COMPOSITE_KEYMGMT)

/* ----------------------------------------------------------- signature --- */

typedef struct {
    OSSL_LIB_CTX *libctx;
    COMPOSITE_KEY *key;
    EVP_MD_CTX *ph;
    unsigned char ctx[COMPOSITE_MAX_CTX];
    size_t ctxlen;
    unsigned char aid[64];
    size_t aidlen;
} COMPOSITE_SIG_CTX;

static void *composite_sig_newctx(void *provctx, const char *propq) {
    COMPOSITE_SIG_CTX *ctx = OPENSSL_zalloc(sizeof(*ctx));

    if (ctx != NULL)
        ctx->libctx = provctx_libctx(provctx);
    return ctx;
}

static void composite_sig_freectx(void *vctx) {
    COMPOSITE_SIG_CTX *ctx = vctx;

    if (ctx == NULL)
        return;
    EVP_MD_CTX_free(ctx->ph);
    OPENSSL_cleanse(ctx->ctx, sizeof(ctx->ctx));
    OPENSSL_free(ctx);
}

static void *composite_sig_dupctx(void *vsrc) {
    COMPOSITE_SIG_CTX *src = vsrc, *ctx = OPENSSL_memdup(src, sizeof(*src));

    if (ctx == NULL)
        return NULL;
    ctx->ph = NULL;
    if (src->ph != NULL && ((ctx->ph = EVP_MD_CTX_new()) == NULL ||
                            !EVP_MD_CTX_copy_ex(ctx->ph, src->ph))) {
        composite_sig_freectx(ctx);
        return NULL;
    }
    return ctx;
}

static int composite_sig_set_ctx_params(void *vctx, const OSSL_PARAM params[]) {
    COMPOSITE_SIG_CTX *ctx = vctx;
    const OSSL_PARAM *p;
    void *buf = ctx->ctx;

    p = OSSL_PARAM_locate_const(params, OSSL_SIGNATURE_PARAM_CONTEXT_STRING);
    if (p != NULL &&
        !OSSL_PARAM_get_octet_string(p, &buf, sizeof(ctx->ctx), &ctx->ctxlen))
        return 0;
    return 1;
}

static const OSSL_PARAM *composite_sig_settable_ctx_params(void *vctx,
                                                           void *provctx) {
    static const OSSL_PARAM settable[] = {
        OSSL_PARAM_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING, NULL, 0),
        OSSL_PARAM_END};

    return settable;
}

static int composite_sig_get_ctx_params(void *vctx, OSSL_PARAM params[]) {
    COMPOSITE_SIG_CTX *ctx = vctx;
    OSSL_PARAM *p =
        OSSL_PARAM_locate(params, OSSL_SIGNATURE_PARAM_ALGORITHM_ID);

    if (p != NULL && (ctx->key == NULL ||
                      !OSSL_PARAM_set_octet_string(p, ctx->aid, ctx->aidlen)))
        return 0;
    return 1;
}

static const OSSL_PARAM *composite_sig_gettable_ctx_params(void *vctx,
                                                           void *provctx) {
    static const OSSL_PARAM gettable[] = {
        OSSL_PARAM_octet_string(OSSL_SIGNATURE_PARAM_ALGORITHM_ID, NULL, 0),
        OSSL_PARAM_END};

    return gettable;
}

/* Binds the key and the parameters, and starts PH when the operation is a
 * digest sign or verify. A digest other than none is rejected: PH is fixed by
 * the pair. */
static int composite_sig_init(COMPOSITE_SIG_CTX *ctx, void *vkey,
                              const char *mdname, int digest,
                              const OSSL_PARAM params[]) {
    COMPOSITE_KEY *key = vkey;
    EVP_MD *md;
    int ok;

    if (mdname != NULL && mdname[0] != '\0') {
        ERR_raise_data(ERR_LIB_USER, OQSPROV_R_INVALID_DIGEST,
                       "composite signatures take no digest, got %s", mdname);
        return 0;
    }
    if (key != NULL) {
        if (key->pub == NULL) {
            ERR_raise(ERR_LIB_USER, OQSPROV_R_INVALID_KEY);
            return 0;
        }
        ctx->key = key;
        ctx->aidlen = algorithm_identifier(key->alg, ctx->aid);
    }
    if (ctx->key == NULL) {
        ERR_raise(ERR_LIB_USER, OQSPROV_R_INVALID_KEY);
        return 0;
    }
    ctx->ctxlen = 0;
    if (!composite_sig_set_ctx_params(ctx, params))
        return 0;
    if (!digest)
        return 1;
    if (ctx->ph == NULL && (ctx->ph = EVP_MD_CTX_new()) == NULL)
        return 0;
    if ((md = EVP_MD_fetch(ctx->libctx, ctx->key->alg->ph, NULL)) == NULL)
        return 0;
    ok = EVP_DigestInit_ex2(ctx->ph, md, NULL) > 0;
    EVP_MD_free(md);
    return ok;
}

/* Builds M' from PH(M) into buf, which holds the largest M', and returns its
 * length. */
static size_t composite_mprime(const COMPOSITE_SIG_CTX *ctx,
                               const unsigned char *ph, unsigned char *buf) {
    const COMPOSITE_ALG *alg = ctx->key->alg;
    size_t labellen = strlen(alg->label), n = 0;

    memcpy(buf + n, COMPOSITE_PREFIX, COMPOSITE_PREFIX_LEN);
    n += COMPOSITE_PREFIX_LEN;
    memcpy(buf + n, alg->label, labellen);
    n += labellen;
    buf[n++] = (unsigned char)ctx->ctxlen;
    memcpy(buf + n, ctx->ctx, ctx->ctxlen);
    n += ctx->ctxlen;
    memcpy(buf + n, ph, alg->ph_len);
    return n + alg->ph_len;
}

#define COMPOSITE_MPRIME_MAX                                                   \
    (COMPOSITE_PREFIX_LEN + COMPOSITE_MAX_LABEL + 1 + COMPOSITE_MAX_CTX +      \
     COMPOSITE_MAX_PH)

static int composite_ph_final(COMPOSITE_SIG_CTX *ctx, unsigned char *ph) {
    unsigned int len = 0;

    return ctx->ph != NULL && EVP_DigestFinal_ex(ctx->ph, ph, &len) > 0 &&
           len == ctx->key->alg->ph_len;
}

static int composite_ph_oneshot(COMPOSITE_SIG_CTX *ctx, const unsigned char *m,
                                size_t mlen, unsigned char *ph) {
    size_t len = 0;

    return EVP_Q_digest(ctx->libctx, ctx->key->alg->ph, NULL, m, mlen, ph,
                        &len) &&
           len == ctx->key->alg->ph_len;
}

static int component_sign(OSSL_LIB_CTX *libctx, EVP_PKEY *pkey,
                          const char *mdname, const OSSL_PARAM *params,
                          const unsigned char *m, size_t mlen,
                          unsigned char *sig, size_t *siglen) {
    EVP_MD_CTX *mctx = EVP_MD_CTX_new();
    int ok = mctx != NULL &&
             EVP_DigestSignInit_ex(mctx, NULL, mdname, libctx, NULL, pkey,
                                   params) > 0 &&
             EVP_DigestSign(mctx, sig, siglen, m, mlen) > 0;

    EVP_MD_CTX_free(mctx);
    return ok;
}

static int component_verify(OSSL_LIB_CTX *libctx, EVP_PKEY *pkey,
                            const char *mdname, const OSSL_PARAM *params,
                            const unsigned char *m, size_t mlen,
                            const unsigned char *sig, size_t siglen) {
    EVP_MD_CTX *mctx = EVP_MD_CTX_new();
    int ok = mctx != NULL &&
             EVP_DigestVerifyInit_ex(mctx, NULL, mdname, libctx, NULL, pkey,
                                     params) > 0 &&
             EVP_DigestVerify(mctx, sig, siglen, m, mlen) == 1;

    EVP_MD_CTX_free(mctx);
    return ok;
}

/* Signs PH(M): the post-quantum component over M' with the Label as context,
 * then ECDSA over TraditionalHash(M'). With sig NULL, reports the maximum
 * size. */
static int composite_sign_ph(COMPOSITE_SIG_CTX *ctx, const unsigned char *ph,
                             unsigned char *sig, size_t *siglen,
                             size_t sigsize) {
    const COMPOSITE_ALG *alg = ctx->key->alg;
    unsigned char mprime[COMPOSITE_MPRIME_MAX];
    size_t mlen, pqlen = alg->pq_sig_len, eclen = alg->ec_sig_max;
    OSSL_PARAM params[] = {
        OSSL_PARAM_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING,
                                (void *)alg->label, strlen(alg->label)),
        OSSL_PARAM_END};

    if (sig == NULL) {
        *siglen = alg->pq_sig_len + alg->ec_sig_max;
        return 1;
    }
    if (ctx->key->priv == NULL) {
        ERR_raise(ERR_LIB_USER, OQSPROV_R_NO_PRIVATE_KEY);
        return 0;
    }
    if (sigsize < alg->pq_sig_len + alg->ec_sig_max) {
        ERR_raise(ERR_LIB_USER, OQSPROV_R_BUFFER_LENGTH_WRONG);
        return 0;
    }
    mlen = composite_mprime(ctx, ph, mprime);
    if (!component_sign(ctx->libctx, ctx->key->pq, NULL, params, mprime, mlen,
                        sig, &pqlen) ||
        pqlen != alg->pq_sig_len ||
        !component_sign(ctx->libctx, ctx->key->ec, alg->trad_md, NULL, mprime,
                        mlen, sig + pqlen, &eclen)) {
        ERR_raise(ERR_LIB_USER, OQSPROV_R_SIGNING_FAILED);
        return 0;
    }
    *siglen = pqlen + eclen;
    return 1;
}

/* Accepts the signature only when both components are valid. */
static int composite_verify_ph(COMPOSITE_SIG_CTX *ctx, const unsigned char *ph,
                               const unsigned char *sig, size_t siglen) {
    const COMPOSITE_ALG *alg = ctx->key->alg;
    unsigned char mprime[COMPOSITE_MPRIME_MAX];
    size_t mlen;
    OSSL_PARAM params[] = {
        OSSL_PARAM_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING,
                                (void *)alg->label, strlen(alg->label)),
        OSSL_PARAM_END};

    if (siglen <= alg->pq_sig_len)
        return 0;
    mlen = composite_mprime(ctx, ph, mprime);
    return component_verify(ctx->libctx, ctx->key->pq, NULL, params, mprime,
                            mlen, sig, alg->pq_sig_len) &&
           component_verify(ctx->libctx, ctx->key->ec, alg->trad_md, NULL,
                            mprime, mlen, sig + alg->pq_sig_len,
                            siglen - alg->pq_sig_len);
}

static int composite_sign_init(void *vctx, void *vkey,
                               const OSSL_PARAM params[]) {
    return composite_sig_init(vctx, vkey, NULL, 0, params);
}

static int composite_verify_init(void *vctx, void *vkey,
                                 const OSSL_PARAM params[]) {
    return composite_sig_init(vctx, vkey, NULL, 0, params);
}

/* Signs tbs as the whole message M, as EVP_PKEY_sign does for ML-DSA. */
static int composite_sign(void *vctx, unsigned char *sig, size_t *siglen,
                          size_t sigsize, const unsigned char *tbs,
                          size_t tbslen) {
    COMPOSITE_SIG_CTX *ctx = vctx;
    unsigned char ph[COMPOSITE_MAX_PH];

    if (sig == NULL)
        return composite_sign_ph(ctx, NULL, NULL, siglen, 0);
    return composite_ph_oneshot(ctx, tbs, tbslen, ph) &&
           composite_sign_ph(ctx, ph, sig, siglen, sigsize);
}

static int composite_verify(void *vctx, const unsigned char *sig, size_t siglen,
                            const unsigned char *tbs, size_t tbslen) {
    COMPOSITE_SIG_CTX *ctx = vctx;
    unsigned char ph[COMPOSITE_MAX_PH];

    return composite_ph_oneshot(ctx, tbs, tbslen, ph) &&
           composite_verify_ph(ctx, ph, sig, siglen);
}

static int composite_digest_sign_init(void *vctx, const char *mdname,
                                      void *vkey, const OSSL_PARAM params[]) {
    return composite_sig_init(vctx, vkey, mdname, 1, params);
}

static int composite_digest_verify_init(void *vctx, const char *mdname,
                                        void *vkey, const OSSL_PARAM params[]) {
    return composite_sig_init(vctx, vkey, mdname, 1, params);
}

static int composite_digest_update(void *vctx, const unsigned char *data,
                                   size_t datalen) {
    COMPOSITE_SIG_CTX *ctx = vctx;

    return ctx->ph != NULL && EVP_DigestUpdate(ctx->ph, data, datalen) > 0;
}

static int composite_digest_sign_final(void *vctx, unsigned char *sig,
                                       size_t *siglen, size_t sigsize) {
    COMPOSITE_SIG_CTX *ctx = vctx;
    unsigned char ph[COMPOSITE_MAX_PH];

    if (sig == NULL)
        return composite_sign_ph(ctx, NULL, NULL, siglen, 0);
    return composite_ph_final(ctx, ph) &&
           composite_sign_ph(ctx, ph, sig, siglen, sigsize);
}

static int composite_digest_verify_final(void *vctx, const unsigned char *sig,
                                         size_t siglen) {
    COMPOSITE_SIG_CTX *ctx = vctx;
    unsigned char ph[COMPOSITE_MAX_PH];

    return composite_ph_final(ctx, ph) &&
           composite_verify_ph(ctx, ph, sig, siglen);
}

static int composite_digest_sign(void *vctx, unsigned char *sig, size_t *siglen,
                                 size_t sigsize, const unsigned char *tbs,
                                 size_t tbslen) {
    return composite_sign(vctx, sig, siglen, sigsize, tbs, tbslen);
}

static int composite_digest_verify(void *vctx, const unsigned char *sig,
                                   size_t siglen, const unsigned char *tbs,
                                   size_t tbslen) {
    return composite_verify(vctx, sig, siglen, tbs, tbslen);
}

const OSSL_DISPATCH oqs_composite_signature_functions[] = {
    {OSSL_FUNC_SIGNATURE_NEWCTX, (void (*)(void))composite_sig_newctx},
    {OSSL_FUNC_SIGNATURE_FREECTX, (void (*)(void))composite_sig_freectx},
    {OSSL_FUNC_SIGNATURE_DUPCTX, (void (*)(void))composite_sig_dupctx},
    {OSSL_FUNC_SIGNATURE_SIGN_INIT, (void (*)(void))composite_sign_init},
    {OSSL_FUNC_SIGNATURE_SIGN, (void (*)(void))composite_sign},
    {OSSL_FUNC_SIGNATURE_VERIFY_INIT, (void (*)(void))composite_verify_init},
    {OSSL_FUNC_SIGNATURE_VERIFY, (void (*)(void))composite_verify},
    {OSSL_FUNC_SIGNATURE_DIGEST_SIGN_INIT,
     (void (*)(void))composite_digest_sign_init},
    {OSSL_FUNC_SIGNATURE_DIGEST_SIGN_UPDATE,
     (void (*)(void))composite_digest_update},
    {OSSL_FUNC_SIGNATURE_DIGEST_SIGN_FINAL,
     (void (*)(void))composite_digest_sign_final},
    {OSSL_FUNC_SIGNATURE_DIGEST_SIGN, (void (*)(void))composite_digest_sign},
    {OSSL_FUNC_SIGNATURE_DIGEST_VERIFY_INIT,
     (void (*)(void))composite_digest_verify_init},
    {OSSL_FUNC_SIGNATURE_DIGEST_VERIFY_UPDATE,
     (void (*)(void))composite_digest_update},
    {OSSL_FUNC_SIGNATURE_DIGEST_VERIFY_FINAL,
     (void (*)(void))composite_digest_verify_final},
    {OSSL_FUNC_SIGNATURE_DIGEST_VERIFY,
     (void (*)(void))composite_digest_verify},
    {OSSL_FUNC_SIGNATURE_GET_CTX_PARAMS,
     (void (*)(void))composite_sig_get_ctx_params},
    {OSSL_FUNC_SIGNATURE_GETTABLE_CTX_PARAMS,
     (void (*)(void))composite_sig_gettable_ctx_params},
    {OSSL_FUNC_SIGNATURE_SET_CTX_PARAMS,
     (void (*)(void))composite_sig_set_ctx_params},
    {OSSL_FUNC_SIGNATURE_SETTABLE_CTX_PARAMS,
     (void (*)(void))composite_sig_settable_ctx_params},
    {0, NULL}};

/* ------------------------------------------------------------ encoders --- */

static void *composite_enc_newctx(void *provctx) { return provctx; }

static void composite_enc_freectx(void *ctx) {}

static int composite_spki_der(const COMPOSITE_KEY *key, unsigned char **out,
                              size_t *outlen) {
    size_t aidlen = algorithm_identifier(key->alg, NULL);
    size_t bits = der_tlv_size(key->publen + 1), inner = aidlen + bits;
    unsigned char *p;

    if (aidlen == 0 || key->pub == NULL)
        return 0;
    *outlen = der_tlv_size(inner);
    if ((*out = OPENSSL_malloc(*outlen)) == NULL)
        return 0;
    p = der_put_header(*out, 0x30, inner);
    algorithm_identifier(key->alg, p);
    p += aidlen;
    p = der_put_header(p, 0x03, key->publen + 1);
    *p++ = 0x00;
    memcpy(p, key->pub, key->publen);
    return 1;
}

static int composite_pki_der(const COMPOSITE_KEY *key, unsigned char **out,
                             size_t *outlen) {
    size_t aidlen = algorithm_identifier(key->alg, NULL);
    size_t inner = 3 + aidlen + der_tlv_size(key->privlen);
    unsigned char *p;

    if (aidlen == 0 || key->priv == NULL)
        return 0;
    *outlen = der_tlv_size(inner);
    if ((*out = OPENSSL_malloc(*outlen)) == NULL)
        return 0;
    p = der_put_header(*out, 0x30, inner);
    *p++ = 0x02;
    *p++ = 0x01;
    *p++ = 0x00;
    algorithm_identifier(key->alg, p);
    p += aidlen;
    p = der_put_header(p, 0x04, key->privlen);
    memcpy(p, key->priv, key->privlen);
    return 1;
}

/* Writes der to the core BIO, as is or as a PEM block named pem_name. */
static int composite_write(void *provctx, OSSL_CORE_BIO *cout,
                           const char *pem_name, const unsigned char *der,
                           size_t derlen) {
    BIO *mem = NULL;
    char *data;
    long len;
    size_t written = 0;
    int ok;

    if (pem_name == NULL)
        return oqs_prov_bio_write_ex(cout, der, derlen, &written) &&
               written == derlen;
    if ((mem = BIO_new(BIO_s_mem())) == NULL)
        return 0;
    ok = PEM_write_bio(mem, pem_name, "", der, (long)derlen) > 0 &&
         (len = BIO_get_mem_data(mem, &data)) > 0 &&
         oqs_prov_bio_write_ex(cout, data, (size_t)len, &written) &&
         written == (size_t)len;
    BIO_free(mem);
    return ok;
}

static int composite_encode_spki(void *provctx, OSSL_CORE_BIO *cout,
                                 const void *vkey, int selection,
                                 const char *pem_name) {
    unsigned char *der = NULL;
    size_t derlen = 0;
    int ok;

    if (vkey == NULL || (selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) == 0)
        return 0;
    ok = composite_spki_der(vkey, &der, &derlen) &&
         composite_write(provctx, cout, pem_name, der, derlen);
    OPENSSL_free(der);
    return ok;
}

static int composite_encode_pki(void *provctx, OSSL_CORE_BIO *cout,
                                const void *vkey, int selection,
                                const char *pem_name) {
    unsigned char *der = NULL;
    size_t derlen = 0;
    int ok;

    if (vkey == NULL || (selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) == 0)
        return 0;
    ok = composite_pki_der(vkey, &der, &derlen) &&
         composite_write(provctx, cout, pem_name, der, derlen);
    OPENSSL_clear_free(der, derlen);
    return ok;
}

static int
composite_spki_der_encode(void *ctx, OSSL_CORE_BIO *cout, const void *key,
                          const OSSL_PARAM key_abstract[], int selection,
                          OSSL_PASSPHRASE_CALLBACK *cb, void *cbarg) {
    return key_abstract == NULL &&
           composite_encode_spki(ctx, cout, key, selection, NULL);
}

static int
composite_spki_pem_encode(void *ctx, OSSL_CORE_BIO *cout, const void *key,
                          const OSSL_PARAM key_abstract[], int selection,
                          OSSL_PASSPHRASE_CALLBACK *cb, void *cbarg) {
    return key_abstract == NULL &&
           composite_encode_spki(ctx, cout, key, selection, PEM_STRING_PUBLIC);
}

static int composite_pki_der_encode(void *ctx, OSSL_CORE_BIO *cout,
                                    const void *key,
                                    const OSSL_PARAM key_abstract[],
                                    int selection, OSSL_PASSPHRASE_CALLBACK *cb,
                                    void *cbarg) {
    return key_abstract == NULL &&
           composite_encode_pki(ctx, cout, key, selection, NULL);
}

static int composite_pki_pem_encode(void *ctx, OSSL_CORE_BIO *cout,
                                    const void *key,
                                    const OSSL_PARAM key_abstract[],
                                    int selection, OSSL_PASSPHRASE_CALLBACK *cb,
                                    void *cbarg) {
    return key_abstract == NULL &&
           composite_encode_pki(ctx, cout, key, selection, PEM_STRING_PKCS8INF);
}

static int composite_print_hex(OSSL_CORE_BIO *cout, const char *label,
                               const unsigned char *data, size_t len) {
    size_t i;

    if (oqs_prov_bio_printf(cout, "%s:", label) <= 0)
        return 0;
    for (i = 0; i < len; i++)
        if (oqs_prov_bio_printf(cout, "%s%02x%s", i % 15 == 0 ? "\n    " : "",
                                data[i], i + 1 < len ? ":" : "") <= 0)
            return 0;
    return oqs_prov_bio_printf(cout, "\n") > 0;
}

/* Prints the pair, then the post-quantum and the ECDSA public keys apart, as
 * in the output of openssl x509 -text. */
static int composite_text_encode(void *ctx, OSSL_CORE_BIO *cout,
                                 const void *vkey,
                                 const OSSL_PARAM key_abstract[], int selection,
                                 OSSL_PASSPHRASE_CALLBACK *cb, void *cbarg) {
    const COMPOSITE_KEY *key = vkey;
    const COMPOSITE_ALG *alg;

    if (key == NULL || key_abstract != NULL || key->pub == NULL)
        return 0;
    alg = key->alg;
    if (oqs_prov_bio_printf(cout, "%s %s Public-Key:\n", alg->name,
                            (selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) &&
                                    key->priv != NULL
                                ? "Private-Key and"
                                : "") <= 0 ||
        !composite_print_hex(cout, alg->pq_name, key->pub, alg->pq_pk_len) ||
        !composite_print_hex(cout, alg->curve, key->pub + alg->pq_pk_len,
                             alg->ec_point_len))
        return 0;
    return 1;
}

static int composite_enc_does_selection_public(void *ctx, int selection) {
    return (selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) != 0;
}

static int composite_enc_does_selection_private(void *ctx, int selection) {
    return (selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) != 0;
}

static int composite_enc_does_selection_any(void *ctx, int selection) {
    return (selection & OSSL_KEYMGMT_SELECT_KEYPAIR) != 0;
}

#define COMPOSITE_ENCODER(kind, encode, selection)                             \
    const OSSL_DISPATCH oqs_composite_##kind##_encoder_functions[] = {         \
        {OSSL_FUNC_ENCODER_NEWCTX, (void (*)(void))composite_enc_newctx},      \
        {OSSL_FUNC_ENCODER_FREECTX, (void (*)(void))composite_enc_freectx},    \
        {OSSL_FUNC_ENCODER_DOES_SELECTION,                                     \
         (void (*)(void))composite_enc_does_selection_##selection},            \
        {OSSL_FUNC_ENCODER_ENCODE, (void (*)(void))encode},                    \
        {0, NULL}};

COMPOSITE_ENCODER(spki_der, composite_spki_der_encode, public)
COMPOSITE_ENCODER(spki_pem, composite_spki_pem_encode, public)
COMPOSITE_ENCODER(pki_der, composite_pki_der_encode, private)
COMPOSITE_ENCODER(pki_pem, composite_pki_pem_encode, private)
COMPOSITE_ENCODER(text, composite_text_encode, any)

/* ------------------------------------------------------------ decoders --- */

typedef struct {
    OSSL_LIB_CTX *libctx;
    const COMPOSITE_ALG *alg;
} COMPOSITE_DEC_CTX;

static void composite_dec_freectx(void *ctx) { OPENSSL_free(ctx); }

static void *composite_dec_newctx_for(void *provctx, const char *name) {
    COMPOSITE_DEC_CTX *ctx = OPENSSL_zalloc(sizeof(*ctx));

    if (ctx != NULL) {
        ctx->libctx = provctx_libctx(provctx);
        ctx->alg = composite_alg_by_name(name);
    }
    return ctx;
}

static int composite_read_all(OSSL_CORE_BIO *cin, unsigned char **out,
                              size_t *outlen) {
    size_t cap = 4096, len = 0, n;
    unsigned char *buf = OPENSSL_malloc(cap), *tmp;

    while (buf != NULL) {
        if (len == cap) {
            if ((tmp = OPENSSL_realloc(buf, cap * 2)) == NULL)
                break;
            buf = tmp;
            cap *= 2;
        }
        n = 0;
        if (!oqs_prov_bio_read_ex(cin, buf + len, cap - len, &n) || n == 0) {
            *out = buf;
            *outlen = len;
            return 1;
        }
        len += n;
    }
    OPENSSL_free(buf);
    return 0;
}

/* Parses a SubjectPublicKeyInfo of the decoder's pair, or a PrivateKeyInfo
 * with version 0 or 1 when private is set; attributes and the public key of a
 * version 1 key are ignored. Returns NULL when the input is not such a key. */
static COMPOSITE_KEY *composite_parse(const COMPOSITE_DEC_CTX *ctx,
                                      const unsigned char *der, size_t derlen,
                                      int private) {
    const unsigned char *p = der, *end = der + derlen, *seq, *val;
    size_t seqlen, len;
    COMPOSITE_KEY *key;

    if (!der_get(&p, end, 0x30, &seq, &seqlen) || p != end)
        return NULL;
    p = seq;
    end = seq + seqlen;
    if (private) {
        if (!der_get(&p, end, 0x02, &val, &len) || len != 1 || val[0] > 1 ||
            !algorithm_identifier_is(ctx->alg, &p, end) ||
            !der_get(&p, end, 0x04, &val, &len))
            return NULL;
    } else if (!algorithm_identifier_is(ctx->alg, &p, end) ||
               !der_get(&p, end, 0x03, &val, &len) || p != end || len < 1 ||
               val[0] != 0x00) {
        return NULL;
    } else {
        val++;
        len--;
    }
    if ((key = composite_key_new(ctx->libctx, ctx->alg)) == NULL)
        return NULL;
    if (!(private ? composite_key_set(key, NULL, 0, val, len)
                  : composite_key_set(key, val, len, NULL, 0))) {
        composite_key_free(key);
        return NULL;
    }
    return key;
}

/* Returns 1 without calling data_cb when the input is not a key of this pair,
 * so that the next decoder is tried. */
static int composite_decode(void *vctx, OSSL_CORE_BIO *cin, int selection,
                            OSSL_CALLBACK *data_cb, void *data_cbarg,
                            int private) {
    COMPOSITE_DEC_CTX *ctx = vctx;
    unsigned char *der = NULL;
    size_t derlen = 0;
    COMPOSITE_KEY *key = NULL;
    int object_type = OSSL_OBJECT_PKEY, ok = 1;
    OSSL_PARAM params[4];

    if (selection != 0 &&
        (selection & (private ? OSSL_KEYMGMT_SELECT_PRIVATE_KEY
                              : OSSL_KEYMGMT_SELECT_PUBLIC_KEY)) == 0)
        return 1;
    if (!composite_read_all(cin, &der, &derlen))
        return 0;
    key = composite_parse(ctx, der, derlen, private);
    OPENSSL_clear_free(der, derlen);
    if (key != NULL) {
        params[0] =
            OSSL_PARAM_construct_int(OSSL_OBJECT_PARAM_TYPE, &object_type);
        params[1] = OSSL_PARAM_construct_utf8_string(
            OSSL_OBJECT_PARAM_DATA_TYPE, (char *)ctx->alg->name, 0);
        params[2] = OSSL_PARAM_construct_octet_string(
            OSSL_OBJECT_PARAM_REFERENCE, &key, sizeof(key));
        params[3] = OSSL_PARAM_construct_end();
        ok = data_cb(params, data_cbarg);
    }
    composite_key_free(key);
    return ok;
}

static int composite_spki_decode(void *ctx, OSSL_CORE_BIO *cin, int selection,
                                 OSSL_CALLBACK *data_cb, void *data_cbarg,
                                 OSSL_PASSPHRASE_CALLBACK *pw_cb,
                                 void *pw_cbarg) {
    return composite_decode(ctx, cin, selection, data_cb, data_cbarg, 0);
}

static int composite_pki_decode(void *ctx, OSSL_CORE_BIO *cin, int selection,
                                OSSL_CALLBACK *data_cb, void *data_cbarg,
                                OSSL_PASSPHRASE_CALLBACK *pw_cb,
                                void *pw_cbarg) {
    return composite_decode(ctx, cin, selection, data_cb, data_cbarg, 1);
}

static int composite_dec_does_selection_public(void *ctx, int selection) {
    return selection == 0 || (selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) != 0;
}

static int composite_dec_does_selection_private(void *ctx, int selection) {
    return selection == 0 || (selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) != 0;
}

#define COMPOSITE_DECODERS(name, alias, oid)                                   \
    static void *composite_dec_newctx_##name(void *provctx) {                  \
        return composite_dec_newctx_for(provctx, #name);                       \
    }                                                                          \
    const OSSL_DISPATCH oqs_composite_##name##_spki_decoder_functions[] = {    \
        {OSSL_FUNC_DECODER_NEWCTX,                                             \
         (void (*)(void))composite_dec_newctx_##name},                         \
        {OSSL_FUNC_DECODER_FREECTX, (void (*)(void))composite_dec_freectx},    \
        {OSSL_FUNC_DECODER_DOES_SELECTION,                                     \
         (void (*)(void))composite_dec_does_selection_public},                 \
        {OSSL_FUNC_DECODER_DECODE, (void (*)(void))composite_spki_decode},     \
        {0, NULL}};                                                            \
    const OSSL_DISPATCH oqs_composite_##name##_pki_decoder_functions[] = {     \
        {OSSL_FUNC_DECODER_NEWCTX,                                             \
         (void (*)(void))composite_dec_newctx_##name},                         \
        {OSSL_FUNC_DECODER_FREECTX, (void (*)(void))composite_dec_freectx},    \
        {OSSL_FUNC_DECODER_DOES_SELECTION,                                     \
         (void (*)(void))composite_dec_does_selection_private},                \
        {OSSL_FUNC_DECODER_DECODE, (void (*)(void))composite_pki_decode},      \
        {0, NULL}};

OQS_COMPOSITE_ALGS(COMPOSITE_DECODERS)

/* -------------------------------------------------------- capabilities --- */

/* Advertises every pair as a TLS 1.3 signature algorithm, under its name and
 * OID, with the private-use code point of composite_algs. */
int oqs_composite_sigalg_capability(OSSL_CALLBACK *cb, void *arg) {
    size_t i;
    int min_tls = TLS1_3_VERSION, max_tls = 0, no_dtls = -1;

    for (i = 0; i < OSSL_NELEM(composite_algs); i++) {
        const COMPOSITE_ALG *alg = &composite_algs[i];
        unsigned int code_point = alg->code_point, secbits = alg->secbits;
        OSSL_PARAM params[] = {
            OSSL_PARAM_utf8_string(OSSL_CAPABILITY_TLS_SIGALG_IANA_NAME,
                                   (char *)alg->name, 0),
            OSSL_PARAM_utf8_string(OSSL_CAPABILITY_TLS_SIGALG_NAME,
                                   (char *)alg->name, 0),
            OSSL_PARAM_utf8_string(OSSL_CAPABILITY_TLS_SIGALG_OID,
                                   (char *)alg->oid, 0),
            OSSL_PARAM_uint(OSSL_CAPABILITY_TLS_SIGALG_CODE_POINT, &code_point),
            OSSL_PARAM_uint(OSSL_CAPABILITY_TLS_SIGALG_SECURITY_BITS, &secbits),
            OSSL_PARAM_int(OSSL_CAPABILITY_TLS_SIGALG_MIN_TLS, &min_tls),
            OSSL_PARAM_int(OSSL_CAPABILITY_TLS_SIGALG_MAX_TLS, &max_tls),
            OSSL_PARAM_int(OSSL_CAPABILITY_TLS_SIGALG_MIN_DTLS, &no_dtls),
            OSSL_PARAM_int(OSSL_CAPABILITY_TLS_SIGALG_MAX_DTLS, &no_dtls),
            OSSL_PARAM_END};

        params[0].data_size = strlen(alg->name) + 1;
        params[1].data_size = strlen(alg->name) + 1;
        params[2].data_size = strlen(alg->oid) + 1;
        if (!cb(params, arg))
            return 0;
    }
    return 1;
}

#endif /* OQS_COMPOSITE */
