// SPDX-License-Identifier: Apache-2.0 AND MIT

/*
 * Composite signatures of draft-ietf-lamps-pq-composite-sigs-19: the ML-DSA
 * pairs of the draft and experimental SLH-DSA pairs built the same way, each
 * with ECDSA. The post-quantum and ECDSA components run in the providers of the
 * calling library context, so the module needs ML-DSA and SLH-DSA from OpenSSL
 * 3.5 or later, and nothing from liboqs.
 */

#ifndef OQS_COMPOSITE_H
#define OQS_COMPOSITE_H

#include <openssl/core.h>
#include <openssl/opensslv.h>

#if OPENSSL_VERSION_NUMBER >= 0x30500000L
#define OQS_COMPOSITE 1

/* X(name, oid): name is the TLS signature algorithm name, the first algorithm
 * name and the object short name; the draft name and the OID are aliases. */
#define OQS_COMPOSITE_ALGS(X)                                                  \
    X(mldsa44_ecdsa_p256_sha256, "MLDSA44-ECDSA-P256-SHA256",                  \
      "1.3.6.1.5.5.7.6.40")                                                    \
    X(mldsa65_ecdsa_p384_sha512, "MLDSA65-ECDSA-P384-SHA512",                  \
      "1.3.6.1.5.5.7.6.46")                                                    \
    X(mldsa87_ecdsa_p384_sha512, "MLDSA87-ECDSA-P384-SHA512",                  \
      "1.3.6.1.5.5.7.6.49")                                                    \
    X(slhdsa_sha2_128s_ecdsa_p256_sha256,                                      \
      "SLHDSA-SHA2-128S-ECDSA-P256-SHA256", "1.3.6.1.4.1.32473.1.1")           \
    X(slhdsa_sha2_128f_ecdsa_p256_sha256,                                      \
      "SLHDSA-SHA2-128F-ECDSA-P256-SHA256", "1.3.6.1.4.1.32473.1.2")           \
    X(slhdsa_sha2_192s_ecdsa_p384_sha512,                                      \
      "SLHDSA-SHA2-192S-ECDSA-P384-SHA512", "1.3.6.1.4.1.32473.1.3")           \
    X(slhdsa_sha2_192f_ecdsa_p384_sha512,                                      \
      "SLHDSA-SHA2-192F-ECDSA-P384-SHA512", "1.3.6.1.4.1.32473.1.4")           \
    X(slhdsa_sha2_256s_ecdsa_p384_sha512,                                      \
      "SLHDSA-SHA2-256S-ECDSA-P384-SHA512", "1.3.6.1.4.1.32473.1.5")           \
    X(slhdsa_sha2_256f_ecdsa_p384_sha512,                                      \
      "SLHDSA-SHA2-256F-ECDSA-P384-SHA512", "1.3.6.1.4.1.32473.1.6")

#define OQS_COMPOSITE_DECLARE(name, alias, oid)                                \
    extern const OSSL_DISPATCH oqs_composite_##name##_keymgmt_functions[];     \
    extern const OSSL_DISPATCH                                                 \
        oqs_composite_##name##_spki_decoder_functions[];                       \
    extern const OSSL_DISPATCH oqs_composite_##name##_pki_decoder_functions[];
OQS_COMPOSITE_ALGS(OQS_COMPOSITE_DECLARE)
#undef OQS_COMPOSITE_DECLARE

extern const OSSL_DISPATCH oqs_composite_signature_functions[];
extern const OSSL_DISPATCH oqs_composite_spki_der_encoder_functions[];
extern const OSSL_DISPATCH oqs_composite_spki_pem_encoder_functions[];
extern const OSSL_DISPATCH oqs_composite_pki_der_encoder_functions[];
extern const OSSL_DISPATCH oqs_composite_pki_pem_encoder_functions[];
extern const OSSL_DISPATCH oqs_composite_text_encoder_functions[];

#define OQS_COMPOSITE_NAMES(name, alias, oid) #name ":" alias ":" oid

#define OQS_COMPOSITE_SIGNATURE_ENTRY(name, alias, oid)                        \
    {OQS_COMPOSITE_NAMES(name, alias, oid), "provider=oqsprovider",            \
     oqs_composite_signature_functions},
#define OQS_COMPOSITE_KEYMGMT_ENTRY(name, alias, oid)                          \
    {OQS_COMPOSITE_NAMES(name, alias, oid), "provider=oqsprovider",            \
     oqs_composite_##name##_keymgmt_functions},
#define OQS_COMPOSITE_ENCODER_ENTRIES(name, alias, oid)                        \
    {OQS_COMPOSITE_NAMES(name, alias, oid),                                    \
     "provider=oqsprovider,output=der,structure=SubjectPublicKeyInfo",         \
     oqs_composite_spki_der_encoder_functions},                                \
        {OQS_COMPOSITE_NAMES(name, alias, oid),                                \
         "provider=oqsprovider,output=pem,structure=SubjectPublicKeyInfo",     \
         oqs_composite_spki_pem_encoder_functions},                            \
        {OQS_COMPOSITE_NAMES(name, alias, oid),                                \
         "provider=oqsprovider,output=der,structure=PrivateKeyInfo",           \
         oqs_composite_pki_der_encoder_functions},                             \
        {OQS_COMPOSITE_NAMES(name, alias, oid),                                \
         "provider=oqsprovider,output=pem,structure=PrivateKeyInfo",           \
         oqs_composite_pki_pem_encoder_functions},                             \
        {OQS_COMPOSITE_NAMES(name, alias, oid),                                \
         "provider=oqsprovider,output=text",                                   \
         oqs_composite_text_encoder_functions},
#define OQS_COMPOSITE_DECODER_ENTRIES(name, alias, oid)                        \
    {OQS_COMPOSITE_NAMES(name, alias, oid),                                    \
     "provider=oqsprovider,input=der,structure=SubjectPublicKeyInfo",          \
     oqs_composite_##name##_spki_decoder_functions},                           \
        {OQS_COMPOSITE_NAMES(name, alias, oid),                                \
         "provider=oqsprovider,input=der,structure=PrivateKeyInfo",            \
         oqs_composite_##name##_pki_decoder_functions},

/* The object list registered at load, as (OID, short name) pairs. */
#define OQS_COMPOSITE_OID_ENTRY(name, alias, oid) oid, #name,

int oqs_composite_sigalg_capability(OSSL_CALLBACK *cb, void *arg);

#endif /* OPENSSL_VERSION_NUMBER >= 0x30500000L */
#endif /* OQS_COMPOSITE_H */
