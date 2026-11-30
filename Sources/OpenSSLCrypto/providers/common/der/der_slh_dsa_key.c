/* Prepared by Scripts/generate-openssl-sources.py. */
#include "swiftsftp_asm.h"
#pragma GCC visibility push(hidden)
#define STATIC_LEGACY
#if SWIFTSFTP_OPENSSL_ARM64_ASM
# define BSAES_ASM
# define ECP_NISTZ256_ASM
# define KECCAK1600_ASM
# define MD5_ASM
# define OPENSSL_BN_ASM_MONT
# define OPENSSL_CPUID_OBJ
# define OPENSSL_SM3_ASM
# define POLY1305_ASM
# define SHA1_ASM
# define SHA256_ASM
# define SHA512_ASM
# define SM4_ASM
# define VPAES_ASM
# define VPSM4_ASM
#endif
#if SWIFTSFTP_OPENSSL_X86_64_ASM
# define AES_ASM
# define BSAES_ASM
# define CMLL_ASM
# define ECP_NISTZ256_ASM
# define GHASH_ASM
# define KECCAK1600_ASM
# define MD5_ASM
# define OPENSSL_BN_ASM_GF2m
# define OPENSSL_BN_ASM_MONT
# define OPENSSL_BN_ASM_MONT5
# define OPENSSL_CPUID_OBJ
# define OPENSSL_IA32_SSE2
# define OPENSSL_SM3_ASM
# define POLY1305_ASM
# define RC4_ASM
# define SHA1_ASM
# define SHA256_ASM
# define SHA512_ASM
# define SM4_ASM
# define VPAES_ASM
# define WHIRLPOOL_ASM
# define X25519_ASM
#endif
/*
 * Copyright 2025 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#include <SwiftSFTP_OpenSSL/obj_mac.h>
#include <SwiftSFTP_OpenSSL/objects.h>
#include "internal/packet.h"
#include "prov/der_slh_dsa.h"

#define CASE_OID(nid, name)                \
    case nid:                              \
        alg = ossl_der_oid_##name;         \
        len = sizeof(ossl_der_oid_##name); \
        break

int ossl_DER_w_algorithmIdentifier_SLH_DSA(WPACKET *pkt, int tag, SLH_DSA_KEY *key)
{
    const uint8_t *alg;
    size_t len;
    int nid = ossl_slh_dsa_key_get_type(key);

    switch (nid) {
        CASE_OID(NID_SLH_DSA_SHA2_128s, id_slh_dsa_sha2_128s);
        CASE_OID(NID_SLH_DSA_SHA2_128f, id_slh_dsa_sha2_128f);
        CASE_OID(NID_SLH_DSA_SHA2_192s, id_slh_dsa_sha2_192s);
        CASE_OID(NID_SLH_DSA_SHA2_192f, id_slh_dsa_sha2_192f);
        CASE_OID(NID_SLH_DSA_SHA2_256s, id_slh_dsa_sha2_256s);
        CASE_OID(NID_SLH_DSA_SHA2_256f, id_slh_dsa_sha2_256f);
        CASE_OID(NID_SLH_DSA_SHAKE_128s, id_slh_dsa_shake_128s);
        CASE_OID(NID_SLH_DSA_SHAKE_128f, id_slh_dsa_shake_128f);
        CASE_OID(NID_SLH_DSA_SHAKE_192s, id_slh_dsa_shake_192s);
        CASE_OID(NID_SLH_DSA_SHAKE_192f, id_slh_dsa_shake_192f);
        CASE_OID(NID_SLH_DSA_SHAKE_256s, id_slh_dsa_shake_256s);
        CASE_OID(NID_SLH_DSA_SHAKE_256f, id_slh_dsa_shake_256f);
    default:
        return 0;
    }
    return ossl_DER_w_begin_sequence(pkt, tag)
        /* No parameters */
        && ossl_DER_w_precompiled(pkt, -1, alg, len)
        && ossl_DER_w_end_sequence(pkt, tag);
}
