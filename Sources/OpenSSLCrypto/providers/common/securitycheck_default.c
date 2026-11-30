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
 * Copyright 2020-2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#include "internal/deprecated.h"

#include <SwiftSFTP_OpenSSL/rsa.h>
#include <SwiftSFTP_OpenSSL/core.h>
#include <SwiftSFTP_OpenSSL/core_names.h>
#include <SwiftSFTP_OpenSSL/obj_mac.h>
#include "prov/securitycheck.h"
#include "internal/nelem.h"

int ossl_digest_rsa_sign_get_md_nid(const EVP_MD *md)
{
    int mdnid;

    static const OSSL_ITEM name_to_nid[] = {
        { NID_md5, OSSL_DIGEST_NAME_MD5 },
        { NID_md5_sha1, OSSL_DIGEST_NAME_MD5_SHA1 },
        { NID_md2, OSSL_DIGEST_NAME_MD2 },
        { NID_md4, OSSL_DIGEST_NAME_MD4 },
        { NID_mdc2, OSSL_DIGEST_NAME_MDC2 },
        { NID_ripemd160, OSSL_DIGEST_NAME_RIPEMD160 },
        { NID_sm3, OSSL_DIGEST_NAME_SM3 },
    };

    mdnid = ossl_digest_get_approved_nid(md);
    if (mdnid == NID_undef)
        mdnid = ossl_digest_md_to_nid(md, name_to_nid, OSSL_NELEM(name_to_nid));
    return mdnid;
}
