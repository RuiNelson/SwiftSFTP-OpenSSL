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
 * Copyright 1995-2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

/*
 * SHA-1 low level APIs are deprecated for public use, but still ok for
 * internal use.
 */
#include "internal/deprecated.h"

#include <SwiftSFTP_OpenSSL/crypto.h>
#include <SwiftSFTP_OpenSSL/opensslconf.h>

#include <SwiftSFTP_OpenSSL/opensslv.h>
#include <SwiftSFTP_OpenSSL/evp.h>
#include <SwiftSFTP_OpenSSL/sha.h>

/* The implementation is in crypto/md32_common.inc */

#include "sha_local.h"
#include "crypto/sha.h"

int ossl_sha1_ctrl(SHA_CTX *sha1, int cmd, int mslen, void *ms)
{
    unsigned char padtmp[40];
    unsigned char sha1tmp[SHA_DIGEST_LENGTH];

    if (cmd != EVP_CTRL_SSL3_MASTER_SECRET)
        return -2;

    if (sha1 == NULL)
        return 0;

    /* SSLv3 client auth handling: see RFC-6101 5.6.8 */
    if (mslen != 48)
        return 0;

    /* At this point hash contains all handshake messages, update
     * with master secret and pad_1.
     */

    if (SHA1_Update(sha1, ms, mslen) <= 0)
        return 0;

    /* Set padtmp to pad_1 value */
    memset(padtmp, 0x36, sizeof(padtmp));

    if (!SHA1_Update(sha1, padtmp, sizeof(padtmp)))
        return 0;

    if (!SHA1_Final(sha1tmp, sha1))
        return 0;

    /* Reinitialise context */

    if (!SHA1_Init(sha1))
        return 0;

    if (SHA1_Update(sha1, ms, mslen) <= 0)
        return 0;

    /* Set padtmp to pad_2 value */
    memset(padtmp, 0x5c, sizeof(padtmp));

    if (!SHA1_Update(sha1, padtmp, sizeof(padtmp)))
        return 0;

    if (!SHA1_Update(sha1, sha1tmp, sizeof(sha1tmp)))
        return 0;

    /* Now when ctx is finalised it will return the SSL v3 hash value */
    OPENSSL_cleanse(sha1tmp, sizeof(sha1tmp));

    return 1;
}
