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
 * IDEA low level APIs are deprecated for public use, but still ok for internal
 * use where we're using them to implement the higher level EVP interface, as is
 * the case here.
 */
#include "internal/deprecated.h"

#include <SwiftSFTP_OpenSSL/idea.h>
#include "idea_local.h"

/*
 * The input and output encrypted as though 64bit ofb mode is being used.
 * The extra state information to record how much of the 64bit block we have
 * used is contained in *num;
 */
void IDEA_ofb64_encrypt(const unsigned char *in, unsigned char *out,
    long length, IDEA_KEY_SCHEDULE *schedule,
    unsigned char *ivec, int *num)
{
    register unsigned long v0, v1, t;
    register int n = *num;
    register long l = length;
    unsigned char d[8];
    register char *dp;
    unsigned long ti[2];
    unsigned char *iv;
    int save = 0;

    if (n < 0) {
        *num = -1;
        return;
    }
    n = n & 0x07;

    iv = (unsigned char *)ivec;
    n2l(iv, v0);
    n2l(iv, v1);
    ti[0] = v0;
    ti[1] = v1;
    dp = (char *)d;
    l2n(v0, dp);
    l2n(v1, dp);
    while (l--) {
        if (n == 0) {
            IDEA_encrypt((unsigned long *)ti, schedule);
            dp = (char *)d;
            t = ti[0];
            l2n(t, dp);
            t = ti[1];
            l2n(t, dp);
            save++;
        }
        *(out++) = *(in++) ^ d[n];
        n = (n + 1) & 0x07;
    }
    if (save) {
        v0 = ti[0];
        v1 = ti[1];
        iv = (unsigned char *)ivec;
        l2n(v0, iv);
        l2n(v1, iv);
    }
    t = v0 = v1 = ti[0] = ti[1] = 0;
    *num = n;
}
