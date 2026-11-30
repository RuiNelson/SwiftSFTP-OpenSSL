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
#pragma GCC visibility push(default)

#include <stdio.h>
#pragma GCC visibility pop
#pragma GCC visibility push(default)
#include <string.h>
#pragma GCC visibility pop
#include "internal/cryptlib.h"
#include "crypto/ctype.h"
#include "internal/numbers.h"
#include <SwiftSFTP_OpenSSL/bio.h>
#include <SwiftSFTP_OpenSSL/configuration.h>

int BIO_printf(BIO *bio, const char *format, ...)
{
    va_list args;
    int ret;

    va_start(args, format);

    ret = BIO_vprintf(bio, format, args);

    va_end(args);
    return ret;
}

int BIO_vprintf(BIO *bio, const char *format, va_list args)
{
    va_list cp_args;
    int sz;
    int ret = -1;
    char buf[512];
    char *abuf;
#if defined(_MSC_VER) && _MSC_VER < 1900
    char *msvc_fmt_alloc = NULL;
#endif
    const char *fmt;

#if defined(_MSC_VER) && _MSC_VER < 1900
    /* Fix MSVC 2013 format to accept C99 format strings */
    if (!msvc_translate_printf_format(format, &fmt, &msvc_fmt_alloc))
        goto done;
#else
    fmt = format;
#endif

    va_copy(cp_args, args);

    /*
     * some compilers modify va_list, hence each call to v*printf()
     * should operate with its own instance of va_list. The first
     * call to vsnprintf() here uses args we got in function argument.
     * The second call is going to use cp_args we made earlier.
     */
    sz = vsnprintf(buf, sizeof(buf), fmt, args);
    if (sz >= 0) {
        if ((size_t)sz >= sizeof(buf)) {
            sz += 1;
            abuf = (char *)OPENSSL_malloc(sz);
            if (abuf == NULL) {
                ret = -1;
            } else {
                sz = vsnprintf(abuf, sz, fmt, cp_args);
                ret = BIO_write(bio, abuf, sz);
                OPENSSL_free(abuf);
            }
        } else {
            /* vsnprintf returns length not including nul-terminator */
            ret = BIO_write(bio, buf, sz);
        }
    }
    va_end(cp_args);
#if defined(_MSC_VER) && _MSC_VER < 1900
done:
    OPENSSL_free(msvc_fmt_alloc);
#endif
    return ret;
}

#ifndef OPENSSL_NO_DEPRECATED_4_1
/*
 * For historical reasons BIO_snprintf and friends return -1 on truncation
 * instead of the C99 snprintf semantic of returning the number of characters
 * that would have been written.  Deprecated in 4.1; new code should call
 * snprintf() / vsnprintf() directly.
 */
int BIO_snprintf(char *buf, size_t n, const char *format, ...)
{
    va_list args;
    int ret;

    va_start(args, format);

    ret = vsnprintf(buf, n, format, args);
    if ((size_t)ret >= n)
        ret = -1;
    va_end(args);

    return ret;
}

int BIO_vsnprintf(char *buf, size_t n, const char *format, va_list args)
{
    int ret;

    ret = vsnprintf(buf, n, format, args);
    if ((size_t)ret >= n)
        ret = -1;

    return ret;
}
#endif /* OPENSSL_NO_DEPRECATED_4_1 */
