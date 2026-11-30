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
 * Copyright 2015-2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

/* This must be the first #include file */
#include "../async_local.h"

#ifdef ASYNC_POSIX
#pragma GCC visibility push(default)

#include <stddef.h>
#pragma GCC visibility pop
#pragma GCC visibility push(default)
#include <unistd.h>
#pragma GCC visibility pop
#include <SwiftSFTP_OpenSSL/err.h>
#include <SwiftSFTP_OpenSSL/crypto.h>

#define STACKSIZE 32768

static CRYPTO_RWLOCK *async_mem_lock;

static void *async_stack_alloc(size_t *num);
static void async_stack_free(void *addr);

int async_local_init(void)
{
    async_mem_lock = CRYPTO_THREAD_lock_new();
    return async_mem_lock != NULL;
}

void async_local_deinit(void)
{
    CRYPTO_THREAD_lock_free(async_mem_lock);
}

static int allow_customize = 1;
static ASYNC_stack_alloc_fn stack_alloc_impl = async_stack_alloc;
static ASYNC_stack_free_fn stack_free_impl = async_stack_free;

int ASYNC_is_capable(void)
{
    ucontext_t ctx;

    /*
     * Some platforms provide getcontext() but it does not work (notably
     * MacOSX PPC64). Check for a working getcontext();
     */
    return getcontext(&ctx) == 0;
}

int ASYNC_set_mem_functions(ASYNC_stack_alloc_fn alloc_fn,
    ASYNC_stack_free_fn free_fn)
{
    OPENSSL_init_crypto(OPENSSL_INIT_ASYNC, NULL);

    if (!CRYPTO_THREAD_write_lock(async_mem_lock))
        return 0;
    if (!allow_customize) {
        CRYPTO_THREAD_unlock(async_mem_lock);
        return 0;
    }
    CRYPTO_THREAD_unlock(async_mem_lock);

    if (alloc_fn != NULL)
        stack_alloc_impl = alloc_fn;
    if (free_fn != NULL)
        stack_free_impl = free_fn;
    return 1;
}

void ASYNC_get_mem_functions(ASYNC_stack_alloc_fn *alloc_fn,
    ASYNC_stack_free_fn *free_fn)
{
    if (alloc_fn != NULL)
        *alloc_fn = stack_alloc_impl;
    if (free_fn != NULL)
        *free_fn = stack_free_impl;
}

static void *async_stack_alloc(size_t *num)
{
    return OPENSSL_malloc(*num);
}

static void async_stack_free(void *addr)
{
    OPENSSL_free(addr);
}

void async_local_cleanup(void)
{
}

int async_fibre_makecontext(async_fibre *fibre)
{
#ifndef USE_SWAPCONTEXT
    fibre->env_init = 0;
#endif
    if (getcontext(&fibre->fibre) == 0) {
        size_t num = STACKSIZE;

        /*
         *  Disallow customisation after the first
         *  stack is allocated.
         */
        if (allow_customize) {
            if (!CRYPTO_THREAD_write_lock(async_mem_lock))
                return 0;
            allow_customize = 0;
            CRYPTO_THREAD_unlock(async_mem_lock);
        }

        fibre->fibre.uc_stack.ss_sp = stack_alloc_impl(&num);
        if (fibre->fibre.uc_stack.ss_sp != NULL) {
            fibre->fibre.uc_stack.ss_size = num;
            fibre->fibre.uc_link = NULL;
#ifndef __e2k__
            makecontext(&fibre->fibre, async_start_func, 0);
#else
            makecontext_e2k(&fibre->fibre, async_start_func, 0);
#endif
            return 1;
        }
    } else {
        fibre->fibre.uc_stack.ss_sp = NULL;
    }
    return 0;
}

void async_fibre_free(async_fibre *fibre)
{
    stack_free_impl(fibre->fibre.uc_stack.ss_sp);
    fibre->fibre.uc_stack.ss_sp = NULL;
#ifdef __e2k__
    freecontext_e2k(&fibre->fibre);
#endif
}

#endif
