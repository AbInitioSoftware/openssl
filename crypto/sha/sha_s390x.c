/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

/*-
 * SHA-1 and SHA-2 CPACF dispatch for z/OS.
 *
 * On Linux the KIMD fast path lives inside crypto/sha/asm/sha1-s390x.pl and
 * sha512-s390x.pl, which check the capability vector and fall back to a
 * hand-tuned software loop.  Those generate Linux-ABI assembly, so on z/OS
 * the same decision is made here instead and the software fallback is
 * OpenSSL's own C block function, exposed by INCLUDE_C_SHA1,
 * INCLUDE_C_SHA256 and INCLUDE_C_SHA512.
 *
 * This mirrors crypto/sha/sha_riscv.c, which dispatches the same three
 * entry points the same way.
 *
 * The digest state at the head of each context is the CPACF parameter block
 * verbatim -- five words for SHA-1, eight for SHA-256 and SHA-512, big-endian
 * on this machine -- which is why the perlasm passes the context pointer
 * straight to KIMD.  SHA-224 and SHA-384 share their siblings' function
 * codes; only the initial value and the truncation differ, and OpenSSL
 * handles both outside the block function.
 */

#include <stddef.h>
#include <openssl/sha.h>
#include "arch/s390x_arch.h"

void sha1_block_data_order_c(SHA_CTX *c, const void *p, size_t num);
void sha1_block_data_order(SHA_CTX *c, const void *p, size_t num);

void sha1_block_data_order(SHA_CTX *c, const void *p, size_t num)
{
    if (OPENSSL_s390xcap_P.kimd[0] & S390X_CAPBIT(S390X_SHA_1))
        s390x_kimd(p, num * SHA_CBLOCK, S390X_SHA_1, &c->h0);
    else
        sha1_block_data_order_c(c, p, num);
}

void sha256_block_data_order_c(SHA256_CTX *c, const void *p, size_t num);
void sha256_block_data_order(SHA256_CTX *c, const void *p, size_t num);

void sha256_block_data_order(SHA256_CTX *c, const void *p, size_t num)
{
    if (OPENSSL_s390xcap_P.kimd[0] & S390X_CAPBIT(S390X_SHA_256))
        s390x_kimd(p, num * SHA256_CBLOCK, S390X_SHA_256, c->h);
    else
        sha256_block_data_order_c(c, p, num);
}

void sha512_block_data_order_c(SHA512_CTX *c, const void *p, size_t num);
void sha512_block_data_order(SHA512_CTX *c, const void *p, size_t num);

void sha512_block_data_order(SHA512_CTX *c, const void *p, size_t num)
{
    if (OPENSSL_s390xcap_P.kimd[0] & S390X_CAPBIT(S390X_SHA_512))
        s390x_kimd(p, num * SHA512_CBLOCK, S390X_SHA_512, c->h);
    else
        sha512_block_data_order_c(c, p, num);
}
