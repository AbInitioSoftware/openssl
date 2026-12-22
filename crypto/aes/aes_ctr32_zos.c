/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

/*-
 * AES_ctr32_encrypt for z/OS.
 *
 * On Linux this comes from crypto/aes/asm/aes-s390x.S, which is why upstream
 * pairs asm_arch "s390x" with AES_ASM AES_CTR_ASM AES_XTS_ASM.  We do not
 * build that perlasm (see Configurations/50-os390.conf), but the symbol is
 * not optional: the s390x AES-CCM code calls it unconditionally in
 * providers/implementations/ciphers/cipher_aes_hw_s390x.c, which is compiled
 * whenever OPENSSL_CPUID_OBJ and __s390__ are set.  So crypto/aes/build.info
 * defines AES_CTR_ASM for asm_arch "s390xzos" too, just to make the
 * declaration in include/crypto/aes_platform.h visible to it.
 *
 * That define has a second effect: AES_CTR_ASM also gates the generic
 * (non-s390x-specific) provider AES-CTR key setup in cipher_aes_hw.c, and
 * the generic AES-GCM fallback in cipher_aes_gcm_hw.c that the differential
 * test's masked run exercises once KMA capability is zeroed out.  Both of
 * those call AES_set_encrypt_key first and hand this a real, fully expanded
 * schedule: key->rounds is a genuine round count (10/12/14) and key->rd_key
 * is the expanded key.
 *
 * The s390x AES-CCM caller never calls AES_set_encrypt_key at all.  It
 * builds the AES_KEY by hand through a union with its own KMAC parameter
 * block -- see the "Padding is chosen so that s390x.kmac.k overlaps with
 * ks.ks and fc with ks.ks.rounds" comment in cipher_aes_ccm.h -- so for it
 * key->rounds is the s390x KM function code (S390X_AES_128/192/256, i.e.
 * 18/19/20) and key->rd_key is the raw cipher key, not an expanded schedule
 * and a round count.
 *
 * Real AES round counts and s390x AES function codes never overlap (10, 12,
 * 14 versus 18, 19, 20), and both are architectural constants that cannot
 * change, so key->rounds is what tells the two conventions apart.  Running
 * the CCM caller's raw key through the wrong number of portable-C rounds --
 * or running the CTR/GCM callers' expanded schedule through s390x_km as if
 * it were a raw key -- both produce a keystream that is wrong in exactly
 * the same way on every call with the same key, which is why a differential
 * test comparing accelerated against masked-software output cannot catch
 * either mistake: it only shows up as a decrypt/round-trip failure, or
 * against a known-answer vector.
 *
 * Contract, from CRYPTO_ctr128_encrypt_ctr32 in crypto/modes/ctr128.c:
 * encrypt exactly "blocks" whole blocks, increment only the low 32 bits of
 * the counter between them, and leave ivec alone -- "(*ctr) does not update
 * ivec, caller does".  The caller splits the request so the 32-bit counter
 * cannot wrap inside one call.
 */

/*
 * AES low level APIs are deprecated for public use, but still ok for
 * internal use, as is the case here.
 */
#include "internal/deprecated.h"

#include <string.h>
#include <openssl/aes.h>
#include <openssl/crypto.h>
#include "arch/s390x_arch.h"

void AES_ctr32_encrypt(const unsigned char *in, unsigned char *out,
    size_t blocks, const AES_KEY *key,
    const unsigned char ivec[AES_BLOCK_SIZE])
{
    unsigned char ctr[AES_BLOCK_SIZE];
    unsigned char ks[AES_BLOCK_SIZE];
    unsigned int c;
    size_t i;
    unsigned int fc = (unsigned int)key->rounds;
    /* See the file comment: key->rounds disambiguates the two callers. */
    int hw_key = (fc == S390X_AES_128 || fc == S390X_AES_192
        || fc == S390X_AES_256);
    void *rawkey = (void *)key->rd_key;

    memcpy(ctr, ivec, sizeof(ctr));
    c = ((unsigned int)ctr[12] << 24) | ((unsigned int)ctr[13] << 16)
        | ((unsigned int)ctr[14] << 8) | (unsigned int)ctr[15];

    while (blocks--) {
        if (hw_key)
            s390x_km(ctr, sizeof(ctr), ks, fc, rawkey);
        else
            AES_encrypt(ctr, ks, key);

        for (i = 0; i < AES_BLOCK_SIZE; i++)
            *out++ = *in++ ^ ks[i];

        c++;
        ctr[12] = (unsigned char)(c >> 24);
        ctr[13] = (unsigned char)(c >> 16);
        ctr[14] = (unsigned char)(c >> 8);
        ctr[15] = (unsigned char)c;
    }

    OPENSSL_cleanse(ks, sizeof(ks));
    OPENSSL_cleanse(ctr, sizeof(ctr));
}
