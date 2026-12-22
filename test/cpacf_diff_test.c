/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

/*-
 * cpacf_diff_test -- differential test for hardware-accelerated crypto.
 *
 * Prints one deterministic line per test case.  Run it twice, once normally
 * and once with the platform's capability vector masked so the library takes
 * its software path, then diff the two outputs.  Any difference is a bug in
 * an accelerated code path.  test/recipes/30-test_cpacf_diff.t drives that.
 *
 * This covers three areas beyond standard single-shot vectors:
 *
 *   - AEAD (AES-GCM and AES-CCM) across key, IV, tag, and AAD combinations.
 *   - Chunked updates, round-tripping chaining values through parameter blocks.
 *   - Large operands (up to 8 MiB), exercising CPACF partial-completion retry
 *     loops in crypto/s390x_zos.c.
 *
 * Outputs are reduced with FNV-1a and inputs are generated with SplitMix64 so
 * both runs see identical bytes without depending on libcrypto digests for
 * test reduction.  Embedded known-answer tests anchor both paths to published
 * FIPS/GCM vectors.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdarg.h>

#include <openssl/evp.h>
#include <openssl/err.h>

static int failures = 0;
static unsigned long cases = 0;

/* ---------------------------------------------------------------- helpers */

#define FNV64_OFFSET 0xcbf29ce484222325ULL
#define FNV64_PRIME 0x100000001b3ULL

static uint64_t fnv1a(const unsigned char *p, size_t n)
{
    uint64_t h = FNV64_OFFSET;
    size_t i;

    for (i = 0; i < n; i++) {
        h ^= (uint64_t)p[i];
        h *= FNV64_PRIME;
    }
    return h;
}

/* SplitMix64, so both runs see byte-identical input without touching disk. */
static uint64_t sm_state;

static void seed_data(uint64_t seed)
{
    sm_state = seed;
}

static uint64_t next_u64(void)
{
    uint64_t z;

    sm_state += 0x9e3779b97f4a7c15ULL;
    z = sm_state;
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}

static void fill(unsigned char *buf, size_t n)
{
    size_t i;

    for (i = 0; i < n; i++)
        buf[i] = (unsigned char)(next_u64() >> 24);
}

static void emit(const char *fmt, ...)
{
    va_list ap;

    va_start(ap, fmt);
    vprintf(fmt, ap);
    va_end(ap);
    cases++;
}

static void fail(const char *what)
{
    printf("FAIL %s\n", what);
    failures++;
}

/*
 * Sizes chosen around block and buffer boundaries, then far past them.  The
 * last two drive the CPACF partial-completion path.
 */
static const size_t sizes[] = {
    0, 1, 15, 16, 17, 31, 32, 33, 63, 64, 65, 127, 128, 129,
    255, 256, 1023, 1024, 1025, 4095, 4096, 4097, 65535, 65536,
    1024 * 1024, 8 * 1024 * 1024
};
#define NSIZES (sizeof(sizes) / sizeof(sizes[0]))
#define MAXSIZE (8 * 1024 * 1024)

static size_t max_size = MAXSIZE;

static int size_skip(size_t len)
{
    return len > max_size;
}

/* Chunk sizes for streamed updates.  0 means one single-shot call. */
static const size_t chunks[] = { 0, 1, 7, 16, 64, 4096 };
#define NCHUNKS (sizeof(chunks) / sizeof(chunks[0]))

static int chunk_applies(size_t chunk, size_t len)
{
    if (chunk == 0)
        return 1;
    if (len <= 4096)
        return 1;
    return chunk >= 4096;
}

/* ---------------------------------------------------------------- digests */

static const char *const digests[] = {
    "SHA1", "SHA224", "SHA256", "SHA384", "SHA512",
    "SHA3-224", "SHA3-256", "SHA3-384", "SHA3-512"
};
#define NDIGESTS (sizeof(digests) / sizeof(digests[0]))

static void run_digests(const unsigned char *data)
{
    unsigned char out[EVP_MAX_MD_SIZE];
    unsigned int outlen;
    size_t d, s, c;

    for (d = 0; d < NDIGESTS; d++) {
        EVP_MD *md = EVP_MD_fetch(NULL, digests[d], NULL);

        if (md == NULL) {
            fail(digests[d]);
            continue;
        }

        for (s = 0; s < NSIZES; s++) {
            if (size_skip(sizes[s]))
                continue;
            for (c = 0; c < NCHUNKS; c++) {
                EVP_MD_CTX *ctx;
                size_t off = 0;

                if (!chunk_applies(chunks[c], sizes[s]))
                    continue;

                if ((ctx = EVP_MD_CTX_new()) == NULL
                    || !EVP_DigestInit_ex(ctx, md, NULL)) {
                    fail(digests[d]);
                    EVP_MD_CTX_free(ctx);
                    continue;
                }

                if (chunks[c] == 0) {
                    if (!EVP_DigestUpdate(ctx, data, sizes[s]))
                        fail(digests[d]);
                } else {
                    while (off < sizes[s]) {
                        size_t n = sizes[s] - off;

                        if (n > chunks[c])
                            n = chunks[c];
                        if (!EVP_DigestUpdate(ctx, data + off, n)) {
                            fail(digests[d]);
                            break;
                        }
                        off += n;
                    }
                }

                if (!EVP_DigestFinal_ex(ctx, out, &outlen))
                    fail(digests[d]);
                else
                    emit("md %-9s len=%-8lu chunk=%-5lu %016llx\n",
                        digests[d], (unsigned long)sizes[s],
                        (unsigned long)chunks[c],
                        (unsigned long long)fnv1a(out, outlen));
                EVP_MD_CTX_free(ctx);
            }
        }
        EVP_MD_free(md);
    }
}

/* ------------------------------------------------------------------- XOFs */

static const char *const xofs[] = { "SHAKE128", "SHAKE256" };
static const size_t xoflens[] = { 1, 16, 31, 32, 33, 64, 200, 4096 };

static void run_xofs(const unsigned char *data)
{
    size_t x, s, l;

    for (x = 0; x < 2; x++) {
        EVP_MD *md = EVP_MD_fetch(NULL, xofs[x], NULL);

        if (md == NULL) {
            fail(xofs[x]);
            continue;
        }
        for (s = 0; s < NSIZES; s++) {
            if (size_skip(sizes[s]))
                continue;
            if (sizes[s] > 65536 && sizes[s] != 1024 * 1024)
                continue;
            for (l = 0; l < sizeof(xoflens) / sizeof(xoflens[0]); l++) {
                EVP_MD_CTX *ctx = EVP_MD_CTX_new();
                unsigned char *out = OPENSSL_malloc(xoflens[l]);

                if (ctx == NULL || out == NULL
                    || !EVP_DigestInit_ex(ctx, md, NULL)
                    || !EVP_DigestUpdate(ctx, data, sizes[s])
                    || !EVP_DigestFinalXOF(ctx, out, xoflens[l]))
                    fail(xofs[x]);
                else
                    emit("xof %-8s len=%-8lu out=%-5lu %016llx\n",
                        xofs[x], (unsigned long)sizes[s],
                        (unsigned long)xoflens[l],
                        (unsigned long long)fnv1a(out, xoflens[l]));
                OPENSSL_free(out);
                EVP_MD_CTX_free(ctx);
            }
        }
        EVP_MD_free(md);
    }
}

/* --------------------------------------------------- ciphers, non-AEAD */

static const char *const ciphers[] = {
    "AES-128-ECB", "AES-192-ECB", "AES-256-ECB",
    "AES-128-CBC", "AES-192-CBC", "AES-256-CBC",
    "AES-128-CTR", "AES-192-CTR", "AES-256-CTR",
    "AES-128-OFB", "AES-192-OFB", "AES-256-OFB",
    "AES-128-CFB", "AES-192-CFB", "AES-256-CFB",
    "AES-128-CFB8", "AES-192-CFB8", "AES-256-CFB8",
    "AES-128-CFB1", "AES-192-CFB1", "AES-256-CFB1"
};
#define NCIPHERS (sizeof(ciphers) / sizeof(ciphers[0]))

static const unsigned char key32[32] = {
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
    0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
    0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f
};
static const unsigned char iv16[16] = {
    0xf0, 0xe1, 0xd2, 0xc3, 0xb4, 0xa5, 0x96, 0x87,
    0x78, 0x69, 0x5a, 0x4b, 0x3c, 0x2d, 0x1e, 0x0f
};

static void run_ciphers(const unsigned char *data, unsigned char *ct,
    unsigned char *rt)
{
    size_t i, s, c;

    for (i = 0; i < NCIPHERS; i++) {
        EVP_CIPHER *ciph = EVP_CIPHER_fetch(NULL, ciphers[i], NULL);
        int blocksz;

        if (ciph == NULL) {
            fail(ciphers[i]);
            continue;
        }
        blocksz = EVP_CIPHER_get_block_size(ciph);

        for (s = 0; s < NSIZES; s++) {
            if (size_skip(sizes[s]))
                continue;
            if (blocksz > 1 && (sizes[s] % (size_t)blocksz) != 0)
                continue;

            for (c = 0; c < NCHUNKS; c++) {
                EVP_CIPHER_CTX *ectx, *dctx;
                int outl, tmpl;
                size_t off = 0, ctlen = 0, rtlen = 0;

                if (!chunk_applies(chunks[c], sizes[s]))
                    continue;
                if (chunks[c] != 0 && strstr(ciphers[i], "CFB1") != NULL)
                    continue;

                ectx = EVP_CIPHER_CTX_new();
                if (ectx == NULL
                    || !EVP_EncryptInit_ex(ectx, ciph, NULL, key32, iv16)
                    || !EVP_CIPHER_CTX_set_padding(ectx, 0)) {
                    fail(ciphers[i]);
                    EVP_CIPHER_CTX_free(ectx);
                    continue;
                }

                if (chunks[c] == 0) {
                    if (!EVP_EncryptUpdate(ectx, ct, &outl, data,
                            (int)sizes[s]))
                        fail(ciphers[i]);
                    ctlen = (size_t)outl;
                } else {
                    while (off < sizes[s]) {
                        size_t n = sizes[s] - off;

                        if (n > chunks[c])
                            n = chunks[c];
                        if (!EVP_EncryptUpdate(ectx, ct + ctlen, &outl,
                                data + off, (int)n)) {
                            fail(ciphers[i]);
                            break;
                        }
                        ctlen += (size_t)outl;
                        off += n;
                    }
                }
                if (!EVP_EncryptFinal_ex(ectx, ct + ctlen, &outl))
                    fail(ciphers[i]);
                ctlen += (size_t)outl;
                EVP_CIPHER_CTX_free(ectx);

                emit("enc %-12s len=%-8lu chunk=%-5lu %016llx\n",
                    ciphers[i], (unsigned long)sizes[s],
                    (unsigned long)chunks[c],
                    (unsigned long long)fnv1a(ct, ctlen));

                dctx = EVP_CIPHER_CTX_new();
                if (dctx == NULL
                    || !EVP_DecryptInit_ex(dctx, ciph, NULL, key32, iv16)
                    || !EVP_CIPHER_CTX_set_padding(dctx, 0)
                    || !EVP_DecryptUpdate(dctx, rt, &outl, ct, (int)ctlen)
                    || !EVP_DecryptFinal_ex(dctx, rt + outl, &tmpl)) {
                    fail(ciphers[i]);
                } else {
                    rtlen = (size_t)outl + (size_t)tmpl;
                    if (rtlen != sizes[s]
                        || (sizes[s] != 0 && memcmp(rt, data, sizes[s]) != 0))
                        fail("round trip");
                }
                EVP_CIPHER_CTX_free(dctx);
            }
        }
        EVP_CIPHER_free(ciph);
    }
}

/* -------------------------------------------------------------- AES-GCM */

static const char *const gcms[] = {
    "AES-128-GCM", "AES-192-GCM", "AES-256-GCM"
};
static const size_t aadlens[] = { 0, 1, 15, 16, 17, 64, 4096 };
static const int gcm_ivlens[] = { 12, 8, 16, 60 };
static const int gcm_taglens[] = { 16, 12, 8, 4 };

static void run_gcm(const unsigned char *data, const unsigned char *aad,
    unsigned char *ct, unsigned char *rt)
{
    unsigned char tag[16], tag2[16];
    size_t g, s, a, v, t, c;

    for (g = 0; g < 3; g++) {
        EVP_CIPHER *ciph = EVP_CIPHER_fetch(NULL, gcms[g], NULL);

        if (ciph == NULL) {
            fail(gcms[g]);
            continue;
        }
        for (s = 0; s < NSIZES; s++) {
            if (size_skip(sizes[s]))
                continue;
            for (a = 0; a < sizeof(aadlens) / sizeof(aadlens[0]); a++) {
                for (v = 0; v < 4; v++) {
                    for (t = 0; t < 4; t++) {
                        for (c = 0; c < NCHUNKS; c++) {
                            EVP_CIPHER_CTX *ctx;
                            int outl;
                            size_t off = 0, ctlen = 0;

                            if ((v != 0 || t != 0 || a != 0)
                                && sizes[s] != 1024)
                                continue;
                            if (!chunk_applies(chunks[c], sizes[s]))
                                continue;

                            ctx = EVP_CIPHER_CTX_new();
                            if (ctx == NULL
                                || !EVP_EncryptInit_ex(ctx, ciph, NULL, NULL,
                                    NULL)
                                || !EVP_CIPHER_CTX_ctrl(ctx,
                                    EVP_CTRL_AEAD_SET_IVLEN, gcm_ivlens[v],
                                    NULL)
                                || !EVP_EncryptInit_ex(ctx, NULL, NULL, key32,
                                    iv16)) {
                                fail(gcms[g]);
                                EVP_CIPHER_CTX_free(ctx);
                                continue;
                            }
                            if (aadlens[a] != 0
                                && !EVP_EncryptUpdate(ctx, NULL, &outl, aad,
                                    (int)aadlens[a]))
                                fail(gcms[g]);

                            if (chunks[c] == 0) {
                                if (!EVP_EncryptUpdate(ctx, ct, &outl, data,
                                        (int)sizes[s]))
                                    fail(gcms[g]);
                                ctlen = (size_t)outl;
                            } else {
                                while (off < sizes[s]) {
                                    size_t n = sizes[s] - off;

                                    if (n > chunks[c])
                                        n = chunks[c];
                                    if (!EVP_EncryptUpdate(ctx, ct + ctlen,
                                            &outl, data + off, (int)n)) {
                                        fail(gcms[g]);
                                        break;
                                    }
                                    ctlen += (size_t)outl;
                                    off += n;
                                }
                            }
                            if (!EVP_EncryptFinal_ex(ctx, ct + ctlen, &outl))
                                fail(gcms[g]);
                            ctlen += (size_t)outl;
                            if (!EVP_CIPHER_CTX_ctrl(ctx,
                                    EVP_CTRL_AEAD_GET_TAG, gcm_taglens[t],
                                    tag))
                                fail(gcms[g]);
                            EVP_CIPHER_CTX_free(ctx);

                            memcpy(tag2, tag, (size_t)gcm_taglens[t]);
                            emit("gcm %-12s len=%-8lu aad=%-5lu iv=%-3d "
                                 "tag=%-3d chunk=%-5lu %016llx %016llx\n",
                                gcms[g], (unsigned long)sizes[s],
                                (unsigned long)aadlens[a], gcm_ivlens[v],
                                gcm_taglens[t], (unsigned long)chunks[c],
                                (unsigned long long)fnv1a(ct, ctlen),
                                (unsigned long long)fnv1a(tag2,
                                    (size_t)gcm_taglens[t]));

                            ctx = EVP_CIPHER_CTX_new();
                            if (ctx == NULL
                                || !EVP_DecryptInit_ex(ctx, ciph, NULL, NULL,
                                    NULL)
                                || !EVP_CIPHER_CTX_ctrl(ctx,
                                    EVP_CTRL_AEAD_SET_IVLEN, gcm_ivlens[v],
                                    NULL)
                                || !EVP_DecryptInit_ex(ctx, NULL, NULL, key32,
                                    iv16)) {
                                fail(gcms[g]);
                                EVP_CIPHER_CTX_free(ctx);
                                continue;
                            }
                            if (aadlens[a] != 0
                                && !EVP_DecryptUpdate(ctx, NULL, &outl, aad,
                                    (int)aadlens[a]))
                                fail(gcms[g]);
                            if (!EVP_DecryptUpdate(ctx, rt, &outl, ct,
                                    (int)ctlen))
                                fail(gcms[g]);
                            if (!EVP_CIPHER_CTX_ctrl(ctx,
                                    EVP_CTRL_AEAD_SET_TAG, gcm_taglens[t],
                                    tag2))
                                fail(gcms[g]);
                            if (EVP_DecryptFinal_ex(ctx, rt + outl, &outl)
                                <= 0)
                                fail("gcm tag verify");
                            else if (sizes[s] != 0
                                && memcmp(rt, data, sizes[s]) != 0)
                                fail("gcm round trip");
                            EVP_CIPHER_CTX_free(ctx);
                        }
                    }
                }
            }
        }
        EVP_CIPHER_free(ciph);
    }
}

/* -------------------------------------------------------------- AES-CCM */

static const char *const ccms[] = {
    "AES-128-CCM", "AES-192-CCM", "AES-256-CCM"
};
static const int ccm_ivlens[] = { 7, 8, 12, 13 };
static const int ccm_taglens[] = { 16, 14, 12, 10, 8, 6, 4 };

static void run_ccm(const unsigned char *data, const unsigned char *aad,
    unsigned char *ct, unsigned char *rt)
{
    unsigned char tag[16], tag2[16];
    size_t m, s, a, v, t;

    for (m = 0; m < 3; m++) {
        EVP_CIPHER *ciph = EVP_CIPHER_fetch(NULL, ccms[m], NULL);

        if (ciph == NULL) {
            fail(ccms[m]);
            continue;
        }
        for (s = 0; s < NSIZES; s++) {
            if (size_skip(sizes[s]))
                continue;
            for (a = 0; a < sizeof(aadlens) / sizeof(aadlens[0]); a++) {
                for (v = 0; v < 4; v++) {
                    for (t = 0; t < 7; t++) {
                        EVP_CIPHER_CTX *ctx;
                        int outl;
                        size_t ctlen;
                        double lmax;

                        if ((v != 0 || t != 0 || a != 0) && sizes[s] != 1024)
                            continue;
                        lmax = 1.0;
                        {
                            int L = 15 - ccm_ivlens[v], k;

                            for (k = 0; k < L && k < 8; k++)
                                lmax *= 256.0;
                        }
                        if ((double)sizes[s] >= lmax)
                            continue;

                        ctx = EVP_CIPHER_CTX_new();
                        if (ctx == NULL
                            || !EVP_EncryptInit_ex(ctx, ciph, NULL, NULL, NULL)
                            || !EVP_CIPHER_CTX_ctrl(ctx,
                                EVP_CTRL_AEAD_SET_IVLEN, ccm_ivlens[v], NULL)
                            || !EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG,
                                ccm_taglens[t], NULL)
                            || !EVP_EncryptInit_ex(ctx, NULL, NULL, key32,
                                iv16)) {
                            fail(ccms[m]);
                            EVP_CIPHER_CTX_free(ctx);
                            continue;
                        }
                        if (!EVP_EncryptUpdate(ctx, NULL, &outl, NULL,
                                (int)sizes[s]))
                            fail(ccms[m]);
                        if (aadlens[a] != 0
                            && !EVP_EncryptUpdate(ctx, NULL, &outl, aad,
                                (int)aadlens[a]))
                            fail(ccms[m]);
                        if (!EVP_EncryptUpdate(ctx, ct, &outl, data,
                                (int)sizes[s]))
                            fail(ccms[m]);
                        ctlen = (size_t)outl;
                        if (!EVP_EncryptFinal_ex(ctx, ct + ctlen, &outl))
                            fail(ccms[m]);
                        ctlen += (size_t)outl;
                        if (!EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG,
                                ccm_taglens[t], tag))
                            fail(ccms[m]);
                        EVP_CIPHER_CTX_free(ctx);

                        memcpy(tag2, tag, (size_t)ccm_taglens[t]);
                        emit("ccm %-12s len=%-8lu aad=%-5lu iv=%-3d tag=%-3d "
                             "%016llx %016llx\n",
                            ccms[m], (unsigned long)sizes[s],
                            (unsigned long)aadlens[a], ccm_ivlens[v],
                            ccm_taglens[t],
                            (unsigned long long)fnv1a(ct, ctlen),
                            (unsigned long long)fnv1a(tag2,
                                (size_t)ccm_taglens[t]));

                        ctx = EVP_CIPHER_CTX_new();
                        if (ctx == NULL
                            || !EVP_DecryptInit_ex(ctx, ciph, NULL, NULL, NULL)
                            || !EVP_CIPHER_CTX_ctrl(ctx,
                                EVP_CTRL_AEAD_SET_IVLEN, ccm_ivlens[v], NULL)
                            || !EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG,
                                ccm_taglens[t], tag2)
                            || !EVP_DecryptInit_ex(ctx, NULL, NULL, key32,
                                iv16)) {
                            fail(ccms[m]);
                            EVP_CIPHER_CTX_free(ctx);
                            continue;
                        }
                        if (!EVP_DecryptUpdate(ctx, NULL, &outl, NULL,
                                (int)ctlen))
                            fail(ccms[m]);
                        if (aadlens[a] != 0
                            && !EVP_DecryptUpdate(ctx, NULL, &outl, aad,
                                (int)aadlens[a]))
                            fail(ccms[m]);
                        if (EVP_DecryptUpdate(ctx, rt, &outl, ct, (int)ctlen)
                            <= 0)
                            fail("ccm tag verify");
                        else if (sizes[s] != 0
                            && memcmp(rt, data, sizes[s]) != 0)
                            fail("ccm round trip");
                        EVP_CIPHER_CTX_free(ctx);
                    }
                }
            }
        }
        EVP_CIPHER_free(ciph);
    }
}

/* --------------------------------------------------- known answer tests */

static int hexeq(const unsigned char *got, size_t gotlen, const char *want)
{
    size_t i;

    if (strlen(want) != gotlen * 2)
        return 0;
    for (i = 0; i < gotlen; i++) {
        char b[3];

        b[0] = want[i * 2];
        b[1] = want[i * 2 + 1];
        b[2] = '\0';
        if ((unsigned char)strtoul(b, NULL, 16) != got[i])
            return 0;
    }
    return 1;
}

struct md_kat {
    const char *alg;
    const char *msg;
    const char *want;
};

/*
 * FIPS 180-4 and FIPS 202, message "abc".  Written as \x escapes so builds
 * with -DCHARSET_EBCDIC hash the exact ASCII bytes 0x61 0x62 0x63.
 */
static const struct md_kat md_kats[] = {
    { "SHA1", "\x61\x62\x63", "a9993e364706816aba3e25717850c26c9cd0d89d" },
    { "SHA224", "\x61\x62\x63",
        "23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7" },
    { "SHA256", "\x61\x62\x63",
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" },
    { "SHA384", "\x61\x62\x63",
        "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed"
        "8086072ba1e7cc2358baeca134c825a7" },
    { "SHA512", "\x61\x62\x63",
        "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
        "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f" },
    { "SHA3-224", "\x61\x62\x63",
        "e642824c3f8cf24ad09234ee7d3c766fc9a3a5168d0c94ad73b46fdf" },
    { "SHA3-256", "\x61\x62\x63",
        "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532" },
    { "SHA3-384", "\x61\x62\x63",
        "ec01498288516fc926459f58e2c6ad8df9b473cb0fc08c2596da7cf0e49be4b2"
        "98d88cea927ac7f539f1edf228376d25" },
    { "SHA3-512", "\x61\x62\x63",
        "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e"
        "10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0" }
};

static void run_kats(void)
{
    unsigned char out[EVP_MAX_MD_SIZE];
    unsigned char buf[64];
    unsigned int outlen;
    size_t i;
    EVP_CIPHER *ciph;
    EVP_CIPHER_CTX *ctx;
    int outl;

    static const unsigned char fips197_key[16] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f
    };
    static const unsigned char fips197_pt[16] = {
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
        0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff
    };
    static const unsigned char zero[16] = { 0 };

    for (i = 0; i < sizeof(md_kats) / sizeof(md_kats[0]); i++) {
        EVP_MD *md = EVP_MD_fetch(NULL, md_kats[i].alg, NULL);

        if (md == NULL
            || !EVP_Digest(md_kats[i].msg, strlen(md_kats[i].msg), out,
                &outlen, md, NULL))
            fail(md_kats[i].alg);
        else if (!hexeq(out, outlen, md_kats[i].want))
            fail(md_kats[i].alg);
        else
            emit("kat md %-9s ok\n", md_kats[i].alg);
        EVP_MD_free(md);
    }

    {
        EVP_MD *md = EVP_MD_fetch(NULL, "SHAKE128", NULL);
        EVP_MD_CTX *mctx = EVP_MD_CTX_new();

        if (md == NULL || mctx == NULL
            || !EVP_DigestInit_ex(mctx, md, NULL)
            || !EVP_DigestUpdate(mctx, "\x61\x62\x63", 3)
            || !EVP_DigestFinalXOF(mctx, buf, 32))
            fail("SHAKE128");
        else if (!hexeq(buf, 32,
                     "5881092dd818bf5cf8a3ddb793fbcba74097d5c526a6d35f97b83351940f2cc8"))
            fail("SHAKE128 kat");
        else
            emit("kat xof SHAKE128  ok\n");
        EVP_MD_CTX_free(mctx);
        EVP_MD_free(md);
    }

    ciph = EVP_CIPHER_fetch(NULL, "AES-128-ECB", NULL);
    ctx = EVP_CIPHER_CTX_new();
    if (ciph == NULL || ctx == NULL
        || !EVP_EncryptInit_ex(ctx, ciph, NULL, fips197_key, NULL)
        || !EVP_CIPHER_CTX_set_padding(ctx, 0)
        || !EVP_EncryptUpdate(ctx, buf, &outl, fips197_pt, 16))
        fail("AES-128-ECB kat");
    else if (!hexeq(buf, 16, "69c4e0d86a7b0430d8cdb78070b4c55a"))
        fail("AES-128-ECB kat");
    else
        emit("kat aes AES-128-ECB ok\n");
    EVP_CIPHER_CTX_free(ctx);
    EVP_CIPHER_free(ciph);

    ciph = EVP_CIPHER_fetch(NULL, "AES-128-GCM", NULL);
    ctx = EVP_CIPHER_CTX_new();
    if (ciph == NULL || ctx == NULL
        || !EVP_EncryptInit_ex(ctx, ciph, NULL, zero, zero)
        || !EVP_EncryptUpdate(ctx, buf, &outl, zero, 16)
        || !EVP_EncryptFinal_ex(ctx, buf + 16, &outl)
        || !EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, 16, buf + 16))
        fail("AES-128-GCM kat");
    else if (!hexeq(buf, 16, "0388dace60b6a392f328c2b971b2fe78")
        || !hexeq(buf + 16, 16, "ab6e47d42cec13bdf53a67b21257bddf"))
        fail("AES-128-GCM kat");
    else
        emit("kat gcm AES-128-GCM ok\n");
    EVP_CIPHER_CTX_free(ctx);
    EVP_CIPHER_free(ciph);
}

/* ------------------------------------------------------------------ main */

int main(void)
{
    unsigned char *data, *aad, *ct, *rt;

    {
        const char *e = getenv("OPENSSL_CPACF_MAXSIZE");

        if (e != NULL) {
            unsigned long v = strtoul(e, NULL, 0);

            if (v > 0 && (size_t)v < max_size)
                max_size = (size_t)v;
        }
    }

    data = OPENSSL_malloc(max_size);
    aad = OPENSSL_malloc(4096);
    ct = OPENSSL_malloc(max_size + 64);
    rt = OPENSSL_malloc(max_size + 64);
    if (data == NULL || aad == NULL || ct == NULL || rt == NULL) {
        fprintf(stderr, "out of memory\n");
        OPENSSL_free(data);
        OPENSSL_free(aad);
        OPENSSL_free(ct);
        OPENSSL_free(rt);
        return 2;
    }

    seed_data(0x0123456789abcdefULL);
    fill(data, max_size);
    fill(aad, 4096);

    printf("# cpacf_diff_test maxsize=%lu\n", (unsigned long)max_size);
    run_digests(data);
    run_xofs(data);
    run_ciphers(data, ct, rt);
    run_gcm(data, aad, ct, rt);
    run_ccm(data, aad, ct, rt);
    run_kats();
    printf("# cases=%lu failures=%d\n", cases, failures);

    OPENSSL_free(data);
    OPENSSL_free(aad);
    OPENSSL_free(ct);
    OPENSSL_free(rt);

    if (failures != 0) {
        ERR_print_errors_fp(stderr);
        return 1;
    }
    return 0;
}
