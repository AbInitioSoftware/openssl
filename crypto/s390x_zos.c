/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

/*-
 * z/OS CPACF support.
 *
 * On Linux these entry points come from crypto/s390xcpuid.S, which perlasm
 * generates in GNU/ELF syntax against the Linux s390 ABI (arguments in
 * r2-r6, return address in r14, stack pointer in r15).  Neither is usable
 * here.  IBM Open XL C/C++ expects HLASM rather than GNU assembler syntax,
 * and z/OS uses XPLINK, where r4 is the biased stack pointer, r5 addresses
 * the writable static area and r12 the Language Environment common anchor
 * area.  OpenSSL has no z/OS perlasm scheme: crypto/perlasm/s390x.pm
 * hardcodes the Linux ABI, and perlasm_scheme "31" versus "64" selects only
 * the pointer width.
 *
 * Writing the wrappers as C functions holding inline assembly lets the
 * compiler emit the XPLINK prologue and epilogue and save whatever preserved
 * registers we ask for, so only the instructions themselves are by hand.
 *
 * The CPACF instructions are emitted as self-defining terms rather than
 * mnemonics so the encoding does not depend on the assembler knowing the
 * newer opcodes.  Every encoding below is byte-identical to the one in
 * crypto/s390xcpuid.pl apart from the register fields, which are moved off
 * r4/r5.  Field layouts: RRE is opcode(0-15), ignored(16-23), R1(24-27),
 * R2(28-31); RRF-c replaces the ignored byte with M3(16-19); RRF-b uses
 * R3(16-19), M4(20-23), R1(24-27), R2(28-31); S is opcode(0-15), B2(16-19),
 * D2(20-31).  The register assignment used throughout is:
 *
 *     r0      function code                 (architecturally fixed)
 *     r1      parameter block address       (architecturally fixed)
 *     r2/r3   even-odd operand pair         (volatile under XPLINK)
 *     r8/r9   second even-odd operand pair  (preserved; compiler saves it)
 *     r10     single-register operand       (preserved; compiler saves it)
 *
 * Registers are bound with GCC/clang local register variables rather than
 * the "{rN}" constraint spelling in the Open XL documentation, because the
 * former is what arch/s390/crypto/cpacf.h in the Linux kernel uses and is
 * accepted by upstream clang as well, which makes this file testable off
 * z/OS.  To check a change, rewrite the HLASM into GNU syntax and build it
 * for Linux s390x:
 *
 *   sed -e 's|^#define S390X_INSN(hex).*|#define S390X_INSN(hex) ".long 0x" hex "\\n"|' \
 *       -e 's|^#define S390X_RETRY.*|#define S390X_RETRY "brc 1,.-4\\n"|'               \
 *       -e 's|"         IPM   %\[cc\]\\n"|"ipm %[cc]\\n"|'                              \
 *       -e 's|"         SRL   %\[cc\],28\\n"|"srl %[cc],28\\n"|'                        \
 *       -e 's|S390X_INSN("E70000000044")|".byte 0xe7,0,0,0,0,0x44\\n"|'                 \
 *       crypto/s390x_zos.c > /tmp/t.c
 *   clang --target=s390x-linux-gnu -march=z15 -O2 -std=gnu99 -D__MVS__ -c /tmp/t.c
 *
 * then disassemble and confirm each instruction word matches the comment
 * beside it.
 *
 * "BRC 1,*-4" re-executes the preceding four-byte instruction while the
 * condition code is 3, which is how the CPACF instructions report partial
 * completion.  In HLASM "*" is the address of the current instruction, so
 * "*-4" is the self-defining term ahead of it.
 *
 * In AMODE 31 the CPACF instructions take the operand address from bits
 * 33-63 and the operand length from bits 32-63 of the designated registers,
 * so 32-bit pointers and lengths need no widening.
 */

#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <openssl/crypto.h>
#include "arch/s390x_arch.h"

#ifndef __MVS__
#error "crypto/s390x_zos.c is only for z/OS builds"
#endif

/*
 * Nearly every s390x fast path in the tree is gated on __s390__ -- see
 * include/crypto/aes_platform.h, the provider cipher headers under
 * providers/implementations/ciphers and sha3_prov.c.  If the compiler
 * stopped predefining it these wrappers would still build and link but
 * nothing would ever call them, so fail loudly instead of quietly losing
 * every CPACF fast path.
 */
#ifndef __s390__
#error "__s390__ is not predefined; the s390x fast paths would be compiled out"
#endif

#define S390X_INSN(hex) "         DC    X'" hex "'\n"
#define S390X_RETRY "         BRC   1,*-4\n"

/*-
 * void s390x_kimd(const unsigned char *in, size_t len, unsigned int fc,
 *                 void *param)
 *
 * KIMD %r0,%r2 -- M3=8, R1=0, R2=2; unchanged from s390xcpuid.pl.
 */
void s390x_kimd(const unsigned char *in, size_t len, unsigned int fc,
    void *param)
{
    register unsigned long r0 __asm__("r0") = fc;
    register unsigned long r1 __asm__("r1") = (unsigned long)param;
    register unsigned long r2 __asm__("r2") = (unsigned long)in;
    register unsigned long r3 __asm__("r3") = (unsigned long)len;

    __asm__ volatile(S390X_INSN("B93E8002") S390X_RETRY
        : "+d"(r2), "+d"(r3)
        : "d"(r0), "d"(r1)
        : "cc", "memory");
}

/*-
 * void s390x_klmd(const unsigned char *in, size_t inlen, unsigned char *out,
 *                 size_t outlen, unsigned int fc, void *param)
 *
 * KLMD %r8,%r2 -- M3=8, R1=8 (out/outlen), R2=2 (in/inlen).
 * s390xcpuid.pl uses R1=4, which is the z/OS stack pointer.
 */
void s390x_klmd(const unsigned char *in, size_t inlen, unsigned char *out,
    size_t outlen, unsigned int fc, void *param)
{
    register unsigned long r0 __asm__("r0") = fc;
    register unsigned long r1 __asm__("r1") = (unsigned long)param;
    register unsigned long r2 __asm__("r2") = (unsigned long)in;
    register unsigned long r3 __asm__("r3") = (unsigned long)inlen;
    register unsigned long r8 __asm__("r8") = (unsigned long)out;
    register unsigned long r9 __asm__("r9") = (unsigned long)outlen;

    __asm__ volatile(S390X_INSN("B93F8082") S390X_RETRY
        : "+d"(r2), "+d"(r3), "+d"(r8), "+d"(r9)
        : "d"(r0), "d"(r1)
        : "cc", "memory");
}

/*-
 * void s390x_km(const unsigned char *in, size_t len, unsigned char *out,
 *               unsigned int fc, void *param)
 *
 * KM %r8,%r2 -- R1=8 (out), R2=2 (in/len).  s390xcpuid.pl uses R1=4.
 */
void s390x_km(const unsigned char *in, size_t len, unsigned char *out,
    unsigned int fc, void *param)
{
    register unsigned long r0 __asm__("r0") = fc;
    register unsigned long r1 __asm__("r1") = (unsigned long)param;
    register unsigned long r2 __asm__("r2") = (unsigned long)in;
    register unsigned long r3 __asm__("r3") = (unsigned long)len;
    register unsigned long r8 __asm__("r8") = (unsigned long)out;

    __asm__ volatile(S390X_INSN("B92E0082") S390X_RETRY
        : "+d"(r2), "+d"(r3), "+d"(r8)
        : "d"(r0), "d"(r1)
        : "cc", "memory");
}

/*-
 * void s390x_kmac(const unsigned char *in, size_t len, unsigned int fc,
 *                 void *param)
 *
 * KMAC %r0,%r2 -- R1=0, R2=2; unchanged from s390xcpuid.pl.
 */
void s390x_kmac(const unsigned char *in, size_t len, unsigned int fc,
    void *param)
{
    register unsigned long r0 __asm__("r0") = fc;
    register unsigned long r1 __asm__("r1") = (unsigned long)param;
    register unsigned long r2 __asm__("r2") = (unsigned long)in;
    register unsigned long r3 __asm__("r3") = (unsigned long)len;

    __asm__ volatile(S390X_INSN("B91E0002") S390X_RETRY
        : "+d"(r2), "+d"(r3)
        : "d"(r0), "d"(r1)
        : "cc", "memory");
}

/*-
 * void s390x_kmo(const unsigned char *in, size_t len, unsigned char *out,
 *                unsigned int fc, void *param)
 *
 * KMO %r8,%r2 -- R1=8 (out), R2=2 (in/len).  s390xcpuid.pl uses R1=4.
 */
void s390x_kmo(const unsigned char *in, size_t len, unsigned char *out,
    unsigned int fc, void *param)
{
    register unsigned long r0 __asm__("r0") = fc;
    register unsigned long r1 __asm__("r1") = (unsigned long)param;
    register unsigned long r2 __asm__("r2") = (unsigned long)in;
    register unsigned long r3 __asm__("r3") = (unsigned long)len;
    register unsigned long r8 __asm__("r8") = (unsigned long)out;

    __asm__ volatile(S390X_INSN("B92B0082") S390X_RETRY
        : "+d"(r2), "+d"(r3), "+d"(r8)
        : "d"(r0), "d"(r1)
        : "cc", "memory");
}

/*-
 * void s390x_kmf(const unsigned char *in, size_t len, unsigned char *out,
 *                unsigned int fc, void *param)
 *
 * KMF %r8,%r2 -- R1=8 (out), R2=2 (in/len).  s390xcpuid.pl uses R1=4.
 */
void s390x_kmf(const unsigned char *in, size_t len, unsigned char *out,
    unsigned int fc, void *param)
{
    register unsigned long r0 __asm__("r0") = fc;
    register unsigned long r1 __asm__("r1") = (unsigned long)param;
    register unsigned long r2 __asm__("r2") = (unsigned long)in;
    register unsigned long r3 __asm__("r3") = (unsigned long)len;
    register unsigned long r8 __asm__("r8") = (unsigned long)out;

    __asm__ volatile(S390X_INSN("B92A0082") S390X_RETRY
        : "+d"(r2), "+d"(r3), "+d"(r8)
        : "d"(r0), "d"(r1)
        : "cc", "memory");
}

/*-
 * void s390x_kma(const unsigned char *aad, size_t alen,
 *                const unsigned char *in, size_t len, unsigned char *out,
 *                unsigned int fc, void *param)
 *
 * KMA %r10,%r2,%r8 -- R1=10 (out), R3=2 (aad/alen), M4=0, R2=8 (in/len).
 * s390xcpuid.pl uses R1=6, R2=4; r4/r5 are unavailable here and r6 is the
 * XPLINK entry-point register.
 */
void s390x_kma(const unsigned char *aad, size_t alen, const unsigned char *in,
    size_t len, unsigned char *out, unsigned int fc, void *param)
{
    register unsigned long r0 __asm__("r0") = fc;
    register unsigned long r1 __asm__("r1") = (unsigned long)param;
    register unsigned long r2 __asm__("r2") = (unsigned long)aad;
    register unsigned long r3 __asm__("r3") = (unsigned long)alen;
    register unsigned long r8 __asm__("r8") = (unsigned long)in;
    register unsigned long r9 __asm__("r9") = (unsigned long)len;
    register unsigned long r10 __asm__("r10") = (unsigned long)out;

    __asm__ volatile(S390X_INSN("B92920A8") S390X_RETRY
        : "+d"(r2), "+d"(r3), "+d"(r8), "+d"(r9), "+d"(r10)
        : "d"(r0), "d"(r1)
        : "cc", "memory");
}

/*-
 * int s390x_pcc(unsigned int fc, void *param)
 *
 * PCC has no register operand fields.  Returns 0 when the condition code is
 * zero and 1 otherwise, matching the "brc 7,.Lpcc_err" in s390xcpuid.pl.
 */
int s390x_pcc(unsigned int fc, void *param)
{
    register unsigned long r0 __asm__("r0") = fc;
    register unsigned long r1 __asm__("r1") = (unsigned long)param;
    unsigned long cc;

    __asm__ volatile(S390X_INSN("B92C0000") S390X_RETRY
                     "         IPM   %[cc]\n"
                     "         SRL   %[cc],28\n"
        : [cc] "=&d"(cc)
        : "d"(r0), "d"(r1)
        : "cc", "memory");
    return cc == 0 ? 0 : 1;
}

/*-
 * int s390x_kdsa(unsigned int fc, void *param, const unsigned char *in,
 *                size_t len)
 *
 * KDSA %r0,%r8 -- R1=0, R2=8 (in/len).  s390xcpuid.pl uses R2=4.
 * Returns the condition code; callers distinguish 1 and 2 from 0.
 */
int s390x_kdsa(unsigned int fc, void *param, const unsigned char *in,
    size_t len)
{
    register unsigned long r0 __asm__("r0") = fc;
    register unsigned long r1 __asm__("r1") = (unsigned long)param;
    register unsigned long r8 __asm__("r8") = (unsigned long)in;
    register unsigned long r9 __asm__("r9") = (unsigned long)len;
    unsigned long cc;

    __asm__ volatile(S390X_INSN("B93A0008") S390X_RETRY
                     "         IPM   %[cc]\n"
                     "         SRL   %[cc],28\n"
        : [cc] "=&d"(cc), "+d"(r8), "+d"(r9)
        : "d"(r0), "d"(r1)
        : "cc", "memory");
    return (int)cc;
}

/*
 * The perlasm versions load every doubleword before storing any, so they
 * tolerate dst == src.  The scratch buffer keeps that property.
 */
void s390x_flip_endian32(unsigned char dst[32], const unsigned char src[32])
{
    unsigned char tmp[32];
    size_t i;

    for (i = 0; i < sizeof(tmp); i++)
        tmp[i] = src[sizeof(tmp) - 1 - i];
    memcpy(dst, tmp, sizeof(tmp));
}

void s390x_flip_endian64(unsigned char dst[64], const unsigned char src[64])
{
    unsigned char tmp[64];
    size_t i;

    for (i = 0; i < sizeof(tmp); i++)
        tmp[i] = src[sizeof(tmp) - 1 - i];
    memcpy(dst, tmp, sizeof(tmp));
}

/*-
 * Zero a capability vector without letting the compiler reach for vector
 * instructions.
 *
 * This matters because -march=z15 permits vector code anywhere, while
 * OPENSSL_s390x_facilities() runs under the sigsetjmp()/SIGILL trap in
 * OPENSSL_cpuid_setup() and OPENSSL_s390x_functions() runs before anything
 * has confirmed the vector facility is usable.  A z15 whose vector facility
 * is present in STFLE but disabled by the LPAR or the OS would take SIGILL
 * on a vectorised store here; inside the trap that quietly abandons facility
 * detection and costs every CPACF fast path, and outside it that is a crash.
 * The perlasm uses plain STG for the same reason.  Volatile stores cannot be
 * merged or vectorised, so they stay plain.
 */
static void s390x_zero_cap(unsigned long long *cap, size_t n)
{
    volatile unsigned long long *p = cap;
    size_t i;

    for (i = 0; i < n; i++)
        p[i] = 0;
}

/*-
 * void OPENSSL_s390x_facilities(void)
 *
 * STFLE 0(%r8) -- S format with B2=8, D2=0.  s390xcpuid.pl uses B2=4, and
 * unlike the QUERY functions below STFLE really does address storage through
 * that register, so it has to move off the stack pointer.
 *
 * r0 holds one less than the number of doublewords to store and comes back
 * holding one less than the number available.  s390xcpuid.pl asks for one
 * doubleword and grows to three while the condition code reports the list
 * was truncated; asking for S390X_STFLE_MAX up front reaches the same state
 * in a single instruction.  Doublewords past the end of the machine's
 * facility list are left untouched, hence the clear first.
 *
 * stfle[0] is deliberately not cleared: OPENSSL_cpuid_setup() has set a
 * marker bit in it so a SIGILL out of here is not retried, and STFLE
 * overwrites it on success.
 */
void OPENSSL_s390x_facilities(void)
{
    register unsigned long r0 __asm__("r0") = S390X_STFLE_MAX - 1;
    register unsigned long r8 __asm__("r8")
        = (unsigned long)&OPENSSL_s390xcap_P.stfle[0];

    s390x_zero_cap(&OPENSSL_s390xcap_P.stfle[1], 3);

    __asm__ volatile(S390X_INSN("B2B08000")
        : "+d"(r0)
        : "d"(r8)
        : "cc", "memory");
}

/*
 * The QUERY function of each instruction stores a capability vector through
 * r1 and does not access its operands, so these encodings stay byte-identical
 * to s390xcpuid.pl even where the register fields name r4 and r5 -- those
 * registers are designated but never read, which is why s390xcpuid.pl does
 * not set them either.  Only r0 and r1 are established here.
 */
#define S390X_QUERY_INSN(hex, field)                           \
    do {                                                       \
        register unsigned long qr0 __asm__("r0") = S390X_QUERY; \
        register unsigned long qr1 __asm__("r1")               \
            = (unsigned long)&OPENSSL_s390xcap_P.field[0];     \
                                                               \
        __asm__ volatile(S390X_INSN(hex)                       \
            :                                                  \
            : "d"(qr0), "d"(qr1)                               \
            : "cc", "memory");                                 \
    } while (0)

void OPENSSL_s390x_functions(void)
{
    s390x_zero_cap(OPENSSL_s390xcap_P.kimd, 2);
    s390x_zero_cap(OPENSSL_s390xcap_P.klmd, 2);
    s390x_zero_cap(OPENSSL_s390xcap_P.km, 2);
    s390x_zero_cap(OPENSSL_s390xcap_P.kmc, 2);
    s390x_zero_cap(OPENSSL_s390xcap_P.kmac, 2);
    s390x_zero_cap(OPENSSL_s390xcap_P.kmctr, 2);
    s390x_zero_cap(OPENSSL_s390xcap_P.kmo, 2);
    s390x_zero_cap(OPENSSL_s390xcap_P.kmf, 2);
    s390x_zero_cap(OPENSSL_s390xcap_P.prno, 2);
    s390x_zero_cap(OPENSSL_s390xcap_P.kma, 2);
    s390x_zero_cap(OPENSSL_s390xcap_P.pcc, 2);
    s390x_zero_cap(OPENSSL_s390xcap_P.kdsa, 2);

    if (!(OPENSSL_s390xcap_P.stfle[0] & S390X_CAPBIT(S390X_MSA)))
        return;

    S390X_QUERY_INSN("B93E0002", kimd);
    S390X_QUERY_INSN("B93F0002", klmd);
    S390X_QUERY_INSN("B92E0042", km);
    S390X_QUERY_INSN("B92F0042", kmc);
    S390X_QUERY_INSN("B91E0042", kmac);

    if (!(OPENSSL_s390xcap_P.stfle[1] & S390X_CAPBIT(S390X_MSA3)))
        return;

    S390X_QUERY_INSN("B92C0000", pcc);

    if (!(OPENSSL_s390xcap_P.stfle[1] & S390X_CAPBIT(S390X_MSA4)))
        return;

    S390X_QUERY_INSN("B92D2042", kmctr);
    S390X_QUERY_INSN("B92B0042", kmo);
    S390X_QUERY_INSN("B92A0042", kmf);

    if (!(OPENSSL_s390xcap_P.stfle[0] & S390X_CAPBIT(S390X_MSA5)))
        return;

    S390X_QUERY_INSN("B93C0042", prno);

    if (!(OPENSSL_s390xcap_P.stfle[2] & S390X_CAPBIT(S390X_MSA8)))
        return;

    S390X_QUERY_INSN("B9294022", kma);

    if (!(OPENSSL_s390xcap_P.stfle[2] & S390X_CAPBIT(S390X_MSA9)))
        return;

    S390X_QUERY_INSN("B93A0002", kdsa);
}

/*
 * VZERO %v0.  OPENSSL_cpuid_setup() calls this under sigsetjmp() to confirm
 * the vector facility really is usable before trusting the STFLE bits.
 */
void OPENSSL_vx_probe(void)
{
    __asm__ volatile(S390X_INSN("E70000000044") : : : "cc");
}

/*
 * crypto/cpuid.c supplies the following only when OPENSSL_CPUID_OBJ is
 * undefined, and crypto/mem_clr.c (OPENSSL_cleanse) is still in the build,
 * so what is left to replace from s390xcpuid.S is CRYPTO_memcmp and the
 * instrumentation hooks.  The latter have no callers in the library;
 * returning zero is what crypto/cpuid.c does for targets with no cycle
 * counter.
 */
#undef CRYPTO_memcmp
int CRYPTO_memcmp(const void *in_a, const void *in_b, size_t len)
{
    size_t i;
    const volatile unsigned char *a = in_a;
    const volatile unsigned char *b = in_b;
    unsigned char x = 0;

    for (i = 0; i < len; i++)
        x |= a[i] ^ b[i];

    return x;
}

uint32_t OPENSSL_rdtsc(void)
{
    return 0;
}

size_t OPENSSL_instrument_bus(unsigned int *out, size_t cnt)
{
    (void)out;
    (void)cnt;
    return 0;
}

size_t OPENSSL_instrument_bus2(unsigned int *out, size_t cnt, size_t max)
{
    (void)out;
    (void)cnt;
    (void)max;
    return 0;
}
