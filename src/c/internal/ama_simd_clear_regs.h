/* Copyright (C) 2025-2026 Steel Security Advisors LLC */
/* SPDX-License-Identifier: Apache-2.0 */
/**
 * @file ama_simd_clear_regs.h
 * @brief A SIMD kernel clears the registers no public epilogue can reach
 *        before it returns (INVARIANT-6): AMA_SIMD_CLEAR_REGS on AArch64,
 *        AMA_SIMD_CLEAR_REGS_AVX512() on x86-64.
 *
 * AARCH64: WHY.  The portable sources compile with -mgeneral-regs-only
 * (CMakeLists.txt), so the public entry points' zero_call_used_regs("all")
 * (AMA_API, include/ama_cryptography.h) clears x0-x18 there and no SIMD
 * register.  A NEON or SVE2 kernel is the only code in the library that
 * writes one (src/c/internal/ama_string_ops.h keeps every copy out of libc's
 * SIMD memcpy), so a kernel that returns with a secret in v0-v31, z0-z31 or
 * p0-p15 leaves it there for the rest of the public call and after it.
 * Measured 2026-11-08 (gcc 13.3, qemu-aarch64 8.2 as Cortex-A72, Neoverse N2
 * and max): AES-256-GCM, ChaCha20-Poly1305 and Ascon decryption returned
 * with key words in q21/q28-q30 and plaintext in q4/q25
 * (tests/c/test_register_residue.c).
 *
 * AARCH64: WHAT.  Every kernel entry point declared in
 * src/c/neon/ama_neon_internal.h and src/c/sve2/ama_sve2_internal.h carries
 * AMA_SIMD_CLEAR_REGS, and its definition inherits it from that declaration.
 * "all", not "used": the clearing must hold whatever the kernel's own
 * callees wrote, and under LTO the compiler decides which of them it
 * inlines.  A per-file -fzero-call-used-regs=used was tried first and
 * measured ineffective in the default LTO build: GCC applies that option at
 * link time, not per function.  An attribute is per function.
 *
 * AARCH64: SCOPE.  GCC or Clang.  A compiler without the attribute (GCC <
 * 11, Clang < 15) is rejected by CMakeLists.txt at configure time, so no
 * library is built without the clearing.  The check is there, not here,
 * because a static analyser's own front end parses this header too and need
 * not know the attribute: CodeQL's does not, and an #error here made every
 * kernel declaration unparseable to it (CI job 128723683357).  Where the
 * attribute is unknown the macro is empty.  MSVC is not analysed
 * (docs/constant-time-testing.md) and gets nothing.
 *
 * X86-64: WHY, AND WHY NOT THE ATTRIBUTE.  %xmm0-15 are cleared at every
 * public return by AMA_API, and the upper halves of %ymm0-15 by the
 * VZEROUPPER a compiler ends an AVX function with (a tuning default, which
 * CMakeLists.txt states for every AVX kernel: AMA_AVX_KERNEL_FLAGS has what
 * was measured with it off).  Neither reaches
 * %zmm16-31, and the attribute does not either, in any translation unit:
 * with -mavx512f -mavx512vl, zero_call_used_regs("all") emits VZEROALL and
 * KXORW under gcc 13.3 and a VXORPS for each of %ymm0-15 under clang 18.1,
 * and under both not one instruction that names a register above 15
 * (measured 2026-12-05).  The four-way AVX-512 Keccak kernel holds fifty
 * 256-bit values and needs those registers.  Measured the same day, on a
 * library built with AMA_ENABLE_AVX512=ON (gcc 13.3 -O3, LTO, an AVX-512
 * host): every ML-KEM and ML-DSA entry point, twenty-four in all, returned
 * with Keccak state in all sixteen (tests/c/test_stack_scrub.c, THE
 * REGISTERS; tests/c/residue_regfile.h).  In key generation the kernel's
 * last call is the noise PRF, so that state is what the secret key is
 * sampled from.  The default build does not compile the kernel and was not
 * affected.
 *
 * X86-64: WHAT.  AMA_SIMD_CLEAR_REGS_AVX512() is a statement, the last one of
 * a kernel compiled with -mavx512f -mavx512vl.  It zeroes all thirty-two
 * registers with an instruction each and tells the compiler it has, so that
 * nothing it computed is kept in one afterwards; `memory` among the
 * clobbers makes every store the kernel owes complete first.  The 128-bit
 * forms are used: an EVEX or VEX write of %xmmN zeroes the register to bit
 * 511, and no 512-bit instruction enters a kernel that has none.  The
 * kernel uses no mask register and none is written.  The macro is defined
 * for GCC and Clang only; the kernel refuses to compile without it.
 *
 * X86-64: WHAT IS LOAD-BEARING.  Measured by removal, gcc 13.3 and clang
 * 18.1 alike, before the public exit cleared anything above bit 127:
 * without the statement twenty-four entry points failed the register
 * check; with %xmm0-15 cleared and not %xmm16-31, the same twenty-four;
 * with any one of the upper sixteen left out, the same again.  With only
 * %xmm16-31 cleared every row passed: the lower sixteen are cleared twice,
 * here and by the entry point's exit with the kernel's VZEROUPPER.
 *
 * CORRECTED THE SAME DAY (AGENTS.md section 6.6).  A scrubbed entry point
 * now clears %zmm16-31 and %k0-7 itself as it leaves (AMA_REGS_WIPE,
 * src/c/internal/ama_stack_wipe.h), and with that in place the same
 * removal fails no row of the harness: 0 of 130 with the statement gone,
 * 24 and the exit's own row with both gone (gcc 13.3 Release).  So the
 * property is held twice, and the harness pins the property.  The
 * statement stays, because the kernel is the one place that knows what it
 * used and so that it does not rest on its callers' exits, and it is
 * pinned on its own by tests/c/test_regs_wipe.c, which calls the kernel
 * with no exit behind it: with the statement removed that test reports
 * %xmm0-15 and %zmm16-23, and with two registers left out of the macro,
 * those two.
 * Thirty-two instructions on a permutation of some 570 ns: 570-585 ns a
 * call with them against 560-579 without (gcc 13.3, the kernel's own flags,
 * best of fifteen runs of two million, three times each, on the shared
 * AVX-512 host that made the other measurements; inside its spread).
 *
 * X86-64: THE OTHER BUILD THAT HAS AVX-512.  AMA_ENABLE_NATIVE_ARCH gave it
 * to every translation unit, where nothing can clear what the compiler puts
 * in %zmm16-31; CMakeLists.txt now takes it away again there and says what
 * was measured.
 */
#ifndef AMA_SIMD_CLEAR_REGS_H
#define AMA_SIMD_CLEAR_REGS_H

#if (defined(__aarch64__) || defined(_M_ARM64)) && \
    (defined(__GNUC__) || defined(__clang__)) && !defined(_MSC_VER)
#if defined(__has_attribute)
#if __has_attribute(zero_call_used_regs)
#define AMA_SIMD_CLEAR_REGS __attribute__((zero_call_used_regs("all")))
#endif
#endif
#endif
#ifndef AMA_SIMD_CLEAR_REGS
#define AMA_SIMD_CLEAR_REGS
#endif

#if defined(__x86_64__) && (defined(__GNUC__) || defined(__clang__)) && !defined(_MSC_VER) && \
    defined(__AVX512F__) && defined(__AVX512VL__)
#define AMA_SIMD_CLEAR_REGS_AVX512()                                                       \
    __asm__ volatile(                                                                      \
        "vpxor %%xmm0, %%xmm0, %%xmm0\n\tvpxor %%xmm1, %%xmm1, %%xmm1\n\t"                 \
        "vpxor %%xmm2, %%xmm2, %%xmm2\n\tvpxor %%xmm3, %%xmm3, %%xmm3\n\t"                 \
        "vpxor %%xmm4, %%xmm4, %%xmm4\n\tvpxor %%xmm5, %%xmm5, %%xmm5\n\t"                 \
        "vpxor %%xmm6, %%xmm6, %%xmm6\n\tvpxor %%xmm7, %%xmm7, %%xmm7\n\t"                 \
        "vpxor %%xmm8, %%xmm8, %%xmm8\n\tvpxor %%xmm9, %%xmm9, %%xmm9\n\t"                 \
        "vpxor %%xmm10, %%xmm10, %%xmm10\n\tvpxor %%xmm11, %%xmm11, %%xmm11\n\t"           \
        "vpxor %%xmm12, %%xmm12, %%xmm12\n\tvpxor %%xmm13, %%xmm13, %%xmm13\n\t"           \
        "vpxor %%xmm14, %%xmm14, %%xmm14\n\tvpxor %%xmm15, %%xmm15, %%xmm15\n\t"           \
        "vpxord %%xmm16, %%xmm16, %%xmm16\n\tvpxord %%xmm17, %%xmm17, %%xmm17\n\t"         \
        "vpxord %%xmm18, %%xmm18, %%xmm18\n\tvpxord %%xmm19, %%xmm19, %%xmm19\n\t"         \
        "vpxord %%xmm20, %%xmm20, %%xmm20\n\tvpxord %%xmm21, %%xmm21, %%xmm21\n\t"         \
        "vpxord %%xmm22, %%xmm22, %%xmm22\n\tvpxord %%xmm23, %%xmm23, %%xmm23\n\t"         \
        "vpxord %%xmm24, %%xmm24, %%xmm24\n\tvpxord %%xmm25, %%xmm25, %%xmm25\n\t"         \
        "vpxord %%xmm26, %%xmm26, %%xmm26\n\tvpxord %%xmm27, %%xmm27, %%xmm27\n\t"         \
        "vpxord %%xmm28, %%xmm28, %%xmm28\n\tvpxord %%xmm29, %%xmm29, %%xmm29\n\t"         \
        "vpxord %%xmm30, %%xmm30, %%xmm30\n\tvpxord %%xmm31, %%xmm31, %%xmm31"               \
        :                                                                                  \
        :                                                                                  \
        : "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6", "xmm7", "xmm8", "xmm9",  \
          "xmm10", "xmm11", "xmm12", "xmm13", "xmm14", "xmm15", "xmm16", "xmm17", "xmm18", \
          "xmm19", "xmm20", "xmm21", "xmm22", "xmm23", "xmm24", "xmm25", "xmm26", "xmm27", \
          "xmm28", "xmm29", "xmm30", "xmm31", "memory")
#endif

#endif /* AMA_SIMD_CLEAR_REGS_H */
