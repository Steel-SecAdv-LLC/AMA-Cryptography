/* Copyright (C) 2025-2026 Steel Security Advisors LLC */
/* SPDX-License-Identifier: Apache-2.0 */
/**
 * @file ama_stack_wipe.h
 * @brief Scrubbed entry points: a secret-handling public function clears the
 *        stack it used before it returns (INVARIANT-6).
 *
 * THE SHAPE.  Every such function is two, the second of them the exported
 * one.  (Its export attribute is left off the sketch: cmake/generate_pe_def.cmake
 * reads every header line that carries it as a declaration, comments
 * included, and stops the Windows configure on a name nothing defines.)
 *
 *     static AMA_SCRUBBED_BODY ama_error_t ama_x_body(args);   // does the work
 *
 *     ama_error_t ama_x(args) {                                // is exported
 *         ama_error_t rc = ama_x_body(args);
 *         AMA_STACK_WIPE_BELOW(AMA_SCRUB_X_BYTES);
 *         return rc;
 *     }
 *
 * THE LIBRARY'S OWN CALLS.  Where the library itself calls the primitive (a
 * hash under HMAC, SHAKE under ML-KEM), the work is a third function,
 * `ama_x_inner`, which clears nothing; the implementation half is then one
 * call of it, and the library calls it directly.  Its caller runs under an
 * entry point that clears the whole depth, or is verification and holds
 * nothing to clear, and a wipe under either is paid for and buys nothing
 * (internal/ama_scrubbed_inner.h, with what it cost before the rule).
 *
 * WHY TWO.  `ama_secure_memzero` scrubs the buffers a function names.  It
 * cannot reach the copies an optimising compiler makes of them: a spilled
 * register, a hoisted round key, a scalar the compiler split out of an array
 * that the source does wipe.  Those have no names; they can only be cleared
 * by address, by laying a zeroed frame over the region once it is dead.  A
 * function cannot do that to its own frame, which is still live, nor
 * reliably to its callees': it may be holding a word of the secret in a
 * callee-saved register, and the next function it calls, the wipe routine
 * included, pushes that register into the very region being cleared.  The
 * exported function holds pointers and lengths and nothing else, so its own
 * frame and the registers it saves carry nothing of the secret, and when it
 * clears the stack below itself everything the implementation and its
 * callees wrote is under the wipe.  Ascon-AEAD128 was given this shape first,
 * for a key word gcc -O2 left in the entry point's own frame
 * (src/c/ama_ascon.c).
 *
 * WHAT WAS MEASURED, 2026-11-10, on the shipped build (gcc 13.3 -O3, LTO),
 * searching the dead stack for single 8-byte words of the secret where the
 * earlier residue rows searched for the whole of it:
 *   - three of the four words of the HKDF-SHA3-256 output, seven of eight of
 *     a SHA3-512 digest, three of four of a SHAKE256 output: lanes the Keccak
 *     kernels spill.  The scalar permutation leaves 8 of its 25 final lanes
 *     in its frame and the AVX2 four-way kernel 69 of 100;
 *   - two words of ML-KEM's implicit-rejection seed z, in a copy the compiler
 *     made beside a buffer the decapsulation does wipe;
 *   - sixteen bytes of a SHA-256 digest, spilled across the call that scrubs
 *     the hash context.
 * src/c/internal/ama_keccak_round.h had said an optimised build keeps the
 * lanes in registers, and tests/c/test_register_residue.c had read the rows
 * as clean; x86-64 has fifteen general registers for twenty-five lanes.
 *
 * DEPTHS.  Each family clears more than its entry points were measured to
 * use: half as much again at least, the four post-quantum families excepted
 * (below).  "Used" is the largest stack any entry point of the family
 * wrote, taken as the lowest byte written under a 512-byte gap with the wipe
 * compiled out, over seventeen optimised builds (gcc 13.3 and 14.2 and clang
 * 18.1 on x86-64; gcc 13.3 and clang 18.1 on AArch64 under qemu; -O1, -Og,
 * -O2, -O3 and -Os; with and without LTO, AVX-512, SVE2 and
 * -fsanitize=undefined) and five unoptimised ones.
 * tests/c/test_stack_scrub.c holds every entry point to its depth on every
 * lane that runs it, so a toolchain whose frames outgrow a figure fails
 * there instead of leaving the excess uncleared.
 *
 *                       optimised            unoptimised
 *   family            used    cleared      used    cleared
 *   BASE64             247      1,024       448      2,048
 *   ASCON              303      1,024       379      2,048
 *   HYBRID             166      2,048       310      2,048
 *   SHA256             855      2,048     5,055     16,384
 *   AES              3,952      8,192       504      8,192
 *   HMAC_SHA256      1,111      2,048     5,407     16,384
 *   SHA3             1,175      2,048     1,475      8,192
 *   AEAD             1,487      4,096     6,284     16,384
 *   SHA512           1,663      4,096     2,276      8,192
 *   HMAC             2,207      4,096     2,868      8,192
 *   X25519           2,222      4,096   109,087    196,608
 *   KDF              2,879      8,192     6,495     16,384
 *   SECP256K1        3,711      8,192     7,247     16,384
 *   FROST            4,692      8,192   120,583    196,608
 *   ED25519          6,711     16,384    25,695     49,152
 *   NISTP            8,376     16,384     9,343     24,576
 *   ARGON2           9,772     16,384    10,111     24,576
 *   X25519_BATCH    11,280     16,384   109,087    196,608
 *   SLH_DSA         11,991     24,576    10,463     24,576
 *   ML_DSA_CHECK    30,847     45,056    28,788     45,056
 *   ML_KEM          37,727     45,056    34,692     45,056
 *   ML_DSA_KEYGEN   65,471     77,824    63,988     77,824
 *   ML_DSA_SIGN    154,479    176,128   151,092    176,128
 *
 * AES is the other row with a figure from outside those builds.  None of
 * them gave the bitsliced code AVX; AMA_ENABLE_NATIVE_ARCH does, and that
 * build had never been under the measurement.  The first time it was
 * (2026-12-05, clang 18.1 -O3 -march=native without the host's AVX-512),
 * ama_aes256_encrypt_block_consttime() wrote 3,952 bytes under a depth of
 * 2,048 and left 307 of them uncleared.  The optimised figure is that one;
 * over the seventeen builds the family used 1,007.
 *
 * X25519_BATCH is ama_x25519_scalarmult_batch() alone, and is the one row
 * not measured over those builds.  Until 2026-12-04 the entry point shared
 * X25519's depth, which was measured under the default selection; the
 * four-way AVX2 ladder it runs under AMA_DISPATCH_USE_X25519_AVX2=1 was
 * never under the measurement, wrote 11,280 bytes and left 3,457 of them
 * uncleared.  Its optimised figure is that kernel's, on x86-64 only (gcc
 * 13.3: 11,280 at -O3 with LTO, 10,032 at -O2, 10,424 at -Os; clang 18.1
 * -O3: 8,512).  Unoptimised, the kernel wrote 25,424 (gcc 13.3) and 26,352
 * (clang 18.1); the 109,087 is this entry point's scalar path, from the row
 * it left, and still the deeper of the two.  The X25519 row keeps its
 * figures, now a bound on the two entry points left in it.
 * tests/c/CMakeLists.txt runs test_stack_scrub.c once more under every
 * dispatch pin (ama_stack_sweep_cell) so that a kernel the default
 * selection does not pick is held to its depth as well.
 *
 * The figures are of this shape of the code (2026-11-10, after the library's
 * own calls were moved to the inner functions): the first measurement, on
 * the shape before, differed from these by at most 249 bytes in any row.
 *
 * The four post-quantum families have less, because their depths are also
 * held from above: tests/c/test_pq_parser_stack.c budgets the stack of the
 * entry points a key file or a signature can reach (48 KiB for the two
 * pubkey_from_privkey parsers, 80 KiB for ML-DSA key generation, 176 KiB for
 * ML-DSA signing), so that a small thread stack fits them, and a wipe is
 * stack too.  First set at half as much again, these four failed that test
 * (2026-11-10: 63,688 bytes against 49,152, 96,456 against 81,920 and
 * 194,760 against 180,224).  They now clear 1.46 times what was measured
 * (ML-DSA's two checks), 1.19 (ML-KEM), 1.19 (ML-DSA key generation) and
 * 1.14 (ML-DSA signing).  That is enough here, where it would not be for a
 * hash: their frames are arrays whose sizes the source fixes (ML-DSA
 * signing spans 149,583 to 154,479 over the twenty-two builds, ML-KEM
 * 32,991 to 37,727), and test_stack_scrub.c fails the lane on which one
 * ever outgrows its depth.
 *
 * An unoptimised build is a different program (the X25519 batch entry point
 * and FROST's second round write over a hundred kilobytes there, where an
 * optimised build writes under five), so it has its own column, never the
 * shallower of the two.
 *
 * HYBRID is a depth of another kind.  ama_sign()'s hybrid branch calls two
 * entry points that clear their own stack, so its pair (src/c/ama_core.c,
 * hybrid_sign) clears only what is written outside them: the
 * implementation's frame and the allocator's.  Its figures are the run of
 * bytes that branch left below ama_sign() before it was a pair: 166
 * optimised (gcc 13.3 and 14.2, x86-64), 310 unoptimised (aarch64 gcc 13.3).
 *
 * A depth is also what the entry point asks of its caller: the wipe touches
 * that much stack below the entry point whether or not the implementation
 * did.  The depths above are therefore each family's stack requirement, to
 * within the entry point's own few words.
 *
 * NOT WRAPPED.  The constant-time helpers and ama_secure_memzero() make no
 * call and keep no frame in an optimised build; tests/c/test_stack_scrub.c
 * holds them to that, and says what an unoptimised build cannot give them.
 * The generic ama_keypair_generate(), ama_kem_encapsulate() and
 * ama_kem_decapsulate() hand their caller's pointers to an entry point above
 * and keep nothing; they have rows too.  So do the eleven exports that are
 * one call of such an entry point and nothing else: the ama_kyber_* names
 * for ML-KEM-1024, the ama_dilithium_* key-generation and signing names for
 * ML-DSA-65, and ama_nistp_ecdsa_sign(), _sign_raw() and _sign_hedged().
 * They cleared their stack as well at first, and the instruction counts
 * showed each call zeroing its depth twice.  The library's remaining
 * exports take no secret or leave none: verification, encodings of public
 * values, size and parameter queries, dispatch and diagnostics, the memory
 * utilities, and ama_random_bytes(), whose output the operating system
 * writes into the caller's buffer.  tests/test_stack_scrub_surface.py puts
 * every export in one of these places and fails on one that is in none.
 *
 * WHERE THIS IS MEASURED.  Linux on x86-64 and AArch64, macOS on arm64, and
 * Windows x64 built with a GNU compiler, which CI runs under Wine, and with
 * cl.exe, which builds the Windows wheels (ci-build-test.yml).  The depths
 * were measured on the first two; the macOS and Windows builds are held to
 * them by the same two tests.  Until 2026-12-05 this paragraph said the
 * cl.exe build was measured by nothing and shared MinGW's handling of the
 * convention; the first run on it failed every verdict of
 * test_stack_wipe_coverage.c, and its wipe is no longer the same code
 * (below, AMA_STACK_WIPE_IS_ASSEMBLED).  MSVC for any other target (ARM64,
 * 32-bit x86, an unoptimised build with run-time checks) is still measured
 * by nothing.
 */
#ifndef AMA_STACK_WIPE_H
#define AMA_STACK_WIPE_H

/**
 * The implementation half of a scrubbed entry point: never inlined, so that
 * its frame and every frame below it are dead when the entry point clears
 * the stack.
 */
#if defined(__GNUC__) || defined(__clang__)
#  define AMA_SCRUBBED_BODY __attribute__((noinline))
#elif defined(_MSC_VER)
#  define AMA_SCRUBBED_BODY __declspec(noinline)
#else
#  define AMA_SCRUBBED_BODY
#endif

/* Which column of the table above this compilation takes.  MSVC defines no
 * __OPTIMIZE__; there _DEBUG marks the unoptimised configurations. */
#if defined(__OPTIMIZE__) || (defined(_MSC_VER) && !defined(_DEBUG))
#  define AMA_SCRUB_OPTIMISED_BUILD 1
#else
#  define AMA_SCRUB_OPTIMISED_BUILD 0
#endif

/* The table.  A depth is a plain decimal token and nothing else:
 * AMA_STACK_WIPE_BELOW() pastes it into the name of the function that clears
 * exactly that much. */
#if AMA_SCRUB_OPTIMISED_BUILD
#define AMA_SCRUB_BASE64_BYTES 1024
#define AMA_SCRUB_ASCON_BYTES 1024
#define AMA_SCRUB_HYBRID_BYTES 2048
#define AMA_SCRUB_SHA256_BYTES 2048
#define AMA_SCRUB_AES_BYTES 8192
#define AMA_SCRUB_HMAC_SHA256_BYTES 2048
#define AMA_SCRUB_SHA3_BYTES 2048
#define AMA_SCRUB_AEAD_BYTES 4096
#define AMA_SCRUB_SHA512_BYTES 4096
#define AMA_SCRUB_HMAC_BYTES 4096
#define AMA_SCRUB_X25519_BYTES 4096
#define AMA_SCRUB_X25519_BATCH_BYTES 16384
#define AMA_SCRUB_KDF_BYTES 8192
#define AMA_SCRUB_SECP256K1_BYTES 8192
#define AMA_SCRUB_FROST_BYTES 8192
#define AMA_SCRUB_ED25519_BYTES 16384
#define AMA_SCRUB_NISTP_BYTES 16384
#define AMA_SCRUB_ARGON2_BYTES 16384
#define AMA_SCRUB_SLH_DSA_BYTES 24576
#define AMA_SCRUB_ML_DSA_CHECK_BYTES 45056
#define AMA_SCRUB_ML_KEM_BYTES 45056
#define AMA_SCRUB_ML_DSA_KEYGEN_BYTES 77824
#define AMA_SCRUB_ML_DSA_SIGN_BYTES 176128
#else
#define AMA_SCRUB_BASE64_BYTES 2048
#define AMA_SCRUB_ASCON_BYTES 2048
#define AMA_SCRUB_HYBRID_BYTES 2048
#define AMA_SCRUB_SHA256_BYTES 16384
#define AMA_SCRUB_AES_BYTES 8192
#define AMA_SCRUB_HMAC_SHA256_BYTES 16384
#define AMA_SCRUB_SHA3_BYTES 8192
#define AMA_SCRUB_AEAD_BYTES 16384
#define AMA_SCRUB_SHA512_BYTES 8192
#define AMA_SCRUB_HMAC_BYTES 8192
#define AMA_SCRUB_X25519_BYTES 196608
#define AMA_SCRUB_X25519_BATCH_BYTES 196608
#define AMA_SCRUB_KDF_BYTES 16384
#define AMA_SCRUB_SECP256K1_BYTES 16384
#define AMA_SCRUB_FROST_BYTES 196608
#define AMA_SCRUB_ED25519_BYTES 49152
#define AMA_SCRUB_NISTP_BYTES 24576
#define AMA_SCRUB_ARGON2_BYTES 24576
#define AMA_SCRUB_SLH_DSA_BYTES 24576
#define AMA_SCRUB_ML_DSA_CHECK_BYTES 45056
#define AMA_SCRUB_ML_KEM_BYTES 45056
#define AMA_SCRUB_ML_DSA_KEYGEN_BYTES 77824
#define AMA_SCRUB_ML_DSA_SIGN_BYTES 176128
#endif

/* The depth of the exported ama_secure_stack_wipe(): AMA_STACK_WIPE_BYTES of
 * the public header, as a token that can be pasted.  src/c/ama_consttime.c
 * holds the two equal at compile time. */
#define AMA_SCRUB_EXPORTED_WIPE_BYTES 4096

/* cl.exe for x64 builds none of the wipe from C: a C function's frame is
 * laid out by the compiler, x64 has no inline assembly to write it with, and
 * the C that stood here was measured leaving stack unwritten above the depth
 * and a return address below it.  The frame functions are assembly there
 * (src/c/ama_stack_wipe_win64.asm, which has the measurement), and
 * CMakeLists.txt adds that file for exactly the compilers this names.  The
 * macro can be defined by hand for a GNU compiler targeting Windows x64, with
 * the assembled object on the link line: that is how the file is run where
 * there is no cl.exe (MinGW and llvm-ml, under Wine). */
#if !defined(AMA_STACK_WIPE_IS_ASSEMBLED) && defined(_MSC_VER) && defined(_M_X64) \
    && !defined(_M_ARM64EC) && !defined(__clang__)
#  define AMA_STACK_WIPE_IS_ASSEMBLED 1
#endif

/* What AMA_STACK_WIPE_BELOW() is made of (src/c/ama_consttime.c): one
 * function per depth that lays a frame of exactly that size over the dead
 * stack and zeroes all of its array, and the cap, which then clears what a
 * frame function leaves at the top of its own frame.  The assembled frame
 * functions leave nothing there, and have no cap. */
#if !defined(AMA_STACK_WIPE_IS_ASSEMBLED)
void ama_stack_wipe_cap(void);
#endif
void ama_stack_wipe_frame_1024(void);
void ama_stack_wipe_frame_2048(void);
void ama_stack_wipe_frame_4096(void);
void ama_stack_wipe_frame_8192(void);
void ama_stack_wipe_frame_16384(void);
void ama_stack_wipe_frame_24576(void);
void ama_stack_wipe_frame_45056(void);
void ama_stack_wipe_frame_49152(void);
void ama_stack_wipe_frame_77824(void);
void ama_stack_wipe_frame_176128(void);
void ama_stack_wipe_frame_196608(void);

/* THE REGISTERS NO EPILOGUE REACHES (x86-64, GCC and Clang).
 *
 * AMA_API's zero_call_used_regs("all") clears the low 128 bits of
 * %xmm0-15 and nothing above them (include/ama_cryptography.h).  The rest
 * of the vector file was held by three things a callee does, and a callee
 * can fail to do each of them:
 *   - an AVX kernel ends with VZEROUPPER.  The compiler puts it there, and
 *     only when it optimises: gcc 13.3 with no -O ends ama_argon2_g_avx2
 *     with `leave; ret`, -mvzeroupper or not.
 *   - no library source calls libc's memcpy, whose EVEX form copies through
 *     %ymm16-31 (src/c/internal/ama_string_ops.h).  That holds for the
 *     calls a source writes.  clang 18.1 with no -O makes a memcpy call of
 *     every structure assignment: 59 of them in ama_secp256k1.c.
 *   - the AVX-512 kernel clears %zmm16-31 itself
 *     (src/c/internal/ama_simd_clear_regs.h).
 * Measured 2026-12-05 on the unoptimised build CI's strict-warning lanes
 * make (CMAKE_BUILD_TYPE=None, LTO off, an AVX-512 host, glibc 2.39), by
 * tests/c/test_stack_scrub.c the first time it ran there: with gcc, the
 * three Argon2id entry points returned with 16 input-dependent bytes in the
 * upper half of %ymm1; with clang, four secp256k1 entry points returned
 * with 55 in %zmm16 and %zmm17 (and with glibc's AVX-512 routines masked
 * off, GLIBC_TUNABLES=glibc.cpu.hwcaps=-AVX512VL,-AVX512F, they did not).
 *
 * So the clearing is done once more where it cannot depend on a callee: at
 * the public exit, by AMA_STACK_WIPE_BELOW(), before the stack is cleared.
 * ama_regs_wipe_avx512() is assembly with no frame and one argument, what
 * this CPU and this operating system let a program execute
 * (ama_regs_wipe_level(), src/c/ama_cpuid.c, the once-primitive every other
 * CPUID answer comes from):
 *   bit 0  AVX state is enabled: VZEROUPPER.
 *   bit 1  AVX-512 state is enabled: %k0-7, and %zmm16-31 whole.
 *   bit 2  ...and the CPU has AVX-512VL: the same, written as the 128-bit
 *          EVEX forms, which zero the full register and execute no 512-bit
 *          instruction.
 * What the CPU has, not what the library dispatches to: libc chooses its
 * routines from the CPU, whatever AMA_DISPATCH_ONLY or a build option
 * turned off here.
 *
 * FIRST, not last.  The level is read through a C function, whose frame
 * lies on the stack that is about to be cleared; read after the cap it
 * would leave that frame behind.  Nothing after it writes a vector
 * register with anything but zero: the frame functions store zeroes and
 * the cap thirteen scalars.  The call is one expression, so that no entry
 * point keeps a local for it: ama_secure_stack_wipe() must keep none.
 *
 * THE CALL IT MAKES INTO LIBC.  Reading the level calls the platform
 * once-primitive, so every scrubbed exit now ends in a call into libc where
 * some made none.  Through a lazily bound slot the first such call of a
 * process would run the dynamic linker's trampoline, which stores the
 * register file below this frame, deeper than the wipe that follows; the
 * library's objects are compiled -fno-plt so that it cannot (CMakeLists.txt
 * has the measurement, tests/c/test_first_call_residue.c holds it).
 *
 * WHAT IS LOAD-BEARING NOW (AGENTS.md section 6.3; gcc 13.3 Release, an
 * AVX-512 host, 2026-12-05, each removal alone and then with this exit made
 * a no-op).  With the exit in place the harness passes with the AVX-512
 * kernel's own clear removed, with every AVX kernel built -mno-vzeroupper,
 * and with -march=native left its AVX-512: 0 rows fail in each.  With the
 * exit removed as well, 24, 34 and 39 entry points fail, and the row that
 * judges the exit itself.  With the exit alone removed from an optimised
 * build, only that row fails.
 * So on an optimised build the property is held twice over, and on an
 * unoptimised one by this exit alone; the three callee-side rules stay,
 * and tests/c/test_stack_scrub.c pins the property and not either
 * mechanism.  The mechanisms have tests of their own: the kernels' clears
 * are read with no exit behind them, and this routine is called at every
 * level a host can execute, by tests/c/test_regs_wipe.c.
 *
 * WINDOWS X64 (MinGW gcc 13 under Wine 9.0, the same day).  The routine's
 * argument is in %ecx there and the low halves of %xmm6-15 are the
 * caller's, which is why it writes none of %xmm0-15.  The first run of the
 * register check on that build failed ten rows for three reasons, two of
 * them the instrument's (tests/c/residue_regfile.h and
 * tests/c/CMakeLists.txt say which); the third was this: three Argon2id
 * entry points returned with input-dependent bytes in %k1 and %zmm16,
 * and no longer do.
 *
 * Every register this writes is call-clobbered under both x86-64
 * conventions.  It does not write %xmm0-15: the low halves of %xmm6-15 are
 * the caller's on Windows, and the epilogue clears the ones that are not.
 *
 * NOT cl.exe: it has no inline assembly, and no public exit of a library it
 * builds clears any register (AGENTS.md section 11 carries that).  Not
 * AArch64: its kernels clear their own registers and its string operations
 * are general-register code (the two headers named above); what an
 * unoptimised AArch64 library leaves is measured by the same test. */
#if defined(__x86_64__) && (defined(__GNUC__) || defined(__clang__)) && !defined(_MSC_VER)
#  define AMA_REGS_WIPE_LEVEL_AVX 1u
#  define AMA_REGS_WIPE_LEVEL_AVX512 2u
#  define AMA_REGS_WIPE_LEVEL_AVX512VL 4u
unsigned ama_regs_wipe_level(void);
void ama_regs_wipe_avx512(unsigned level);
#  define AMA_REGS_WIPE() ama_regs_wipe_avx512(ama_regs_wipe_level())
#else
#  define AMA_REGS_WIPE() ((void)0)
#endif

/**
 * Zero the `bytes` bytes of dead stack immediately below the calling frame.
 * Use it in the frame that called the primitive, right after the primitive
 * returns.  `bytes` is one of the depths above.
 *
 * A macro, and two calls: both must be made by the frame that is clearing
 * its stack.  A function in between, which is what an `inline` one is in a
 * build that does not inline, lays its own frame at the top of the region,
 * and the bytes of that frame it does not write keep what the primitive
 * left there.  Measured 2026-11-10, gcc 13.3 -O0, on the `static inline`
 * this replaces: four bytes of the AES-256 key schedule, in the alignment
 * word of the dispatcher's frame, after ama_aes256_key_expansion_consttime()
 * had returned.  A depth with no frame function does not link.
 *
 * The frame function first, the cap second: the cap clears the top of the
 * frame function's frame, and on Windows x64 what that function's stack
 * probe pushed there (src/c/ama_consttime.c, ama_stack_wipe_cap).
 *
 * One call where the frame function is assembled.  cl.exe may then make it
 * a jump, from an entry point that returns nothing: the function clears the
 * same depth from the entry point's own return address down instead, the
 * entry point's dead frame included.
 *
 * Before either, on x86-64 with GCC or Clang, AMA_REGS_WIPE(): see THE
 * REGISTERS NO EPILOGUE REACHES above.
 */
#define AMA_STACK_WIPE_FRAME_NAME_(bytes) ama_stack_wipe_frame_##bytes
#define AMA_STACK_WIPE_FRAME_NAME(bytes) AMA_STACK_WIPE_FRAME_NAME_(bytes)
#if defined(AMA_STACK_WIPE_IS_ASSEMBLED) && defined(_MSC_VER)
#define AMA_STACK_WIPE_BELOW(bytes) AMA_STACK_WIPE_FRAME_NAME(bytes)()
#elif defined(AMA_STACK_WIPE_IS_ASSEMBLED)
#define AMA_STACK_WIPE_BELOW(bytes)                \
    do {                                           \
        AMA_REGS_WIPE();                           \
        AMA_STACK_WIPE_FRAME_NAME(bytes)();        \
    } while (0)
#else
#define AMA_STACK_WIPE_BELOW(bytes)                \
    do {                                           \
        AMA_REGS_WIPE();                           \
        AMA_STACK_WIPE_FRAME_NAME(bytes)();        \
        ama_stack_wipe_cap();                      \
    } while (0)
#endif

#endif /* AMA_STACK_WIPE_H */
