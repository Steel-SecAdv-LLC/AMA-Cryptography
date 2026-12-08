/* Copyright (C) 2025-2026 Steel Security Advisors LLC */
/* SPDX-License-Identifier: Apache-2.0 */
/**
 * @file test_regs_wipe.c
 * @brief The public exit's register clear, driven at every level it has,
 *        and the kernels' own clears, each called with no exit behind it.
 *
 * WHY THIS FILE EXISTS
 * --------------------
 * A scrubbed entry point ends in AMA_STACK_WIPE_BELOW(), and on x86-64 with
 * GNU C that begins with AMA_REGS_WIPE(): ama_regs_wipe_avx512(level), where
 * the level is what the host was detected to have
 * (src/c/internal/ama_stack_wipe.h, THE REGISTERS NO EPILOGUE REACHES).  It
 * clears what the entry point's own epilogue cannot name: bits 128 and up of
 * %ymm0-15 and %zmm0-15, %zmm16-31 and %k0-7.
 *
 * tests/c/test_stack_scrub.c judges that exit as a whole, on the one level
 * the host it runs on selects.  The routine has three paths, though, and a
 * host takes one:
 *
 *   level 1      AVX                 VZEROUPPER
 *   level 1|2    AVX-512F, no VL     %k0-7, and %zmm16-31 as 512-bit forms
 *   level 1|2|4  AVX-512VL           %k0-7, and %zmm16-31 as 128-bit forms
 *
 * So this file calls the routine itself, at every level that is a subset of
 * the host's, and reads the whole register file after each call.  On an
 * AVX-512VL host that is all eight values of the argument, both AVX-512
 * paths included.  The AVX-512 lane of CI runs it under Intel SDE as a
 * Sapphire Rapids, as a Haswell (AVX2 and no AVX-512) and as a Nehalem
 * (neither), where an instruction the detected level did not license is an
 * illegal instruction and not a wrong byte; the MinGW lane runs the Windows
 * form, whose argument is in another register, under Wine.  No CPU that SDE
 * 10 emulates has AVX-512F without AVX-512VL, so the 512-bit forms are run
 * as levels 2 and 3 on hosts that have both.
 *
 * WHAT IS CHECKED
 * ---------------
 *   1. ama_regs_wipe_level() is what this file reads from CPUID and XCR0
 *      itself: no bit more, which would be an illegal instruction at the
 *      first scrubbed call, and no bit fewer, which would leave a register
 *      the host has.
 *   2. For each level: every register is loaded with a word of a fixed
 *      input, the routine is called, and the file is stored.  It must equal,
 *      byte for byte, the file stored after the same load and no call, with
 *      exactly the parts the level names set to zero.  A register the routine
 *      skipped differs there; so does one it cleared without the level
 *      asking, and so does %xmm0-15, which it must not touch (the entry
 *      point's return value may be on its way out in %xmm0).
 *
 *   3. THE KERNELS' OWN.  The exit made two older rules redundant in what
 *      test_stack_scrub.c can see: with the exit in place that harness
 *      passes with the AVX-512 kernel's own clear removed, and with every
 *      AVX kernel compiled -mno-vzeroupper (src/c/internal/ama_stack_wipe.h,
 *      WHAT IS LOAD-BEARING NOW).  Both rules stay, and a rule nothing fails
 *      without is a comment, so each is measured here where no exit follows:
 *      the four-way Keccak kernel of each kind is called directly, with
 *      every register loaded, and the file is read at its return.
 *        ama_keccak_f1600_x4_avx2    bits 128 and up of %ymm0-15 and
 *                                    %zmm0-15 are zero (the VZEROUPPER the
 *                                    compiler ends it with), in a library
 *                                    whose flags optimise: gcc emits none
 *                                    otherwise, which is what the exit is for
 *        ama_keccak_f1600_x4_avx512  %zmm0-31 are zero and %k0-7 are as
 *                                    loaded (AMA_SIMD_CLEAR_REGS_AVX512)
 *      One kernel of each kind: AMA_AVX_KERNEL_FLAGS is one variable and
 *      tests/test_stack_scrub_surface.py holds every kernel to it and to
 *      the macro.
 *
 * x86-64 with GNU C inline assembly; every other target skips (77), and so
 * does a build under a sanitizer, as the other register probes do
 * (residue_frame.h): ThreadSanitizer's own calls between the load and the
 * store write vector registers, and the control here reported the load
 * misread the first time this ran under it.  The routine itself still runs
 * there, at the exit of every scrubbed entry point the other suites call.
 * A library cl.exe builds has no such routine (AGENTS.md section 11).
 */

#include <stdint.h>
#include <stdio.h>
#include <string.h>

/* The routine is x86-64's.  The register-file helpers are `static`, and on
 * AArch64, where the header defines them too, this file would use none. */
#if defined(__x86_64__)
#include "residue_regfile.h"
#endif

#if defined(RESIDUE_REGFILE)

#include "../../src/c/internal/ama_stack_wipe.h"
#include "stack_scrub_build.h"

/* The kernels, as the dispatcher is given them (src/c/internal/ama_sha3_x4.h
 * names neither: they are reached through the dispatch table). */
typedef void (*keccak_x4_kernel)(uint64_t states[4][25]);
#if defined(AMA_HAVE_AVX2_IMPL)
extern void ama_keccak_f1600_x4_avx2(uint64_t states[4][25]);
#endif
#if defined(AMA_HAVE_AVX512_IMPL)
extern void ama_keccak_f1600_x4_avx512(uint64_t states[4][25]);
#endif

static const uint8_t g_input[8] = { 0xa7, 0x3c, 0x5e, 0x91, 0xd2, 0x4b, 0x68, 0xf5 };

static uint8_t g_loaded[REGFILE_PACKED_BYTES];
static uint8_t g_after[REGFILE_PACKED_BYTES];
static uint8_t g_expected[REGFILE_PACKED_BYTES];
static int g_failures;

/* What this file reads the host as, without the library. */
static unsigned host_level(void) {
    unsigned level = 0;

    __builtin_cpu_init();
    if (__builtin_cpu_supports("avx") && (g_regfile_mask & REGFILE_AVX)) {
        level |= AMA_REGS_WIPE_LEVEL_AVX;
        if (__builtin_cpu_supports("avx512f")
            && (g_regfile_mask & REGFILE_OPMASK)
            && (g_regfile_mask & REGFILE_ZMM_HI256)
            && (g_regfile_mask & REGFILE_HI16_ZMM)) {
            level |= AMA_REGS_WIPE_LEVEL_AVX512;
            if (__builtin_cpu_supports("avx512vl")) {
                level |= AMA_REGS_WIPE_LEVEL_AVX512VL;
            }
        }
    }
    return level;
}

/* Every register loaded and stored, with no call between.  Not inlined, and
 * the store is the instruction after the load, so that nothing the compiler
 * does for the caller is in the file. */
__attribute__((noinline)) static void load_and_store(void) {
    REGFILE_FILL_EVERY_REGISTER(g_input);
    REGFILE_SNAPSHOT();
    REGFILE_RESET();
}

/* The same, with the routine called at `level` before the store.  The call
 * passes one integer, which no vector register carries. */
__attribute__((noinline)) static void load_wipe_and_store(unsigned level) {
    REGFILE_FILL_EVERY_REGISTER(g_input);
    ama_regs_wipe_avx512(level);
    REGFILE_SNAPSHOT();
    REGFILE_RESET();
}

/* How many of packed [at, at + len) are not zero. */
static size_t nonzero_bytes(const uint8_t *packed, size_t at, size_t len) {
    size_t n = 0;
    for (size_t i = at; i < at + len; i++) {
        n += packed[i] != 0;
    }
    return n;
}

static void check_level(unsigned level) {
    long differ;

    load_wipe_and_store(level);
    regfile_pack(g_after);

    memcpy(g_expected, g_loaded, sizeof g_expected);
    if (level & AMA_REGS_WIPE_LEVEL_AVX) {
        memset(g_expected + REGFILE_YMM_AT, 0, 256);
        memset(g_expected + REGFILE_ZMM_AT, 0, 512);
    }
    if (level & AMA_REGS_WIPE_LEVEL_AVX512) {
        memset(g_expected + REGFILE_K_AT, 0, 64);
        memset(g_expected + REGFILE_HI16_AT, 0, 1024);
    }

    differ = regfile_differ(g_after, g_expected, 0, regfile_used_bytes());
    if (differ != 0) {
        printf("FAIL level %u: %ld byte(s) of the register file are not the loaded one with "
               "the level's parts cleared\n",
               level, differ);
        regfile_print_differences(g_after, g_expected);
        g_failures++;
        return;
    }
    printf("ok   level %u: %s%s%%xmm0-15 kept\n", level,
           (level & AMA_REGS_WIPE_LEVEL_AVX) ? "upper halves of %ymm0-15 and %zmm0-15 zero, "
                                             : "",
           (level & AMA_REGS_WIPE_LEVEL_AVX512)
               ? ((level & AMA_REGS_WIPE_LEVEL_AVX512VL)
                      ? "%k0-7 and %zmm16-31 zero (128-bit forms), "
                      : "%k0-7 and %zmm16-31 zero (512-bit forms), ")
               : "");
}

#if defined(AMA_HAVE_AVX2_IMPL) || defined(AMA_HAVE_AVX512_IMPL)
static uint64_t g_states[4][25];

/* Every register loaded, the kernel called, the file stored.  The kernel's
 * two arguments, itself and the states, are in general registers. */
__attribute__((noinline)) static void load_kernel_and_store(keccak_x4_kernel kernel) {
    REGFILE_FILL_EVERY_REGISTER(g_input);
    kernel(g_states);
    REGFILE_SNAPSHOT();
    REGFILE_RESET();
}

/* How many of %xmm0-15 a callee may leave changed: all of them, or the six
 * that are not the caller's on Windows, whose prologue and epilogue put the
 * other ten back. */
#if defined(_WIN32)
#define KERNEL_OWN_XMM 6u
#else
#define KERNEL_OWN_XMM 16u
#endif

/* `whole` is 0 for a kernel that owes VZEROUPPER and 1 for one that owes
 * every register: the expected file is built from the stored one or from
 * the loaded one accordingly, so that what a kernel owes nothing about is
 * not judged and what it must keep is. */
static void check_kernel(const char *name, keccak_x4_kernel kernel, int whole, const char *owes) {
    long differ;

    for (size_t lane = 0; lane < 4; lane++) {
        for (size_t word = 0; word < 25; word++) {
            memcpy(&g_states[lane][word], g_input, sizeof g_states[lane][word]);
            g_states[lane][word] ^= (uint64_t)(lane * 25 + word + 1) * 0x9e3779b97f4a7c15ULL;
        }
    }
    load_kernel_and_store(kernel);
    regfile_pack(g_after);

    if (whole) {
        memcpy(g_expected, g_loaded, sizeof g_expected);
        memset(g_expected + REGFILE_XMM_AT, 0, KERNEL_OWN_XMM * 16u);
        memset(g_expected + REGFILE_HI16_AT, 0, 1024);
    } else {
        memcpy(g_expected, g_after, sizeof g_expected);
    }
    memset(g_expected + REGFILE_YMM_AT, 0, 256);
    memset(g_expected + REGFILE_ZMM_AT, 0, 512);

    differ = regfile_differ(g_after, g_expected, 0, regfile_used_bytes());
    if (differ != 0) {
        printf("FAIL %s returns with %ld byte(s) of the register file that are not %s\n", name,
               differ, owes);
        regfile_print_differences(g_after, g_expected);
        g_failures++;
        return;
    }
    printf("ok   %s returns with %s\n", name, owes);
}
#endif

int main(void) {
    unsigned host, level, checked = 0;

    if (regfile_set_up() != 0) {
        return 1;
    }
    host = host_level();
    level = ama_regs_wipe_level();
    if (level != host) {
        printf("FAIL ama_regs_wipe_level() is %u; CPUID and XCR0 read here give %u\n", level,
               host);
        g_failures++;
    } else {
        printf("ok   ama_regs_wipe_level() is %u, as CPUID and XCR0 read here (%s)\n", level,
               regfile_description());
    }

    /* The control: each kind of register is read from its place, and the
     * load reaches every register this host has, so a part found zero after
     * a call was cleared by the call. */
    load_and_store();
    regfile_pack(g_loaded);
    if (regfile_control_missing(g_loaded, g_input) != 0) {
        return 1;
    }
    if (nonzero_bytes(g_loaded, REGFILE_XMM_AT, 256) != 256
        || ((host & AMA_REGS_WIPE_LEVEL_AVX)
            && nonzero_bytes(g_loaded, REGFILE_YMM_AT, 256) != 256)
        || ((host & AMA_REGS_WIPE_LEVEL_AVX512)
            && (nonzero_bytes(g_loaded, REGFILE_ZMM_AT, 512) != 512
                || nonzero_bytes(g_loaded, REGFILE_HI16_AT, 1024) != 1024
                || nonzero_bytes(g_loaded, REGFILE_K_AT, 64) != 16))) {
        printf("FAIL control: the load did not reach every register of %s\n",
               regfile_description());
        return 1;
    }

    /* Every level the host can execute: each subset of what it has.  The
     * routine reads the AVX-512VL bit only under the AVX-512 one, and that
     * is checked too: level 4 and level 5 must behave as 0 and 1. */
    for (unsigned l = 0; l < 8; l++) {
        if ((l & ~host) != 0) {
            continue;
        }
        check_level(l);
        checked++;
    }

    /* THE KERNELS' OWN (the header, 3).  Each where the CPU can run it. */
#if defined(AMA_HAVE_AVX2_IMPL)
    if ((host & AMA_REGS_WIPE_LEVEL_AVX) && __builtin_cpu_supports("avx2")) {
        if (scrub_library_is_optimised) {
            check_kernel("ama_keccak_f1600_x4_avx2", ama_keccak_f1600_x4_avx2, 0,
                         "the upper halves of %ymm0-15 and %zmm0-15 zero");
        } else {
            printf("     ama_keccak_f1600_x4_avx2 is not judged: the library's flags do not "
                   "optimise, and the VZEROUPPER is the optimiser's\n");
        }
    }
#endif
#if defined(AMA_HAVE_AVX512_IMPL)
    if ((host & AMA_REGS_WIPE_LEVEL_AVX512) && (host & AMA_REGS_WIPE_LEVEL_AVX512VL)) {
        check_kernel("ama_keccak_f1600_x4_avx512", ama_keccak_f1600_x4_avx512, 1,
                     "%zmm0-31 zero and %k0-7 as loaded");
    }
#endif

    if (g_failures != 0) {
        printf("%d check(s) failed\n", g_failures);
        return 1;
    }
    printf("%u level(s) of the register clear checked against the whole file\n", checked);
    return 0;
}

#else

int main(void) {
    printf("SKIP: x86-64 with GNU C inline assembly, uninstrumented, only\n");
    return 77;
}

#endif
