/* Copyright (C) 2025-2026 Steel Security Advisors LLC */
/* SPDX-License-Identifier: Apache-2.0 */
/**
 * @file residue_regfile.h
 * @brief The whole vector and mask register file, as a call leaves it: reset
 *        before the call, stored by the instruction after it (INVARIANT-6).
 *
 * WHY THE WHOLE FILE, AND NO NEEDLE.  test_register_residue.c stores the
 * registers after a call and searches them for words of a value it names: a
 * digest, a shared secret, a key.  It sees the forms it thought of.  Measured
 * 2026-12-05 on a library built with AMA_ENABLE_AVX512=ON, on an AVX-512
 * host (gcc 13.3 -O3, LTO): after ama_kyber_keypair(), _encapsulate() and
 * _decapsulate() every one of %zmm16-%zmm31 held Keccak state from the
 * four-way kernel, the last of whose calls in key generation is the noise
 * PRF, and every row of that file passed.  The state is no word of the
 * secret key or of the shared secret.  It is what they are computed from.
 *
 * So this names nothing.  test_stack_scrub.c runs every secret-handling
 * entry point twice, on two sets of inputs; the register file after each
 * call must be the same both times.  A constant is the same twice (a zeroed
 * register, a round constant, a string the C library compared).  Anything
 * computed from a key, a seed or a message is not.
 *
 * ONE INSTRUCTION, WHATEVER THE CPU HAS.  XSAVE stores every register of the
 * components asked for into one area, and XRSTOR from an area whose header
 * marks them all initial zeroes them.  The components are whichever of
 * these the operating system enabled (XCR0), so the same two instructions
 * cover a host with SSE alone and one with AVX-512:
 *
 *     1  SSE         %xmm0-%xmm15
 *     2  AVX         bits 128-255 of %ymm0-%ymm15
 *     5  opmask      %k0-%k7
 *     6  ZMM_Hi256   bits 256-511 of %zmm0-%zmm15
 *     7  Hi16_ZMM    %zmm16-%zmm31, whole
 *
 * Where each component lies in the area is the CPU's to say (CPUID leaf
 * 0DH), and is read from it, with the sizes checked against the ones above.
 * x87 and MXCSR are left alone: the library computes nothing in them.
 * Without OSXSAVE (no x86-64 CPU CI runs on, but an emulator may present
 * one) FXSAVE and FXRSTOR do the same for component 1.
 *
 * WHY THE RESET.  A register the call never writes still holds what the
 * harness left there, and the harness prepares each row's inputs with the C
 * library, whose copies go through %ymm16-31 on an AVX-512 CPU: input bytes,
 * different on the two passes, and none of the library's doing.  Every
 * register is therefore zeroed just before the call, by XRSTOR, and what is
 * stored after it is what the call wrote.
 *
 * NOTHING BETWEEN THE RETURN AND THE STORE BUT GENERAL REGISTERS.  The store
 * is the statement after the call in the same function.  The compiler loads
 * an address and the two halves of the component mask first, and all three
 * are integers.  It keeps nothing of its own in a vector register across a
 * call, because none survives one (on Windows x64 %xmm6-15 do, and the reset
 * names them as clobbered, so the function saves them itself).
 *
 * AARCH64.  The same rule with the instructions that architecture has: v0-v31
 * are zeroed before the call and q0-q31 stored after it, and where the
 * kernel reports SVE (Linux), p0-p15 are cleared and z0-z31 and p0-p15
 * stored as well, at the vector length.  The low halves of v8-v15 survive a
 * call there, so the reset names all thirty-two as clobbered and the
 * function that makes it saves them.  What is read from the emitted code
 * (gcc 13.3, 2026-12-05) is that the kernels' zero_call_used_regs("all")
 * zeroes v0-v7, v16-v31 and p0-p15, and that the restore of d8-d15 an
 * epilogue makes zeroes the upper halves of v8-v15, a write of a D register
 * being a write of the whole vector.  This measures it.
 *
 * x86-64 and AArch64 with GNU C inline assembly.  x64 under cl.exe is not
 * measured by this: RESIDUE_REGFILE is not defined there and the harness
 * says so.
 */
#ifndef AMA_RESIDUE_REGFILE_H
#define AMA_RESIDUE_REGFILE_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "residue_frame.h"

/* Compiled only where a harness runs, as residue_frame.h is: an instrumented
 * build returns 77 before using any of this, the helpers below are `static`,
 * and a file that used none of them would carry each as an unused function
 * (eight warnings per including file under clang's sanitizers, until
 * 2026-12-05).  RESIDUE_REGFILE is not defined there either. */

/* REGFILE_RESET_ONLY, defined before this is included, leaves out what reads
 * a register file and keeps what puts one in its initial state:
 * regfile_set_up() and REGFILE_RESET().  tests/c/test_first_call_residue.c
 * wants only that, of every child it forks, and would carry the rest as
 * unused functions. */
#if AMA_PROBE_IS_INSTRUMENTED
/* nothing: the registers a sanitizer's own calls write are not the library's */
#elif defined(__x86_64__) && (defined(__GNUC__) || defined(__clang__)) && !defined(_MSC_VER)
#define RESIDUE_REGFILE 1

#include <cpuid.h>

/* The standard-format area for components 0-7 ends at 2,688 bytes on every
 * CPU measured; the bound is checked against what CPUID reports. */
#define REGFILE_AREA_BYTES 4096u

/* The registers, packed in a fixed order whatever the area's layout. */
#define REGFILE_XMM_AT 0u       /* 16 x 16: %xmm0-15 */
#define REGFILE_YMM_AT 256u     /* 16 x 16: bits 128-255 of %ymm0-15 */
#define REGFILE_K_AT 512u       /*  8 x  8: %k0-7 */
#define REGFILE_ZMM_AT 576u     /* 16 x 32: bits 256-511 of %zmm0-15 */
#define REGFILE_HI16_AT 1088u   /* 16 x 64: %zmm16-31 */
#define REGFILE_PACKED_BYTES 2112u
/* The most bytes a FIRST BYTES or LAST BYTES control may change: one word. */
#define REGFILE_CONTROL_PART_BYTES 8

#define REGFILE_SSE 0x02u
#define REGFILE_AVX 0x04u
#define REGFILE_OPMASK 0x20u
#define REGFILE_ZMM_HI256 0x40u
#define REGFILE_HI16_ZMM 0x80u
#define REGFILE_COMPONENTS \
    (REGFILE_SSE | REGFILE_AVX | REGFILE_OPMASK | REGFILE_ZMM_HI256 | REGFILE_HI16_ZMM)

static uint8_t g_regfile_now[REGFILE_AREA_BYTES] __attribute__((aligned(64)));
static uint8_t g_regfile_init[REGFILE_AREA_BYTES] __attribute__((aligned(64)));
static uint32_t g_regfile_mask;     /* the components XSAVE is asked for; 0: FXSAVE */
static uint32_t g_regfile_offset[8]; /* of each component in the area */

#define REGFILE_XMM_CLOBBERS                                                           \
    "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6", "xmm7", "xmm8", "xmm9", \
        "xmm10", "xmm11", "xmm12", "xmm13", "xmm14", "xmm15"

/* ON WINDOWS THE RESET LEAVES THE CALLER'S TEN REGISTERS ALL-ONES, and under
 * Wine the measurement is wrong without it.  %xmm6-15 are the caller's in
 * that convention: a callee puts them back, so nothing it computed can be
 * left in them, and what they hold across the call is the harness's to
 * choose.  Zero is the one value it must not choose.
 *
 * Wine's system-call entry stores the register file with XSAVEC, and its
 * exit reloads %xmm6-15 from the slots that store wrote
 * (__wine_syscall_dispatcher; read from the disassembly of wine 10.0's
 * ntdll.so, 2026-12-05).  XSAVEC writes nothing for a component the
 * processor reports as in its initial configuration, and for SSE that is
 * all sixteen registers zero: the slots then keep what an EARLIER system
 * call stored, and the caller's registers come back holding that.  Nothing
 * the library wrote: registers the caller owns, changed by the emulator.
 *
 * WHEN a processor reports it is its own business, and three were met in
 * one day (2026-12-05, MinGW gcc 13, wine 9.0 and 10.0):
 *   - one cleared the report on XRSTOR-to-initial and set it again on the
 *     next write of any register, zero or not.  There the first system call
 *     of a row came back with the row before's %xmm7 (ama_dilithium_keypair
 *     with the ML-KEM modulus in every lane), three or four rows a run, and
 *     a PCMPEQD and PXOR of %xmm0 after the reset cured it.  That pair was
 *     this file's reset until the third.
 *   - one never clears it (XGETBV with ECX = 1 reads the SSE bit set after
 *     XRSTOR-to-initial, and XSAVEC writes the slots): nothing to cure, and
 *     thirty-one runs with the pair passed.
 *   - CI's runner for d70cf48 failed six rows with it, each an entry point
 *     that draws from the system generator, each differing in %xmm6 alone,
 *     on the image and the Wine that had passed on f827341.  All sixteen
 *     registers zero again is the initial configuration whatever was
 *     written on the way, and a processor may say so.
 * So the pair rested on how one processor keeps its books.  A register that
 * is not zero does not: the component is then not in its initial
 * configuration, XSAVEC must write it, and that is the architecture's rule
 * and no model's.  The ten the callee keeps are set all-ones after the
 * XRSTOR and stay so through the call.
 *
 * WHAT IS JUDGED OF THEM.  They are compared between the two inputs with the
 * rest, and tests/c/test_stack_scrub.c holds each row to more: after the
 * call they are all-ones still (REGFILE_KEPT_AT, REGFILE_KEPT_BYTES).  A
 * callee that returned with one changed, or an emulator that changed one,
 * fails the row whether or not the two passes agree.  The harness prints
 * what the processor reports with every register zero, so that a run's log
 * says which of the three it was. */
#if defined(_WIN32)
#define REGFILE_KEPT_AT (REGFILE_XMM_AT + 6u * 16u)
#define REGFILE_KEPT_BYTES (10u * 16u)
#define REGFILE_RESET_KEPT_                                                              \
    "\n\tpcmpeqd %%xmm6, %%xmm6\n\tpcmpeqd %%xmm7, %%xmm7\n\tpcmpeqd %%xmm8, %%xmm8"   \
    "\n\tpcmpeqd %%xmm9, %%xmm9\n\tpcmpeqd %%xmm10, %%xmm10\n\tpcmpeqd %%xmm11, %%xmm11" \
    "\n\tpcmpeqd %%xmm12, %%xmm12\n\tpcmpeqd %%xmm13, %%xmm13"                         \
    "\n\tpcmpeqd %%xmm14, %%xmm14\n\tpcmpeqd %%xmm15, %%xmm15"
#else
#define REGFILE_RESET_KEPT_ ""
#endif

/* Every register of the measured components to its initial value: zero
 * (and on Windows the caller's ten all-ones, above). */
#define REGFILE_RESET()                                                          \
    do {                                                                         \
        if (g_regfile_mask) {                                                    \
            __asm__ volatile("xrstor64 (%0)" REGFILE_RESET_KEPT_                 \
                             :                                                   \
                             : "r"(g_regfile_init), "a"(g_regfile_mask), "d"(0u) \
                             : REGFILE_XMM_CLOBBERS);                            \
        } else {                                                                 \
            __asm__ volatile("fxrstor64 (%0)" REGFILE_RESET_KEPT_                \
                             :                                                   \
                             : "r"(g_regfile_init)                               \
                             : REGFILE_XMM_CLOBBERS);                            \
        }                                                                        \
    } while (0)

/* The same registers, into g_regfile_now. */
#define REGFILE_SNAPSHOT()                                                      \
    do {                                                                        \
        if (g_regfile_mask) {                                                   \
            __asm__ volatile("xsave64 (%0)"                                     \
                             :                                                  \
                             : "r"(g_regfile_now), "a"(g_regfile_mask), "d"(0u) \
                             : "memory");                                       \
        } else {                                                                \
            __asm__ volatile("fxsave64 (%0)" : : "r"(g_regfile_now) : "memory"); \
        }                                                                       \
    } while (0)

/* Reads what the CPU and the operating system offer and builds the area the
 * reset loads.  Returns 0, or 1 after printing why the layout is not one
 * this file can read. */
static int regfile_set_up(void) {
    static const struct {
        uint32_t bit;
        unsigned index;
        uint32_t bytes;
    } components[4] = { { REGFILE_AVX, 2, 256 },
                        { REGFILE_OPMASK, 5, 64 },
                        { REGFILE_ZMM_HI256, 6, 512 },
                        { REGFILE_HI16_ZMM, 7, 1024 } };
    unsigned eax, ebx, ecx, edx;
    uint32_t mxcsr = 0;

    memset(g_regfile_init, 0, sizeof g_regfile_init);
    memset(g_regfile_now, 0, sizeof g_regfile_now);
    g_regfile_mask = 0;
    if (!__get_cpuid(1, &eax, &ebx, &ecx, &edx) || !(ecx & (1u << 27))) {
        /* No OSXSAVE: the legacy area, with the x87 state it must carry
         * taken from the running one and the sixteen registers zeroed. */
        __asm__ volatile("fxsave64 (%0)" : : "r"(g_regfile_init) : "memory");
        memset(g_regfile_init + 160, 0, 256);
        return 0;
    }
    __asm__ volatile("xgetbv" : "=a"(eax), "=d"(edx) : "c"(0u));
    g_regfile_mask = eax & REGFILE_COMPONENTS;
    if (!(g_regfile_mask & REGFILE_SSE)) {
        printf("FAIL set-up: XCR0 (%08x) does not enable SSE state\n", eax);
        return 1;
    }
    for (size_t i = 0; i < sizeof components / sizeof components[0]; i++) {
        if (!(g_regfile_mask & components[i].bit)) {
            continue;
        }
        __cpuid_count(0x0D, components[i].index, eax, ebx, ecx, edx);
        if (eax != components[i].bytes || ebx < 576u || ebx + eax > REGFILE_AREA_BYTES) {
            printf("FAIL set-up: XSAVE component %u is %u byte(s) at %u; expected %u inside "
                   "%u\n",
                   components[i].index, eax, ebx, components[i].bytes, REGFILE_AREA_BYTES);
            return 1;
        }
        g_regfile_offset[components[i].index] = ebx;
    }
    /* XRSTOR loads MXCSR from the area whenever SSE or AVX state is asked
     * for, initial or not: it gets the value already in force. */
    __asm__ volatile("stmxcsr %0" : "=m"(mxcsr));
    memcpy(g_regfile_init + 24, &mxcsr, sizeof mxcsr);
    /* A host that runs AVX or AVX-512 code has the state to be measured. */
    __builtin_cpu_init();
    if ((__builtin_cpu_supports("avx") && !(g_regfile_mask & REGFILE_AVX)) ||
        (__builtin_cpu_supports("avx512f") && !(g_regfile_mask & REGFILE_HI16_ZMM))) {
        printf("FAIL set-up: the CPU offers vector state the register file (%08x) leaves "
               "out\n",
               (unsigned)g_regfile_mask);
        return 1;
    }
    return 0;
}

#if !defined(REGFILE_RESET_ONLY)
/* How much of a packed file a comparison reads: all of it. */
static size_t regfile_used_bytes(void) {
    return REGFILE_PACKED_BYTES;
}

/* g_regfile_now, in the fixed order above; a component the host lacks is
 * zero. */
static void regfile_pack(uint8_t out[REGFILE_PACKED_BYTES]) {
    memset(out, 0, REGFILE_PACKED_BYTES);
    memcpy(out + REGFILE_XMM_AT, g_regfile_now + 160, 256);
    if (g_regfile_mask & REGFILE_AVX) {
        memcpy(out + REGFILE_YMM_AT, g_regfile_now + g_regfile_offset[2], 256);
    }
    if (g_regfile_mask & REGFILE_OPMASK) {
        memcpy(out + REGFILE_K_AT, g_regfile_now + g_regfile_offset[5], 64);
    }
    if (g_regfile_mask & REGFILE_ZMM_HI256) {
        memcpy(out + REGFILE_ZMM_AT, g_regfile_now + g_regfile_offset[6], 512);
    }
    if (g_regfile_mask & REGFILE_HI16_ZMM) {
        memcpy(out + REGFILE_HI16_AT, g_regfile_now + g_regfile_offset[7], 1024);
    }
}

/* What is measured on this host, for the log. */
static const char *regfile_description(void) {
    if (g_regfile_mask & REGFILE_HI16_ZMM) {
        return "%zmm0-31 and %k0-7";
    }
    if (g_regfile_mask & REGFILE_AVX) {
        return "%ymm0-15";
    }
    return "%xmm0-15";
}

/* The register that holds packed byte `at`, and which part of it. */
static void regfile_name(size_t at, char *buf, size_t len) {
    if (at < REGFILE_YMM_AT) {
        snprintf(buf, len, "xmm%u", (unsigned)(at / 16u));
    } else if (at < REGFILE_K_AT) {
        snprintf(buf, len, "ymm%u[128:255]", (unsigned)((at - REGFILE_YMM_AT) / 16u));
    } else if (at < REGFILE_ZMM_AT) {
        snprintf(buf, len, "k%u", (unsigned)((at - REGFILE_K_AT) / 8u));
    } else if (at < REGFILE_HI16_AT) {
        snprintf(buf, len, "zmm%u[256:511]", (unsigned)((at - REGFILE_ZMM_AT) / 32u));
    } else {
        snprintf(buf, len, "zmm%u", (unsigned)(16u + (at - REGFILE_HI16_AT) / 64u));
    }
}

/* CONTROL.  Leaves the word at p in the registers, as a kernel that cleared
 * nothing would.  Which registers is g_regfile_control_part's to say:
 *
 *   EVERY KIND   the first and the last register of every component the host
 *                has (%zmm0 and %zmm15 whole, %zmm16 and %zmm31, %k0 and %k7
 *                with AVX-512; %ymm0 and %ymm15 with AVX; %xmm0 and %xmm15
 *                otherwise), and a different word in each component: the
 *                word itself in bits 0-127, and the word under one of the
 *                masks below everywhere else.  A component read from another
 *                one's place in the area then holds the wrong word.
 *   FIRST BYTES  the low eight bytes of %xmm0 and nothing else: the first
 *                bytes a comparison of two files reads.
 *   LAST BYTES   the top eight bytes of the last register of the widest
 *                component and nothing else: the last bytes it reads.
 *
 * The registers AVX-512 adds cannot be named as clobbered in a function
 * compiled for the baseline, and need not be: the compiler has no use for
 * them there.
 *
 * A MACRO, EXPANDED IN THE ROW, AND NOT A FUNCTION THE ROW CALLS.  Where the
 * whole build enables AVX (AMA_ENABLE_NATIVE_ARCH), a function that loaded
 * %ymm0 ends in the compiler's own VZEROUPPER, which clears half of what the
 * control is there to leave: measured 2026-12-05 (gcc 13.3, -march=native on
 * an AVX-512 host), the control was reported misread in eight places and
 * every row went unjudged.  The values are built by a function; the loads
 * are the last instructions before the row stores the registers. */
#define REGFILE_CONTROL_EVERY_KIND 0
#define REGFILE_CONTROL_FIRST_BYTES 1
#define REGFILE_CONTROL_LAST_BYTES 2
#define REGFILE_CONTROL_AVX_MASK 0x1111111111111111ull
#define REGFILE_CONTROL_ZMM_MASK 0x2222222222222222ull
#define REGFILE_CONTROL_HI16_MASK 0x4444444444444444ull
#define REGFILE_CONTROL_K_MASK 0x8888888888888888ull
static int g_regfile_control_part;
static struct {
    uint64_t r0[8], r15[8], r16[8], r31[8], k0, k7;
} g_regfile_control;

__attribute__((noinline)) static void regfile_control_build(const uint8_t *p) {
    uint64_t w;

    memset(&g_regfile_control, 0, sizeof g_regfile_control);
    memcpy(&w, p, sizeof w);
    if (g_regfile_control_part == REGFILE_CONTROL_FIRST_BYTES) {
        g_regfile_control.r0[0] = w;
    } else if (g_regfile_control_part == REGFILE_CONTROL_LAST_BYTES) {
        if (g_regfile_mask & REGFILE_HI16_ZMM) {
            g_regfile_control.r31[7] = w ^ REGFILE_CONTROL_HI16_MASK;
        } else if (g_regfile_mask & REGFILE_AVX) {
            g_regfile_control.r15[3] = w ^ REGFILE_CONTROL_AVX_MASK;
        } else {
            g_regfile_control.r15[1] = w;
        }
    } else {
        for (int i = 0; i < 8; i++) {
            g_regfile_control.r0[i] = i < 2 ? w
                                    : i < 4 ? w ^ REGFILE_CONTROL_AVX_MASK
                                            : w ^ REGFILE_CONTROL_ZMM_MASK;
            g_regfile_control.r15[i] = g_regfile_control.r0[i];
            g_regfile_control.r16[i] = w ^ REGFILE_CONTROL_HI16_MASK;
            g_regfile_control.r31[i] = g_regfile_control.r16[i];
        }
        g_regfile_control.k0 = w ^ REGFILE_CONTROL_K_MASK;
        g_regfile_control.k7 = g_regfile_control.k0;
    }
}

/* Whatever the compiler built the values through is zeroed first, so that
 * the registers loaded here are the only ones that hold anything. */
#define REGFILE_CONTROL_LEAVE(p)                                                  \
    do {                                                                          \
        regfile_control_build(p);                                                 \
        REGFILE_RESET();                                                          \
        if (g_regfile_mask & REGFILE_HI16_ZMM) {                                  \
            __asm__ volatile("vmovdqu64 0(%0), %%zmm0\n\t"                        \
                             "vmovdqu64 64(%0), %%zmm15\n\t"                      \
                             "vmovdqu64 128(%0), %%zmm16\n\t"                     \
                             "vmovdqu64 192(%0), %%zmm31\n\t"                     \
                             "kmovw 256(%0), %%k0\n\t"                            \
                             "kmovw 264(%0), %%k7"                                \
                             :                                                    \
                             : "r"(&g_regfile_control), "m"(g_regfile_control)    \
                             : "xmm0", "xmm15");                                  \
        } else if (g_regfile_mask & REGFILE_AVX) {                                \
            __asm__ volatile("vmovdqu 0(%0), %%ymm0\n\t"                          \
                             "vmovdqu 64(%0), %%ymm15"                            \
                             :                                                    \
                             : "r"(&g_regfile_control), "m"(g_regfile_control)    \
                             : "xmm0", "xmm15");                                  \
        } else {                                                                  \
            __asm__ volatile("movdqu 0(%0), %%xmm0\n\t"                           \
                             "movdqu 64(%0), %%xmm15"                             \
                             :                                                    \
                             : "r"(&g_regfile_control), "m"(g_regfile_control)    \
                             : "xmm0", "xmm15");                                  \
        }                                                                         \
    } while (0)

/* EVERY REGISTER, for the row that judges the public exit
 * (tests/c/test_stack_scrub.c, THE PUBLIC EXIT): a word of the input in each
 * of %zmm0-31 and %k0-7, or in each of %ymm0-15 where that is all the host
 * has, or in each of %xmm0-15.  The control above loads the first and the
 * last register of each kind, which is what shows a kind is read from its
 * place; this loads all of them, so that an exit which skipped one register
 * leaves that one holding the input.  The values are the EVERY KIND ones. */
#define REGFILE_FILL_V_(insn, at, w, n) insn " " #at "(%0), %%" #w #n "\n\t"
#define REGFILE_FILL_V16_(insn, at, w, base)                                      \
    REGFILE_FILL_V_(insn, at, w, base##0) REGFILE_FILL_V_(insn, at, w, base##1)   \
    REGFILE_FILL_V_(insn, at, w, base##2) REGFILE_FILL_V_(insn, at, w, base##3)   \
    REGFILE_FILL_V_(insn, at, w, base##4) REGFILE_FILL_V_(insn, at, w, base##5)   \
    REGFILE_FILL_V_(insn, at, w, base##6) REGFILE_FILL_V_(insn, at, w, base##7)
#define REGFILE_FILL_LOW16_(insn, at, w)                                          \
    REGFILE_FILL_V16_(insn, at, w, ) REGFILE_FILL_V_(insn, at, w, 8)              \
    REGFILE_FILL_V_(insn, at, w, 9) REGFILE_FILL_V_(insn, at, w, 10)              \
    REGFILE_FILL_V_(insn, at, w, 11) REGFILE_FILL_V_(insn, at, w, 12)             \
    REGFILE_FILL_V_(insn, at, w, 13) REGFILE_FILL_V_(insn, at, w, 14)             \
    REGFILE_FILL_V_(insn, at, w, 15)
#define REGFILE_FILL_HIGH16_(insn, at, w)                                         \
    REGFILE_FILL_V_(insn, at, w, 16) REGFILE_FILL_V_(insn, at, w, 17)             \
    REGFILE_FILL_V_(insn, at, w, 18) REGFILE_FILL_V_(insn, at, w, 19)             \
    REGFILE_FILL_V16_(insn, at, w, 2) REGFILE_FILL_V_(insn, at, w, 28)            \
    REGFILE_FILL_V_(insn, at, w, 29) REGFILE_FILL_V_(insn, at, w, 30)             \
    REGFILE_FILL_V_(insn, at, w, 31)
#define REGFILE_FILL_EVERY_REGISTER(p)                                            \
    do {                                                                          \
        g_regfile_control_part = REGFILE_CONTROL_EVERY_KIND;                      \
        regfile_control_build(p);                                                 \
        REGFILE_RESET();                                                          \
        if (g_regfile_mask & REGFILE_HI16_ZMM) {                                  \
            __asm__ volatile(REGFILE_FILL_LOW16_("vmovdqu64", 0, zmm)             \
                             REGFILE_FILL_HIGH16_("vmovdqu64", 128, zmm)          \
                             REGFILE_FILL_V16_("kmovw", 256, k, ) "nop"           \
                             :                                                    \
                             : "r"(&g_regfile_control), "m"(g_regfile_control)    \
                             : REGFILE_XMM_CLOBBERS);                             \
        } else if (g_regfile_mask & REGFILE_AVX) {                                \
            __asm__ volatile(REGFILE_FILL_LOW16_("vmovdqu", 0, ymm) "nop"         \
                             :                                                    \
                             : "r"(&g_regfile_control), "m"(g_regfile_control)    \
                             : REGFILE_XMM_CLOBBERS);                             \
        } else {                                                                  \
            __asm__ volatile(REGFILE_FILL_LOW16_("movdqu", 0, xmm) "nop"          \
                             :                                                    \
                             : "r"(&g_regfile_control), "m"(g_regfile_control)    \
                             : REGFILE_XMM_CLOBBERS);                             \
        }                                                                         \
    } while (0)

/* What the EVERY KIND control must have left in a packed file: in the first
 * eight bytes and in the last eight of every component the host offers, the
 * word that component was given (two bytes of it in %k0 and in %k7).  First
 * and last, because a component whose place or length in the area was
 * misread would be compared as something else for every row, the same
 * twice.  Returns how many of these places hold anything but their word,
 * after naming each. */
static int regfile_control_missing(const uint8_t *packed, const uint8_t *p) {
    static const struct {
        uint32_t bit;
        size_t at, len, word;
        uint64_t mask;
        const char *what;
    } kinds[5] = {
        { REGFILE_SSE, REGFILE_XMM_AT, 256, 8, 0, "%xmm0-15" },
        { REGFILE_AVX, REGFILE_YMM_AT, 256, 8, REGFILE_CONTROL_AVX_MASK,
          "the upper halves of %ymm0-15" },
        { REGFILE_OPMASK, REGFILE_K_AT, 64, 2, REGFILE_CONTROL_K_MASK, "%k0-7" },
        { REGFILE_ZMM_HI256, REGFILE_ZMM_AT, 512, 8, REGFILE_CONTROL_ZMM_MASK,
          "the upper halves of %zmm0-15" },
        { REGFILE_HI16_ZMM, REGFILE_HI16_AT, 1024, 8, REGFILE_CONTROL_HI16_MASK, "%zmm16-31" }
    };
    int missing = 0;
    uint64_t w;

    memcpy(&w, p, sizeof w);
    for (size_t i = 0; i < sizeof kinds / sizeof kinds[0]; i++) {
        /* %k7 is eight bytes of which the control wrote the low two. */
        size_t last = kinds[i].bit == REGFILE_OPMASK ? kinds[i].at + kinds[i].len - 8u
                                                     : kinds[i].at + kinds[i].len - kinds[i].word;
        uint64_t expected = w ^ kinds[i].mask;
        int offered = g_regfile_mask ? (g_regfile_mask & kinds[i].bit) != 0
                                     : kinds[i].bit == REGFILE_SSE;
        if (!offered) {
            continue;
        }
        if (memcmp(packed + kinds[i].at, &expected, kinds[i].word) != 0) {
            printf("FAIL control: the word left in the first of %s is not where it is read\n",
                   kinds[i].what);
            missing++;
        }
        if (memcmp(packed + last, &expected, kinds[i].word) != 0) {
            printf("FAIL control: the word left in the last of %s is not where it is read\n",
                   kinds[i].what);
            missing++;
        }
    }
    return missing;
}
#endif /* !REGFILE_RESET_ONLY */

#elif defined(__aarch64__) && (defined(__GNUC__) || defined(__clang__))
#define RESIDUE_REGFILE 1

#if defined(__linux__)
#include <sys/auxv.h>
#if defined(HWCAP_SVE)
#define REGFILE_A64_SVE 1 /* z0-z31 and p0-p15 too, where the kernel reports SVE */
#endif
#endif

/* NAMING SVE TO THE ASSEMBLER.  A translation unit compiled without SVE
 * switches the extension on for the instructions below and off again after
 * them.  One compiled WITH it -- -march=native on an SVE host, which is what
 * an AMA_ENABLE_NATIVE_ARCH build is there -- must not switch it off:
 * `.arch_extension nosve` holds for the rest of the file, the compiler
 * vectorises this file's own loops with SVE, and the assembler then refuses
 * them ("selected processor does not support `whilelo p0.b,wzr,w26'": 208
 * such errors from gcc 13.3 at -O3 -march=armv9-a).  In such a unit the
 * compiler also has a use for the predicate registers, so the statement that
 * writes them names them as clobbered, which a unit without SVE cannot. */
#if defined(__ARM_FEATURE_SVE)
#define REGFILE_A64_SVE_ON ""
#define REGFILE_A64_SVE_OFF ""
#define REGFILE_A64_P_CLOBBERED                                                    \
    : : : "p0", "p1", "p2", "p3", "p4", "p5", "p6", "p7", "p8", "p9", "p10",       \
          "p11", "p12", "p13", "p14", "p15"
#define REGFILE_A64_P0_P15_CLOBBERED , "p0", "p15"
#else
#define REGFILE_A64_SVE_ON ".arch_extension sve\n\t"
#define REGFILE_A64_SVE_OFF ".arch_extension nosve"
#define REGFILE_A64_P_CLOBBERED
#define REGFILE_A64_P0_P15_CLOBBERED
#endif

/* The registers, in the order they are stored: q0-q31; then z0-z31 whole, a
 * vector length apiece (256 bytes at the most the architecture allows); then
 * p0-p15, an eighth of that apiece.  Without SVE only the first is used. */
#define REGFILE_Q_AT 0u
#define REGFILE_Z_AT 512u
#define REGFILE_P_AT (512u + 32u * 256u)
#define REGFILE_PACKED_BYTES (REGFILE_P_AT + 16u * 32u)
/* The most bytes a FIRST BYTES or LAST BYTES control may change: one word,
 * or one predicate register at the longest vector. */
#define REGFILE_CONTROL_PART_BYTES 32

static uint8_t g_regfile_now[REGFILE_PACKED_BYTES] __attribute__((aligned(16)));
static size_t g_regfile_vl; /* bytes in a z register; 0 without SVE */

#define REGFILE_A64_ZERO_V                                                              \
    "movi v0.16b, #0\n\tmovi v1.16b, #0\n\tmovi v2.16b, #0\n\tmovi v3.16b, #0\n\t"     \
    "movi v4.16b, #0\n\tmovi v5.16b, #0\n\tmovi v6.16b, #0\n\tmovi v7.16b, #0\n\t"     \
    "movi v8.16b, #0\n\tmovi v9.16b, #0\n\tmovi v10.16b, #0\n\tmovi v11.16b, #0\n\t"   \
    "movi v12.16b, #0\n\tmovi v13.16b, #0\n\tmovi v14.16b, #0\n\tmovi v15.16b, #0\n\t" \
    "movi v16.16b, #0\n\tmovi v17.16b, #0\n\tmovi v18.16b, #0\n\tmovi v19.16b, #0\n\t" \
    "movi v20.16b, #0\n\tmovi v21.16b, #0\n\tmovi v22.16b, #0\n\tmovi v23.16b, #0\n\t" \
    "movi v24.16b, #0\n\tmovi v25.16b, #0\n\tmovi v26.16b, #0\n\tmovi v27.16b, #0\n\t" \
    "movi v28.16b, #0\n\tmovi v29.16b, #0\n\tmovi v30.16b, #0\n\tmovi v31.16b, #0"
#define REGFILE_A64_V_CLOBBERS                                                         \
    "v0", "v1", "v2", "v3", "v4", "v5", "v6", "v7", "v8", "v9", "v10", "v11", "v12",   \
        "v13", "v14", "v15", "v16", "v17", "v18", "v19", "v20", "v21", "v22", "v23",   \
        "v24", "v25", "v26", "v27", "v28", "v29", "v30", "v31"
#define REGFILE_A64_STORE_Q                                                        \
    "stp q0, q1, [%0, #0]\n\tstp q2, q3, [%0, #32]\n\tstp q4, q5, [%0, #64]\n\t"   \
    "stp q6, q7, [%0, #96]\n\tstp q8, q9, [%0, #128]\n\t"                          \
    "stp q10, q11, [%0, #160]\n\tstp q12, q13, [%0, #192]\n\t"                     \
    "stp q14, q15, [%0, #224]\n\tstp q16, q17, [%0, #256]\n\t"                     \
    "stp q18, q19, [%0, #288]\n\tstp q20, q21, [%0, #320]\n\t"                     \
    "stp q22, q23, [%0, #352]\n\tstp q24, q25, [%0, #384]\n\t"                     \
    "stp q26, q27, [%0, #416]\n\tstp q28, q29, [%0, #448]\n\t"                     \
    "stp q30, q31, [%0, #480]"

#if defined(REGFILE_A64_SVE)
/* A write of a V register zeroes the rest of its Z register, so the reset
 * above has cleared z0-z31 whole; the predicates are cleared here.  They
 * cannot be named as clobbered in a function compiled without SVE, and need
 * not be: the compiler has no use for them there. */
#define REGFILE_A64_ZERO_P                                                         \
    REGFILE_A64_SVE_ON                                                             \
    "pfalse p0.b\n\tpfalse p1.b\n\tpfalse p2.b\n\tpfalse p3.b\n\t"                 \
    "pfalse p4.b\n\tpfalse p5.b\n\tpfalse p6.b\n\tpfalse p7.b\n\t"                 \
    "pfalse p8.b\n\tpfalse p9.b\n\tpfalse p10.b\n\tpfalse p11.b\n\t"               \
    "pfalse p12.b\n\tpfalse p13.b\n\tpfalse p14.b\n\tpfalse p15.b\n\t"             \
    REGFILE_A64_SVE_OFF
#define REGFILE_A64_STORE_ZP                                                       \
    REGFILE_A64_SVE_ON                                                             \
    "str z0, [%0, #0, mul vl]\n\tstr z1, [%0, #1, mul vl]\n\t"                     \
    "str z2, [%0, #2, mul vl]\n\tstr z3, [%0, #3, mul vl]\n\t"                     \
    "str z4, [%0, #4, mul vl]\n\tstr z5, [%0, #5, mul vl]\n\t"                     \
    "str z6, [%0, #6, mul vl]\n\tstr z7, [%0, #7, mul vl]\n\t"                     \
    "str z8, [%0, #8, mul vl]\n\tstr z9, [%0, #9, mul vl]\n\t"                     \
    "str z10, [%0, #10, mul vl]\n\tstr z11, [%0, #11, mul vl]\n\t"                 \
    "str z12, [%0, #12, mul vl]\n\tstr z13, [%0, #13, mul vl]\n\t"                 \
    "str z14, [%0, #14, mul vl]\n\tstr z15, [%0, #15, mul vl]\n\t"                 \
    "str z16, [%0, #16, mul vl]\n\tstr z17, [%0, #17, mul vl]\n\t"                 \
    "str z18, [%0, #18, mul vl]\n\tstr z19, [%0, #19, mul vl]\n\t"                 \
    "str z20, [%0, #20, mul vl]\n\tstr z21, [%0, #21, mul vl]\n\t"                 \
    "str z22, [%0, #22, mul vl]\n\tstr z23, [%0, #23, mul vl]\n\t"                 \
    "str z24, [%0, #24, mul vl]\n\tstr z25, [%0, #25, mul vl]\n\t"                 \
    "str z26, [%0, #26, mul vl]\n\tstr z27, [%0, #27, mul vl]\n\t"                 \
    "str z28, [%0, #28, mul vl]\n\tstr z29, [%0, #29, mul vl]\n\t"                 \
    "str z30, [%0, #30, mul vl]\n\tstr z31, [%0, #31, mul vl]\n\t"                 \
    "str p0, [%1, #0, mul vl]\n\tstr p1, [%1, #1, mul vl]\n\t"                     \
    "str p2, [%1, #2, mul vl]\n\tstr p3, [%1, #3, mul vl]\n\t"                     \
    "str p4, [%1, #4, mul vl]\n\tstr p5, [%1, #5, mul vl]\n\t"                     \
    "str p6, [%1, #6, mul vl]\n\tstr p7, [%1, #7, mul vl]\n\t"                     \
    "str p8, [%1, #8, mul vl]\n\tstr p9, [%1, #9, mul vl]\n\t"                     \
    "str p10, [%1, #10, mul vl]\n\tstr p11, [%1, #11, mul vl]\n\t"                 \
    "str p12, [%1, #12, mul vl]\n\tstr p13, [%1, #13, mul vl]\n\t"                 \
    "str p14, [%1, #14, mul vl]\n\tstr p15, [%1, #15, mul vl]\n\t"                 \
    REGFILE_A64_SVE_OFF
#define REGFILE_A64_RESET_P()                         \
    do {                                              \
        if (g_regfile_vl) {                           \
            __asm__ volatile(REGFILE_A64_ZERO_P REGFILE_A64_P_CLOBBERED); \
        }                                             \
    } while (0)
#define REGFILE_A64_SNAPSHOT_ZP()                                                 \
    do {                                                                          \
        if (g_regfile_vl) {                                                       \
            __asm__ volatile(REGFILE_A64_STORE_ZP                                 \
                             :                                                    \
                             : "r"(g_regfile_now + REGFILE_Z_AT),                 \
                               "r"(g_regfile_now + REGFILE_P_AT)                  \
                             : "memory");                                         \
        }                                                                         \
    } while (0)
#else
#define REGFILE_A64_RESET_P() ((void)0)
#define REGFILE_A64_SNAPSHOT_ZP() ((void)0)
#endif

/* Every vector and predicate register to zero. */
#define REGFILE_RESET()                                                       \
    do {                                                                      \
        REGFILE_A64_RESET_P();                                                \
        __asm__ volatile(REGFILE_A64_ZERO_V : : : REGFILE_A64_V_CLOBBERS);    \
    } while (0)

/* The same registers, into g_regfile_now.  A store writes no register, so
 * the second pair of stores reads what the first left. */
#define REGFILE_SNAPSHOT()                                                              \
    do {                                                                                \
        __asm__ volatile(REGFILE_A64_STORE_Q : : "r"(g_regfile_now) : "memory");        \
        REGFILE_A64_SNAPSHOT_ZP();                                                      \
    } while (0)

static int regfile_set_up(void) {
    memset(g_regfile_now, 0, sizeof g_regfile_now);
    g_regfile_vl = 0;
#if defined(REGFILE_A64_SVE)
    if (getauxval(AT_HWCAP) & HWCAP_SVE) {
        uint64_t vl;
        __asm__ volatile(REGFILE_A64_SVE_ON "rdvl %0, #1\n\t" REGFILE_A64_SVE_OFF
                         : "=r"(vl));
        if (vl < 16u || vl > 256u || (vl & 15u) != 0) {
            printf("FAIL set-up: an SVE vector length of %lu byte(s) is outside the dump\n",
                   (unsigned long)vl);
            return 1;
        }
        g_regfile_vl = (size_t)vl;
    }
#endif
    return 0;
}

#if !defined(REGFILE_RESET_ONLY)
static void regfile_pack(uint8_t out[REGFILE_PACKED_BYTES]) {
    memcpy(out, g_regfile_now, REGFILE_PACKED_BYTES);
}

/* How much of a packed file a comparison reads: what the stores wrote. */
static size_t regfile_used_bytes(void) {
    return g_regfile_vl ? REGFILE_P_AT + 16u * (g_regfile_vl / 8u) : REGFILE_Z_AT;
}

static const char *regfile_description(void) {
    return g_regfile_vl ? "q0-q31, z0-z31 and p0-p15" : "q0-q31";
}

static void regfile_name(size_t at, char *buf, size_t len) {
    if (at < REGFILE_Z_AT) {
        snprintf(buf, len, "q%u", (unsigned)(at / 16u));
    } else if (at < REGFILE_P_AT) {
        snprintf(buf, len, "z%u", (unsigned)(g_regfile_vl ? (at - REGFILE_Z_AT) / g_regfile_vl : 0));
    } else {
        snprintf(buf, len, "p%u",
                 (unsigned)(g_regfile_vl ? (at - REGFILE_P_AT) / (g_regfile_vl / 8u) : 0));
    }
}

/* CONTROL: see the x86-64 one above for what the three parts are for.
 * EVERY KIND leaves the word in both halves of q0 and q31 and, with SVE,
 * the word under a mask in the rest of z0 and z31 and under another in p0
 * and p15.  FIRST BYTES is the low half of q0.  LAST BYTES is p15 with SVE
 * (the word with its low bit set, so that the register is never all clear)
 * and the high half of q31 without. */
#define REGFILE_CONTROL_EVERY_KIND 0
#define REGFILE_CONTROL_FIRST_BYTES 1
#define REGFILE_CONTROL_LAST_BYTES 2
#define REGFILE_CONTROL_Z_MASK 0x2222222222222222ull
#define REGFILE_CONTROL_P_MASK 0x8888888888888888ull
static int g_regfile_control_part;
static struct {
    uint64_t z0[32], z31[32], p0[4], p15[4];
} g_regfile_control;

__attribute__((noinline)) static void regfile_control_build(const uint8_t *p) {
    uint64_t w;

    memset(&g_regfile_control, 0, sizeof g_regfile_control);
    memcpy(&w, p, sizeof w);
    if (g_regfile_control_part == REGFILE_CONTROL_FIRST_BYTES) {
        g_regfile_control.z0[0] = w;
    } else if (g_regfile_control_part == REGFILE_CONTROL_LAST_BYTES) {
        if (g_regfile_vl) {
            for (int i = 0; i < 4; i++) {
                g_regfile_control.p15[i] = w | 1u;
            }
        } else {
            g_regfile_control.z31[1] = w;
        }
    } else {
        for (int i = 0; i < 32; i++) {
            g_regfile_control.z0[i] = i < 2 ? w : w ^ REGFILE_CONTROL_Z_MASK;
            g_regfile_control.z31[i] = g_regfile_control.z0[i];
        }
        for (int i = 0; i < 4; i++) {
            g_regfile_control.p0[i] = w ^ REGFILE_CONTROL_P_MASK;
            g_regfile_control.p15[i] = g_regfile_control.p0[i];
        }
    }
}

/* A macro for the reason the x86-64 one is; whatever the compiler built the
 * values through is zeroed first. */
#if defined(REGFILE_A64_SVE)
#define REGFILE_CONTROL_LOAD_SVE()                                                     \
    __asm__ volatile(REGFILE_A64_SVE_ON                                                \
                     "ldr z0, [%0]\n\tldr z31, [%1]\n\t"                              \
                     "ldr p0, [%2]\n\tldr p15, [%3]\n\t"                              \
                     REGFILE_A64_SVE_OFF                                               \
                     :                                                                 \
                     : "r"(g_regfile_control.z0), "r"(g_regfile_control.z31),          \
                       "r"(g_regfile_control.p0), "r"(g_regfile_control.p15),          \
                       "m"(g_regfile_control)                                          \
                     : "v0", "v31" REGFILE_A64_P0_P15_CLOBBERED)
#else
#define REGFILE_CONTROL_LOAD_SVE() ((void)0)
#endif
#define REGFILE_CONTROL_LEAVE(p)                                                       \
    do {                                                                               \
        regfile_control_build(p);                                                      \
        REGFILE_RESET();                                                               \
        if (g_regfile_vl) {                                                            \
            REGFILE_CONTROL_LOAD_SVE();                                                \
        } else {                                                                       \
            __asm__ volatile("ldr q0, [%0]\n\tldr q31, [%1]"                           \
                             :                                                         \
                             : "r"(g_regfile_control.z0), "r"(g_regfile_control.z31),  \
                               "m"(g_regfile_control)                                  \
                             : "v0", "v31");                                           \
        }                                                                              \
    } while (0)

/* What the EVERY KIND control must have left, read back from the places
 * each kind is stored at: the first and the last register of each. */
static int regfile_control_missing(const uint8_t *packed, const uint8_t *p) {
    uint64_t w, z, pr;
    int missing = 0;

    memcpy(&w, p, sizeof w);
    z = w ^ REGFILE_CONTROL_Z_MASK;
    pr = w ^ REGFILE_CONTROL_P_MASK;
    if (memcmp(packed + REGFILE_Q_AT, &w, 8) != 0 ||
        memcmp(packed + REGFILE_Q_AT + 31u * 16u + 8u, &w, 8) != 0) {
        printf("FAIL control: the word left in q0 or q31 is not where it is read\n");
        missing++;
    }
    if (g_regfile_vl) {
        const uint8_t *z31 = packed + REGFILE_Z_AT + 31u * g_regfile_vl;
        size_t pl = g_regfile_vl / 8u;
        /* The low sixteen bytes of a z register are its q register. */
        if (memcmp(packed + REGFILE_Z_AT, &w, 8) != 0 ||
            memcmp(z31 + g_regfile_vl - 8u, g_regfile_vl > 16u ? &z : &w, 8) != 0) {
            printf("FAIL control: the word left in z0 or z31 is not where it is read\n");
            missing++;
        }
        if (memcmp(packed + REGFILE_P_AT, &pr, pl < 8u ? pl : 8u) != 0 ||
            memcmp(packed + REGFILE_P_AT + 15u * pl, &pr, pl < 8u ? pl : 8u) != 0) {
            printf("FAIL control: the word left in p0 or p15 is not where it is read\n");
            missing++;
        }
    }
    return missing;
}
#endif /* !REGFILE_RESET_ONLY */

#endif /* x86-64 or AArch64, GNU C */

#if defined(RESIDUE_REGFILE) && !defined(REGFILE_RESET_ONLY)
/* Prints each register in which the two packed files differ, once. */
static void regfile_print_differences(const uint8_t *first, const uint8_t *second) {
    char last[24] = "", name[24];

    printf("     differs in:");
    for (size_t i = 0; i < REGFILE_PACKED_BYTES; i++) {
        if (first[i] == second[i]) {
            continue;
        }
        regfile_name(i, name, sizeof name);
        if (strcmp(name, last) != 0) {
            printf(" %s", name);
            memcpy(last, name, sizeof last);
        }
    }
    printf("\n");
}

/* How many bytes of packed [at, at + len) differ. */
static long regfile_differ(const uint8_t *first, const uint8_t *second, size_t at, size_t len) {
    long differ = 0;
    for (size_t i = at; i < at + len; i++) {
        differ += first[i] != second[i];
    }
    return differ;
}

#endif /* RESIDUE_REGFILE && !REGFILE_RESET_ONLY */

#endif /* AMA_RESIDUE_REGFILE_H */
