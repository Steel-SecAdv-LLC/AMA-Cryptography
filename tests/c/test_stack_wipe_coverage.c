/* Copyright (C) 2025-2026 Steel Security Advisors LLC */
/* SPDX-License-Identifier: Apache-2.0 */
/**
 * @file test_stack_wipe_coverage.c
 * @brief The stack wipe overwrites every byte of the depth it is asked to
 *        clear, reaches no further, and leaves nothing of its own below it
 *        (INVARIANT-6).
 *
 * WHY A TEST OF ITS OWN.  tests/c/test_stack_scrub.c holds every entry point
 * to a cleared stack by looking at what a call leaves behind.  It cannot see
 * a byte the wipe skips if the primitive did not happen to write there, in
 * that build, on those inputs.  This file measures the wipe alone, by a
 * method that does not depend on what the stack held:
 *
 *   COVERED.  The stack is filled with one value and wiped, then filled with
 *   another and wiped again, from the same frame.  A byte that holds the
 *   first value after the first wipe and the second after the second was
 *   written by neither.  Within the depth asked for there must be none.
 *
 *   EXACT.  The lowest byte a wipe wrote lies no more than
 *   WIPE_HEADER_BYTES past the depth.  A frame larger than the request
 *   reserves, and under -fstack-clash-protection touches, stack the
 *   primitive never needed.
 *
 *   NOTHING OF ITS OWN.  Under the WIPE_HEADER_BYTES at the very top (the
 *   wipe frame's return address and stack-protector canary), every byte is
 *   zero or still the fill.  A wipe that calls a helper, or homes a parameter,
 *   leaves a return address or the parameter below the array it zeroed, and
 *   test_stack_scrub.c then reads the routine's bookkeeping as a primitive's
 *   residue.
 *
 * WHAT IT FAILED while the routine was being written (2026-11-10, each on
 * the shape named):
 *   - a chain of 8 KiB frames, one calling the next: sixteen unwritten bytes
 *     at every link, the padding beside each frame's return address and
 *     canary (COVERED);
 *   - the top of the region cleared by a struct of words instead of
 *     scalars: eight to sixteen bytes of the struct's alignment unwritten
 *     (COVERED);
 *   - the two calls made by a dispatching function instead of by the frame
 *     that is clearing its stack: the dispatcher's alignment word, eight
 *     bytes, unwritten (COVERED);
 *   - a helper that held the `memset`, in an unoptimised build, where it is
 *     a real call: 36 bytes (gcc 13.3 -O0) and 60 (clang 18.1 -O0) of its
 *     frame left below the array (NOTHING OF ITS OWN);
 *   - ama_secure_stack_wipe() on AArch64 under -fomit-frame-pointer, which
 *     the Release build sets: the link register saved alone in a
 *     sixteen-byte slot, the other eight bytes unwritten (COVERED);
 *   - the same function built for Windows x64 (MinGW gcc 13.2, under Wine
 *     9.0): the 32 bytes its caller's convention reserves above each return
 *     address, inside its own frame, unwritten (COVERED, and THE HOME AREA
 *     below).
 * And once the routine was thought finished, on the first build of it this
 * file had not been run on (2026-12-05, cl.exe 19.52 /O2, where the wipe
 * was C): all thirteen verdicts.  Sixteen bytes directly under the stack
 * pointer unwritten at 1,024 and 2,048 (COVERED), a stack probe's return
 * address and saved %r11 in their place from 4,096 up, and a return address
 * 72 bytes under every depth (NOTHING OF ITS OWN).  That wipe is assembly
 * now (src/c/ama_stack_wipe_win64.asm).
 *
 * WHERE IT READS FROM.  The calling frame's stack pointer, taken in that
 * frame (residue_frame.h).  Until 2026-11-10 it was the address of a local
 * in a leaf the frame called, one to twenty-eight bytes lower depending on
 * the build; COVERED was not asked of the bytes in between, and both it and
 * EXACT were held to the depth less sixty-four.  On the Windows build that
 * hid the word ama_secure_stack_wipe() leaves unwritten when it does not
 * take its frame address, and on the macOS lane, where the local sat lowest,
 * the bytes directly under the stack pointer had never been read.  Both are
 * now held to the depth itself: every byte of it, from the stack pointer
 * down.
 *
 * It links the static test archive: the parts of the wipe are not exported
 * from the shared library (cmake/ama_exports.map).  The call sites are
 * AMA_STACK_WIPE_BELOW() itself, a macro, so what is measured is what every
 * scrubbed entry point expands to.  x86-64 and AArch64 with GNU C, and x64
 * with MSVC, uninstrumented: CI runs it on Linux, on macOS arm64, on the
 * Windows x64 build MinGW makes, and on the one cl.exe makes.  MSVC has no
 * inline assembly on x64; what this file needs of the machine is a function
 * there (residue_frame.h, WITHOUT INLINE ASSEMBLY).  Elsewhere it skips
 * (77).
 *
 * THE KEPT REGISTERS, where the wipe is the library's own assembly: each
 * routine returns with every register the convention keeps as it was
 * (kept_check, below).
 *
 * A FAILING ROW SHOWS ITS BYTES.  The top of the region after each of the
 * two wipes, one character a byte, and the neighbourhood of the lowest byte
 * the wipe left that is its own: on a build nobody can run by hand, the
 * layout a compiler chose has to be in the log.
 */
#include "ama_cryptography.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "residue_frame.h"
#include "../../src/c/internal/ama_stack_wipe.h"

/* residue_frame.h defines RESIDUE_STACK_POINTER where a harness can read the
 * calling frame's stack pointer and the build is not instrumented. */
#if !defined(RESIDUE_STACK_POINTER) || \
    (defined(_WIN32) && !(defined(__x86_64__) || defined(_M_X64)))
int main(void) {
    printf("SKIP: x86-64 or AArch64 with GNU C, or x64 with MSVC, uninstrumented, only\n");
    return 77;
}
#else

/* Deeper than the deepest wipe by a wide margin. */
#define WIPE_SPAN_BYTES (640u * 1024u)
/* What a wipe frame holds besides its array: its return address, frame
 * record, canary and alignment, all above the array.  It is the most a wipe
 * may write past its depth, and the only place it may leave a byte that is
 * not zero. */
#define WIPE_HEADER_BYTES 128u
#define WIPE_FILL_A 0xA5u
#define WIPE_FILL_B 0x3Cu

#define WIPE_DEPTHS(X) \
    X(1024) X(2048) X(4096) X(8192) X(16384) X(24576) X(45056) X(49152) X(77824) X(176128) \
    X(196608)

/* How much of the top of the region a failing row prints. */
#define WIPE_SHOWN_BYTES 192u

static uintptr_t g_lo, g_mark;
static uint8_t *g_first, *g_second;

RESIDUE_NOINLINE static void wipe_fill(uint8_t value) {
    volatile uint8_t pad[WIPE_SPAN_BYTES];
    memset((void *)pad, value, sizeof pad);
    g_lo = (uintptr_t)(const void *)pad;
    RESIDUE_KEEP_LIVE(pad);
}

/* The statement under test, from below a gap the harness's own frames stay
 * above (residue_probe.h, THE GAP). */
#define WIPE_SITE(name, statement)                  \
    RESIDUE_NOINLINE static void site_##name(void) { \
        volatile uint8_t gap[GAP_BYTES];            \
        gap[0] = 0;                                 \
        RESIDUE_KEEP_LIVE(gap);                     \
        RESIDUE_STACK_POINTER(g_mark);              \
        statement;                                  \
        RESIDUE_KEEP_LIVE(gap);                     \
    }
#define WIPE_DEPTH_SITE(bytes) WIPE_SITE(bytes, AMA_STACK_WIPE_BELOW(bytes))
WIPE_DEPTHS(WIPE_DEPTH_SITE)
/* The exported function is measured as its callers get it: out of line.
 * Called by name from here, a link-time-optimised build inlines it into this
 * site, and the frame it would have had, which is the thing being measured,
 * does not exist (measured 2026-11-10, gcc 13.3 -O3 -flto: the row passed
 * against a function whose alignment word nothing writes). */
static void (*volatile g_exported_wipe)(void) = ama_secure_stack_wipe;
WIPE_SITE(exported, g_exported_wipe())

#if defined(_WIN32)
/* THE HOME AREA (Windows x64).  A caller reserves 32 bytes above the return
 * address of every function it calls, and they are the callee's to use.  A
 * primitive may leave anything there, the bytes are inside the frame that
 * then clears its stack, and nothing laid below that frame reaches them: the
 * rows above cannot see them either, because they lie above the mark.  So
 * one function writes a pattern into its own home area as a callee would,
 * and another reads it back, around the statement under test.  Assembly,
 * because only a callee knows where its home area is; MSVC's is in
 * residue_win64.asm (residue_frame.h, WITHOUT INLINE ASSEMBLY). */
#if !defined(RESIDUE_FRAME_VIA_CALLS)
void residue_home_poison(void);
void residue_home_read(uint64_t out[4]);
__asm__("\t.text\n"
        "\t.globl\tresidue_home_poison\n"
        "\t.def\tresidue_home_poison;\t.scl\t2;\t.type\t32;\t.endef\n"
        "residue_home_poison:\n"
        "\tmovabsq\t$0xa5a5a5a5a5a5a5a5, %rax\n"
        "\tmovq\t%rax, 8(%rsp)\n"
        "\tmovq\t%rax, 16(%rsp)\n"
        "\tmovq\t%rax, 24(%rsp)\n"
        "\tmovq\t%rax, 32(%rsp)\n"
        "\tret\n"
        "\t.globl\tresidue_home_read\n"
        "\t.def\tresidue_home_read;\t.scl\t2;\t.type\t32;\t.endef\n"
        "residue_home_read:\n"
        "\tmovq\t8(%rsp), %rax\n"
        "\tmovq\t%rax, (%rcx)\n"
        "\tmovq\t16(%rsp), %rax\n"
        "\tmovq\t%rax, 8(%rcx)\n"
        "\tmovq\t24(%rsp), %rax\n"
        "\tmovq\t%rax, 16(%rcx)\n"
        "\tmovq\t32(%rsp), %rax\n"
        "\tmovq\t%rax, 24(%rcx)\n"
        "\tret\n");
#endif

/* The four words of this function's home area, after a callee has written
 * the pattern there and, if asked, the statement under test has run.
 *
 * The read is not this function's last act.  As its last statement cl.exe
 * made the call a jump (2026-12-05, 19.52 /O2): the helper then ran on this
 * function's caller's stack pointer and read that frame's home area, and
 * the control saw none of the four words the first helper had written.  A
 * volatile store after the call is a thing the call cannot be merged with. */
static volatile int g_home_read;
RESIDUE_NOINLINE static void home_words(int wipe, uint64_t seen[4]) {
    residue_home_poison();
    if (wipe) {
        AMA_STACK_WIPE_BELOW(1024);
    }
    residue_home_read(seen);
    g_home_read = 1;
}

/* Zero after a wipe, all four: a word that is no longer the pattern and not
 * zero either is something the wipe itself left there.  The pattern without
 * one, or the two helpers are not reading what a callee writes and the
 * first half shows nothing. */
static int home_check(void) {
    uint64_t control[4] = { 0, 0, 0, 0 }, wiped[4] = { 1, 1, 1, 1 };
    int kept = 0, poisoned = 0, ok;

    home_words(0, control);
    home_words(1, wiped);
    for (int i = 0; i < 4; i++) {
        poisoned += control[i] == 0xa5a5a5a5a5a5a5a5ull;
        kept += wiped[i] != 0;
    }
    ok = poisoned == 4 && kept == 0;
    printf("%s the home area: %d of 4 word(s) not zero after a wipe (%d of 4 written, the control)\n",
           ok ? "ok  " : "FAIL", kept, poisoned);
    return ok ? 0 : 1;
}
#endif

#if defined(RESIDUE_FRAME_VIA_CALLS)
/* THE KEPT REGISTERS.  Where the wipe is assembly of the library's own
 * (cl.exe on x64, src/c/ama_stack_wipe_win64.asm) no compiler holds it to
 * the calling convention, and it borrows %rdi, which the convention keeps,
 * parking it in its home area meanwhile.  Each routine is called with every
 * kept register holding a value; each must come back holding it, and the
 * routine's home area must come back zero.  home_check() above cannot see
 * the second: called from C, %rdi may well hold zero.  The routines
 * themselves, not a C function around them: a C caller that used the
 * register would save and restore it, and hide the loss. */
static int kept_check(void) {
    uint64_t lost = 0, left = 0, home = 0;
    int routines = 0, ok;

#if defined(AMA_STACK_WIPE_IS_ASSEMBLED)
#define WIPE_KEPT_AFTER(bytes)                                       \
    lost |= residue_kept_after(ama_stack_wipe_frame_##bytes, &home); \
    left |= home;                                                    \
    routines++;
    WIPE_DEPTHS(WIPE_KEPT_AFTER)
#endif
    lost |= residue_kept_after(ama_secure_stack_wipe, &home);
    left |= home;
    routines++;
    ok = lost == 0 && left == 0;
    printf("%s the kept registers: %d wipe routine(s) return with every one as it was "
           "(difference %016llx) and a zero home area (%016llx)\n",
           ok ? "ok  " : "FAIL", routines, (unsigned long long)lost, (unsigned long long)left);
    return ok ? 0 : 1;
}
#endif

typedef struct {
    long used;  /* the lowest byte that is not the fill */
    long kept;  /* the lowest byte that is neither zero nor the fill */
} wipe_scan_t;

/* Reads [g_lo, g_mark) and nothing else; calls nothing. */
RESIDUE_NOINLINE static wipe_scan_t wipe_scan(uint8_t fill, uint8_t *copy) {
    wipe_scan_t r = { 0, 0 };
    const uint8_t *top = (const uint8_t *)g_mark;
    long n = (long)(g_mark - g_lo);
    long i;

    for (i = 1; i <= n; i++) {
        uint8_t b = top[-i];
        if (copy) {
            copy[i] = b;
        }
        if (b != fill) {
            r.used = i;
        }
        if (b != 0x00 && b != fill) {
            r.kept = i;
        }
    }
    return r;
}

/* What a failing row left, from copies: by the time anything is printed the
 * stack it describes has been written over.  One character a byte, nearest
 * the mark first: `.` zero, `-` still the fill, `#` anything else.  Then, for
 * a row that left something of its own below its header, the region round
 * the lowest such byte.  On a build nobody can run by hand this is the
 * layout the compiler chose, in the log. */
static void wipe_show_run(const char *label, const uint8_t *seen, uint8_t fill, long from,
                          long count) {
    printf("     %s %ld..%ld down: ", label, from, from + count - 1);
    for (long i = from; i < from + count; i++) {
        putchar(seen[i] == 0x00 ? '.' : seen[i] == fill ? '-' : '#');
        if ((i - from) % 8 == 7) {
            putchar(' ');
        }
    }
    printf("\n");
}

static void wipe_show(const wipe_scan_t *a, const wipe_scan_t *b, size_t header) {
    long limit = (long)(g_mark - g_lo);
    long low = a->kept > b->kept ? a->kept : b->kept;

    wipe_show_run("first ", g_first, (uint8_t)WIPE_FILL_A, 1, (long)WIPE_SHOWN_BYTES);
    wipe_show_run("second", g_second, (uint8_t)WIPE_FILL_B, 1, (long)WIPE_SHOWN_BYTES);
    if (low > (long)header && low > (long)WIPE_SHOWN_BYTES) {
        long from = low - 95 > 1 ? low - 95 : 1;
        long count = from + 127 <= limit ? 128 : limit - from + 1;

        wipe_show_run("first ", g_first, (uint8_t)WIPE_FILL_A, from, count);
        wipe_show_run("second", g_second, (uint8_t)WIPE_FILL_B, from, count);
        printf("     the lowest byte that is neither zero nor the fill: %ld down, ", low);
        for (long i = low + 7 <= limit ? low + 7 : limit; i > low - 9 && i >= 1; i--) {
            printf("%02x", g_second[i]);
        }
        printf(" (the sixteen bytes it ends, highest address last)\n");
    }
}

static int wipe_check(const char *name, size_t depth, size_t header, void (*site)(void)) {
    wipe_scan_t a, b;
    long unwritten = 0, first_at = 0, last_at = 0, kept;
    long held = (long)depth;
    int ok;

    wipe_fill((uint8_t)WIPE_FILL_A);
    site();
    a = wipe_scan((uint8_t)WIPE_FILL_A, g_first);
    wipe_fill((uint8_t)WIPE_FILL_B);
    site();
    b = wipe_scan((uint8_t)WIPE_FILL_B, g_second);
    for (long i = 1; i <= held; i++) {
        if (g_first[i] == (uint8_t)WIPE_FILL_A && g_second[i] == (uint8_t)WIPE_FILL_B) {
            unwritten++;
            if (!first_at) {
                first_at = i;
            }
            last_at = i;
        }
    }
    kept = a.kept > b.kept ? a.kept : b.kept;
    ok = unwritten == 0 && kept <= (long)header && a.used >= held && b.used >= held &&
         a.used <= (long)(depth + header) && b.used <= (long)(depth + header);
    printf("%s %-28s wrote %7ld of %7lu, %ld unwritten", ok ? "ok  " : "FAIL", name, a.used,
           (unsigned long)depth, unwritten);
    if (unwritten) {
        printf(" (%ld..%ld down)", first_at, last_at);
    }
    printf(", its own to %ld down (%lu allowed)\n", kept, (unsigned long)header);
    if (!ok) {
        wipe_show(&a, &b, header);
    }
    return ok ? 0 : 1;
}

int main(void) {
    int failures = 0;

    g_first = malloc(WIPE_SPAN_BYTES + 1u);
    g_second = malloc(WIPE_SPAN_BYTES + 1u);
    if (!g_first || !g_second) {
        printf("FAIL: no memory for the two runs' copies\n");
        return 1;
    }
#define WIPE_DEPTH_CHECK(bytes) \
    failures += wipe_check("AMA_STACK_WIPE_BELOW(" #bytes ")", bytes, WIPE_HEADER_BYTES, site_##bytes);
    WIPE_DEPTHS(WIPE_DEPTH_CHECK)
    /* The exported function's own frame lies between its caller and what it
     * clears, so it reaches that much further. */
    failures += wipe_check("ama_secure_stack_wipe()", AMA_STACK_WIPE_BYTES, 2u * WIPE_HEADER_BYTES,
                           site_exported);
#if defined(_WIN32)
    failures += home_check();
#endif
#if defined(RESIDUE_FRAME_VIA_CALLS)
    failures += kept_check();
#endif
    free(g_first);
    free(g_second);
    if (failures) {
        printf("%d wipe(s) failed\n", failures);
        return 1;
    }
    printf("every wipe covers its depth, exactly, and leaves nothing of its own\n");
    return 0;
}
#endif
