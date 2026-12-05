/* Copyright (C) 2025-2026 Steel Security Advisors LLC */
/* SPDX-License-Identifier: Apache-2.0 */
/**
 * @file test_stack_wipe_guard.c
 * @brief On a stack too small for it, the stack wipe faults on the guard
 *        page and writes nothing beyond it.
 *
 * An entry point clears its family's depth below itself whether or not the
 * call wrote that far (src/c/internal/ama_stack_wipe.h), so the depth is a
 * stack requirement, and a thread that does not meet it overflows its
 * stack.  That must be a fault on the guard page, as any stack overflow
 * is.  Until 2026-12-04 it was a fault only after the damage: the wipe's
 * frame is the whole depth, its wide store starts at the frame's lowest
 * byte, and on a short stack that byte is beyond the guard, in whatever is
 * mapped below it.  Measured then (clang 18.1 -O3, which does not probe
 * large frames; a 16 KiB stack 8,000 bytes deep, ama_stack_wipe_frame_16384):
 * 8,384 bytes of the neighbouring mapping zeroed before SIGSEGV.
 *
 * THE MEASUREMENT.  One mapping: a region standing in for another thread's
 * memory, filled with a pattern; a guard page above it; a thread stack above
 * that.  A thread on that stack goes most of the way down it and calls the
 * deepest wipe, which cannot fit.  The SIGSEGV handler, on its own stack,
 * requires the faulting address to be in the guard page and every byte of
 * the region below to hold its pattern.  A wipe that returned is a failure
 * too: the stack was sized so that it cannot.
 *
 * WHAT HOLDS IT.  Two things, either of which is enough (AGENTS.md 6.3): a
 * compiler that probes large frames faults in the frame function's
 * prologue, and the wipe touches its frame from the top down, a page at a
 * time, before the wide store (src/c/ama_consttime.c, TOP DOWN FIRST).  The
 * second holds where the first is absent, and that is the configuration in
 * which this test fails without it: clang, or gcc with
 * -fno-stack-clash-protection.
 *
 * THE GUARD IS THE ONE THE TARGET'S COMPILERS ASSUME.  One page on x86-64.
 * On AArch64 gcc's own probes are 64 KiB apart, whatever the page size
 * (its stack-clash-protection-guard-size default), so a frame function
 * compiled with them writes a probe word up to 64 KiB below the last one
 * before the wipe has run at all: against a 4 KiB guard this file's first
 * AArch64 run failed on that word, not on the wipe (2026-12-04, gcc 13.3
 * under QEMU).  A guard narrower than the compiler's assumption is a
 * property of every large frame on that target and nothing the wipe can
 * mend, so the guard here is 64 KiB there, or a page if a page is larger.
 *
 * WINDOWS x64 is a second measurement, of the same property by the means
 * that system has.  A thread's stack there is its own reservation, grown a
 * page at a time by a guard page the kernel moves down, and what lies below
 * the reservation is not this file's to arrange.  So a thread goes down its
 * stack until less is left than the deepest wipe clears and calls it from
 * there, and a vectored handler requires the fault to be the system's stack
 * overflow, at an address inside that thread's stack.  (Going down, not a
 * short reservation: Wine gives no thread less than a megabyte, whatever is
 * asked for.)  A wide store begun at the frame's
 * lowest byte faults too, or does not: that byte is below the whole
 * reservation, in whatever is mapped there, and what is raised for it, if
 * anything, is an access violation at an address outside the stack.  What
 * holds it is the same pair: a compiler's probe of the frame (MinGW's
 * ___chkstk_ms), or the wipe's own top-down pass, which is all there is
 * where the wipe is assembly and has no compiler (cl.exe,
 * src/c/ama_stack_wipe_win64.asm).  The fault is taken with the stack
 * pointer still where the caller left it, since neither moves it before it
 * has probed, so the handler has what was left of the stack to run on.
 *
 * WHERE IT RUNS.  Linux, x86-64 and AArch64, GNU C, uninstrumented: the two
 * targets whose wipe is the inline-assembly form.  Windows x64, built by
 * MinGW (under Wine) and by cl.exe.  Elsewhere it skips (77).
 */
#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif

#include <stdio.h>

#include "residue_frame.h"

#if defined(_WIN32) && (defined(__x86_64__) || defined(_M_X64)) && !AMA_PROBE_IS_INSTRUMENTED

#include <stdint.h>
#include <windows.h>

/* The deepest frame function there is, called with half its depth left. */
#define GUARD_WIPE_BYTES 196608u
#define GUARD_STACK_BYTES (256u * 1024u)
#define GUARD_LEFT_BYTES (96u * 1024u)

void ama_stack_wipe_frame_196608(void);

static DWORD g_thread_id;
static ULONG_PTR g_stack_low, g_stack_high, g_left;
static volatile LONG g_faulted, g_returned;
static DWORD g_code;
static ULONG_PTR g_at;

/* Runs on the faulting thread, which then ends here: the wipe is never
 * resumed.  Both kinds of fault carry the address as their second
 * parameter. */
static LONG CALLBACK on_fault(EXCEPTION_POINTERS *info) {
    const EXCEPTION_RECORD *record = info->ExceptionRecord;

    if (GetCurrentThreadId() != g_thread_id) {
        return EXCEPTION_CONTINUE_SEARCH;
    }
    g_code = record->ExceptionCode;
    g_at = record->NumberParameters >= 2 ? record->ExceptionInformation[1] : 0;
    g_faulted = 1;
    ExitThread(0);
}

/* A page of stack a level, each touched, as a call chain would use it; the
 * store after the call keeps every level a frame of its own. */
RESIDUE_NOINLINE static void descend_and_wipe(void) {
    volatile unsigned char page[4096];
    ULONG_PTR here = (ULONG_PTR)(const volatile void *)page;

    page[0] = 1;
    if (here - g_stack_low > GUARD_LEFT_BYTES) {
        descend_and_wipe();
    } else {
        g_left = here - g_stack_low;
        ama_stack_wipe_frame_196608();
        g_returned = 1;
    }
    page[1] = 2;
}

static DWORD WINAPI short_stack_caller(LPVOID unused) {
    (void)unused;
    GetCurrentThreadStackLimits(&g_stack_low, &g_stack_high);
    g_thread_id = GetCurrentThreadId();
    descend_and_wipe();
    return 0;
}

int main(void) {
    HANDLE thread;

    if (AddVectoredExceptionHandler(1, on_fault) == NULL) {
        printf("FAIL set-up: AddVectoredExceptionHandler\n");
        return 1;
    }
    thread = CreateThread(NULL, GUARD_STACK_BYTES, short_stack_caller, NULL,
                          STACK_SIZE_PARAM_IS_A_RESERVATION, NULL);
    if (thread == NULL) {
        printf("FAIL set-up: a thread on the short stack\n");
        return 1;
    }
    (void)WaitForSingleObject(thread, INFINITE);
    (void)CloseHandle(thread);
    if (g_left == 0 || g_left >= GUARD_WIPE_BYTES) {
        printf("FAIL set-up: the wipe was called with %lu bytes of stack left, not fewer than %u\n",
               (unsigned long)g_left, GUARD_WIPE_BYTES);
        return 1;
    }
    if (g_returned) {
        printf("FAIL the wipe returned: a %u-byte frame fitted a stack with %lu bytes left\n",
               GUARD_WIPE_BYTES, (unsigned long)g_left);
        return 1;
    }
    if (!g_faulted) {
        printf("FAIL the thread ended without the wipe returning and without a fault\n");
        return 1;
    }
    if (g_code != (DWORD)EXCEPTION_STACK_OVERFLOW || g_at < g_stack_low || g_at >= g_stack_high) {
        printf("FAIL the fault was not a stack overflow inside the thread's stack: code %08lx "
               "at %p, stack %p..%p\n",
               (unsigned long)g_code, (void *)g_at, (void *)g_stack_low, (void *)g_stack_high);
        return 1;
    }
    printf("ok   the wipe overflowed the stack on its guard: code %08lx, %lu bytes above the "
           "stack's lowest, called with %lu left\n",
           (unsigned long)g_code, (unsigned long)(g_at - g_stack_low), (unsigned long)g_left);
    return 0;
}

#elif !defined(__linux__) || !(defined(__GNUC__) || defined(__clang__)) || AMA_PROBE_IS_INSTRUMENTED || \
    !((defined(__x86_64__) && !defined(__ILP32__)) || (defined(__aarch64__) && !defined(__ILP32__)))
int main(void) {
    printf("SKIP: Linux on x86-64 or AArch64 with GNU C, or Windows x64, uninstrumented, only\n");
    return 77;
}
#else

#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

/* The deepest frame function there is (the unoptimised X25519 and FROST
 * depth), so that the overshoot is larger than any page size in use. */
#define GUARD_WIPE_BYTES 196608u
#define GUARD_STACK_BYTES (256u * 1024u)
#define GUARD_CALLER_BYTES 200000u
#define GUARD_REGION_BYTES (256u * 1024u)
#define GUARD_PATTERN 0x77u
#define GUARD_AARCH64_PROBE_BYTES (64u * 1024u)

void ama_stack_wipe_frame_196608(void);

static unsigned char *g_region;
static size_t g_guard_bytes;

static void guard_say(const char *text) {
    size_t n = strlen(text);
    while (n > 0) {
        ssize_t w = write(STDOUT_FILENO, text, n);
        if (w <= 0) {
            break;
        }
        text += w;
        n -= (size_t)w;
    }
}

static void on_fault(int sig, siginfo_t *info, void *context) {
    const unsigned char *guard = g_region + GUARD_REGION_BYTES;
    const unsigned char *at = (const unsigned char *)info->si_addr;
    size_t i, changed = 0;
    (void)sig;
    (void)context;
    for (i = 0; i < GUARD_REGION_BYTES; i++) {
        changed += (g_region[i] != GUARD_PATTERN);
    }
    if (changed != 0) {
        guard_say("FAIL the wipe wrote below the guard page before it faulted\n");
        _exit(1);
    }
    if (at < guard || at >= guard + g_guard_bytes) {
        guard_say("FAIL the fault was not on the guard page\n");
        _exit(1);
    }
    guard_say("ok   the wipe faulted on the guard page and wrote nothing below it\n");
    _exit(0);
}

static void *short_stack_caller(void *unused) {
    static unsigned char alternate[64 * 1024];
    volatile unsigned char used[GUARD_CALLER_BYTES];
    stack_t ss;
    size_t i;
    (void)unused;
    memset(&ss, 0, sizeof ss);
    ss.ss_sp = alternate;
    ss.ss_size = sizeof alternate;
    if (sigaltstack(&ss, NULL) != 0) {
        guard_say("FAIL set-up: sigaltstack\n");
        _exit(1);
    }
    /* The caller's own use of its stack, from the top down, as a call chain
     * would use it. */
    for (i = GUARD_CALLER_BYTES; i > 0; i -= 1000u) {
        used[i - 1u] = 1u;
    }
    ama_stack_wipe_frame_196608();
    return (void *)(uintptr_t)used[GUARD_CALLER_BYTES - 1u];
}

int main(void) {
    struct sigaction action;
    pthread_attr_t attr;
    pthread_t thread;
    long page = sysconf(_SC_PAGESIZE);

    if (page <= 0) {
        printf("FAIL set-up: sysconf(_SC_PAGESIZE)\n");
        return 1;
    }
    g_guard_bytes = (size_t)page;
#if defined(__aarch64__)
    if (g_guard_bytes < GUARD_AARCH64_PROBE_BYTES) {
        g_guard_bytes = GUARD_AARCH64_PROBE_BYTES;
    }
#endif
    if (g_guard_bytes >= GUARD_WIPE_BYTES - (GUARD_STACK_BYTES - GUARD_CALLER_BYTES)) {
        printf("SKIP: a guard of %lu bytes is wider than the overshoot this file arranges\n",
               (unsigned long)g_guard_bytes);
        return 77;
    }
    g_region = mmap(NULL, GUARD_REGION_BYTES + g_guard_bytes + GUARD_STACK_BYTES,
                    PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (g_region == MAP_FAILED) {
        printf("FAIL set-up: mmap\n");
        return 1;
    }
    memset(g_region, (int)GUARD_PATTERN, GUARD_REGION_BYTES);
    if (mprotect(g_region + GUARD_REGION_BYTES, g_guard_bytes, PROT_NONE) != 0) {
        printf("FAIL set-up: mprotect\n");
        return 1;
    }
    memset(&action, 0, sizeof action);
    action.sa_sigaction = on_fault;
    action.sa_flags = SA_SIGINFO | SA_ONSTACK;
    if (sigaction(SIGSEGV, &action, NULL) != 0 || sigaction(SIGBUS, &action, NULL) != 0) {
        printf("FAIL set-up: sigaction\n");
        return 1;
    }
    if (pthread_attr_init(&attr) != 0 ||
        pthread_attr_setstack(&attr, g_region + GUARD_REGION_BYTES + g_guard_bytes,
                              GUARD_STACK_BYTES) != 0 ||
        pthread_create(&thread, &attr, short_stack_caller, NULL) != 0) {
        printf("FAIL set-up: a thread on the short stack\n");
        return 1;
    }
    (void)pthread_join(thread, NULL);
    printf("FAIL the wipe returned: a %u-byte frame fitted a stack with %u bytes left\n",
           GUARD_WIPE_BYTES, GUARD_STACK_BYTES - GUARD_CALLER_BYTES);
    return 1;
}
#endif
