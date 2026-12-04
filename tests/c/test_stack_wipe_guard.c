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
 * WHERE IT RUNS.  Linux, x86-64 and AArch64, GNU C, uninstrumented: the two
 * targets whose wipe is the assembly form.  Elsewhere it skips (77).
 */
#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif

#include <stdio.h>

#include "residue_frame.h"

#if !defined(__linux__) || !(defined(__GNUC__) || defined(__clang__)) || AMA_PROBE_IS_INSTRUMENTED || \
    !((defined(__x86_64__) && !defined(__ILP32__)) || (defined(__aarch64__) && !defined(__ILP32__)))
int main(void) {
    printf("SKIP: Linux on x86-64 or AArch64, GNU C, uninstrumented, only\n");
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
