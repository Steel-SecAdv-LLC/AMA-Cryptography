/* Copyright (C) 2025-2026 Steel Security Advisors LLC */
/* SPDX-License-Identifier: Apache-2.0 */
/**
 * @file test_dispatch_keccak_default.c
 * @brief The single-state Keccak slot holds the scalar baseline by default,
 *        and the NEON kernel is installed by its pin and by nothing else.
 *
 * Until 2026-12-05 the dispatcher installed ama_keccak_f1600_neon on every
 * AArch64 host and left the Phase-3 auto-tune to take it out again.  The
 * auto-tune did, on every host CI has a reading from: its own verdict lines
 * put the kernel 2.39 times slower than the portable permutation on a
 * Neoverse-N2 and 3.10 and 3.20 times slower on a Neoverse-V3 (jobs
 * 128658559911, 145792650611, 145495866875), and SHA3-256 of 1024 octets
 * retires 66,562 instructions through it against 29,924 through the portable
 * one.  With the auto-tune off -- the documented way to avoid its start-up
 * cost, and how the secret-operand gate, dudect and the instruction counts
 * run -- the slower kernel was what every SHA-3, SHAKE, HMAC-SHA3, HKDF,
 * ML-KEM and ML-DSA call ran.
 *
 * What this test holds
 *
 *   1. With no pin, the slot is the scalar baseline (the portable
 *      permutation, or its BMI1/BMI2 build on an x86-64 CPU that has them).
 *      The one exception is a build with the opt-in SVE2 kernels on a host
 *      that has SVE2, where the slot is that tier's kernel or the baseline,
 *      as the auto-tune decides; the row says which it found.
 *   2. With no pin and no SVE2 tier, no kernel but the baseline held the slot
 *      when the auto-tune phase began, so the phase had no Keccak bench to
 *      run: nothing a process does at its first call decides which
 *      permutation it uses.
 *   3. On AArch64, the slot is not the NEON kernel.
 *   4. With the auto-tune OFF and no pin, the slot is the scalar baseline.
 *      This is the configuration the old default was live in, and the one
 *      rows 1 and 3 cannot see: with the auto-tune on, it benches a wired
 *      NEON kernel, finds it slower and takes it out before any row reads
 *      the slot -- which is how the old default went unnoticed.  Measured
 *      in a child process forked before this one's first dispatch call,
 *      because the environment is read once, at initialisation.
 *   5. On AArch64, AMA_DISPATCH_ONLY=sha3-neon still installs the NEON
 *      kernel: it is unwired, not removed, and the KAT and stack sweeps that
 *      run under that pin (INVARIANT-45) run the kernel they name.  A second
 *      child, for the same reason.
 *
 * LABELS (AGENTS.md section 6.4)
 *
 * Measured on AArch64 under QEMU with the default wiring restored
 * (`dispatch_table.keccak_f1600 = ama_keccak_f1600_neon` under
 * `dispatch_info.sha3 >= AMA_IMPL_NEON`): rows 2 and 4 fail and are PINs;
 * rows 1 and 3 pass, because the auto-tune had already reverted the kernel,
 * and are SMOKE under that mutation (they fail only where the auto-tune
 * keeps a wired kernel).  Row 5 is a PIN: it fails with the pin's branch
 * made to answer UNSUPPORTED, and with the branch honoured but installing
 * the baseline.  On x86-64 rows 1, 2 and 4 are SMOKE (no single-state SIMD
 * kernel exists to be wired) and rows 3 and 5 are not built.  The mutations
 * and what each failed are in CHANGELOG, 2026-12-05.
 */

/* setenv, unsetenv and fork are POSIX, and -std=c11 hides them without a
 * feature-test macro; _DARWIN_C_SOURCE keeps the BSD surface Apple libc
 * otherwise withdraws under one (as tests/c/test_dispatch_cache_file.c). */
#define _XOPEN_SOURCE 700
#if defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE 1
#endif

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ama_cryptography.h"
#include "ama_dispatch.h"

#if !defined(_WIN32)
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

/* AMA_TESTING_MODE hooks (src/c/dispatch/ama_dispatch.c). */
int ama_test_keccak_scalar_baseline(ama_keccak_f1600_fn *out);
int ama_test_keccak_simd_before_autotune(void);

#if defined(AMA_HAVE_NEON_IMPL) && defined(__aarch64__)
#define HAVE_NEON_KERNEL 1
void ama_keccak_f1600_neon(uint64_t state[25]);
#else
#define HAVE_NEON_KERNEL 0
#endif

static int failures = 0;

#define CHECK(cond, msg)                                                      \
    do {                                                                      \
        if (cond) {                                                           \
            printf("PASS: %s\n", (msg));                                      \
        } else {                                                              \
            printf("FAIL: %s\n", (msg));                                      \
            failures++;                                                       \
        }                                                                     \
    } while (0)

#if !defined(_WIN32)
/* Runs in a child: dispatch is not initialised yet, so the environment set
 * here is the one initialisation reads.  The exit status is the verdict:
 * 0 the slot is the scalar baseline, 1 it is another kernel. */
static int no_autotune_child(void) {
    if (setenv("AMA_DISPATCH_NO_AUTOTUNE", "1", 1) != 0 || unsetenv("AMA_DISPATCH_ONLY") != 0) {
        return 3;
    }
    const ama_dispatch_table_t *dt = ama_get_dispatch_table();
    ama_keccak_f1600_fn baseline = NULL;
    if (ama_test_keccak_scalar_baseline(&baseline) != 1 || baseline == NULL) {
        return 2;
    }
    return dt->keccak_f1600 == baseline ? 0 : 1;
}

/* Forks, runs `body` in the child and returns its exit status, or -1. */
static int run_in_child(int (*body)(void)) {
    fflush(stdout);
    pid_t child = fork();
    if (child == 0) {
        _exit(body());
    }
    if (child > 0) {
        int status = 0;
        if (waitpid(child, &status, 0) == child && WIFEXITED(status)) {
            return WEXITSTATUS(status);
        }
    }
    return -1;
}
#endif

#if HAVE_NEON_KERNEL && !defined(_WIN32)
/* The same, under the pin: 0 the NEON kernel is in the slot, 1 another
 * kernel is, 2 the pin was not honoured. */
static int pinned_child(void) {
    if (setenv("AMA_DISPATCH_ONLY", "sha3-neon", 1) != 0) {
        return 3;
    }
    const ama_dispatch_table_t *dt = ama_get_dispatch_table();
    const char *active = ama_dispatch_active_slot();
    if (active == NULL || strcmp(active, "sha3-neon") != 0) {
        return 2;
    }
    return dt->keccak_f1600 == ama_keccak_f1600_neon ? 0 : 1;
}
#endif

int main(void) {
    printf("===========================================\n");
    printf("Default single-state Keccak kernel\n");
    printf("===========================================\n\n");

    /* The children first, before anything in this process touches the
     * dispatcher. */
#if !defined(_WIN32)
    const int no_autotune_status = run_in_child(no_autotune_child);
#endif
#if HAVE_NEON_KERNEL && !defined(_WIN32)
    const int pinned_status = run_in_child(pinned_child);
#endif

    /* This process measures the default: no pin. */
#if defined(_WIN32)
    if (_putenv("AMA_DISPATCH_ONLY=") != 0) {
#else
    if (unsetenv("AMA_DISPATCH_ONLY") != 0) {
#endif
        printf("FAIL: could not clear AMA_DISPATCH_ONLY\n");
        return 1;
    }

    const ama_dispatch_table_t *dt = ama_get_dispatch_table();
    const ama_dispatch_info_t *info = ama_get_dispatch_info();
    ama_keccak_f1600_fn baseline = NULL;
    CHECK(ama_test_keccak_scalar_baseline(&baseline) == 1 && baseline != NULL,
          "the dispatcher names its scalar baseline");

    int sve2_tier = 0;
#if defined(AMA_HAVE_SVE2_IMPL)
    sve2_tier = info->sha3 >= AMA_IMPL_SVE2;
#else
    (void)info;
#endif

    if (sve2_tier) {
        printf("INFO: this build has the SVE2 kernels and the host has SVE2: the slot is "
               "%s\n",
               dt->keccak_f1600 == baseline ? "the scalar baseline (the auto-tune's verdict)"
                                            : "the SVE2 tier's kernel");
    } else {
        CHECK(dt->keccak_f1600 == baseline,
              "with no pin, keccak_f1600 is the scalar baseline");
        CHECK(ama_test_keccak_simd_before_autotune() == 0,
              "no kernel but the baseline held the slot when the auto-tune began");
#if !defined(_WIN32)
        if (no_autotune_status != 0) {
            printf("INFO: the auto-tune-off child exited %d (1: another kernel in the slot, "
                   "2: no baseline named, 3: the environment could not be set, -1: no child)\n",
                   no_autotune_status);
        }
        CHECK(no_autotune_status == 0,
              "with the auto-tune off and no pin, keccak_f1600 is the scalar baseline");
#endif
    }

#if HAVE_NEON_KERNEL
    CHECK(dt->keccak_f1600 != ama_keccak_f1600_neon,
          "with no pin, keccak_f1600 is not the NEON kernel");
#if !defined(_WIN32)
    if (pinned_status != 0) {
        printf("INFO: the pinned child exited %d (1: another kernel in the slot, 2: the pin "
               "was not honoured, 3: setenv failed, -1: no child)\n",
               pinned_status);
    }
    CHECK(pinned_status == 0, "AMA_DISPATCH_ONLY=sha3-neon installs the NEON kernel");
#endif
#else
    printf("INFO: no NEON Keccak kernel in this build: the pin rows are not built\n");
#endif

    printf("\n");
    if (failures != 0) {
        printf("FAILED: %d failure(s)\n", failures);
        return 1;
    }
    printf("All default-Keccak checks passed\n");
    return 0;
}
