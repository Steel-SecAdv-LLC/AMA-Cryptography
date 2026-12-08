/* Copyright (C) 2025-2026 Steel Security Advisors LLC */
/* SPDX-License-Identifier: Apache-2.0 */
/**
 * @file ama_sha3_neon.c
 * @brief Keccak-f[1600] with theta's column parity in NEON; selectable by
 *        pin, not a default
 *
 * One function, ama_keccak_f1600_neon: a single-state permutation that
 * computes theta's column parities and applies the differences two lanes
 * at a time in 128-bit vectors (uint64x2_t), and does rho, pi and chi in
 * general registers.
 *
 * NOT WIRED BY DEFAULT (since 2026-12-05).  Each round moves five parities
 * out of the SIMD file and five differences back in, and the permutation
 * that never leaves the general registers (ama_keccak_f1600_generic) does
 * less work: the dispatcher's own auto-tune measured this kernel 2.39 times
 * slower on a Neoverse-N2 and 3.10 to 3.20 times slower on a Neoverse-V3
 * (CI jobs 128658559911, 145792650611, 145495866875), and SHA3-256 of 1024
 * octets retires 66,562 instructions through it against 29,924.  It is
 * installed by AMA_DISPATCH_ONLY=sha3-neon, which is how the KAT and stack
 * sweeps and the secret-operand gate's pinned runs reach it, and is held
 * to the portable permutation by tests/c/test_keccak_equiv.c.
 *
 * (Corrected per AGENTS.md section 6.6: this header said "NEON-optimized"
 * and "Provides both single-state and 2-way parallel Keccak
 * implementations".  No 2-way permutation is in this file, and the
 * single-state one was never faster than what it displaced on a host that
 * measured it.)
 *
 * AI Co-Architects: Eris + | Eden ~ | Devin * | Claude @
 */

#include "../internal/ama_string_ops.h"  /* first: no vector register holds what memcpy/memset move */
#include "ama_cryptography.h"
#include <stdint.h>
#include <stddef.h>
#include <string.h>

#if defined(__aarch64__) || defined(_M_ARM64)
#include <arm_neon.h>
#include "ama_neon_internal.h"
#include "ama_neon_dit.h"

/* Keccak-f[1600] round constants */
static const uint64_t RC[24] = {
    0x0000000000000001ULL, 0x0000000000008082ULL,
    0x800000000000808AULL, 0x8000000080008000ULL,
    0x000000000000808BULL, 0x0000000080000001ULL,
    0x8000000080008081ULL, 0x8000000000008009ULL,
    0x000000000000008AULL, 0x0000000000000088ULL,
    0x0000000080008009ULL, 0x000000008000000AULL,
    0x000000008000808BULL, 0x800000000000008BULL,
    0x8000000000008089ULL, 0x8000000000008003ULL,
    0x8000000000008002ULL, 0x8000000000000080ULL,
    0x000000000000800AULL, 0x800000008000000AULL,
    0x8000000080008081ULL, 0x8000000000008080ULL,
    0x0000000080000001ULL, 0x8000000080008008ULL,
};

static const int ROTC[25] = {
     0,  1, 62, 28, 27, 36, 44,  6, 55, 20,
     3, 10, 43, 25, 39, 41, 45, 15, 21,  8,
    18,  2, 61, 56, 14,
};

static const int PI[25] = {
     0, 10, 20,  5, 15, 16,  1, 11, 21,  6,
     7, 17,  2, 12, 22, 23,  8, 18,  3, 13,
    14, 24,  9, 19,  4,
};

/* NEON shift intrinsics require compile-time constants, so we use scalar
 * rotation for variable shifts in the Keccak permutation. */
static inline uint64_t rotl64(uint64_t x, int n) {
    if (n == 0) return x;
    return (x << n) | (x >> (64 - n));
}

/* ============================================================================
 * Keccak-f[1600] permutation, theta in NEON (pin-selected; see the header)
 *
 * Uses NEON for column-parity (theta) computation.  Chi step uses
 * scalar operations — NEON vectorisation of chi was not beneficial
 * for the 5-wide row structure of Keccak and is omitted.
 * ============================================================================ */
void ama_keccak_f1600_neon(uint64_t state[25]) {
    uint64_t C[5], D[5], B[25];

    for (int round = 0; round < 24; round++) {
        /* Theta: column parity using NEON for pairs */
        uint64x2_t s01 = vld1q_u64(&state[0]);
        uint64x2_t s56 = vld1q_u64(&state[5]);
        uint64x2_t s1011 = vld1q_u64(&state[10]);
        uint64x2_t s1516 = vld1q_u64(&state[15]);
        uint64x2_t s2021 = vld1q_u64(&state[20]);

        uint64x2_t c01 = veorq_u64(veorq_u64(s01, s56),
                         veorq_u64(s1011, veorq_u64(s1516, s2021)));
        /* Lanes out by UMOV, not FMOV (ama_neon_dit.h). */
        C[0] = ama_neon_lane0_u64(c01);
        C[1] = ama_neon_lane1_u64(c01);

        uint64x2_t s23 = vld1q_u64(&state[2]);
        uint64x2_t s78 = vld1q_u64(&state[7]);
        uint64x2_t s1213 = vld1q_u64(&state[12]);
        uint64x2_t s1718 = vld1q_u64(&state[17]);
        uint64x2_t s2223 = vld1q_u64(&state[22]);

        uint64x2_t c23 = veorq_u64(veorq_u64(s23, s78),
                         veorq_u64(s1213, veorq_u64(s1718, s2223)));
        C[2] = ama_neon_lane0_u64(c23);
        C[3] = ama_neon_lane1_u64(c23);

        C[4] = state[4] ^ state[9] ^ state[14] ^ state[19] ^ state[24];

        /* D[i] = C[(i+4)%5] ^ ROT(C[(i+1)%5], 1) */
        D[0] = C[4] ^ rotl64(C[1], 1);
        D[1] = C[0] ^ rotl64(C[2], 1);
        D[2] = C[1] ^ rotl64(C[3], 1);
        D[3] = C[2] ^ rotl64(C[4], 1);
        D[4] = C[3] ^ rotl64(C[0], 1);

        /* Apply D using NEON pairs */
        for (int i = 0; i < 25; i += 2) {
            if (i + 1 < 25) {
                uint64x2_t si = vld1q_u64(&state[i]);
                uint64x2_t di = ama_neon_u64x2(D[i % 5], D[(i + 1) % 5]);
                vst1q_u64(&state[i], veorq_u64(si, di));
            } else {
                state[i] ^= D[i % 5];
            }
        }

        /* Rho and Pi */
        for (int i = 0; i < 25; i++) {
            B[PI[i]] = rotl64(state[i], ROTC[i]);
        }

        /* Chi (scalar): state[y+i] = B[y+i] ^ (~B[y+(i+1)%5] & B[y+(i+2)%5])
         * The 5-wide row structure does not map cleanly to 2-lane NEON
         * vectors, so plain scalar C is used here. */
        for (int y = 0; y < 25; y += 5) {
            state[y + 0] = B[y + 0] ^ (~B[y + 1] & B[y + 2]);
            state[y + 1] = B[y + 1] ^ (~B[y + 2] & B[y + 3]);
            state[y + 2] = B[y + 2] ^ (~B[y + 3] & B[y + 4]);
            state[y + 3] = B[y + 3] ^ (~B[y + 4] & B[y + 0]);
            state[y + 4] = B[y + 4] ^ (~B[y + 0] & B[y + 1]);
        }

        /* Iota */
        state[0] ^= RC[round];
    }
}

/* ama_sha3_256_neon() was removed with the dispatch table's `sha3_256`
 * slot, which was its only caller.  Nothing outside src/c/dispatch ever read
 * that slot -- the public ama_sha3_256() absorbs inline and dispatches only
 * `keccak_f1600` -- and the wrapper was 4.4x-4.7x slower than that path while
 * rejecting `input == NULL, input_len == 0`, which the public entry point
 * accepts.  See the removal note in src/c/dispatch/ama_dispatch.c. */
#else
typedef int ama_sha3_neon_not_available;
#endif /* __aarch64__ */
