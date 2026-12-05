/* Copyright (C) 2025-2026 Steel Security Advisors LLC */
/* SPDX-License-Identifier: Apache-2.0 */
/**
 * @file ama_aes_bitsliced.c
 * @brief Constant-time AES-256 S-box and block cipher implementation
 * @author Andrew E. A., Steel Security Advisors LLC
 * @date 2026-04-06
 *
 * Provides a constant-time AES SubBytes implementation that eliminates
 * the cache-timing vulnerability present in the standard 256-byte lookup
 * table S-box. All operations use only bitwise logic — no data-dependent
 * memory accesses.
 *
 * Approach: The S-box is computed via full-table linear scan with
 * arithmetic masking. For each input byte x, we scan all 256 entries
 * and use constant-time equality to select the correct output. This
 * ensures uniform memory access patterns regardless of the input value.
 *
 * This is the same defense used by ama_consttime_lookup() and is the
 * standard pattern in constant-time cryptographic libraries (BearSSL,
 * libsodium, BoringSSL) for small-table lookups.
 *
 * Performance: the state-wide SubBytes scans the 256-entry table once per
 * round rather than once per byte, and where the target has SSE2 its inner
 * step is one vector compare, AND and OR, written with intrinsics.  It is
 * slower than a table lookup but has the same access pattern for every key
 * and state.  Hosts with AES-NI or the ARMv8 crypto extension dispatch
 * to the hardware kernels instead.
 *
 * The file name is historical: nothing here is bitsliced.
 *
 * When AMA_AES_CONSTTIME is defined at compile time, the AES-GCM
 * implementation uses this constant-time S-box instead of the table lookup.
 */

#include "internal/ama_string_ops.h"  /* first: no vector register holds what memcpy/memset move */
#include "internal/ama_ct_barrier.h"
#include "internal/ama_scrubbed_inner.h"
#include "internal/ama_stack_wipe.h"
#include "../include/ama_cryptography.h"
#include <string.h>
#include <stdint.h>

/* SubBytes over the whole state is written with SSE2 where the compiler is
 * GNU C and the target has it (every x86-64, and x86 built -msse2): see
 * aes_subbytes_consttime().  SSE2 is the x86-64 baseline, so this is not a
 * dispatched kernel and needs no CPUID gate. */
#if defined(__SSE2__) && (defined(__GNUC__) || defined(__clang__))
#include <emmintrin.h>
#define AMA_AES_SUBBYTES_SSE2 1
/* ama_aes_sbox_consttime() takes the vector scan only where the compiler
 * optimises.  It is the one user of the scan that no stack wipe covers
 * (tests/c/test_stack_scrub.c, THE LEAF HELPERS), and an unoptimised
 * compiler gives every operand of every intrinsic a slot: measured
 * 2026-12-05 with no -O, the vector form wrote 580 bytes below its caller
 * under gcc 13.3 and 612 under clang 18.1, broadcasts of the input among
 * them, where the harness allows an unwrapped leaf 512 and the scalar scan
 * writes 100 and 84.  SubBytes keeps the vector form at every level: its
 * callers are wrapped, and their wipe depths were measured with it. */
#if defined(__OPTIMIZE__)
#define AMA_AES_SBOX_LEAF_SSE2 1
#endif
#endif

/* THE MASK OF THE SCAN IS OPAQUE TO THE COMPILER.
 *
 * The scan selects one table entry with a mask that is 0xFF where the index
 * equals the secret byte.  Written as arithmetic, it is still an equality
 * to the compiler: clang rebuilds `x == i ? table[i] : 0` from it in every
 * configuration measured (a CMOV on x86-64, a CSEL on AArch64), and what it
 * does with that select is its own decision.  Measured 2026-12-05, clang
 * 18.1, x86-64, -O2 and -O3 with the loop not vectorised (-fno-vectorize):
 *
 *     cmp  rcx, rdi         ; the key byte against the index
 *     jne  .Lskip           ; a branch on it
 *     mov  r8d, [rdi+rsi]   ; and the table read only when they are equal
 *
 * in ama_aes_sbox_consttime() and in each copy of it the key expansion
 * inlines: one iteration in four, the rest CMOV.  That is the leak the scan
 * exists to prevent, emitted from source that has no branch.  The default
 * build did not have it, because there the loop is vectorised and a vector
 * compare has no branch to become -- which made the property depend on a
 * cost model.  With the mask passed through ama_ct_value_barrier_u32() the
 * compiler cannot see a select at all: it has a value it knows nothing
 * about, and AND and OR are all it can emit.
 *
 * GNU C only.  Elsewhere the barrier is a volatile store and load, which
 * would put 4,096 of them in every block, and no instrument here reads what
 * cl.exe emits for these loops (docs/constant-time-testing.md); that
 * compiler keeps the code it had. */
#if defined(__GNUC__) || defined(__clang__)
#define AMA_AES_CT_MASK(m) ((uint8_t)ama_ct_value_barrier_u32((uint32_t)(m)))
#else
#define AMA_AES_CT_MASK(m) ((uint8_t)(m))
#endif

/* ============================================================================
 * Standard AES S-box table (used as source data for constant-time scan)
 *
 * This table is accessed in a constant-time pattern: every entry is read
 * on every lookup, with arithmetic masking selecting the correct output.
 * The table itself is NOT a timing vulnerability — the timing leak in
 * table-based AES comes from cache-line-dependent access patterns, which
 * our full-scan approach eliminates.
 * ============================================================================ */

static const uint8_t ct_sbox[256] = {
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16
};

/* ============================================================================
 * Constant-time S-box lookup via full-table scan
 *
 * For each input byte, we scan all 256 entries of the S-box table.
 * A constant-time equality comparison produces a mask (0x00 or 0xFF)
 * which selects the matching entry without branching or variable-time
 * memory access.
 *
 * This eliminates cache-timing attacks entirely: every call touches
 * every cache line containing the S-box, making execution time
 * independent of the input byte.
 * ============================================================================ */

/**
 * Constant-time equality: returns 0xFF if a == b, 0x00 otherwise.
 * No branches, no data-dependent timing.  Used by the scalar scan only; the
 * SSE2 scan below compares sixteen lanes with one PCMPEQB.
 */
#if !defined(AMA_AES_SBOX_LEAF_SSE2)
static inline uint8_t ct_eq(uint8_t a, uint8_t b) {
    uint32_t diff = (uint32_t)a ^ (uint32_t)b;
    /* d = a ^ b is in [0, 255].  For d != 0, d | -d has bit 31 set (the
     * negation of a nonzero value below 2^31 does); for d == 0 it is 0.  So
     * the shift yields 1 exactly when a != b, the XOR inverts it, and the
     * negation widens 1 to 0xFF.  Every input byte is checked by
     * tests/c/test_aes_bitsliced.c, which compares this S-box with the FIPS
     * 197 table for all 256 inputs. */
    diff |= (uint32_t)0 - diff;
    diff >>= 31;         /* 1 if not equal, 0 if equal */
    diff ^= 1;           /* 0 if not equal, 1 if equal */
    return AMA_AES_CT_MASK(0 - diff);  /* 0x00 or 0xFF, and nothing the compiler can reason about */
}
#endif

#if defined(AMA_AES_SUBBYTES_SSE2)
/**
 * The scan for one byte, sixteen table entries at a step (SSE2).
 *
 * `b` holds the input byte in all sixteen lanes.  Each step compares it with
 * sixteen consecutive indices at once, keeps the table entries where the
 * compare hit and ORs them into the accumulator: PCMPEQB, PAND, POR, sixteen
 * times, over the whole table whatever the byte is.  Exactly one lane of one
 * step hits, so the accumulator ends with S[b] in one lane and zero in the
 * other fifteen, and the sum of its lanes (PSADBW against zero, then the two
 * halves added) is S[b].  Every instruction is integer-domain and on Intel's
 * DOIT list; there is no scalar compare for a compiler to turn into a
 * branch, and no scalar select.
 *
 * @return S[b] in the low 32 bits, as an int.
 */
static inline int aes_sbox_scan_sse2(__m128i b) {
    const __m128i step = _mm_set1_epi8(16);
    __m128i idx = _mm_setr_epi8(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15);
    __m128i acc = _mm_setzero_si128();
    __m128i sum;
    int c;

    for (c = 0; c < 16; c++) {
        const __m128i entries =
            _mm_loadu_si128((const __m128i *)(const void *)(ct_sbox + 16 * c));
        acc = _mm_or_si128(acc, _mm_and_si128(_mm_cmpeq_epi8(b, idx), entries));
        idx = _mm_add_epi8(idx, step);
    }
    sum = _mm_sad_epu8(acc, _mm_setzero_si128());
    sum = _mm_add_epi64(sum, _mm_srli_si128(sum, 8));
    return _mm_cvtsi128_si32(sum);
}
#endif

/**
 * Constant-time AES S-box substitution for a single byte.
 *
 * Scans all 256 entries of the S-box table using constant-time
 * equality checks. Every entry is read regardless of input value.
 *
 * A LEAF THAT KEEPS NO FRAME, ON EVERY COMPILER.  This function takes its
 * secret by value, returns a secret by value, and is not wrapped in a stack
 * wipe (tests/c/test_stack_scrub.c says why), so whatever it stores stays.
 * cl.exe vectorises the scan, and the Windows x64 convention leaves a
 * function six vector registers of its own: it kept a 96-byte frame and
 * spilled the broadcast of `x` into it.  Measured 2026-12-05, the first
 * time the entry points were measured on a library cl.exe built (19.52,
 * /O2 with LTCG): eighteen bytes of that frame differed with the input.
 * Told not to vectorise, the same compiler keeps the five values the scan
 * needs in registers and stores nothing of the input (read from its output
 * for 19.29, 19.44, 19.51 and the current release; the lane that measured
 * the defect holds it).  That directive is cl.exe's own and changes no other
 * compiler's output.
 *
 * On GNU C the scan is not vectorised at all since 2026-12-05: its mask goes
 * through a value barrier (AMA_AES_CT_MASK above), which no vectoriser
 * crosses, so the function is 256 scalar steps in registers and has no
 * frame.  The two paragraphs here record what was measured before that.
 *
 * Not so for gcc where the translation unit has AVX (AMA_ENABLE_NATIVE_ARCH,
 * the one build that gives it to this file).  Measured 2026-12-05, gcc 13.3
 * -O3 -march=native: the scan became 256-bit code in a 488-byte aligned
 * frame with the widened comparison stored in it, and the row reported 27
 * bytes kept and 124 that differed with the input (gcc 14.2: 35 and 124).
 * Told not to vectorise this function, both compile the loop the source
 * says and the row is clean.  __AVX__ is the condition, so the default
 * build's object is what it was.  clang 18.1 was measured in the same build
 * and needed nothing: it vectorised the scan there too, and stored none of it.
 *
 * The attribute is kept and is now the second of two guards (AGENTS.md
 * section 6.3).  Measured 2026-12-05 with the barrier in place, gcc 13.3 and
 * 14.2, -O3 -march=native, with the attribute and with it deleted: no vector
 * instruction and no frame in this function either way.  The barrier is what
 * the object depends on today; the attribute is what it would depend on if a
 * compiler learned to see through the barrier's empty asm.
 *
 * @param x Input byte
 * @return S-box output byte
 */
#if defined(__AVX__) && defined(__GNUC__) && !defined(__clang__)
__attribute__((optimize("no-tree-vectorize", "no-tree-slp-vectorize")))
#endif
uint8_t ama_aes_sbox_consttime(uint8_t x) {
#if defined(AMA_AES_SBOX_LEAF_SSE2)
    return (uint8_t)aes_sbox_scan_sse2(_mm_set1_epi8((char)x));
#else
    uint8_t result = 0;
#if defined(_MSC_VER) && !defined(__clang__)
#pragma loop(no_vector)
#endif
    for (int i = 0; i < 256; i++) {
        uint8_t mask = ct_eq(x, (uint8_t)i);
        result |= mask & ct_sbox[i];
    }
    return result;
#endif
}

/**
 * Constant-time SubBytes over the whole 16-byte state.
 *
 * Identical work and identical memory-access pattern to calling
 * ama_aes_sbox_consttime() sixteen times — every one of the 256 table
 * entries is still read on every call, which is exactly what makes the scan
 * constant-time — but with the loops nested the other way round: walk the
 * table once and apply each entry to all sixteen state bytes, instead of
 * re-walking the whole table per byte.
 *
 * That reordering reads the table 256 times per SubBytes rather than 4096,
 * and makes the inner step sixteen independent byte operations with no
 * carries between them: one vector compare, AND and OR per table entry.
 * Where the target has SSE2 that is what the source says, in intrinsics.
 * Elsewhere it is the scalar loop below with its mask behind the value
 * barrier.  (This comment used to say the loop was left to the
 * auto-vectoriser "on x86-64 (SSE2 baseline) and AArch64 (NEON baseline)";
 * corrected 2026-12-05, AGENTS.md section 6.6: the tree compiles this file
 * -mgeneral-regs-only on AArch64, so there was never vector code there, and
 * on x86-64 the unvectorised form was a branch per state byte.)
 *
 * In the scalar form the equality mask is built arithmetically and then
 * passed through the barrier.  The arithmetic alone is not enough: for
 * d = a ^ b, (d | -d) has bit 7 set for every d != 0 and clear for d == 0,
 * so (that bit) - 1 is 0xFF exactly when the bytes match -- and a compiler
 * reads that back as `a == b` (see AMA_AES_CT_MASK above).
 *
 * @param state 16-byte AES state, substituted in place.
 */
static void aes_subbytes_consttime(uint8_t state[16]) {
#if defined(AMA_AES_SUBBYTES_SSE2)
    /* The vector form, written and not hoped for: sixteen scans of
     * aes_sbox_scan_sse2(), one per state byte, each over the whole table.
     * Until 2026-12-05 this was the scalar loop below, left for the
     * auto-vectoriser; with the vectoriser off, clang 18.1 compiled that
     * loop to compare-and-branch on each state byte (27 sites in
     * ama_aes256_encrypt_block_consttime_inner, Memcheck-confirmed). */
    int k;

    for (k = 0; k < 16; k++) {
        state[k] = (uint8_t)aes_sbox_scan_sse2(_mm_set1_epi8((char)state[k]));
    }
#else
    uint8_t out[16];
    int i, k;

    for (k = 0; k < 16; k++) out[k] = 0;

    for (i = 0; i < 256; i++) {
        const uint8_t idx = (uint8_t)i;
        const uint8_t val = ct_sbox[i];
        for (k = 0; k < 16; k++) {
            const uint8_t d   = (uint8_t)(state[k] ^ idx);
            const uint8_t neq = (uint8_t)((d | (uint8_t)(0u - d)) >> 7);
            out[k] |= AMA_AES_CT_MASK(neq - 1u) & val;
        }
    }

    for (k = 0; k < 16; k++) state[k] = out[k];
#endif
}


/* ============================================================================
 * AES-256 key expansion using constant-time S-box
 * ============================================================================ */

static const uint8_t rcon_ct[10] = {
    0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36
};

static AMA_SCRUBBED_BODY void ama_aes256_key_expansion_consttime_body(const uint8_t key[32], uint8_t round_keys[240]);

void ama_aes256_key_expansion_consttime(const uint8_t key[32],
                                         uint8_t round_keys[240]) {
    ama_aes256_key_expansion_consttime_body(key, round_keys);
    AMA_STACK_WIPE_BELOW(AMA_SCRUB_AES_BYTES);
}

/* ama_aes256_key_expansion_consttime() as the library's own code calls it: the work, and nothing cleared.
 * The entry point the caller runs under clears the whole depth
 * (internal/ama_scrubbed_inner.h). */
void ama_aes256_key_expansion_consttime_inner(const uint8_t key[32],
                                              uint8_t round_keys[240]) {
    uint8_t temp[4];
    int i;

    memcpy(round_keys, key, 32);

    for (i = 8; i < 60; i++) {
        temp[0] = round_keys[(i - 1) * 4 + 0];
        temp[1] = round_keys[(i - 1) * 4 + 1];
        temp[2] = round_keys[(i - 1) * 4 + 2];
        temp[3] = round_keys[(i - 1) * 4 + 3];

        if (i % 8 == 0) {
            uint8_t t = temp[0];
            temp[0] = ama_aes_sbox_consttime(temp[1]) ^ rcon_ct[i / 8 - 1];
            temp[1] = ama_aes_sbox_consttime(temp[2]);
            temp[2] = ama_aes_sbox_consttime(temp[3]);
            temp[3] = ama_aes_sbox_consttime(t);
        } else if (i % 8 == 4) {
            temp[0] = ama_aes_sbox_consttime(temp[0]);
            temp[1] = ama_aes_sbox_consttime(temp[1]);
            temp[2] = ama_aes_sbox_consttime(temp[2]);
            temp[3] = ama_aes_sbox_consttime(temp[3]);
        }

        round_keys[i * 4 + 0] = round_keys[(i - 8) * 4 + 0] ^ temp[0];
        round_keys[i * 4 + 1] = round_keys[(i - 8) * 4 + 1] ^ temp[1];
        round_keys[i * 4 + 2] = round_keys[(i - 8) * 4 + 2] ^ temp[2];
        round_keys[i * 4 + 3] = round_keys[(i - 8) * 4 + 3] ^ temp[3];
    }
}

/* ama_aes256_key_expansion_consttime_inner(), never inlined, below the frame that clears the stack it used. */
static AMA_SCRUBBED_BODY void ama_aes256_key_expansion_consttime_body(const uint8_t key[32], uint8_t round_keys[240]) {
    ama_aes256_key_expansion_consttime_inner(key, round_keys);
}

/* GF(2^8) multiplication by 2 (xtime) — same as table-based version */
static inline uint8_t xtime_ct(uint8_t x) {
    return (uint8_t)((x << 1) ^ (((x >> 7) & 1) * 0x1b));
}

static AMA_SCRUBBED_BODY void ama_aes256_encrypt_block_consttime_body(const uint8_t round_keys[240], const uint8_t in[16], uint8_t out[16]);

/**
 * AES-256 encrypt a single block using the constant-time S-box.
 * 14 rounds for AES-256.
 */
void ama_aes256_encrypt_block_consttime(const uint8_t round_keys[240],
                                         const uint8_t in[16],
                                         uint8_t out[16]) {
    ama_aes256_encrypt_block_consttime_body(round_keys, in, out);
    AMA_STACK_WIPE_BELOW(AMA_SCRUB_AES_BYTES);
}

/* ama_aes256_encrypt_block_consttime() as the library's own code calls it: the work, and nothing cleared.
 * The entry point the caller runs under clears the whole depth
 * (internal/ama_scrubbed_inner.h). */
void ama_aes256_encrypt_block_consttime_inner(const uint8_t round_keys[240],
                                              const uint8_t in[16],
                                              uint8_t out[16]) {
    uint8_t state[16];
    uint8_t t[16];
    int round;

    /* AddRoundKey (round 0) */
    for (int j = 0; j < 16; j++)
        state[j] = in[j] ^ round_keys[j];

    for (round = 1; round <= 14; round++) {
        /* SubBytes — constant-time, no cache-timing leak.  One full-table
         * scan for the whole state rather than one per byte; see
         * aes_subbytes_consttime() for why that is the same work with the
         * same access pattern in one pass over the table. */
        for (int j = 0; j < 16; j++) t[j] = state[j];
        aes_subbytes_consttime(t);

        /* ShiftRows */
        state[0]  = t[0];  state[1]  = t[5];  state[2]  = t[10]; state[3]  = t[15];
        state[4]  = t[4];  state[5]  = t[9];  state[6]  = t[14]; state[7]  = t[3];
        state[8]  = t[8];  state[9]  = t[13]; state[10] = t[2];  state[11] = t[7];
        state[12] = t[12]; state[13] = t[1];  state[14] = t[6];  state[15] = t[11];

        if (round < 14) {
            /* MixColumns */
            for (int c = 0; c < 4; c++) {
                int i0 = c * 4;
                uint8_t a0 = state[i0], a1 = state[i0+1];
                uint8_t a2 = state[i0+2], a3 = state[i0+3];
                uint8_t x0 = xtime_ct(a0), x1 = xtime_ct(a1);
                uint8_t x2 = xtime_ct(a2), x3 = xtime_ct(a3);
                t[i0]   = x0 ^ a1 ^ x1 ^ a2 ^ a3;
                t[i0+1] = a0 ^ x1 ^ a2 ^ x2 ^ a3;
                t[i0+2] = a0 ^ a1 ^ x2 ^ a3 ^ x3;
                t[i0+3] = a0 ^ x0 ^ a1 ^ a2 ^ x3;
            }
            memcpy(state, t, 16);
        }

        /* AddRoundKey */
        const uint8_t *rk = round_keys + round * 16;
        for (int j = 0; j < 16; j++)
            state[j] ^= rk[j];
    }

    memcpy(out, state, 16);
}

/* ama_aes256_encrypt_block_consttime_inner(), never inlined, below the frame that clears the stack it used. */
static AMA_SCRUBBED_BODY void ama_aes256_encrypt_block_consttime_body(const uint8_t round_keys[240], const uint8_t in[16], uint8_t out[16]) {
    ama_aes256_encrypt_block_consttime_inner(round_keys, in, out);
}
