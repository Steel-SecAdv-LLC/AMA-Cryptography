/* Copyright (C) 2025-2026 Steel Security Advisors LLC */
/* SPDX-License-Identifier: Apache-2.0 */
/**
 * @file ama_dispatch.h
 * @brief Runtime SIMD dispatch declarations
 *
 * Function pointer table for routing cryptographic inner loops to
 * SIMD-optimized implementations based on CPU feature detection.
 * Thread-safe initialization via platform once-primitives (INVARIANT-15).
 */

#ifndef AMA_DISPATCH_H
#define AMA_DISPATCH_H

#include "ama_cryptography.h"
#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Dispatch implementation level selected at runtime. */
typedef enum {
    AMA_IMPL_GENERIC = 0,  /**< Portable scalar C reference implementation. */
    AMA_IMPL_AVX2    = 1,  /**< x86-64 AVX2 (256-bit SIMD). */
    AMA_IMPL_AVX512  = 2,  /**< x86-64 AVX-512 (512-bit SIMD; where enabled). */
    AMA_IMPL_NEON    = 3,  /**< ARM64 NEON / AdvSIMD. */
    AMA_IMPL_SVE2    = 4,  /**< ARM64 SVE2 (scalable vectors). */
} ama_impl_level_t;

/** DETECTED capability tier per subsystem, populated by ama_dispatch_init()
 * (read-only after init).
 *
 * WHAT THIS IS, AND WHAT IT IS NOT
 *
 * Every field is the tier the CPU-feature detection ADMITS for that
 * subsystem.  It is NOT a report of the kernel the dispatcher ended up
 * wiring, and the two can differ.  Each field carried the word "Selected"
 * until 5.0.0, which was wrong in a way a caller could act on: a reader on a
 * host where the AES-GCM ISA bundle gate fails sees `aes_gcm = AMA_IMPL_AVX2`
 * and concludes hardware AES is running, while the table holds the
 * masked-scan software AES path (ama_aes256_encrypt_block_consttime).
 * Measured on one process with `AMA_DISPATCH_ONLY=argon2-g-avx2` set: this struct reported
 * `aes_gcm = AVX2` while `ama_aes_gcm_active_backend()` reported
 * `bitsliced-software`.
 *
 * Detection and wiring diverge in five ways, all of them by design:
 *
 *   1. ISA-bundle gates.  AVX2 admits the AES-GCM tier, but the kernel also
 *      needs AES-NI and PCLMULQDQ; a hypervisor may advertise one without the
 *      others.  The same shape guards the ARMv8-CE path.
 *   2. Environment opt-outs — `AMA_DISPATCH_NO_CHACHA_AVX2`,
 *      `AMA_DISPATCH_NO_ARGON2_AVX2` and friends — which clear a pointer
 *      without changing what was detected.
 *   3. `AMA_DISPATCH_ONLY=<slot>`, which clears the WHOLE table and re-wires
 *      one slot.
 *   4. The Phase-3 auto-tune, which reverts a slot whose SIMD kernel measured
 *      slower than its scalar reference on this host.
 *   5. Kernels the tier admits and the default does not wire.  The
 *      single-state NEON Keccak is installed by `AMA_DISPATCH_ONLY=sha3-neon`
 *      and by nothing else, because the portable permutation is faster on
 *      every AArch64 CPU it was measured on: there `sha3 = AMA_IMPL_NEON`
 *      while `keccak_f1600` holds the portable one.  The X25519 4-way AVX2
 *      kernel is wired only under `AMA_DISPATCH_USE_X25519_AVX2=1`.
 *
 * Two of the nine fields — `sphincs` and `ed25519` — have no dispatch-table
 * slot at all, so for them "detected tier" is the only thing there is to
 * report.  That is the structural reason this struct is a detection record
 * rather than a wiring record.
 *
 * TO ASK WHAT IS ACTUALLY RUNNING, use one of:
 *   - `ama_get_dispatch_table()` and NULL-check the slot you care about
 *     (a NULL slot means the portable path is in use);
 *   - `ama_aes_gcm_active_backend()`, which names the AES-GCM kernel by the
 *     pointer actually installed;
 *   - `ama_dispatch_active_slot()`, which reports the `AMA_DISPATCH_ONLY`
 *     pin (or `"all-default-dispatch"`).
 *
 * ABI policy: append-only.  New fields land *after* `arch_name` so
 * binaries linked against older copies of this header still see the
 * same offset for every field they know about.  Reordering or
 * inserting fields earlier would silently break consumers compiled
 * against a previous release. */
typedef struct {
    ama_impl_level_t sha3;              /**< Detected SHA3 / Keccak-f[1600] tier. */
    ama_impl_level_t kyber;             /**< Detected Kyber NTT / pointwise tier. */
    ama_impl_level_t dilithium;         /**< Detected Dilithium NTT / pointwise tier. */
    ama_impl_level_t sphincs;           /**< Detected SPHINCS+ tier (no table slot). */
    ama_impl_level_t aes_gcm;           /**< Detected AES-256-GCM tier (AES-NI, etc.). */
    ama_impl_level_t ed25519;           /**< Detected Ed25519 field-element tier (no table slot). */
    ama_impl_level_t chacha20poly1305;  /**< Detected ChaCha20-Poly1305 tier. */
    ama_impl_level_t argon2;            /**< Detected Argon2 G compression tier. */
    const char *arch_name;              /**< Human-readable architecture label (for diagnostics). */
    ama_impl_level_t x25519;            /**< Detected X25519 4-way ladder tier (batch API only; single-shot stays scalar). 3.0.0+. */
} ama_dispatch_info_t;

/* ============================================================================
 * Function pointer types for dispatchable operations
 * ============================================================================ */

/** Keccak-f[1600] permutation (24 rounds on 25 x uint64_t state) */
typedef void (*ama_keccak_f1600_fn)(uint64_t state[25]);

/** 4-way Keccak-f[1600] permutation on four independent states.
 *  Generic fallback invokes the single-state keccak_f1600 four times;
 *  AVX2 path permutes the four states interleaved in YMM registers,
 *  amortizing theta/rho/pi/chi/iota across all four lanes. */
typedef void (*ama_keccak_f1600_x4_fn)(uint64_t states[4][25]);

/** Kyber NTT forward transform */
typedef void (*ama_kyber_ntt_fn)(int16_t poly[256], const int16_t zetas[128]);

/** Kyber polynomial pointwise multiply (basemul in Z_q[X]/(X^2-zeta);
 *  FIPS 203 Algorithm 11).  `zetas` is the 128-entry table of
 *  src/c/ama_kyber.c; entries 64..127 are read.  r may be a or b.
 *  Wired on the NEON tier (see the table field below). */
typedef void (*ama_kyber_pointwise_fn)(int16_t r[256],
                                       const int16_t a[256],
                                       const int16_t b[256],
                                       const int16_t zetas[128]);

/** Kyber polynomial add: r = a + b (coefficient-wise int16_t add).
 *  Output range is [-2(q-1), 2(q-1)]; callers that need canonical
 *  reduction must follow with `kyber_poly_reduce`. */
typedef void (*ama_kyber_poly_add_fn)(int16_t r[256],
                                       const int16_t a[256],
                                       const int16_t b[256]);

/** Kyber polynomial sub: r = a - b (coefficient-wise int16_t sub).
 *  Output range is [-2(q-1), 2(q-1)]; callers that need canonical
 *  reduction must follow with `kyber_poly_reduce`. */
typedef void (*ama_kyber_poly_sub_fn)(int16_t r[256],
                                       const int16_t a[256],
                                       const int16_t b[256]);

/** Kyber polynomial Barrett reduction in place.
 *
 *  Post-condition: each output coefficient is congruent to its input
 *  modulo q (= 3329) and lies in [0, q] — measured, by enumerating all
 *  65,536 int16 inputs through `a - (((20159*a) >> 26) * q)`, which is
 *  the formula every wired kernel computes.  Not [-q+1, q-1]: q itself
 *  is attainable, for the nine inputs that are exact negative multiples
 *  of q from -3329 down to -29961 (a == -q yields t == (v*-q)>>26 == -2
 *  via the arithmetic right shift, producing a - t*q == +q).  So the
 *  output is fully reduced except at that one value, and it is never
 *  negative: the truncating shift floors toward -infinity and therefore
 *  always undershoots the quotient.
 *
 *  This paragraph used to advertise [-2q, 2q] and "exactly +q (or -q)".
 *  The bound was 4x looser than the truth on the positive side and the
 *  "-q" half has no witness — no int16 input produces a negative output.
 *  A caller sizing an overflow margin or a canonicality argument from
 *  the old wording was reasoning about a range the function cannot
 *  reach, in both directions.  Callers needing a strictly canonical
 *  [0, q-1] must still follow with the FIPS 203 csubq / freeze step,
 *  which is what removes the single q.
 *
 *  Every wired kernel picks the SAME representative: the production
 *  scalar barrett_reduce() in src/c/ama_kyber.c, barrett_reduce_neon
 *  and the SVE2 barrett_reduce_scalar all compute
 *  `((v * a) >> 26) * q` with no rounding addend, and
 *  tests/c/test_kyber_poly_equiv.c compares them byte-for-byte.  An
 *  earlier revision of this paragraph said the SVE2 kernel used a
 *  *centered* Barrett with a `+ (1 << 25)` term and could therefore
 *  differ by exactly q; that kernel was corrected and this contract
 *  was not, so the sentence outlived the code it described — and the
 *  equivalence test had been loosened to a mod-q comparator on the
 *  strength of it.  A kernel that wants a different convention is a
 *  change to what the dispatch table may substitute for what, and
 *  belongs here as a deliberate widening.
 *
 *  Input domain: the full int16 range.  Production does not confine the
 *  input to [-(2q-2), 2q-2] (the range an earlier revision of this
 *  contract implied): polyvec_basemul_acc in src/c/ama_kyber.c reduces
 *  sums of up to four basemul outputs, magnitudes up to about 4 * 3554,
 *  and tests/c/test_kyber_poly_equiv.c draws the equivalence inputs from
 *  the whole int16 domain accordingly. */
typedef void (*ama_kyber_poly_reduce_fn)(int16_t poly[256]);

/** Kyber CBD2 noise sampler: 128-byte uniform stream -> 256 coefficients
 *  in {-2, -1, 0, 1, 2} per FIPS 203 §4.2.2 (ML-KEM eta=2). */
typedef void (*ama_kyber_cbd2_fn)(int16_t poly[256], const uint8_t buf[128]);

/** Kyber conversion to the Montgomery domain, in place: every coefficient
 *  c becomes montgomery_reduce(1353 * c), 1353 being 2^32 mod q. */
typedef void (*ama_kyber_poly_tomont_fn)(int16_t poly[256]);

/** Kyber normalisation: every coefficient of `in`, from [-q, 2q-1], to its
 *  residue in [0, q-1] in `out`.  out may be in. */
typedef void (*ama_kyber_poly_normalize_fn)(int16_t out[256], const int16_t in[256]);

/** Dilithium NTT forward transform */
typedef void (*ama_dilithium_ntt_fn)(int32_t poly[256],
                                     const int32_t zetas[256]);

/** Dilithium inverse NTT */
typedef void (*ama_dilithium_invntt_fn)(int32_t poly[256],
                                        const int32_t zetas[256]);

/** Dilithium polynomial pointwise multiply */
typedef void (*ama_dilithium_pointwise_fn)(int32_t r[256],
                                           const int32_t a[256],
                                           const int32_t b[256]);

/** Dilithium polynomial add or subtract: c = a + b, or c = a - b,
 *  coefficient-wise on int32_t with no reduction.  c may be a or b. */
typedef void (*ama_dilithium_poly_addsub_fn)(int32_t c[256],
                                             const int32_t a[256],
                                             const int32_t b[256]);

/** Dilithium whole-polynomial step in place: the reduction
 *  a - ((a + 2^22) >> 23) * q of every coefficient (dilithium_poly_reduce),
 *  or q added to every negative one (dilithium_poly_caddq). */
typedef void (*ama_dilithium_poly_inplace_fn)(int32_t a[256]);

/** Dilithium infinity-norm check: 1 if any |a[i]| >= bound, else 0, for
 *  0 < bound <= (q-1)/8 and coefficients in (-q, q).  Reads every
 *  coefficient whatever it finds. */
typedef int (*ama_dilithium_poly_chknorm_fn)(const int32_t a[256], int32_t bound);

/** FIPS 204 Algorithm 35 (Power2Round) over one polynomial.  a1 and a0 may
 *  each be a. */
typedef void (*ama_dilithium_poly_power2round_fn)(int32_t a1[256], int32_t a0[256],
                                                  const int32_t a[256]);

/** FIPS 204 Algorithm 36 (Decompose) over one polynomial, for
 *  gamma2 = (q-1)/32 or (q-1)/88.  a1 and a0 may each be a. */
typedef void (*ama_dilithium_poly_decompose_fn)(int32_t a1[256], int32_t a0[256],
                                                const int32_t a[256], int32_t gamma2);

/** FIPS 204 Algorithm 40 (UseHint) over one polynomial; flags[i] is 1
 *  where the hint names coefficient i and 0 elsewhere.  w may be v. */
typedef void (*ama_dilithium_poly_use_hint_fn)(int32_t w[256], const int32_t v[256],
                                               const uint8_t flags[256], int32_t gamma2);

/** Dilithium rejection-uniform sampler: consumes a SHAKE128 byte stream,
 * writes up to `outlen` accepted 23-bit coefficients < q into `out`, and
 * returns the number of accepted samples.  Byte-identical to the
 * 3-byte-at-a-time scalar loop; the AVX2 variant batches 8 candidates
 * per 24-byte chunk. */
typedef int (*ama_dilithium_rej_uniform_fn)(int32_t *out, size_t outlen,
                                             const uint8_t *buf, size_t buflen);

/** AES-256-GCM encrypt (AVX2/AES-NI accelerated) */
typedef void (*ama_aes_gcm_encrypt_fn)(const uint8_t *plaintext, size_t plaintext_len,
                                        const uint8_t *aad, size_t aad_len,
                                        const uint8_t key[32], const uint8_t nonce[12],
                                        uint8_t *ciphertext, uint8_t tag[16]);

/** AES-256-GCM decrypt (AVX2/AES-NI accelerated) */
typedef ama_error_t (*ama_aes_gcm_decrypt_fn)(const uint8_t *ciphertext, size_t ciphertext_len,
                                               const uint8_t *aad, size_t aad_len,
                                               const uint8_t key[32], const uint8_t nonce[12],
                                               const uint8_t tag[16], uint8_t *plaintext);

/** ChaCha20 8-way block function: emits 8 * 64 = 512 bytes of keystream
 * for blocks [counter, counter+7]. Byte-identical to scalar chacha20_block
 * on little-endian hosts (x86-64 is always LE). */
typedef void (*ama_chacha20_block_x8_fn)(const uint8_t key[32],
                                          const uint8_t nonce[12],
                                          uint32_t counter,
                                          uint8_t out[512]);

/** Argon2 G compression on a 1024-byte block (128 uint64_t).
 * out = R XOR Z where R = X XOR Y and Z = P-permutation(R).
 * Must be byte-identical to the scalar argon2_G (RFC 9106 Section 3.5). */
typedef void (*ama_argon2_g_fn)(uint64_t out[128],
                                const uint64_t x[128],
                                const uint64_t y[128]);

/** X25519 4-way Montgomery ladder.  Computes four independent
 *  scalarmult(scalar[k], point[k]) -> out[k] in parallel.  Each
 *  scalar is clamped per RFC 7748 §5 inside the kernel.  Output is
 *  byte-identical to four sequential calls of the scalar single-shot
 *  ladder (verified across both fe51 and fe64 paths by
 *  tests/c/test_x25519.c).  Wired only when AVX2 is detected AND
 *  `AMA_DISPATCH_USE_X25519_AVX2=1` is explicitly set in the
 *  environment (the kernel is opt-in by default — see
 *  `src/c/dispatch/ama_dispatch.c` for the rationale); otherwise the
 *  pointer may remain NULL even on AVX2-capable hosts.  Callers MUST
 *  NULL-check before invoking. */
typedef void (*ama_x25519_scalarmult_x4_fn)(uint8_t out[4][32],
                                             const uint8_t scalar[4][32],
                                             const uint8_t point[4][32]);

/* ============================================================================
 * Dispatch function table (global, set once at init)
 *
 * After ama_dispatch_init(), function pointers are either:
 *   - Non-NULL: points to the optimal implementation (SIMD or generic).
 *     Guaranteed non-NULL: keccak_f1600, keccak_f1600_x4.  The x4
 *     pointer always resolves — either to the AVX2 interleaved
 *     kernel or to ama_keccak_f1600_x4_generic, which invokes the
 *     single-state keccak four times.
 *     Wired when SIMD detected: kyber_ntt, kyber_invntt,
 *     dilithium_ntt, dilithium_invntt, dilithium_pointwise.  kyber_cbd2 is
 *     wired on AVX2 and on NEON.
 *   - NULL: no dispatch available; caller must use its own inline generic
 *     implementation.  kyber_pointwise and the whole-polynomial slots at
 *     the end of the table are NULL on x86-64, where the compiler makes
 *     SSE2 of the inline loops or the source writes it; on AArch64 the
 *     portable source is compiled without the SIMD register file and the
 *     NEON tier wires them (src/c/neon/ama_kyber_neon.c says what that
 *     option cost while nothing did).
 *
 * Callers MUST NULL-check before calling any field except keccak_f1600
 * and keccak_f1600_x4 (both always non-NULL after init).
 * ============================================================================ */

typedef struct {
    ama_keccak_f1600_fn       keccak_f1600;        /**< Always non-NULL after init */
    ama_keccak_f1600_x4_fn    keccak_f1600_x4;     /**< Always non-NULL after init; 4-way batched permutation */
    ama_kyber_ntt_fn          kyber_ntt;            /**< Non-NULL when SIMD detected; callers MUST NULL-check */
    ama_kyber_ntt_fn          kyber_invntt;         /**< Non-NULL when SIMD detected; callers MUST NULL-check */
    ama_kyber_pointwise_fn    kyber_pointwise;      /**< Non-NULL when NEON detected (2026-12-05), NULL elsewhere: on x86-64 the inline basemul is auto-vectorised and no kernel beat it (the former AVX2/NEON/SVE2 "pointwise" kernels were scalar code and were deleted — see ama_dispatch.c).  Callers MUST NULL-check. */
    ama_kyber_cbd2_fn         kyber_cbd2;           /**< Non-NULL when AVX2 or NEON detected; callers MUST NULL-check */
    ama_dilithium_ntt_fn      dilithium_ntt;        /**< Non-NULL when SIMD detected; callers MUST NULL-check */
    ama_dilithium_invntt_fn   dilithium_invntt;     /**< Non-NULL when SIMD detected; callers MUST NULL-check */
    ama_dilithium_pointwise_fn dilithium_pointwise; /**< Non-NULL when SIMD detected; callers MUST NULL-check */
    ama_dilithium_rej_uniform_fn dilithium_rej_uniform; /**< Non-NULL when AVX2 detected; callers MUST NULL-check */
    ama_aes_gcm_encrypt_fn    aes_gcm_encrypt;       /**< Non-NULL when AES-NI+PCLMULQDQ detected; callers MUST NULL-check */
    ama_aes_gcm_decrypt_fn    aes_gcm_decrypt;       /**< Non-NULL when AES-NI+PCLMULQDQ detected; callers MUST NULL-check */
    ama_chacha20_block_x8_fn  chacha20_block_x8;     /**< Non-NULL when AVX2 ChaCha20 detected; emits 8 blocks / 512 B */
    ama_argon2_g_fn           argon2_g;              /**< Non-NULL when AVX2 Argon2 G detected; 1024 B compression */
    ama_x25519_scalarmult_x4_fn x25519_x4;           /**< Non-NULL when AVX2 X25519 4-way ladder detected; callers MUST NULL-check */
    /* --- Appended slots (ABI rule: append-only within a SONAME major
     *     version).  ama_dispatch.h is installed as a PUBLIC_HEADER, so
     *     inserting or removing a field anywhere but the end shifts every
     *     later field's offset and breaks any consumer compiled against an
     *     older header.  Within one SONAME major, new slots go here and no
     *     slot is removed; any other layout change needs a SONAME major
     *     bump.  5.0.0 made one: it removed the third slot, `sha3_256`
     *     (every later field moved up one pointer), and ships as
     *     libama_cryptography.so.5.  A consumer built against a 4.x header
     *     must be rebuilt against this one — including one that loads the
     *     unversioned libama_cryptography.so rather than the .so.4 its
     *     SONAME names. ------------------------------------------------ */
    ama_kyber_poly_add_fn     kyber_poly_add;       /**< Appended 2026-05 (SVE2 wiring PR).  Non-NULL when NEON or SVE2 detected (the AVX2 tier lets the compiler vectorise the int16 add loop; on AArch64 nothing does, see the banner above); callers MUST NULL-check */
    ama_kyber_poly_sub_fn     kyber_poly_sub;       /**< Appended 2026-05.  Non-NULL when NEON or SVE2 detected (see kyber_poly_add); callers MUST NULL-check */
    ama_kyber_poly_reduce_fn  kyber_poly_reduce;    /**< Appended 2026-05.  Non-NULL when NEON or SVE2 detected (see kyber_poly_add); callers MUST NULL-check */
    /* --- Appended 2026-12-05: the whole-polynomial loops of ML-KEM and
     *     ML-DSA that have no slot above.  Non-NULL when NEON detected,
     *     NULL elsewhere; callers MUST NULL-check. ---------------------- */
    ama_kyber_poly_tomont_fn          kyber_poly_tomont;          /**< Conversion to the Montgomery domain */
    ama_kyber_poly_normalize_fn       kyber_poly_normalize;       /**< [-q, 2q-1] to [0, q-1] */
    ama_dilithium_poly_addsub_fn      dilithium_poly_add;         /**< c = a + b */
    ama_dilithium_poly_addsub_fn      dilithium_poly_sub;         /**< c = a - b */
    ama_dilithium_poly_inplace_fn     dilithium_poly_reduce;      /**< dil_reduce32 of every coefficient */
    ama_dilithium_poly_inplace_fn     dilithium_poly_caddq;       /**< q added to every negative coefficient */
    ama_dilithium_poly_chknorm_fn     dilithium_poly_chknorm;     /**< Infinity-norm check */
    ama_dilithium_poly_power2round_fn dilithium_poly_power2round; /**< FIPS 204 Algorithm 35 */
    ama_dilithium_poly_decompose_fn   dilithium_poly_decompose;   /**< FIPS 204 Algorithm 36 */
    ama_dilithium_poly_use_hint_fn    dilithium_poly_use_hint;    /**< FIPS 204 Algorithm 40 */
} ama_dispatch_table_t;

/* ============================================================================
 * Public API
 * ============================================================================ */

/** Initialize dispatch (thread-safe, idempotent). */
AMA_API void ama_dispatch_init(void);

/** Get the DETECTED capability tiers — not the wired kernels.
 *
 * See `ama_dispatch_info_t` above for the five ways the two diverge and for
 * the accessors that report what is actually installed. */
AMA_API const ama_dispatch_info_t *ama_get_dispatch_info(void);

/** Get the dispatch function table. Calls ama_dispatch_init() if needed. */
AMA_API const ama_dispatch_table_t *ama_get_dispatch_table(void);

/** Print dispatch info to stderr (diagnostics). */
AMA_API void ama_print_dispatch_info(void);

/** Implementation level name string. */
AMA_API const char *ama_impl_level_name(ama_impl_level_t level);

/* ============================================================================
 * AES-GCM backend introspection (audit Issue 5 / INVARIANT-20)
 * ============================================================================
 *
 * Identifies which AES-GCM kernel the runtime dispatcher actually
 * selected on the current host.  Returned strings are constant and
 * NUL-terminated.  Consumers (downstream packagers, integration
 * tests, hardening verifiers) can assert at startup that they did
 * not end up on a cache-timing-unsafe path.
 *
 * Possible values:
 *   "aes-ni-pclmul"        — x86-64 AES-NI + PCLMULQDQ (CT by HW spec)
 *   "vaes-avx2"            — x86-64 VAES + VPCLMULQDQ (CT by HW spec)
 *   "arm-aes-pmull"        — ARMv8 crypto extension AES + PMULL (CT by HW spec)
 *   "bitsliced-software"   — masked full-table-scan S-box (cache-timing safe;
 *                            the label is historical, the scan is not bitsliced)
 *   "table-insecure"       — table-lookup S-box (NOT cache-timing safe;
 *                            only present when the build was explicitly
 *                            opted in via -DAMA_AES_TABLE_INSECURE=ON)
 *
 * A "table-insecure" return is the audit-trail evidence that the
 * deployment is running on a host with no hardware AES support AND
 * was built without the bitsliced fallback.  Callers should refuse
 * to proceed in shared-tenant deployments under that condition.
 */
AMA_API const char *ama_aes_gcm_active_backend(void);

/* ============================================================================
 * Cross-process auto-tune cache (opt-in)
 * ============================================================================
 *
 * `AMA_DISPATCH_CACHE_FILE=<path>` — when set in the environment before
 * the first `ama_dispatch_init()` call, the per-slot auto-tune
 * microbench writes its regressed/kept verdict for each SIMD slot to
 * <path>, and subsequent processes with the same env var (and matching
 * CPU-feature fingerprint) skip the microbench entirely and apply the
 * cached verdict.  The microbench is not small: measured under callgrind
 * it retires ~1.5 billion instructions (six slots, each 200 warm-up plus
 * 5 x 2000 iterations of both a SIMD and a scalar kernel, doubled on a
 * slot whose first round reads "regressed"), roughly 170 ms of wall-clock
 * at the first cryptographic call of every process that does not carry a
 * cache hit.  The cache removes that latency on warm hosts without
 * sacrificing the per-host accuracy of the regression heuristic; the
 * `AMA_DISPATCH_NO_AUTOTUNE=1` knob removes it unconditionally and keeps
 * the CPUID-selected default wiring.
 *
 * Cache key — a deterministic string built from `arch_name`, the
 * per-slot impl level the dispatcher resolved this run (`sha3`,
 * `kyber`, `dilithium`, `aes_gcm`, `chacha20`, `argon2`, `x25519`,
 * `ed25519`, `sphincs` — each 0=Generic, 1=AVX2, 2=AVX-512, 3=NEON,
 * 4=SVE2), and the runtime CPU-feature probe results (`avx2`,
 * `avx512f`, `avx512kc`, `aesni`, `pclmul`, `vaes`, `kbmi`,
 * `arm_aes`, `arm_pmull`).  Key names match the emitted fingerprint string
 * verbatim — see `dispatch_cache_fingerprint()` in
 * `src/c/dispatch/ama_dispatch.c`.  A kernel upgrade, microcode
 * change, or library version that re-wires which tier owns a slot
 * invalidates the cache automatically — no manual flush.  A release
 * that replaces a kernel without moving a level changes the key's
 * leading version instead (`v3|` since 2026-12-05, when the NEON
 * transforms were rewritten), to the same effect.
 * Mismatched fingerprints are treated as a cache miss; the bench
 * runs and rewrites the file.
 *
 * Security — the env var is HONOURED only when the process is not
 * setuid / setgid and not running under a kernel-flagged secure
 * exec context (issetugid() / AT_SECURE).  A privileged process
 * silently ignores the env var: an unprivileged user must not be
 * able to point a privileged binary at an attacker-controlled
 * cache path.  Cache files are created with mode 0600 (user-only).
 *
 * Default (env unset) — no file I/O on this code path, strictly opt-in.
 *
 * Permission / ownership contract: cache files are created with mode
 * 0600 and owned by the EUID that runs the writing process (the
 * canonical setuid env-var hardening — see `dispatch_cache_env_is_safe`
 * in `src/c/dispatch/ama_dispatch.c`).  That makes
 * `$XDG_CACHE_HOME/ama-cryptography/<file>` (i.e., per-user
 * `~/.cache/ama-cryptography/<file>` on a Linux/XDG host, or a
 * caller-chosen path under the process's HOME on Apple / BSD) the
 * recommended location: each user's processes can read/write their own
 * cache, and a privileged process never trusts an unprivileged caller's
 * env var (Copilot review #326 r3276471202).
 *
 * Distribution packagers wishing to ship a pre-warmed cache should
 * write per-target-user files under that user's `$XDG_CACHE_HOME`
 * (`install -m 0600 -o $user -g $user ...`) rather than a single
 * root-owned file under `/etc`: a non-root service running with
 * `AMA_DISPATCH_CACHE_FILE=/etc/ama-cryptography.cache` would be
 * unable to read a root-owned 0600 file (perpetual cache miss + a
 * verbose-log read-failure line per init) AND unable to atomically
 * `rename(2)` its own tmp file over a directory it doesn't own
 * (the writer side would log a write FAILED entry on every init).
 * See `src/c/dispatch/ama_dispatch.c::dispatch_cache_save_at` for the
 * (text, one key=value per line) file format and forward-compatibility
 * behaviour.
 *
 * The cache is bypassed when `AMA_DISPATCH_NO_AUTOTUNE=1` is set — the
 * opt-out env var takes precedence and the bench is skipped without
 * any cache read or write.
 */

/* ============================================================================
 * Per-slot dispatch isolation (audit Issue 3 close-out / INVARIANT-12)
 * ============================================================================
 *
 * `AMA_DISPATCH_ONLY=<slot>` (read at `ama_dispatch_init()` time) leaves
 * every dispatch kernel pointer at its scalar fallback EXCEPT the named
 * slot, which is forced active if and only if the host supports it.
 * Lets the dudect SIMD sweep attribute a per-slot t-value to a single
 * kernel without interference from the rest of the dispatch table.
 *
 * Recognised slot names (must match the CHANGELOG inventory verbatim):
 *
 *   "sha3-avx512x4"        — keccak_f1600_x4 -> AVX-512 (vprolq + vpternlogq)
 *   "sha3-avx2x4"          — keccak_f1600_x4 -> AVX2 4-way
 *   "aes-gcm-aesni"        — aes_gcm_encrypt / decrypt -> x86 AES-NI + PCLMULQDQ
 *   "aes-gcm-vaes"         — aes_gcm_encrypt / decrypt -> x86 VAES + VPCLMULQDQ (YMM)
 *   "kyber-ntt-avx2"       — kyber_ntt / invntt / cbd2 -> AVX2 (kyber_pointwise stays NULL)
 *   "dilithium-ntt-avx2"   — dilithium_ntt / invntt / pointwise / rej_uniform -> AVX2
 *   "chacha20-avx2x8"      — chacha20_block_x8 -> AVX2 8-way
 *   "argon2-g-avx2"        — argon2_g -> AVX2 BlaMka
 *   "aes-gcm-neon"         — aes_gcm_encrypt / decrypt -> ARMv8 AES + PMULL
 *   "chacha20-neon"        — chacha20_block_x8 -> NEON
 *   "sha3-neon"            — keccak_f1600 -> NEON (this pin is the only thing that installs
 *                            the kernel: it is not a default on any host)
 *   "kyber-ntt-neon"       — kyber_ntt / invntt / pointwise / cbd2 /
 *                            poly_{add,sub,reduce,tomont,normalize} -> NEON
 *   "dilithium-ntt-neon"   — dilithium_ntt / invntt / pointwise /
 *                            poly_{add,sub,reduce,caddq,chknorm,power2round,
 *                            decompose,use_hint} -> NEON
 *   "argon2-g-neon"        — argon2_g -> NEON BlaMka
 *   "kyber-sve2"           — kyber_ntt / invntt / poly_{add,sub,reduce} -> SVE2 (kyber_pointwise stays NULL
 *                            under the pin; the default wiring keeps the NEON kernel there)
 *   "sha3-sve2"            — keccak_f1600 -> SVE2
 *   "dilithium-ntt-sve2"   — dilithium_ntt / invntt / pointwise -> SVE2
 *   "x25519-avx2"          — x25519_x4 -> AVX2 4-way ladder
 *                            (requires AMA_DISPATCH_USE_X25519_AVX2=1 also set)
 *
 * `ama_dispatch_active_slot()` returns the resolved slot label on a
 * host that honored `AMA_DISPATCH_ONLY`, or the literal string
 * `"all-default-dispatch"` on a host where `AMA_DISPATCH_ONLY` was
 * unset OR set to a slot the host could not satisfy.  The returned
 * pointer is a string literal with static storage duration; do not
 * free it.
 *
 * A failing `AMA_DISPATCH_ONLY` request emits exactly one
 * unconditional `[AMA Dispatch] ERROR:` line on stderr (NOT gated
 * on `AMA_DISPATCH_VERBOSE`) and leaves every kernel pointer at
 * scalar fallback.  Two distinct error messages cover the two
 * failure modes:
 *
 *   UNRECOGNISED — the slot name is not in the inventory above.
 *                  The error line enumerates the known slot names
 *                  so an operator who fat-fingered the env var
 *                  sees the right spelling.
 *   UNSUPPORTED  — the slot name is known, but the host's CPU does
 *                  not satisfy it (or the build did not compile
 *                  the kernel).  The error line names the slot
 *                  and the cause class.
 *
 * `ama_dispatch_active_slot()` reports the `"all-default-dispatch"`
 * sentinel in either case, which the dudect test harness in
 * `tests/c/test_dispatch_only_env.c` interprets as a CTest skip
 * (exit code 77).
 */
AMA_API const char *ama_dispatch_active_slot(void);

/**
 * @brief Non-zero when the dispatch function-pointer table is read-only.
 *
 * Every SHA-3/SHAKE, ML-KEM, ML-DSA, AES-GCM, ChaCha20, Argon2 and batch
 * X25519 operation is an indirect call through one table.  While that table
 * sits in ordinary writable `.bss`, a single memory-write primitive anywhere
 * in the process retargets all of them at once; `ama_get_dispatch_table()`
 * returning a `const` pointer constrains callers, not attackers.  So the
 * table is given its own page-aligned section and made `PROT_READ`
 * (`PAGE_READONLY` on Windows) once initialisation has wired every slot.
 *
 * This is defence in depth, not a security boundary: code that can call
 * `mprotect` can unseal it again.  What it removes is the cheap, silent
 * one-write pivot.
 *
 * Returns 0, without failing anything, where the platform declined: a
 * sandbox or SELinux policy that refuses `mprotect`, a build with
 * `AMA_TESTING_MODE` (whose hooks rewrite slots by design), or a toolchain
 * with no section attribute.  A library that refused to start because a
 * hardening step was declined would be worse than one that starts
 * unhardened, so the reporting is explicit rather than the failure.
 *
 * Calls `ama_dispatch_init()` first, so it is safe before any other call.
 *
 * @return non-zero if the table is sealed read-only, 0 otherwise.
 */
AMA_API int ama_dispatch_table_is_sealed(void);


/* ============================================================================
 * Hardware data-independent-timing mode (Intel DOITM, Arm PSTATE.DIT)
 * ============================================================================
 *
 * The vendor lists that tools/check_ct_operand.py holds secret operands to
 * are contracts about a MODE, not unconditional properties of the silicon:
 *
 *   - Arm: with PSTATE.DIT = 0 "the architecture makes no statement about the
 *     timing properties of any instructions"; the listed instructions are
 *     data-independent only while DIT = 1.  DIT is per thread (it is PSTATE),
 *     is writable at EL0 when FEAT_DIT is implemented, and resets to 0.
 *   - Intel: DOITM is bit 0 of IA32_UARCH_MISC_CTL (MSR 1B01H), enumerated
 *     by bit 12 of IA32_ARCH_CAPABILITIES (MSR 10AH), which exists only when
 *     CPUID.(EAX=07H,ECX=0):EDX[29] = 1.  Intel states that pre-Ice Lake Core
 *     and pre-Gracemont Atom parts that do not enumerate the control may be
 *     assumed to behave as if it were enabled.  Both MSRs are reachable only
 *     with privilege: RDMSR from user mode raises #GP (measured: SIGSEGV on
 *     Linux), so a library can neither read nor set the mode.
 *
 * ama_ct_hw_mode_status() reports what the CALLING THREAD can know:
 *
 *   AMA_CT_HW_MODE_ENABLED         the mode is in force for this thread
 *                                  (AArch64 with FEAT_DIT and DIT = 1).
 *   AMA_CT_HW_MODE_DISABLED        the control exists and is not set
 *                                  (AArch64 with FEAT_DIT and DIT = 0).
 *   AMA_CT_HW_MODE_NOT_IMPLEMENTED the CPU offers no such control: AArch64
 *                                  without FEAT_DIT, an Intel part without
 *                                  IA32_ARCH_CAPABILITIES, or a non-Intel
 *                                  x86-64 part (DOITM is Intel's).
 *   AMA_CT_HW_MODE_UNKNOWN         the answer needs privilege or an OS
 *                                  interface this library does not have: an
 *                                  Intel part with IA32_ARCH_CAPABILITIES,
 *                                  or a platform with no probe here.
 *
 * ama_ct_hw_mode_enable() sets PSTATE.DIT for the calling thread and returns
 * the resulting status where the system reports FEAT_DIT to user code: Linux
 * on AArch64 (HWCAP_DIT) and Apple platforms on arm64
 * (hw.optional.arm.FEAT_DIT).  Everywhere else it changes nothing and
 * returns the same value as ama_ct_hw_mode_status(), and that includes an
 * AArch64 core that implements FEAT_DIT under a system with no probe here
 * (Windows on Arm, a C library without HWCAP_DIT, an Apple system that does
 * not know the name): the answer there is UNKNOWN, the bit is not written,
 * and a caller that needs the mode sets it by its own means.  Only ENABLED
 * means the mode is in force.
 * The library never sets the mode on its own: DIT is caller-visible thread
 * state, and changing it behind the caller's back is not this library's
 * decision.  The deployment requirement is in docs/constant-time-testing.md.
 */
#define AMA_CT_HW_MODE_ENABLED 1
#define AMA_CT_HW_MODE_DISABLED 2
#define AMA_CT_HW_MODE_NOT_IMPLEMENTED 3
#define AMA_CT_HW_MODE_UNKNOWN 4

/** Data-independent-timing mode of the calling thread (AMA_CT_HW_MODE_*). */
AMA_API int ama_ct_hw_mode_status(void);

/** Enable it for the calling thread where unprivileged code can; returns the status. */
AMA_API int ama_ct_hw_mode_enable(void);

/** Constant name of the control this host's mode refers to:
 *  "arm-pstate-dit", "intel-doitm" or "none". */
AMA_API const char *ama_ct_hw_mode_control(void);

#ifdef __cplusplus
}
#endif

#endif /* AMA_DISPATCH_H */
