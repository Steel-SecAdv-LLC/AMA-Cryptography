/* Copyright (C) 2025-2026 Steel Security Advisors LLC */
/* SPDX-License-Identifier: Apache-2.0 */
/**
 * ML-KEM's whole-polynomial loops as NEON kernels compute what the scalar
 * loops of src/c/ama_kyber.c compute, and the dispatcher installs every one
 * of them.
 *
 * WHY THIS FILE EXISTS
 *
 * On AArch64 the portable source is compiled without the SIMD register file
 * (-mgeneral-regs-only, CMakeLists.txt), so the compiler cannot make vector
 * code of a loop in ama_kyber.c, and ML-KEM ran 15 to 17% more instructions
 * there until the loops were written out in src/c/neon/ama_kyber_neon.c:
 * the base multiplication, the centred binomial sampler for eta = 2, and
 * the add, subtract, Barrett, to-Montgomery and normalise loops.  Seven
 * second implementations.  The known-answer vectors pass through each a few
 * thousand times under the `kyber-ntt-neon` pin; they do not enumerate a
 * domain, and a kernel that is wrong on one coefficient value in sixty-five
 * thousand fails them only for the keys that reach that value.
 *
 * WHAT IT CHECKS
 *
 * The reference for each kernel is written out here, from the arithmetic
 * the scalar loop performs, not taken from the library:
 *
 *   wiring         each of the seven slots of the dispatch table holds its
 *                  NEON kernel (and so does the table under the default
 *                  selection, which is what a key generation runs)
 *   Barrett        every int16 input, at every position of a group of eight
 *   to-Montgomery  every int16 input
 *   normalise      every input of the loop's domain, [-q, 2q-1], against
 *                  a mod q; and every int16 input against the three steps
 *   add, subtract  wrapping 16-bit sums of random and extreme operands
 *   base multiply  random operands over the whole of int16 but -32768,
 *                  random operands in [-q, q], and the extremes, against
 *                  the five Montgomery products of FIPS 203 Algorithm 12
 *                  and, for reduced operands, against the product mod q
 *   CBD2           every octet value at every position, and random buffers,
 *                  against FIPS 203 Algorithm 8 read bit by bit
 *   aliasing       the result written over an operand, as callers do
 *   transforms     the forward and the inverse NTT on coefficients over the
 *                  whole of int16, with a zeta table of this file's own in
 *                  place of FIPS 203's, and on polynomials of -32768 and
 *                  32767 in runs of every length a layer pairs, against
 *                  the scalar loops written out here; and that both leave
 *                  [0, q].  tests/c/test_kyber_ntt_equiv.c holds the same
 *                  two kernels on FIPS 203's table and reduced inputs; the
 *                  rows here are for what that domain cannot reach: an
 *                  inverse transform whose first layer subtracts in 16 bits
 *                  agrees with the scalar one on every reduced input and
 *                  fails here, and a table of unrelated values tells two
 *                  zetas apart wherever they are read from
 *
 * The Montgomery product of the kernels differs from the scalar one for a
 * single pair of operands, -32768 * -32768 (SQDMULH saturates), which no
 * caller can form: one operand of every product is a zeta, the constant
 * 1353, or a coefficient the transform bounds below 2^15.  The rows keep
 * -32768 out of the base multiplication for that reason and say so.
 *
 * On a build without the kernels (any other architecture, or
 * AMA_ENABLE_NEON=OFF) there is nothing to check and the test exits 77.
 * With them, a slot that is NULL is a failure, not a skip.
 *
 * LABELS (AGENTS.md section 6.4)
 *
 * Each kernel's rows are PINs: each fails when its kernel is altered, and
 * the wiring rows fail when the dispatcher leaves a slot out (the mutations
 * and the rows they fail are in CHANGELOG, 2026-12-05).
 *
 * The transform rows are PINs: all twenty-four mutations of the two
 * transforms and of the constant Montgomery product failed them.  Two failed
 * nothing else, the known-answer vectors and
 * tests/c/test_kyber_ntt_equiv.c included: an inverse transform whose first
 * layer subtracts in 16 bits, and one whose first layer does not reduce
 * its sums.
 */

#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "ama_cryptography.h"
#include "ama_dispatch.h"

#define N 256
#define Q 3329

#if defined(AMA_HAVE_NEON_IMPL) && defined(__aarch64__)

extern void ama_kyber_poly_pointwise_neon(int16_t r[N], const int16_t a[N],
                                          const int16_t b[N], const int16_t zetas[128]);
extern void ama_kyber_cbd2_neon(int16_t poly[N], const uint8_t buf[128]);
extern void ama_kyber_poly_add_neon(int16_t r[N], const int16_t a[N], const int16_t b[N]);
extern void ama_kyber_poly_sub_neon(int16_t r[N], const int16_t a[N], const int16_t b[N]);
extern void ama_kyber_poly_reduce_neon(int16_t poly[N]);
extern void ama_kyber_poly_tomont_neon(int16_t poly[N]);
extern void ama_kyber_poly_normalize_neon(int16_t out[N], const int16_t in[N]);
extern void ama_kyber_ntt_neon(int16_t poly[N], const int16_t zetas[128]);
extern void ama_kyber_invntt_neon(int16_t poly[N], const int16_t zetas[128]);

static int failures = 0;

#define CHECK(cond, ...)                         \
    do {                                         \
        if (!(cond)) {                           \
            printf("FAIL: " __VA_ARGS__);        \
            printf("\n");                        \
            failures++;                          \
        } else {                                 \
            printf("PASS: " __VA_ARGS__);        \
            printf("\n");                        \
        }                                        \
    } while (0)

/* a mod q, in [0, q). */
static int32_t mod_q(int64_t a) {
    const int64_t m = a % Q;
    return (int32_t)(m < 0 ? m + Q : m);
}

/* The scalar Montgomery reduction: a * 2^-16 mod q, for |a| < q * 2^15. */
static int16_t mont(int32_t a) {
    const int16_t u = (int16_t)((int64_t)a * 62209);
    return (int16_t)((a - (int32_t)u * Q) >> 16);
}

/* The scalar Barrett reduction: the truncating form, image [0, q]. */
static int16_t barrett(int16_t a) {
    const int32_t v = ((1 << 26) + Q / 2) / Q;
    return (int16_t)(a - ((v * (int32_t)a) >> 26) * Q);
}

static uint64_t prng_state = 0x4B79626572204E45ULL;
static uint64_t prng(void) {
    uint64_t x = prng_state;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    prng_state = x;
    return x * 0x2545F4914F6CDD1DULL;
}

/* Every int16 value once at each position of a group of eight: 65536 values
 * in 256 polynomials, and eight passes that rotate them through the lanes. */
static void fill_sweep(int16_t p[N], int block, int rotation) {
    int j;
    for (j = 0; j < N; j++) {
        p[(j + rotation) % N] = (int16_t)(uint16_t)(block * N + j);
    }
}

static void check_wiring(void) {
    const ama_dispatch_table_t *dt = ama_get_dispatch_table();

    CHECK(dt->kyber_pointwise == ama_kyber_poly_pointwise_neon,
          "the kyber_pointwise slot holds the NEON kernel");
    CHECK(dt->kyber_cbd2 == ama_kyber_cbd2_neon, "the kyber_cbd2 slot holds the NEON kernel");
    CHECK(dt->kyber_poly_tomont == ama_kyber_poly_tomont_neon,
          "the kyber_poly_tomont slot holds the NEON kernel");
    CHECK(dt->kyber_poly_normalize == ama_kyber_poly_normalize_neon,
          "the kyber_poly_normalize slot holds the NEON kernel");
    /* The SVE2 tier puts its own kernels in these three. */
    CHECK(dt->kyber_poly_add != NULL && dt->kyber_poly_sub != NULL &&
              dt->kyber_poly_reduce != NULL,
          "the kyber_poly_add, _sub and _reduce slots hold a kernel");
    if (ama_get_dispatch_info()->kyber < AMA_IMPL_SVE2) {
        CHECK(dt->kyber_poly_add == ama_kyber_poly_add_neon &&
                  dt->kyber_poly_sub == ama_kyber_poly_sub_neon &&
                  dt->kyber_poly_reduce == ama_kyber_poly_reduce_neon,
              "and below the SVE2 tier the kernel in each is the NEON one");
    }
}

static void check_reduce_tomont_normalize(void) {
    static int16_t in[N], out[N];
    long bad_reduce = 0, bad_tomont = 0, bad_steps = 0, bad_mod = 0, in_domain = 0;
    int block, rotation, j;

    for (rotation = 0; rotation < 8; rotation++) {
        for (block = 0; block < 65536 / N; block++) {
            fill_sweep(in, block, rotation);

            memcpy(out, in, sizeof(out));
            ama_kyber_poly_reduce_neon(out);
            for (j = 0; j < N; j++) {
                bad_reduce += (out[j] != barrett(in[j]));
            }

            memcpy(out, in, sizeof(out));
            ama_kyber_poly_tomont_neon(out);
            for (j = 0; j < N; j++) {
                bad_tomont += (out[j] != mont((int32_t)1353 * in[j]));
            }

            ama_kyber_poly_normalize_neon(out, in);
            for (j = 0; j < N; j++) {
                /* add q if negative, subtract q, add q if negative */
                int16_t c = in[j];
                c = (int16_t)(c + ((c >> 15) & Q));
                c = (int16_t)(c - Q);
                c = (int16_t)(c + ((c >> 15) & Q));
                bad_steps += (out[j] != c);
                if (in[j] >= -Q && in[j] <= 2 * Q - 1) {
                    bad_mod += (out[j] != mod_q(in[j]));
                    in_domain++;
                }
            }
        }
    }
    CHECK(bad_reduce == 0,
          "Barrett: %ld of 524288 checks (65536 inputs at each of 8 lane positions) differ from the scalar "
          "reduction", bad_reduce);
    CHECK(bad_tomont == 0,
          "to-Montgomery: %ld of 524288 checks (65536 inputs at each of 8 lane positions) differ from "
          "montgomery_reduce(1353 * a)", bad_tomont);
    CHECK(bad_steps == 0,
          "normalise: %ld of 524288 checks (65536 inputs at each of 8 lane positions) differ from the "
          "three scalar steps", bad_steps);
    CHECK(bad_mod == 0 && in_domain == 8L * 3 * Q,
          "normalise: %ld of the %ld inputs in [-q, 2q-1] differ from a mod q", bad_mod,
          in_domain);

    /* in place, as poly_tobytes and the compressors call it */
    fill_sweep(in, 243, 3);     /* -3328 .. -3073: negative coefficients */
    ama_kyber_poly_normalize_neon(out, in);
    ama_kyber_poly_normalize_neon(in, in);
    CHECK(memcmp(in, out, sizeof(in)) == 0, "normalise: writing over the input gives the same");
}

static void check_add_sub(void) {
    static int16_t a[N], b[N], r[N], keep[N];
    long bad_add = 0, bad_sub = 0, bad_alias = 0;
    int it, j;

    for (it = 0; it < 4096; it++) {
        for (j = 0; j < N; j++) {
            a[j] = (int16_t)prng();
            b[j] = (int16_t)prng();
        }
        if (it < 4) {
            /* the four corners, in every lane */
            for (j = 0; j < N; j++) {
                a[j] = (it & 1) ? INT16_MAX : INT16_MIN;
                b[j] = (it & 2) ? INT16_MAX : INT16_MIN;
            }
        }
        ama_kyber_poly_add_neon(r, a, b);
        for (j = 0; j < N; j++) {
            bad_add += (r[j] != (int16_t)(uint16_t)((uint16_t)a[j] + (uint16_t)b[j]));
        }
        ama_kyber_poly_sub_neon(r, a, b);
        for (j = 0; j < N; j++) {
            bad_sub += (r[j] != (int16_t)(uint16_t)((uint16_t)a[j] - (uint16_t)b[j]));
        }
        if (it < 64) {
            ama_kyber_poly_add_neon(r, a, b);
            memcpy(keep, a, sizeof(keep));
            ama_kyber_poly_add_neon(keep, keep, b);     /* r == a */
            bad_alias += (memcmp(keep, r, sizeof(r)) != 0);
            memcpy(keep, b, sizeof(keep));
            ama_kyber_poly_add_neon(keep, a, keep);     /* r == b */
            bad_alias += (memcmp(keep, r, sizeof(r)) != 0);
            ama_kyber_poly_sub_neon(r, a, b);
            memcpy(keep, a, sizeof(keep));
            ama_kyber_poly_sub_neon(keep, keep, b);
            bad_alias += (memcmp(keep, r, sizeof(r)) != 0);
            memcpy(keep, b, sizeof(keep));
            ama_kyber_poly_sub_neon(keep, a, keep);
            bad_alias += (memcmp(keep, r, sizeof(r)) != 0);
        }
    }
    CHECK(bad_add == 0, "add: %ld of %d coefficients differ from the wrapping sum", bad_add,
          4096 * N);
    CHECK(bad_sub == 0, "subtract: %ld of %d coefficients differ from the wrapping difference",
          bad_sub, 4096 * N);
    CHECK(bad_alias == 0, "add, subtract: %ld of 256 calls that write over an operand differ",
          bad_alias);
}

/* FIPS 203 Algorithm 12 on one pair of degree-one polynomials, in the
 * Montgomery arithmetic the scalar basemul uses. */
static void basemul_ref(int16_t r[2], const int16_t a[2], const int16_t b[2], int16_t zeta) {
    r[0] = mont((int32_t)a[1] * b[1]);
    r[0] = mont((int32_t)r[0] * zeta);
    r[0] = (int16_t)(r[0] + mont((int32_t)a[0] * b[0]));
    r[1] = mont((int32_t)a[0] * b[1]);
    r[1] = (int16_t)(r[1] + mont((int32_t)a[1] * b[0]));
}

static void check_pointwise(void) {
    static int16_t a[N], b[N], r[N], want[N], zetas[128];
    /* 2^-16 mod q: what one Montgomery reduction multiplies by. */
    const int64_t rinv = 169;
    long bad = 0, bad_mod = 0, bad_alias = 0;
    int it, i, j;

    for (it = 0; it < 6000; it++) {
        const int reduced = (it % 3) == 0;

        /* A table of this file's own: the kernel is given its zetas, and is
         * right for any, so a new one each time. */
        for (j = 0; j < 128; j++) {
            zetas[j] = (int16_t)((int)(prng() % (2 * Q - 1)) - (Q - 1));
        }
        for (j = 0; j < N; j++) {
            if (reduced) {
                a[j] = (int16_t)((int)(prng() % (2 * Q + 1)) - Q);
                b[j] = (int16_t)((int)(prng() % (2 * Q + 1)) - Q);
            } else {
                a[j] = (int16_t)prng();
                b[j] = (int16_t)prng();
                /* -32768 * -32768 is the one product the kernel saturates,
                 * and no caller forms it (file comment). */
                a[j] = (int16_t)(a[j] == INT16_MIN ? -INT16_MAX : a[j]);
                b[j] = (int16_t)(b[j] == INT16_MIN ? -INT16_MAX : b[j]);
            }
        }
        if (it == 1 || it == 2) {
            for (j = 0; j < N; j++) {
                a[j] = (int16_t)((j & 1) == (it & 1) ? INT16_MAX : -INT16_MAX);
                b[j] = (int16_t)((j & 2) ? INT16_MAX : -INT16_MAX);
            }
        }

        for (i = 0; i < N / 4; i++) {
            basemul_ref(want + 4 * i, a + 4 * i, b + 4 * i, zetas[64 + i]);
            basemul_ref(want + 4 * i + 2, a + 4 * i + 2, b + 4 * i + 2,
                        (int16_t)(-zetas[64 + i]));
        }
        ama_kyber_poly_pointwise_neon(r, a, b, zetas);
        for (j = 0; j < N; j++) {
            bad += (r[j] != want[j]);
        }
        if (reduced) {
            /* (a0 + a1 X)(b0 + b1 X) mod (X^2 - zeta), times 2^-16 */
            for (i = 0; i < N / 2; i++) {
                const int64_t z = (i & 1) ? -zetas[64 + i / 2] : zetas[64 + i / 2];
                const int64_t a0 = a[2 * i], a1 = a[2 * i + 1];
                const int64_t b0 = b[2 * i], b1 = b[2 * i + 1];
                /* the zeta product is reduced twice, so it carries 2^-32 */
                const int64_t c0 = mod_q(mod_q(a1 * b1 * rinv) * z * rinv + a0 * b0 * rinv);
                const int64_t c1 = mod_q((a0 * b1 + a1 * b0) * rinv);
                bad_mod += (mod_q(r[2 * i]) != c0) + (mod_q(r[2 * i + 1]) != c1);
            }
        }
        if (it < 64) {
            static int16_t keep[N];
            memcpy(keep, a, sizeof(keep));
            ama_kyber_poly_pointwise_neon(keep, keep, b, zetas);
            bad_alias += (memcmp(keep, r, sizeof(r)) != 0);
        }
    }
    CHECK(bad == 0,
          "base multiply: %ld of %d coefficients differ from the five scalar Montgomery "
          "products", bad, 6000 * N);
    CHECK(bad_mod == 0,
          "base multiply: %ld of %d coefficients of reduced operands differ from the product "
          "mod (X^2 - zeta), times 2^-16", bad_mod, 2000 * N);
    CHECK(bad_alias == 0, "base multiply: %ld of 64 calls that write over an operand differ",
          bad_alias);
}

/* FIPS 203 Algorithm 8 for eta = 2, one bit at a time. */
static void cbd2_ref(int16_t r[N], const uint8_t buf[128]) {
    int i;
    for (i = 0; i < N; i++) {
        int x = 0, y = 0, k;
        for (k = 0; k < 2; k++) {
            x += (buf[(4 * i + k) / 8] >> ((4 * i + k) % 8)) & 1;
            y += (buf[(4 * i + 2 + k) / 8] >> ((4 * i + 2 + k) % 8)) & 1;
        }
        r[i] = (int16_t)(x - y);
    }
}

static void check_cbd2(void) {
    static int16_t r[N], want[N];
    static uint8_t buf[128];
    long bad_sweep = 0, bad_random = 0;
    int value, shift, it, j;

    /* Every octet value at every position: 128 octets take the 256 values
     * twice over as the pattern shifts through all 128 positions. */
    for (shift = 0; shift < 128; shift++) {
        for (value = 0; value < 256; value += 128) {
            for (j = 0; j < 128; j++) {
                buf[(j + shift) % 128] = (uint8_t)(value + j);
            }
            cbd2_ref(want, buf);
            ama_kyber_cbd2_neon(r, buf);
            for (j = 0; j < N; j++) {
                bad_sweep += (r[j] != want[j]);
            }
        }
    }
    for (it = 0; it < 4096; it++) {
        for (j = 0; j < 128; j++) {
            buf[j] = (uint8_t)prng();
        }
        cbd2_ref(want, buf);
        ama_kyber_cbd2_neon(r, buf);
        for (j = 0; j < N; j++) {
            bad_random += (r[j] != want[j]);
        }
    }
    CHECK(bad_sweep == 0,
          "CBD2: %ld coefficients differ from FIPS 203 Algorithm 8 with every octet value at "
          "every position", bad_sweep);
    CHECK(bad_random == 0, "CBD2: %ld of %d coefficients of random buffers differ", bad_random,
          4096 * N);
}

/* kyber_ntt_scalar and kyber_invntt_scalar of src/c/ama_kyber.c, statement
 * for statement.  The conversions to int16_t wrap, as the library's do. */
static void ntt_ref(int16_t r[N], const int16_t zetas[128]) {
    unsigned len, start, j, k = 1;
    for (len = 128; len >= 2; len >>= 1) {
        for (start = 0; start < N; start = j + len) {
            const int16_t zeta = zetas[k++];
            for (j = start; j < start + len; j++) {
                const int16_t t = mont((int32_t)zeta * r[j + len]);
                r[j + len] = (int16_t)(r[j] - t);
                r[j] = (int16_t)(r[j] + t);
            }
        }
    }
    for (j = 0; j < N; j++) {
        r[j] = barrett(r[j]);
    }
}

static void invntt_ref(int16_t r[N], const int16_t zetas[128]) {
    unsigned len, start, j, k = 127;
    for (len = 2; len <= 128; len <<= 1) {
        for (start = 0; start < N; start = j + len) {
            const int16_t zeta = zetas[k--];
            for (j = start; j < start + len; j++) {
                const int16_t t = r[j];
                r[j] = barrett((int16_t)(t + r[j + len]));
                r[j + len] = mont((int32_t)zeta * (r[j + len] - t));
            }
        }
    }
    for (j = 0; j < N; j++) {
        r[j] = barrett(mont((int32_t)1441 * r[j]));
    }
}

static long transform_diff(const int16_t in[N], const int16_t zetas[128], long *outside) {
    static int16_t want[N], got[N];
    long bad = 0;
    int i;

    memcpy(want, in, sizeof(want));
    memcpy(got, in, sizeof(got));
    ntt_ref(want, zetas);
    ama_kyber_ntt_neon(got, zetas);
    for (i = 0; i < N; i++) {
        bad += want[i] != got[i];
        *outside += got[i] < 0 || got[i] > Q;
    }
    memcpy(want, in, sizeof(want));
    memcpy(got, in, sizeof(got));
    invntt_ref(want, zetas);
    ama_kyber_invntt_neon(got, zetas);
    for (i = 0; i < N; i++) {
        bad += want[i] != got[i];
        *outside += got[i] < 0 || got[i] > Q;
    }
    return bad;
}

static void check_transforms(void) {
    static int16_t in[N], zetas[128];
    long bad_random = 0, bad_extreme = 0, outside = 0;
    int trial, run, phase, i;

    for (trial = 0; trial < 2048; trial++) {
        /* A table of this file's own, as for the base multiplication: the
         * kernels are given their zetas, and equal the scalar loops for any
         * zeta but -32768. */
        for (i = 0; i < 128; i++) {
            zetas[i] = (int16_t)((int)(prng() % (2 * Q - 1)) - (Q - 1));
        }
        for (i = 0; i < N; i++) {
            in[i] = (int16_t)(uint16_t)prng();
        }
        bad_random += transform_diff(in, zetas, &outside);
    }

    /* The two extremes in runs of 1, 2, 4, ... 128, starting with either:
     * at the layer that pairs coefficients `run` apart every difference is
     * 65535 or -65535, which is what no 16-bit subtraction holds. */
    for (run = 1; run <= 128; run <<= 1) {
        for (phase = 0; phase < 2; phase++) {
            for (i = 0; i < N; i++) {
                in[i] = (((i / run) + phase) & 1) ? INT16_MAX : INT16_MIN;
            }
            bad_extreme += transform_diff(in, zetas, &outside);
        }
    }

    CHECK(bad_random == 0,
          "transforms: %ld of %d coefficients differ from the scalar loops (coefficients "
          "over all of int16, 2048 zeta tables)",
          bad_random, 2 * 2048 * N);
    CHECK(bad_extreme == 0,
          "transforms: %ld of %d coefficients differ on runs of -32768 and 32767",
          bad_extreme, 2 * 16 * N);
    CHECK(outside == 0, "transforms: %ld coefficients left outside [0, q]", outside);
}

int main(void) {
    printf("===========================================\n");
    printf("ML-KEM NEON kernels against the scalar loops and FIPS 203\n");
    printf("===========================================\n");

    check_wiring();
    check_reduce_tomont_normalize();
    check_add_sub();
    check_pointwise();
    check_cbd2();
    check_transforms();

    printf("\n%s: %d failure(s)\n", failures ? "FAILED" : "PASSED", failures);
    return failures ? 1 : 0;
}

#else /* no NEON kernels in this build */

int main(void) {
    printf("SKIP: this build has no ML-KEM NEON kernels (not AArch64, or "
           "AMA_ENABLE_NEON=OFF)\n");
    return 77;
}

#endif
