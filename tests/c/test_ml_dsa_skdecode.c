/* Copyright (C) 2025-2026 Steel Security Advisors LLC */
/* SPDX-License-Identifier: Apache-2.0 */
/**
 * An ML-DSA private key with a coefficient of s1 or s2 outside [-eta, eta]
 * is refused by every entry point that decodes one (FIPS 204 Algorithm 25,
 * skDecode), on all three parameter sets.
 *
 * WHY THIS FILE EXISTS
 *
 * `dil_polyeta_unpack` in src/c/ama_dilithium.c accumulates a range verdict
 * over the 256 coefficients of each secret polynomial, and the signer, the
 * private-key check and the public-key derivation each refuse the key when
 * it is set.  On 2026-12-05 the accumulator's term was put behind the
 * optimiser barrier (a compiler had made a branch on a secret coefficient of
 * it), and the mutation run that followed replaced the term with zero -- a
 * gate that never fires -- and no test in tests/c failed.  The gate was
 * executed on every key and constrained by nothing: the suite only ever gave
 * it well-formed keys.
 *
 * WHAT IT CHECKS
 *
 * For each parameter set, a key pair from a fixed seed, then for s1 and s2,
 * their first and last polynomial, and ten coefficients of each (the first
 * four, the last four and two between: the gate takes four to a step where
 * it is SSE2, and a lane it dropped would be a quarter of every key), every
 * encoding the field can hold that is out of range (5, 6, 7 of three bits
 * for eta = 2; 9 to 15 of four bits for eta = 4):
 *
 *   ama_ml_dsa_privkey_check         AMA_ERROR_INVALID_PARAM
 *   ama_ml_dsa_pubkey_from_privkey   AMA_ERROR_INVALID_PARAM, output untouched
 *   ama_ml_dsa_sign_hedged           AMA_ERROR_INVALID_PARAM, output untouched
 *   ama_ml_dsa_sign_ctx              AMA_ERROR_INVALID_PARAM, output untouched
 *
 * and, at the same positions, an in-range value that differs from the
 * key's own: the check then answers AMA_ERROR_VERIFY_FAILED, so the two
 * verdicts -- malformed, and well-formed but inconsistent -- are told apart
 * and the rows above cannot pass on a check that refuses every changed key.
 *
 * LABELS (AGENTS.md section 6.4)
 *
 * The refusal rows are PINs: with the accumulator's term replaced by zero
 * the private-key check answers VERIFY_FAILED for them and both signers
 * sign.  The term has two halves, c > eta and c < -eta.  Only the second is
 * reachable: the decoder computes eta minus an unsigned field, which is at
 * most eta whatever the field holds.  Deleting the first half fails no row
 * here and can fail none anywhere; it is a second statement of the range,
 * not a guard, and is recorded as such (CHANGELOG, 2026-12-05).
 */

#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "ama_cryptography.h"
#include "../../src/c/internal/ama_testing_exports.h"

typedef struct {
    ama_ml_dsa_param_set_t ps;
    const char *name;
    unsigned k, l, eta;
} sk_layout;

/* FIPS 204 Table 1.  The secret-key length each row implies is checked
 * against the library's own figure before any case runs. */
static const sk_layout LAYOUTS[] = {
    { AMA_ML_DSA_44, "ML-DSA-44", 4, 4, 2 },
    { AMA_ML_DSA_65, "ML-DSA-65", 6, 5, 4 },
    { AMA_ML_DSA_87, "ML-DSA-87", 8, 7, 2 },
};

#define MAX_PK  2592
#define MAX_SK  4896
#define MAX_SIG 4627
#define N_COEFFS 256u
#define S1_OFFSET (32u + 32u + 64u) /* rho, K, tr */
#define T0_POLY_BYTES 416u
#define CANARY 0xA5

static int failures = 0;

#define CHECK(cond, ...)                         \
    do {                                         \
        if (!(cond)) {                           \
            printf("FAIL: " __VA_ARGS__);        \
            printf("\n");                        \
            failures++;                          \
        }                                        \
    } while (0)

static uint8_t pk[MAX_PK], sk[MAX_SK], bad_sk[MAX_SK];
static uint8_t out_pk[MAX_PK], sig[MAX_SIG];

static unsigned field_bits(const sk_layout *L) { return L->eta == 2 ? 3u : 4u; }
static size_t poly_bytes(const sk_layout *L) { return N_COEFFS * field_bits(L) / 8u; }

/* The packed field of coefficient `c` of the polynomial that starts at
 * `poly` (SimpleBitPack, little-endian bit order). */
static unsigned get_field(const sk_layout *L, const uint8_t *poly, unsigned c) {
    const unsigned w = field_bits(L);
    unsigned b, v = 0;
    for (b = 0; b < w; b++) {
        const unsigned bit = c * w + b;
        v |= (((unsigned)poly[bit / 8] >> (bit % 8)) & 1u) << b;
    }
    return v;
}

static void set_field(const sk_layout *L, uint8_t *poly, unsigned c, unsigned value) {
    const unsigned w = field_bits(L);
    unsigned b;
    for (b = 0; b < w; b++) {
        const unsigned bit = c * w + b;
        poly[bit / 8] = (uint8_t)((poly[bit / 8] & ~(1u << (bit % 8))) |
                                  (((value >> b) & 1u) << (bit % 8)));
    }
}

static int all_canary(const uint8_t *p, size_t n) {
    size_t i;
    for (i = 0; i < n; i++) {
        if (p[i] != CANARY) return 0;
    }
    return 1;
}

static unsigned refused = 0, inconsistent = 0;

static void case_position(const sk_layout *L, const char *vec, size_t poly_off, unsigned poly,
                          unsigned c) {
    static const uint8_t msg[4] = { 'a', 'm', 'a', '!' };
    const size_t sk_len = ama_ml_dsa_secret_key_bytes(L->ps);
    const size_t pk_len = ama_ml_dsa_public_key_bytes(L->ps);
    const size_t sig_len = ama_ml_dsa_signature_bytes(L->ps);
    const unsigned own = get_field(L, sk + poly_off, c);
    const unsigned limit = 1u << field_bits(L);
    unsigned v;

    for (v = 0; v < limit; v++) {
        size_t n;
        ama_error_t rc;

        if (v == own) continue;
        memcpy(bad_sk, sk, sk_len);
        set_field(L, bad_sk + poly_off, c, v);
        if (get_field(L, bad_sk + poly_off, c) != v) {
            CHECK(0, "%s %s[%u] coefficient %u: the test wrote field %u and read back %u",
                  L->name, vec, poly, c, v, get_field(L, bad_sk + poly_off, c));
            return;
        }
        rc = ama_ml_dsa_privkey_check(L->ps, bad_sk);
        if (v <= 2u * L->eta) {
            /* In range, and not the key's own value: well-formed, inconsistent. */
            CHECK(rc == AMA_ERROR_VERIFY_FAILED,
                  "%s %s[%u] coefficient %u, in-range field %u: privkey_check returned %d, "
                  "expected VERIFY_FAILED", L->name, vec, poly, c, v, (int)rc);
            inconsistent++;
            continue;
        }
        CHECK(rc == AMA_ERROR_INVALID_PARAM,
              "%s %s[%u] coefficient %u, field %u (coefficient %d): privkey_check returned %d, "
              "expected INVALID_PARAM", L->name, vec, poly, c, v, (int)L->eta - (int)v, (int)rc);

        memset(out_pk, CANARY, pk_len);
        rc = ama_ml_dsa_pubkey_from_privkey(L->ps, bad_sk, out_pk);
        CHECK(rc == AMA_ERROR_INVALID_PARAM && all_canary(out_pk, pk_len),
              "%s %s[%u] coefficient %u, field %u: pubkey_from_privkey returned %d "
              "(output %s)", L->name, vec, poly, c, v, (int)rc,
              all_canary(out_pk, pk_len) ? "untouched" : "WRITTEN");

        memset(sig, CANARY, sig_len);
        n = sig_len;
        rc = ama_ml_dsa_sign_hedged(L->ps, sig, &n, msg, sizeof(msg), NULL, 0, bad_sk);
        CHECK(rc == AMA_ERROR_INVALID_PARAM && all_canary(sig, sig_len),
              "%s %s[%u] coefficient %u, field %u: sign_hedged returned %d (output %s)",
              L->name, vec, poly, c, v, (int)rc,
              all_canary(sig, sig_len) ? "untouched" : "WRITTEN");

        memset(sig, CANARY, sig_len);
        n = sig_len;
        rc = ama_ml_dsa_sign_ctx(L->ps, sig, &n, msg, sizeof(msg), NULL, 0, bad_sk);
        CHECK(rc == AMA_ERROR_INVALID_PARAM && all_canary(sig, sig_len),
              "%s %s[%u] coefficient %u, field %u: sign_ctx returned %d (output %s)",
              L->name, vec, poly, c, v, (int)rc,
              all_canary(sig, sig_len) ? "untouched" : "WRITTEN");
        refused++;
    }
}

int main(void) {
    static const unsigned COEFFS[] = { 0, 1, 2, 3, 126, 129, 252, 253, 254, 255 };
    size_t n;

    printf("===========================================\n");
    printf("ML-DSA skDecode range gate (FIPS 204 Algorithm 25)\n");
    printf("===========================================\n");
    for (n = 0; n < sizeof(LAYOUTS) / sizeof(LAYOUTS[0]); n++) {
        const sk_layout *L = &LAYOUTS[n];
        const size_t pb = poly_bytes(L);
        const size_t s2_offset = S1_OFFSET + L->l * pb;
        const size_t expect = s2_offset + L->k * pb + L->k * T0_POLY_BYTES;
        const int before = failures;
        const unsigned positions = 4u * (unsigned)(sizeof(COEFFS) / sizeof(COEFFS[0]));
        uint8_t xi[32];
        size_t c;

        refused = 0;
        inconsistent = 0;
        CHECK(ama_ml_dsa_secret_key_bytes(L->ps) == expect,
              "%s: layout table gives a %zu-octet secret key, the library %zu", L->name, expect,
              ama_ml_dsa_secret_key_bytes(L->ps));
        if (ama_ml_dsa_secret_key_bytes(L->ps) != expect) continue;
        memset(xi, (int)(0x51 + n), sizeof(xi));
        if (ama_ml_dsa_keypair_from_seed(L->ps, xi, pk, sk) != AMA_SUCCESS) {
            CHECK(0, "%s: keypair from seed", L->name);
            continue;
        }
        CHECK(ama_ml_dsa_privkey_check(L->ps, sk) == AMA_SUCCESS,
              "%s: the unmodified key passes the check", L->name);

        /* The gate is four coefficients to a step where it is SSE2, so each
         * lane of the first and the last step is tried, and two in between. */
        for (c = 0; c < sizeof(COEFFS) / sizeof(COEFFS[0]); c++) {
            case_position(L, "s1", S1_OFFSET, 0, COEFFS[c]);
            case_position(L, "s1", S1_OFFSET + (L->l - 1) * pb, L->l - 1, COEFFS[c]);
            case_position(L, "s2", s2_offset, 0, COEFFS[c]);
            case_position(L, "s2", s2_offset + (L->k - 1) * pb, L->k - 1, COEFFS[c]);
        }

        /* Every position has limit - (2*eta + 1) out-of-range fields and
         * 2*eta in-range ones that are not the key's own. */
        CHECK(refused == positions * ((1u << field_bits(L)) - (2u * L->eta + 1u)) &&
                  inconsistent == positions * 2u * L->eta,
              "%s: %u out-of-range and %u in-range fields were tried, not the %u and %u "
              "the layout has", L->name, refused, inconsistent,
              positions * ((1u << field_bits(L)) - (2u * L->eta + 1u)), positions * 2u * L->eta);
        printf("%s: %s (eta = %u): %u out-of-range fields refused by four entry points, "
               "%u in-range changes answered VERIFY_FAILED\n",
               failures == before ? "PASS" : "FAIL", L->name, L->eta, refused, inconsistent);
    }
    printf("\n%s: %d failure(s)\n", failures ? "FAILED" : "PASSED", failures);
    return failures ? 1 : 0;
}
