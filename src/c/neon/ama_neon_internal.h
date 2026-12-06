/* Copyright (C) 2025-2026 Steel Security Advisors LLC */
/* SPDX-License-Identifier: Apache-2.0 */
/**
 * @file ama_neon_internal.h
 * @brief Internal prototypes for the hand-written AArch64 NEON SIMD kernels.
 *
 * This header is PRIVATE to src/c/neon/, to the dispatch layer and to the
 * C tests that pin individual kernels.  It is NOT installed and is never
 * exposed to library consumers; every symbol declared here is a
 * runtime-dispatch implementation detail.
 *
 * It is the NEON counterpart of src/c/avx2/ama_avx2_internal.h and exists
 * for the same two reasons.
 *
 * 1. `-Wmissing-prototypes` is a project-wide flag (CMakeLists.txt) and
 *    `-Werror=missing-prototypes` in the strict-warnings gate.  Every NEON
 *    entry point was defined without a prior declaration, so each one
 *    produced a warning at its definition — 25 of them across the eight
 *    files here.  None was ever reported, because the strict-warnings gate
 *    runs on x86-64 only, where these translation units compile to an empty
 *    `#else` typedef.  The gate's claim ("no warnings beyond the two
 *    documented extension classes") was true of the one
 *    architecture it built, and the AArch64 build it never ran was carrying
 *    the exact class the gate makes fatal.
 *
 * 2. The prototypes were being re-transcribed by hand at each consumer:
 *    `src/c/dispatch/ama_dispatch.c` declared its own `extern` block,
 *    `src/c/ama_sha256.c` declared `ama_sha256_compress_neon` again, and
 *    `tests/c/test_sha256_neon_kat.c` a third time.  These are raw
 *    `uint8_t[]` / `uint32_t[]` buffer signatures whose addresses are then
 *    stored in a dispatch table: a signature that drifts between the
 *    definition and one of its transcriptions is not a compile error, it is
 *    undefined behaviour at the indirect call.  One declaration, included by
 *    both the definition and every consumer, makes that drift impossible.
 *
 * Every name declared below has external linkage because another
 * translation unit reaches it — the dispatch table in
 * src/c/dispatch/ama_dispatch.c, src/c/ama_sha256.c, src/c/sve2/ama_sha3_sve2.c,
 * or a C test through the static test archive — with one exception:
 * ama_chacha20_block_x4_neon, whose only caller is ama_chacha20_block_x8_neon
 * in the same file.  None of them is part of the shared library's ABI: every
 * one is named in the `local:` block of cmake/ama_exports.map, from which the
 * macOS unexported-symbols list is also generated.  A NEON kernel with no
 * caller is removed rather than kept for a future wiring; the Kyber,
 * Dilithium and SHA-256 notes below record the ones that were.
 *
 * (This paragraph used to say that uncalled routines were declared here
 * rather than made `static` because making them static "would remove symbols
 * from the shipped shared library — an ABI change".  That was false twice
 * over: the version script had localised every NEON name, so none was ever
 * exported, and the routines it defended have since been deleted as dead
 * code.)
 */

#ifndef AMA_NEON_INTERNAL_H
#define AMA_NEON_INTERNAL_H

#include <stddef.h>
#include <stdint.h>

#include "ama_cryptography.h"
#include "../internal/ama_simd_clear_regs.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Every kernel below exists only on AArch64; on other targets the defining
 * translation units collapse to a placeholder typedef and the dispatcher
 * never references these names.  Declaring them unconditionally would be
 * harmless but misleading. */
#if defined(__aarch64__) || defined(_M_ARM64)

/* The NEON tier is little-endian only, and this guard makes that fail
 * CLOSED for the whole tier.  It used to be enforced per-file, in
 * ama_aes_gcm_neon.c alone, and that guard's advice —
 * -DAMA_FORCE_NO_ARM_CRYPTO=ON — produced a build that still compiled and
 * dispatch-wired every OTHER NEON kernel, including a ChaCha20 kernel
 * that serialized its keystream host-order (silently wrong ciphertext on
 * aarch64_be for every message >= 512 bytes; fixed since, but never
 * validated on big-endian hardware: no CI lane builds aarch64_be).  A
 * kernel tier whose correctness on an ordering has never been executed
 * does not get installed on that ordering.  -DAMA_ENABLE_NEON=OFF is the
 * escape hatch that is actually correct: it removes the tier entirely and
 * every primitive uses its endianness-neutral portable path. */
#if defined(__AARCH64EB__) || (defined(__BYTE_ORDER__) && __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__)
#error "ama_neon_internal.h: the NEON kernel tier is little-endian only and has never been validated on big-endian AArch64; configure with -DAMA_ENABLE_NEON=OFF to build the portable paths instead"
#endif

/* ============================================================================
 * SHA-3 / Keccak — dispatch-facing
 * ============================================================================ */
AMA_SIMD_CLEAR_REGS void        ama_keccak_f1600_neon(uint64_t state[25]);

/* ============================================================================
 * Kyber (ML-KEM)
 *
 * Every kernel here is dispatch-facing.  The whole-polynomial loops and the
 * base multiplication are kernels on this tier because the portable source
 * is compiled without the SIMD register file (-mgeneral-regs-only), so no
 * vectoriser makes NEON of its scalar loops any more; src/c/neon/
 * ama_kyber_neon.c has what that cost before they were written.  (Until
 * 2026-12-05 this comment said the NEON tier reached that arithmetic
 * "through the compiler's auto-vectorisation of the scalar int16 loops",
 * which the option had made untrue.)
 * ============================================================================ */
AMA_SIMD_CLEAR_REGS void ama_kyber_ntt_neon(int16_t poly[256], const int16_t zetas[128]);
AMA_SIMD_CLEAR_REGS void ama_kyber_invntt_neon(int16_t poly[256], const int16_t zetas[128]);
AMA_SIMD_CLEAR_REGS void ama_kyber_poly_pointwise_neon(int16_t r[256], const int16_t a[256],
                                                       const int16_t b[256],
                                                       const int16_t zetas[128]);
AMA_SIMD_CLEAR_REGS void ama_kyber_poly_add_neon(int16_t r[256], const int16_t a[256],
                                                 const int16_t b[256]);
AMA_SIMD_CLEAR_REGS void ama_kyber_poly_sub_neon(int16_t r[256], const int16_t a[256],
                                                 const int16_t b[256]);
AMA_SIMD_CLEAR_REGS void ama_kyber_poly_reduce_neon(int16_t poly[256]);
AMA_SIMD_CLEAR_REGS void ama_kyber_poly_tomont_neon(int16_t poly[256]);
AMA_SIMD_CLEAR_REGS void ama_kyber_poly_normalize_neon(int16_t out[256], const int16_t in[256]);
AMA_SIMD_CLEAR_REGS void ama_kyber_cbd2_neon(int16_t poly[256], const uint8_t buf[128]);

/* ============================================================================
 * Dilithium (ML-DSA)
 *
 * Every kernel here is dispatch-facing.  The whole-polynomial loops are
 * kernels on this tier for the reason the ML-KEM ones are (above).  The
 * poly_add, poly_sub and power2round helpers that once sat here unwired
 * were removed as dead code, the power2round one being incorrect as well
 * (it failed the FIPS 204 reconstruction); what replaces them was written
 * against the scalar forms and FIPS 204's definitions and is held to both
 * (tests/c/test_ml_dsa_rounding.c, tests/c/test_dilithium_neon_equiv.c).
 * ============================================================================ */
AMA_SIMD_CLEAR_REGS void ama_dilithium_ntt_neon(int32_t poly[256], const int32_t zetas[256]);
AMA_SIMD_CLEAR_REGS void ama_dilithium_invntt_neon(int32_t poly[256], const int32_t zetas[256]);
AMA_SIMD_CLEAR_REGS void ama_dilithium_poly_pointwise_neon(int32_t r[256],
                                       const int32_t a[256],
                                       const int32_t b[256]);
AMA_SIMD_CLEAR_REGS void ama_dilithium_poly_add_neon(int32_t c[256], const int32_t a[256],
                                                     const int32_t b[256]);
AMA_SIMD_CLEAR_REGS void ama_dilithium_poly_sub_neon(int32_t c[256], const int32_t a[256],
                                                     const int32_t b[256]);
AMA_SIMD_CLEAR_REGS void ama_dilithium_poly_reduce_neon(int32_t a[256]);
AMA_SIMD_CLEAR_REGS void ama_dilithium_poly_caddq_neon(int32_t a[256]);
AMA_SIMD_CLEAR_REGS int ama_dilithium_poly_chknorm_neon(const int32_t a[256], int32_t bound);
AMA_SIMD_CLEAR_REGS void ama_dilithium_poly_power2round_neon(int32_t a1[256], int32_t a0[256],
                                                             const int32_t a[256]);
AMA_SIMD_CLEAR_REGS void ama_dilithium_poly_decompose_neon(int32_t a1[256], int32_t a0[256],
                                                           const int32_t a[256],
                                                           int32_t gamma2);
AMA_SIMD_CLEAR_REGS void ama_dilithium_poly_use_hint_neon(int32_t w[256], const int32_t v[256],
                                                          const uint8_t flags[256],
                                                          int32_t gamma2);

/* ============================================================================
 * AES-256-GCM — ARMv8 Crypto Extensions kernel
 * ============================================================================ */
/* Defined only when the ARM Crypto Extensions are available to the compiler
 * (see the AMA_HAVE_NEON_CRYPTO_EXT_IMPL block in CMakeLists.txt).  Declared
 * under the same condition so a build that cannot define them cannot
 * accidentally reference them either — that mismatch is what made every MSVC
 * ARM64 build fail to link. */
#ifdef AMA_HAVE_NEON_CRYPTO_EXT_IMPL
AMA_SIMD_CLEAR_REGS void ama_aes256_gcm_encrypt_neon(const uint8_t *plaintext, size_t plaintext_len,
                                 const uint8_t *aad, size_t aad_len,
                                 const uint8_t key[32], const uint8_t nonce[12],
                                 uint8_t *ciphertext, uint8_t tag[16]);
AMA_SIMD_CLEAR_REGS ama_error_t ama_aes256_gcm_decrypt_neon(const uint8_t *ciphertext,
                                        size_t ciphertext_len,
                                        const uint8_t *aad, size_t aad_len,
                                        const uint8_t key[32],
                                        const uint8_t nonce[12],
                                        const uint8_t tag[16],
                                        uint8_t *plaintext);
#endif /* AMA_HAVE_NEON_CRYPTO_EXT_IMPL */

/* ============================================================================
 * ChaCha20
 *
 * The x8 form is dispatch-facing.  The x4 form is the four-block kernel it is
 * built from: ama_chacha20_block_x8_neon calls it twice, for blocks
 * [counter, counter+3] and [counter+4, counter+7].  (This note used to call
 * it a two-block building block that nothing calls.)
 * ============================================================================ */
AMA_SIMD_CLEAR_REGS void ama_chacha20_block_x4_neon(const uint8_t key[32],
                                const uint8_t nonce[12],
                                uint32_t counter,
                                uint8_t out[256]);
AMA_SIMD_CLEAR_REGS void ama_chacha20_block_x8_neon(const uint8_t key[32],
                                const uint8_t nonce[12],
                                uint32_t counter,
                                uint8_t out[512]);

/* ============================================================================
 * Argon2 BlaMka G function
 * ============================================================================ */
AMA_SIMD_CLEAR_REGS void ama_argon2_g_neon(uint64_t out[128],
                       const uint64_t x[128],
                       const uint64_t y[128]);

/* ============================================================================
 * SHA-256 / SPHINCS+ (SLH-DSA)
 *
 * ama_sha256_compress_neon is consumed by src/c/ama_sha256.c and pinned by
 * tests/c/test_sha256_neon_kat.c; both used to re-declare it by hand.  The
 * ama_sphincs_wots_chain_neon helper once declared beside it is gone: no
 * caller, no test, and a block layout (addr[0] only, never addr[6]) that
 * matched neither FIPS 205 F nor the scalar reference in
 * tests/c/test_sphincs_simd_equiv.c.
 * ============================================================================ */
AMA_SIMD_CLEAR_REGS void ama_sha256_compress_neon(uint32_t state[8], const uint8_t block[64]);


#endif /* __aarch64__ || _M_ARM64 */

#ifdef __cplusplus
}
#endif

#endif /* AMA_NEON_INTERNAL_H */
