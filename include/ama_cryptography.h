/* Copyright (C) 2025-2026 Steel Security Advisors LLC */
/* SPDX-License-Identifier: Apache-2.0 */
/**
 * @file ama_cryptography.h
 * @brief AMA Cryptography - Core C API for Post-Quantum Cryptography
 * @version 5.0.0
 * @author Andrew E. A., Steel Security Advisors LLC
 * @date 2026-04-25
 *
 * High-performance C implementation of quantum-resistant cryptographic primitives.
 */

#ifndef AMA_CRYPTOGRAPHY_H
#define AMA_CRYPTOGRAPHY_H

#ifdef __cplusplus
extern "C" {
#endif

#include <stddef.h>
#include <stdint.h>

/* DLL export/import macro for Windows.
 *
 * When compiling the library itself (shared or static), AMA_API is either
 * __declspec(dllexport) or empty.  Only external consumers of the shared
 * DLL get __declspec(dllimport).
 *
 * AMA_EXPORTS_FROM_DEF is set by CMakeLists.txt for the MinGW shared build,
 * where the export table is stated by a generated module-definition file
 * instead (cmake/generate_pe_def.cmake).  It has to make AMA_API EMPTY rather
 * than merely adding the .def, because GNU ld UNIONS a .def with whatever
 * carries __declspec(dllexport) -- measured: a .def naming one of two
 * dllexport'd functions exports both.  That union is how
 * `ama_hmac_sha256.part.0` reached the ABI: GCC propagates the attribute from
 * a public entry point to the clones its interprocedural passes create, so no
 * linker flag can take it back off.  With nothing marked, the .def is the sole
 * authority and a clone cannot appear in it, because nothing declares one.
 * MSVC is unaffected and keeps dllexport: it emits no such clones. */
/* AMA_CLEAR_REGS: while the library itself is compiled, every exported
 * function clears every call-clobbered register on return
 * (zero_call_used_regs("all"): the general registers but the return value,
 * %xmm0-15 and the x87 stack on x86-64; x0-x18 on AArch64, where the portable
 * sources compile with -mgeneral-regs-only and cannot name a SIMD register,
 * so each NEON and SVE2 kernel clears its own on return instead:
 * AMA_SIMD_CLEAR_REGS, src/c/internal/ama_simd_clear_regs.h), whatever its
 * callees and libc left there.  On x86-64 that is the low 128 bits of
 * sixteen registers and no more: the rest of %ymm0-15 is cleared by the
 * VZEROUPPER each AVX kernel ends with, and %zmm16-31 by the AVX-512 kernel
 * itself (the same header), because this attribute reaches neither.  A
 * compiler that is not optimising emits no such VZEROUPPER, and one makes a
 * libc memcpy call, whose AVX-512 form copies through %ymm16-31, of a
 * structure assignment; so every secret-handling entry point also clears
 * all of it once more as it leaves, with what the CPU was detected to have
 * (AMA_REGS_WIPE, src/c/internal/ama_stack_wipe.h, GCC and Clang).  The
 * attribute's clearing runs at the function's own
 * return, so the library is built without sibling calls (CMakeLists.txt):
 * a public function ending in a tail call would leave through its callee's
 * return instead, uncleared.  A secret left in one is not in
 * memory yet, but the next save of the register file puts it there, where
 * nothing scrubs it: the lazy-binding trampoline (_dl_runtime_resolve_xsavec),
 * a signal frame, a ucontext switch.  Measured 2026-11-08: PBKDF2-SHA512,
 * Argon2id and the plaintext of all three AEADs were left in vector registers
 * by the public call, and the HKDF-SHA3-256 output reached the stack that way
 * under CPython 3.12 (tests/c/test_register_residue.c pins every row).  GCC
 * 11+ and clang 15+; a compiler without the attribute (MSVC) gets the
 * declaration unchanged, and so does every consumer, which defines none of
 * the three macros below. */
#if (defined(AMA_BUILDING_SHARED) || defined(AMA_BUILDING_STATIC) || \
     defined(AMA_TESTING_MODE)) && defined(__has_attribute)
  #if __has_attribute(zero_call_used_regs)
    #define AMA_CLEAR_REGS __attribute__((zero_call_used_regs("all")))
  #endif
#endif
#ifndef AMA_CLEAR_REGS
  #define AMA_CLEAR_REGS
#endif

#if defined(_WIN32) || defined(_WIN64)
  #if defined(AMA_BUILDING_SHARED) && defined(AMA_EXPORTS_FROM_DEF)
    #define AMA_API AMA_CLEAR_REGS  /* exports stated by the generated .def */
  #elif defined(AMA_BUILDING_SHARED)
    #define AMA_API __declspec(dllexport) AMA_CLEAR_REGS
  #elif defined(AMA_BUILDING_STATIC) || defined(AMA_TESTING_MODE)
    #define AMA_API AMA_CLEAR_REGS  /* static library or test build — no dllimport */
  #else
    #define AMA_API __declspec(dllimport)
  #endif
#else
  #define AMA_API AMA_CLEAR_REGS
#endif

/* ============================================================================
 * VERSION INFORMATION
 * ============================================================================ */

#define AMA_CRYPTOGRAPHY_VERSION_MAJOR 5
#define AMA_CRYPTOGRAPHY_VERSION_MINOR 0
#define AMA_CRYPTOGRAPHY_VERSION_PATCH 0
#define AMA_CRYPTOGRAPHY_VERSION_STRING "5.0.0"

/* ============================================================================
 * ALGORITHM IDENTIFIERS
 * ============================================================================ */

typedef enum {
    AMA_ALG_ML_DSA_65 = 0,    /**< CRYSTALS-Dilithium (ML-DSA-65) */
    AMA_ALG_KYBER_1024 = 1,   /**< CRYSTALS-Kyber (Kyber-1024) */
    AMA_ALG_SPHINCS_256F = 2, /**< SPHINCS+-256f */
    AMA_ALG_ED25519 = 3,      /**< Ed25519 (classical) */
    AMA_ALG_HYBRID = 4        /**< Hybrid: Ed25519 + ML-DSA-65, both components
                                   over the message bound to AMA_HYBRID_SIG_DOMAIN
                                   (format v2, byte-compatible with the Python
                                   HybridSignatureProvider).  Keys and signatures
                                   are the Ed25519 part followed by the ML-DSA-65
                                   part; see AMA_HYBRID_*_BYTES. */
} ama_algorithm_t;

/* ============================================================================
 * ERROR CODES
 * ============================================================================ */

typedef enum {
    AMA_SUCCESS = 0,
    AMA_ERROR_INVALID_PARAM = -1,
    AMA_ERROR_MEMORY = -2,
    AMA_ERROR_CRYPTO = -3,
    AMA_ERROR_VERIFY_FAILED = -4,
    AMA_ERROR_NOT_IMPLEMENTED = -5,
    AMA_ERROR_TIMING_ATTACK = -6,
    AMA_ERROR_SIDE_CHANNEL = -7,
    AMA_ERROR_OVERFLOW = -8,
    /**< Agent-instance binding policy refused the request (see
     *   "AGENT-INSTANCE BINDING" below).  Distinct from
     *   AMA_ERROR_INVALID_PARAM: the arguments were well-formed, the
     *   *policy* said no. */
    AMA_ERROR_ETHICAL_BINDING = -9
} ama_error_t;

/* ============================================================================
 * KEY SIZES (bytes)
 * ============================================================================ */

/* ML-DSA (FIPS 204) parameter set sizes, Table 2. */
#define AMA_ML_DSA_44_PUBLIC_KEY_BYTES 1312
#define AMA_ML_DSA_44_SECRET_KEY_BYTES 2560
#define AMA_ML_DSA_44_SIGNATURE_BYTES  2420

#define AMA_ML_DSA_65_PUBLIC_KEY_BYTES 1952
#define AMA_ML_DSA_65_SECRET_KEY_BYTES 4032
#define AMA_ML_DSA_65_SIGNATURE_BYTES  3309

#define AMA_ML_DSA_87_PUBLIC_KEY_BYTES 2592
#define AMA_ML_DSA_87_SECRET_KEY_BYTES 4896
#define AMA_ML_DSA_87_SIGNATURE_BYTES  4627

/** Largest key / signature across the supported sets (ML-DSA-87). */
#define AMA_ML_DSA_MAX_PUBLIC_KEY_BYTES 2592
#define AMA_ML_DSA_MAX_SECRET_KEY_BYTES 4896
#define AMA_ML_DSA_MAX_SIGNATURE_BYTES  4627

/**
 * @brief FIPS 204 ML-DSA parameter set selector.
 *
 * Numeric values are stable and form part of the AMA ABI.  They are the
 * FIPS 204 set numbers rather than a dense index, so a mis-passed integer is
 * far more likely to be rejected than to select the wrong set.
 */
typedef enum {
    AMA_ML_DSA_44 = 44,  /**< ML-DSA-44, NIST category 2 */
    AMA_ML_DSA_65 = 65,  /**< ML-DSA-65, NIST category 3 */
    AMA_ML_DSA_87 = 87   /**< ML-DSA-87, NIST category 5 */
} ama_ml_dsa_param_set_t;

/* Kyber-1024 */
#define AMA_KYBER_1024_PUBLIC_KEY_BYTES 1568
#define AMA_KYBER_1024_SECRET_KEY_BYTES 3168
#define AMA_KYBER_1024_CIPHERTEXT_BYTES 1568
#define AMA_KYBER_1024_SHARED_SECRET_BYTES 32

/* ML-KEM (FIPS 203) parameter set sizes, Table 3.
 *
 * The AMA_KYBER_1024_* names above are the pre-3.5.0 spelling of the
 * ML-KEM-1024 row and are retained verbatim for ABI and source compatibility;
 * they are #define'd to the same values, not merely "equal by convention". */
#define AMA_ML_KEM_512_PUBLIC_KEY_BYTES   800
#define AMA_ML_KEM_512_SECRET_KEY_BYTES  1632
#define AMA_ML_KEM_512_CIPHERTEXT_BYTES   768

#define AMA_ML_KEM_768_PUBLIC_KEY_BYTES  1184
#define AMA_ML_KEM_768_SECRET_KEY_BYTES  2400
#define AMA_ML_KEM_768_CIPHERTEXT_BYTES  1088

#define AMA_ML_KEM_1024_PUBLIC_KEY_BYTES 1568
#define AMA_ML_KEM_1024_SECRET_KEY_BYTES 3168
#define AMA_ML_KEM_1024_CIPHERTEXT_BYTES 1568

/** The shared secret is 32 octets for every ML-KEM parameter set. */
#define AMA_ML_KEM_SHARED_SECRET_BYTES     32
/** Largest public key / ciphertext across the supported sets (ML-KEM-1024). */
#define AMA_ML_KEM_MAX_PUBLIC_KEY_BYTES  1568
#define AMA_ML_KEM_MAX_SECRET_KEY_BYTES  3168
#define AMA_ML_KEM_MAX_CIPHERTEXT_BYTES  1568

/**
 * @brief FIPS 203 ML-KEM parameter set selector.
 *
 * Numeric values are stable and form part of the AMA ABI.  They are the
 * security-category numbers rather than a dense index so that a mis-passed
 * integer is far more likely to be rejected than to select the wrong set.
 */
typedef enum {
    AMA_ML_KEM_512  = 512,   /**< ML-KEM-512,  NIST category 1 */
    AMA_ML_KEM_768  = 768,   /**< ML-KEM-768,  NIST category 3 */
    AMA_ML_KEM_1024 = 1024   /**< ML-KEM-1024, NIST category 5 */
} ama_ml_kem_param_set_t;

/* SPHINCS+-256f (legacy aliases for SLH-DSA-SHA2-256f-simple) */
#define AMA_SPHINCS_256F_PUBLIC_KEY_BYTES 64
#define AMA_SPHINCS_256F_SECRET_KEY_BYTES 128
#define AMA_SPHINCS_256F_SIGNATURE_BYTES 49856

/* SLH-DSA parameter set sizes (FIPS 205 Table 2) */
#define AMA_SLHDSA_SHA2_256F_PUBLIC_KEY_BYTES 64
#define AMA_SLHDSA_SHA2_256F_SECRET_KEY_BYTES 128
#define AMA_SLHDSA_SHA2_256F_SIGNATURE_BYTES  49856

#define AMA_SLHDSA_SHAKE_128S_PUBLIC_KEY_BYTES 32
#define AMA_SLHDSA_SHAKE_128S_SECRET_KEY_BYTES 64
#define AMA_SLHDSA_SHAKE_128S_SIGNATURE_BYTES  7856

/**
 * @brief FIPS 205 SLH-DSA parameter set selector.
 *
 * Numeric values are stable and form part of the AMA ABI.
 */
typedef enum {
    AMA_SLHDSA_SHA2_256F  = 0,  /**< SLH-DSA-SHA2-256f-simple, NIST L5 */
    AMA_SLHDSA_SHAKE_128S = 1   /**< SLH-DSA-SHAKE-128s,        NIST L1 */
} ama_slhdsa_param_set_t;

/* Ed25519 */
#define AMA_ED25519_PUBLIC_KEY_BYTES 32
#define AMA_ED25519_SECRET_KEY_BYTES 64
#define AMA_ED25519_SIGNATURE_BYTES 64
/* The expanded signing form ama_ed25519_expand_secret_key produces:
 * a(32) || prefix(32) || A(32) || tag(32).  See the function's contract. */
#define AMA_ED25519_EXPANDED_KEY_BYTES 128
#define AMA_ED25519_EXPANDED_PUBLIC_KEY_OFFSET 64

/* ----------------------------------------------------------------------------
 * Hybrid signature (AMA_ALG_HYBRID): Ed25519 + ML-DSA-65, format v2.
 *
 * Both components sign the message bound to one domain string, so neither
 * half is a valid standalone signature over the raw message and no standalone
 * signature can be spliced in under key reuse.  Ed25519 (RFC 8032 pure, no
 * context parameter) signs 0x00 || len(domain) || domain || M explicitly;
 * ML-DSA-65 carries the same domain as its FIPS 204 Sec 5.2 context string,
 * which applies the identical wrapper internally.  The Python
 * HybridSignatureProvider (ama_cryptography/crypto_api.py) uses the same
 * string and wrapper, and tests/test_hybrid_c_interop.py verifies signatures
 * across the two.  The string is part of the signature format: changing it
 * invalidates every existing hybrid signature.
 * ------------------------------------------------------------------------- */
#define AMA_HYBRID_SIG_DOMAIN "AMA-Cryptography/hybrid-sig/v2/Ed25519+ML-DSA-65"
#define AMA_HYBRID_PUBLIC_KEY_BYTES (AMA_ED25519_PUBLIC_KEY_BYTES + AMA_ML_DSA_65_PUBLIC_KEY_BYTES)
#define AMA_HYBRID_SECRET_KEY_BYTES (AMA_ED25519_SECRET_KEY_BYTES + AMA_ML_DSA_65_SECRET_KEY_BYTES)
#define AMA_HYBRID_SIGNATURE_BYTES  (AMA_ED25519_SIGNATURE_BYTES + AMA_ML_DSA_65_SIGNATURE_BYTES)

/* ============================================================================
 * OPAQUE TYPES
 * ============================================================================ */

typedef struct ama_context_t ama_context_t;

/* ============================================================================
 * CONTEXT MANAGEMENT
 * ============================================================================ */

/**
 * @brief Initialize AMA Cryptography context
 * @param algorithm Algorithm to use
 * @return Opaque context pointer, NULL on failure
 */
AMA_API ama_context_t* ama_context_init(ama_algorithm_t algorithm);

/**
 * @brief Free AMA Cryptography context and scrub memory
 * @param ctx Context to free
 */
AMA_API void ama_context_free(ama_context_t* ctx);

/* ============================================================================
 * KEY GENERATION
 * ============================================================================ */

/**
 * @brief Generate a new keypair
 *
 * Generates a cryptographic keypair for the algorithm specified in the context.
 * Supports ML-DSA-65, Kyber-1024, SPHINCS+-256f, Ed25519, and hybrid modes.
 * All algorithms use native implementations (no external PQC dependencies).
 *
 * **Timing.** This dispatcher adds no secret-dependent step of its own; what
 * holds is each algorithm's key generation, measured on the seeded form it
 * reaches by the Memcheck secret-taint gate
 * (`tools/check_ghash_constant_time.py --taint`): Ed25519 by `ed25519-sign`,
 * ML-DSA-65 by `ml-dsa-sign`, ML-KEM-1024 by `ml-kem-keygen` and SLH-DSA by
 * `slhdsa-sign` and `api-surface`.  ML-DSA and ML-KEM key generation do not
 * run in fixed time: FIPS 204 RejBoundedPoly and ExpandA and FIPS 203
 * SampleNTT rejection-sample seed-derived XOF output by construction, and the
 * taint gate holds that nothing but the published rho and the discarded
 * candidates decides a branch or an address.  The "(constant-time)" this
 * brief used to carry was withdrawn on 2026-11-22 for that reason
 * (INVARIANT-16); tools/check_ct_claims.py records the change.
 *
 * @param ctx Initialized context
 * @param public_key Output buffer for public key
 * @param public_key_len Length of public key buffer
 * @param secret_key Output buffer for secret key
 * @param secret_key_len Length of secret key buffer
 * @return AMA_SUCCESS or error code
 */
AMA_API ama_error_t ama_keypair_generate(
    ama_context_t* ctx,
    uint8_t* public_key,
    size_t public_key_len,
    uint8_t* secret_key,
    size_t secret_key_len
);

/* ============================================================================
 * SIGNATURE OPERATIONS
 * ============================================================================ */

/**
 * @brief Sign a message
 *
 * Signs a message using the algorithm specified in the context.
 * Supports ML-DSA-65, SPHINCS+-256f, and Ed25519 natively.
 *
 * **Timing.** Not every algorithm this dispatches to signs in fixed time, so
 * the function claims nothing of the kind for itself.  ML-DSA-65 signing is
 * INVARIANT-12's one carve-out: the FIPS 204 rejection loop makes the attempt
 * count, and so the running time, a function of the key and the message
 * (CONSTANT_TIME_VERIFICATION.md, "Rejection sampling and what these gates
 * cannot cover"); the `ml-dsa-sign` taint gate holds that nothing else
 * derived from the key decides a branch or an address.  Ed25519 signing is
 * held by the `ed25519-sign` count and taint gates and SLH-DSA signing by the
 * `slhdsa-sign` taint gate.  The "(constant-time)" this brief used to carry
 * was false for ML-DSA-65 and was withdrawn on 2026-11-22 (INVARIANT-16).
 *
 * ML-DSA-65 and SPHINCS+-256f sign under the EMPTY FIPS 204 / FIPS 205
 * context: the signature is the one ama_dilithium_sign() / ama_sphincs_sign()
 * produce. Before 5.0.0 both signed the raw message (INVARIANT-50), so a 4.x
 * signature from this function does not verify with 5.x ama_verify().
 *
 * @param ctx Initialized context
 * @param message Message to sign
 * @param message_len Length of message
 * @param secret_key Secret key
 * @param secret_key_len Length of secret key
 * @param signature Output buffer for signature
 * @param signature_len Pointer to signature length (in/out)
 * @return AMA_SUCCESS or error code
 */
AMA_API ama_error_t ama_sign(
    ama_context_t* ctx,
    const uint8_t* message,
    size_t message_len,
    const uint8_t* secret_key,
    size_t secret_key_len,
    uint8_t* signature,
    size_t* signature_len
);

/**
 * @brief Verify a signature
 *
 * Verifies a signature using the algorithm specified in the context.
 * Supports ML-DSA-65, SPHINCS+-256f, and Ed25519 natively.
 *
 * **Timing.** Every input -- message, signature, public key -- is public, so
 * verification carries no timing obligation and is not constant time:
 * Ed25519 verification is variable-time by design (RFC 8032 sec. 5.1.7; its
 * dudect lane is info-only), as ama_ed25519_batch_verify and
 * ama_secp256k1_ecdsa_verify already state.  The "(constant-time)" this brief
 * used to carry described no property of the code and was withdrawn on
 * 2026-11-22 (INVARIANT-16).
 *
 * ML-DSA-65 and SPHINCS+-256f verify under the EMPTY FIPS 204 / FIPS 205
 * context, as ama_dilithium_verify() / ama_sphincs_verify() do; a signature
 * made by a 4.x ama_sign() is rejected with AMA_ERROR_VERIFY_FAILED
 * (INVARIANT-50).
 *
 * @param ctx Initialized context
 * @param message Message to verify
 * @param message_len Length of message
 * @param signature Signature to verify
 * @param signature_len Length of signature
 * @param public_key Public key
 * @param public_key_len Length of public key
 * @return AMA_SUCCESS if valid, AMA_ERROR_VERIFY_FAILED if invalid
 */
AMA_API ama_error_t ama_verify(
    ama_context_t* ctx,
    const uint8_t* message,
    size_t message_len,
    const uint8_t* signature,
    size_t signature_len,
    const uint8_t* public_key,
    size_t public_key_len
);

/* ============================================================================
 * KEY ENCAPSULATION (Kyber-1024)
 * ============================================================================ */

/**
 * @brief Encapsulate a shared secret
 *
 * Performs KEM encapsulation using Kyber-1024 (ML-KEM-1024).
 * Generates a random shared secret and ciphertext using the recipient's public key.
 * Uses native implementation (FIPS 203 compliant).
 *
 * @param ctx Initialized context (must be Kyber-1024)
 * @param public_key Recipient's public key
 * @param public_key_len Length of public key
 * @param ciphertext Output buffer for ciphertext
 * @param ciphertext_len Pointer to ciphertext length (in/out)
 * @param shared_secret Output buffer for shared secret
 * @param shared_secret_len Length of shared secret buffer
 * @return AMA_SUCCESS or error code
 */
AMA_API ama_error_t ama_kem_encapsulate(
    ama_context_t* ctx,
    const uint8_t* public_key,
    size_t public_key_len,
    uint8_t* ciphertext,
    size_t* ciphertext_len,
    uint8_t* shared_secret,
    size_t shared_secret_len
);

/**
 * @brief Decapsulate a shared secret
 *
 * Performs KEM decapsulation using Kyber-1024 (ML-KEM-1024).
 * Recovers the shared secret from ciphertext using the recipient's secret key.
 * Uses implicit rejection for IND-CCA2 security (FIPS 203 compliant).
 *
 * @param ctx Initialized context (must be Kyber-1024)
 * @param ciphertext Ciphertext to decapsulate
 * @param ciphertext_len Length of ciphertext
 * @param secret_key Recipient's secret key
 * @param secret_key_len Length of secret key
 * @param shared_secret Output buffer for shared secret
 * @param shared_secret_len Length of shared secret buffer
 * @return AMA_SUCCESS or error code
 */
AMA_API ama_error_t ama_kem_decapsulate(
    ama_context_t* ctx,
    const uint8_t* ciphertext,
    size_t ciphertext_len,
    const uint8_t* secret_key,
    size_t secret_key_len,
    uint8_t* shared_secret,
    size_t shared_secret_len
);

/* ============================================================================
 * CONSTANT-TIME UTILITIES
 * ============================================================================ */

/**
 * @brief Constant-time memory comparison
 * @param a First buffer
 * @param b Second buffer
 * @param len Length to compare
 * @return 0 if equal, non-zero otherwise (timing-safe)
 */
AMA_API int ama_consttime_memcmp(const void* a, const void* b, size_t len);

/**
 * @brief Secure memory scrubbing
 * @param ptr Memory to scrub
 * @param len Length to scrub
 */
AMA_API void ama_secure_memzero(void* ptr, size_t len);

/**
 * @brief Fill a caller-owned buffer from the operating system's CSPRNG.
 *
 * The library's own entropy source -- getrandom(2) on Linux, getentropy(3) on
 * macOS, BCryptGenRandom on Windows, a character-device-checked /dev/urandom
 * elsewhere -- exposed so a caller can draw secret material straight into
 * memory it controls and later scrubs with ama_secure_memzero(), with no
 * intermediate copy.  Blocks until the OS pool is initialised.  Output is
 * all-or-nothing: on any failure the whole buffer is zeroed before return,
 * so a partial draw never escapes.
 *
 * Defined in builds with AMA_USE_NATIVE_PQC=ON (the default and the Python
 * package's configuration), alongside the primitives that draw from it.
 *
 * @param buf Output buffer (may be NULL only when len is 0)
 * @param len Number of bytes to write
 * @return AMA_SUCCESS; AMA_ERROR_INVALID_PARAM for NULL with len > 0;
 *         AMA_ERROR_CRYPTO if the OS source fails (buf is then all zero).
 */
AMA_API ama_error_t ama_random_bytes(uint8_t *buf, size_t len);

/* ============================================================================
 * CONSTANT-TIME BASE64 / BASE64URL (RFC 4648 §4, §5)
 * ============================================================================
 *
 * Private keys are serialised as PEM (Base64) and JWK (unpadded Base64url).
 * A table-driven codec indexes its alphabet by each secret 6-bit group, and
 * its reverse table by each secret character: memory addresses that depend on
 * the key (INVARIANT-12 rule 4).  This codec has no tables; the instructions
 * it retires and the addresses it touches depend only on the lengths.
 * Decoding is strict and canonical -- alphabet, padding and the RFC 4648 §3.5
 * zero pad bits are all enforced, so one octet string has exactly one
 * accepted encoding -- and every check runs over the whole input before the
 * verdict is taken.
 */

/** Base64 variant. */
typedef enum {
    AMA_BASE64_STANDARD_PADDED = 1, /**< RFC 4648 §4, '+' '/', '=' padding (PEM) */
    AMA_BASE64_URL_UNPADDED = 2     /**< RFC 4648 §5, '-' '_', no padding (JWK, RFC 7515 §2) */
} ama_base64_variant_t;

/**
 * @brief Length of the encoding of @p bin_len octets.
 * @return The encoded length; 0 for an unknown variant or a length whose
 *         encoding does not fit in size_t (and for bin_len 0).
 */
AMA_API size_t ama_base64_encoded_len(size_t bin_len, ama_base64_variant_t variant);

/**
 * @brief Encode @p in, in constant time with respect to its contents.
 *
 * @param out     Output characters (not NUL-terminated); may be NULL only
 *                when the encoding is empty
 * @param out_cap Capacity of @p out; at least ama_base64_encoded_len()
 * @param in      Input octets; may be NULL only when @p in_len is 0
 * @param in_len  Number of input octets
 * @param variant AMA_BASE64_STANDARD_PADDED or AMA_BASE64_URL_UNPADDED
 * @param out_len Output: characters written (0 on any refusal)
 * @return AMA_SUCCESS, or AMA_ERROR_INVALID_PARAM for a NULL argument, an
 *         unknown variant, or @p out_cap too small (nothing is written)
 */
AMA_API ama_error_t ama_base64_encode(char *out, size_t out_cap,
                                      const uint8_t *in, size_t in_len,
                                      ama_base64_variant_t variant,
                                      size_t *out_len);

/**
 * @brief Decode @p in strictly, in constant time with respect to its contents.
 *
 * Refuses a character outside the variant's alphabet, padding that is not
 * exactly the length's own (any padding at all for the unpadded variant),
 * non-zero pad bits, and a length no octet string encodes to.  A refused
 * decode zeroes every octet it wrote.
 *
 * @param out     Output octets; may be NULL only when the decoding is empty
 * @param out_cap Capacity of @p out; at least 3 * (in_len / 4) + 2 suffices
 * @param in      Input characters (no whitespace); may be NULL only when
 *                @p in_len is 0
 * @param in_len  Number of input characters
 * @param variant AMA_BASE64_STANDARD_PADDED or AMA_BASE64_URL_UNPADDED
 * @param out_len Output: octets written (0 on any refusal)
 * @return AMA_SUCCESS, or AMA_ERROR_INVALID_PARAM
 */
AMA_API ama_error_t ama_base64_decode(uint8_t *out, size_t out_cap,
                                      const char *in, size_t in_len,
                                      ama_base64_variant_t variant,
                                      size_t *out_len);

/** Bytes of dead stack `ama_secure_stack_wipe()` clears. */
#define AMA_STACK_WIPE_BYTES 4096u

/**
 * @brief Zero the dead stack a just-returned primitive left behind.
 *
 * `ama_secure_memzero()` scrubs the buffers a function names; it cannot reach
 * the copies an optimizing compiler spills of them.  The shipped AES-GCM
 * hardware kernels are the measured case: they scrub their `rk[15]` key
 * schedule at exit, and gcc had already hoisted the round keys into separate
 * unscrubbed stack slots — including the two that, for AES-256, are the raw
 * key.  This function extends the stack over that region and zeroes
 * `AMA_STACK_WIPE_BYTES` of it.
 *
 * Call it from the frame that called the primitive, immediately after it
 * returns, so the wipe lands where the primitive's frame was.  It is a
 * backstop for compiler-made copies, not a substitute for scrubbing named
 * buffers, and it clears only what is BELOW the current frame — never the
 * caller's own locals.
 *
 * The library's own secret-handling entry points need no such call.  Each
 * one clears the stack it used before it returns, to a depth measured for
 * its family (src/c/internal/ama_stack_wipe.h has the table and what it was
 * measured on).  This function is for a caller's own code that handled a
 * secret below the current frame.
 *
 * Six leaf helpers clear nothing, because they make no call and every call
 * of a helper that small would pay for a wipe: ama_consttime_memcmp,
 * ama_consttime_copy, ama_consttime_swap, ama_consttime_lookup,
 * ama_secure_memzero and ama_aes_sbox_consttime.  In an optimised build
 * they store nothing of their input (tests/c/test_stack_scrub.c holds each
 * to that).  In an unoptimised build a compiler keeps every argument in the
 * function's own frame, three of them take their secret by value (the swap
 * condition, the lookup index, the S-box input), and input-dependent bytes
 * stay in that frame when those three return: one, three and three,
 * measured 2026-11-10 and again 2026-12-06 with gcc 13.3 and no -O, where
 * the other three left none.  Their rows are not judged in such a build.
 *
 * STACK REQUIREMENT.  An entry point clears its family's depth whether or
 * not a given call wrote that far, so that depth is the stack the entry
 * point needs below it.  In an optimised build it runs from 1 KiB (Base64,
 * Ascon-Hash256) through 4 KiB (the AEADs, SHA-512, X25519) and 16 KiB
 * (Ed25519, the NIST curves, Argon2id's own frames, the X25519 batch entry
 * point, whose opt-in four-way kernel is deeper) to 44 KiB for ML-KEM,
 * 76 KiB for ML-DSA key generation and 172 KiB for ML-DSA signing.  A
 * thread that calls ML-DSA signing needs a stack larger than the 128 KiB
 * some C libraries give a thread by default; it needed more than that
 * before the depth was cleared as well (154,479 bytes measured).
 * tests/c/test_pq_parser_stack.c holds the three post-quantum figures under
 * the budgets it states.
 */
AMA_API void ama_secure_stack_wipe(void);

/**
 * @brief HMAC-SHA-256 (RFC 2104 / FIPS 198-1) over one message.
 *
 * Declared here because the Python layer resolves it through ctypes, so it
 * is part of the shipped ABI whether or not it was ever written down — and
 * the export map now localises every other internal `ama_*` symbol, which
 * would have taken this one with it.  A zero-length key is permitted (RFC
 * 2104); `key` may then be NULL.
 *
 * Contract violation: the function has no error channel, so a NULL @p key
 * with a non-zero @p key_len, or a NULL @p data with a non-zero @p data_len,
 * calls abort().  It neither dereferences the NULL nor returns, because any
 * value it left in @p out (a zeroed buffer included) is a predictable tag a
 * verifier would compare against.  A NULL @p out writes nothing and returns.
 *
 * @param key      HMAC key (may be NULL when @p key_len is 0)
 * @param key_len  Key length in bytes
 * @param data     Message (may be NULL when @p data_len is 0)
 * @param data_len Message length in bytes
 * @param out      Output: 32-byte tag
 */
AMA_API void ama_hmac_sha256(const uint8_t *key, size_t key_len,
                             const uint8_t *data, size_t data_len,
                             uint8_t out[32]);

/**
 * @brief HMAC-SHA-256 over the concatenation of two buffers.
 *
 * Equivalent to :c:func:`ama_hmac_sha256` over `data1 || data2` without
 * materialising the concatenation.  Same ABI note and the same contract
 * violation as above: a NULL buffer with a non-zero length (@p key, @p data1
 * or @p data2) calls abort().
 */
AMA_API void ama_hmac_sha256_2(const uint8_t *key, size_t key_len,
                               const uint8_t *data1, size_t data1_len,
                               const uint8_t *data2, size_t data2_len,
                               uint8_t out[32]);

/**
 * @brief One-shot SHA-256 (FIPS 180-4): hash @p inlen bytes to 32.
 *
 * Exported because the Python layer binds it (`pqc_backends.native_sha256`).
 * It was exported before this declaration existed — declared `AMA_API` only
 * in the uninstalled `src/c/ama_sha256.h` — so a C consumer had an ABI symbol
 * with no published prototype, and the MinGW `.def`, generated from the
 * installed headers' declarations, could not name it.
 *
 * @param out   Output: 32-byte digest
 * @param in    Message (may be NULL when @p inlen is 0)
 * @param inlen Message length in bytes
 */
AMA_API void ama_sha256(uint8_t *out, const uint8_t *in, size_t inlen);

/**
 * @brief Lock memory pages to prevent swapping to disk, and mark them
 *        non-dumpable (MADV_DONTDUMP where the platform has it).
 *
 * The kernel locks and unlocks whole pages: this call and
 * ama_secure_munlock() act on every page that [ptr, ptr+len) touches,
 * including bytes belonging to neighbouring allocations on a shared page.
 * Buffers from ama_secure_alloc() own their pages and are not affected by
 * anyone else's unlock; for caller-provided memory that shares pages, an
 * unlock of one region unlocks the others on those pages.
 *
 * @param ptr Pointer to memory region
 * @param len Length of memory region
 * @return AMA_SUCCESS or AMA_ERROR_MEMORY
 */
AMA_API ama_error_t ama_secure_mlock(void* ptr, size_t len);

/**
 * @brief Unlock previously locked memory pages.
 * @param ptr Pointer to memory region
 * @param len Length of memory region
 * @return AMA_SUCCESS or AMA_ERROR_MEMORY
 */
AMA_API ama_error_t ama_secure_munlock(void* ptr, size_t len);

/**
 * @brief Allocate a zeroed buffer in a private page-aligned mapping, mark
 *        it non-dumpable, and attempt to lock it into RAM.
 *
 * The buffer owns whole pages (one anonymous mapping per allocation), so
 * locking, the MADV_DONTDUMP advice and ama_secure_free() act on this
 * allocation's pages only and never on a neighbour's.
 *
 * @warning Locking is best-effort and NOT guaranteed: mlock() fails when
 * the allocation would exceed RLIMIT_MEMLOCK (often 64 KiB by default) and
 * this function still returns a usable buffer rather than NULL.  An mlock()
 * failure costs ONLY the lock.  The returned buffer is still (a) zeroed,
 * (b) a private page-aligned mapping of its own, and (c) on platforms with
 * MADV_DONTDUMP (Linux), excluded from core dumps: the advice is applied
 * to the mapping before and independently of the lock attempt, so it does
 * not depend on RLIMIT_MEMLOCK and survives an mlock() failure.  Only
 * (d), "never paged to swap", is lost.  Platforms without MADV_DONTDUMP
 * (Windows, macOS) never had (c).  When the locked property is
 * load-bearing, call ama_secure_mlock() on the returned buffer and act on
 * its return value; that call keeps its own fail-closed contract.
 *
 * @param size Number of bytes to allocate (rounded up to whole pages)
 * @return Pointer to zeroed memory, or NULL on failure
 */
AMA_API void* ama_secure_alloc(size_t size);

/**
 * @brief Free a secure buffer with guaranteed zeroization, munlock and unmap.
 * @param ptr Pointer from ama_secure_alloc
 * @param size The size passed to ama_secure_alloc
 */
AMA_API void ama_secure_free(void* ptr, size_t size);

/**
 * @brief Constant-time conditional swap
 * @param condition Swap if non-zero
 * @param a First buffer
 * @param b Second buffer
 * @param len Length to swap
 */
AMA_API void ama_consttime_swap(int condition, void* a, void* b, size_t len);

/**
 * @brief Constant-time table lookup
 * @param table Table to lookup from
 * @param table_len Number of elements in table
 * @param elem_size Size of each element in bytes
 * @param index Index to lookup (may be secret)
 * @param output Output buffer for selected element
 */
AMA_API void ama_consttime_lookup(
    const void* table,
    size_t table_len,
    size_t elem_size,
    size_t index,
    void* output
);

/**
 * @brief Constant-time conditional copy
 * @param condition Copy if non-zero
 * @param dst Destination buffer
 * @param src Source buffer
 * @param len Length to copy
 */
AMA_API void ama_consttime_copy(int condition, void* dst, const void* src, size_t len);

/* ============================================================================
 * HASHING AND KEY DERIVATION
 * ============================================================================ */

/**
 * @brief SHA3-256 hash (FIPS 202)
 *
 * Computes the SHA3-256 cryptographic hash of the input data.
 * Uses the Keccak-f[1600] sponge construction with rate 136 and capacity 64.
 *
 * @param input Input data
 * @param input_len Length of input
 * @param output Output buffer (32 bytes)
 * @return AMA_SUCCESS or error code
 */
AMA_API ama_error_t ama_sha3_256(
    const uint8_t* input,
    size_t input_len,
    uint8_t* output
);

/**
 * @brief SHA3-512 hash (FIPS 202)
 *
 * Computes the SHA3-512 cryptographic hash of the input data.
 * Uses the Keccak-f[1600] sponge construction with rate 72 and capacity 128.
 * Required by FIPS 203 (ML-KEM) as the G function.
 *
 * @param input Input data
 * @param input_len Length of input
 * @param output Output buffer (64 bytes)
 * @return AMA_SUCCESS or error code
 */
AMA_API ama_error_t ama_sha3_512(
    const uint8_t* input,
    size_t input_len,
    uint8_t* output
);

/**
 * @brief SHA3-384 hash function (FIPS 202)
 *
 * One-shot SHA3-384 (capacity 768, rate 104).  Byte-identical to
 * hashlib.sha3_384(input).digest().  Exported so the Python layer's
 * RFC 3161 digest table is natively backed end to end (INVARIANT-1).
 *
 * @param input Input data (may be NULL iff input_len == 0)
 * @param input_len Length of input
 * @param output Output buffer (48 bytes)
 * @return AMA_SUCCESS or error code
 */
AMA_API ama_error_t ama_sha3_384(
    const uint8_t* input,
    size_t input_len,
    uint8_t* output
);

/**
 * @brief SHAKE128 / SHAKE256 extendable-output functions (FIPS 202)
 *
 * One-shot XOF: absorb `input`, squeeze `output_len` bytes into `output`.
 * SHAKE128 uses rate 168, SHAKE256 rate 136.  Byte-identical to
 * hashlib.shake_128(input).digest(output_len) / shake_256(...).
 *
 * @param input      Input data (may be NULL iff input_len == 0)
 * @param input_len  Input length in bytes
 * @param output     Output buffer of at least output_len bytes
 * @param output_len Desired output length in bytes
 * @return AMA_SUCCESS or an error code
 */
AMA_API ama_error_t ama_shake128(
    const uint8_t* input,
    size_t input_len,
    uint8_t* output,
    size_t output_len
);
AMA_API ama_error_t ama_shake256(
    const uint8_t* input,
    size_t input_len,
    uint8_t* output,
    size_t output_len
);

/* ============================================================================
 * STREAMING SHA3-256 API (init/update/final)
 * Enables hashing of large data streams without loading everything into memory
 * ============================================================================ */

/**
 * @brief SHA3-256 streaming context
 */
typedef struct {
    uint64_t state[25];     /**< Keccak state (1600 bits) */
    uint8_t buffer[168];    /**< Rate buffer (168 bytes max for SHAKE128; 136 for SHA3-256/SHAKE256) */
    size_t buffer_len;      /**< Current bytes in buffer */
    int finalized;          /**< 0 before final(); afterwards the finalizing
                             *   family's rate in bytes (nonzero), so a
                             *   squeeze through a different family's entry
                             *   point is rejected rather than emitting
                             *   another sponge's capacity bytes */
} ama_sha3_ctx;

/**
 * @brief Initialize SHA3-256 streaming context
 *
 * @param ctx Context to initialize
 * @return AMA_SUCCESS or error code
 */
AMA_API ama_error_t ama_sha3_init(ama_sha3_ctx* ctx);

/**
 * @brief Update SHA3-256 with additional data
 *
 * Can be called multiple times to process data in chunks.
 *
 * @param ctx Initialized context
 * @param data Data to absorb
 * @param len Length of data in bytes
 * @return AMA_SUCCESS or error code
 */
AMA_API ama_error_t ama_sha3_update(ama_sha3_ctx* ctx, const uint8_t* data, size_t len);

/**
 * @brief Finalize SHA3-256 and output digest
 *
 * After calling this, the context cannot be used again without re-initializing.
 *
 * @param ctx Context to finalize
 * @param output Output buffer (32 bytes)
 * @return AMA_SUCCESS or error code
 */
AMA_API ama_error_t ama_sha3_final(ama_sha3_ctx* ctx, uint8_t* output);

/* ============================================================================
 * STREAMING SHA3-512 API (init/update/final)
 * Enables incremental hashing of large data streams with SHA3-512
 * Reuses ama_sha3_ctx; rate = 72 bytes fits inside the 168-byte buffer
 * ============================================================================ */

/**
 * @brief Initialize SHA3-512 streaming context
 *
 * @param ctx Context to initialize
 * @return AMA_SUCCESS or error code
 */
AMA_API ama_error_t ama_sha3_512_init(ama_sha3_ctx* ctx);

/**
 * @brief Update SHA3-512 with additional data
 *
 * Can be called multiple times to process data in chunks.
 *
 * @param ctx Initialized context
 * @param data Data to absorb
 * @param len Length of data in bytes
 * @return AMA_SUCCESS or error code
 */
AMA_API ama_error_t ama_sha3_512_update(ama_sha3_ctx* ctx, const uint8_t* data, size_t len);

/**
 * @brief Finalize SHA3-512 and output digest
 *
 * After calling this, the context cannot be used again without re-initializing.
 *
 * @param ctx Context to finalize
 * @param output Output buffer (64 bytes)
 * @return AMA_SUCCESS or error code
 */
AMA_API ama_error_t ama_sha3_512_final(ama_sha3_ctx* ctx, uint8_t* output);

/* ============================================================================
 * STREAMING SHAKE256 API (init/absorb/finalize/squeeze)
 * Enables incremental absorb and multi-block squeeze for SHAKE256 (XOF)
 * Reuses ama_sha3_ctx since SHAKE256 rate = 136 = SHA3-256 rate
 * ============================================================================ */

/**
 * @brief Initialize SHAKE256 incremental context
 */
AMA_API ama_error_t ama_shake256_inc_init(ama_sha3_ctx* ctx);

/**
 * @brief Absorb data into SHAKE256 incremental context
 */
AMA_API ama_error_t ama_shake256_inc_absorb(ama_sha3_ctx* ctx, const uint8_t* data, size_t len);

/**
 * @brief Finalize SHAKE256 absorption (apply padding). Must be called before squeeze.
 */
AMA_API ama_error_t ama_shake256_inc_finalize(ama_sha3_ctx* ctx);

/**
 * @brief Squeeze output bytes from finalized SHAKE256 context. Can be called multiple times.
 */
AMA_API ama_error_t ama_shake256_inc_squeeze(ama_sha3_ctx* ctx, uint8_t* output, size_t outlen);

/* ============================================================================
 * STREAMING SHAKE128 API (init/absorb/finalize/squeeze)
 * Enables incremental absorb and multi-block squeeze for SHAKE128 (XOF)
 * SHAKE128 rate = 168 bytes
 * ============================================================================ */

/**
 * @brief Initialize SHAKE128 incremental context
 */
AMA_API ama_error_t ama_shake128_inc_init(ama_sha3_ctx* ctx);

/**
 * @brief Absorb data into SHAKE128 incremental context
 */
AMA_API ama_error_t ama_shake128_inc_absorb(ama_sha3_ctx* ctx, const uint8_t* data, size_t len);

/**
 * @brief Finalize SHAKE128 absorption (apply padding). Must be called before squeeze.
 */
AMA_API ama_error_t ama_shake128_inc_finalize(ama_sha3_ctx* ctx);

/**
 * @brief Squeeze output bytes from finalized SHAKE128 context. Can be called multiple times.
 */
AMA_API ama_error_t ama_shake128_inc_squeeze(ama_sha3_ctx* ctx, uint8_t* output, size_t outlen);

/**
 * @brief HMAC-SHA3-256 per RFC 2104 using AMA's native SHA3-256 implementation.
 *
 * @param key       Pointer to key bytes
 * @param key_len   Key length in bytes (any length; keys >136 bytes are hashed)
 * @param msg       Pointer to message bytes
 * @param msg_len   Message length in bytes
 * @param out       Output buffer, must be at least 32 bytes
 * @return          AMA_SUCCESS on success, AMA_ERROR_MEMORY on allocation failure
 *
 * INVARIANT-1 compliant: uses only ama_sha3.c — zero external crypto dependencies.
 * Constant-time: output comparison must use ama_consttime_memcmp, not memcmp.
 */
AMA_API ama_error_t ama_hmac_sha3_256(
    const uint8_t *key, size_t key_len,
    const uint8_t *msg, size_t msg_len,
    uint8_t out[32]
);

/**
 * @brief HMAC-SHA-512 (RFC 2104)
 *
 * Computes HMAC using SHA-512 for BIP32 key derivation and general-purpose
 * keyed authentication.
 *
 * @param key       HMAC key
 * @param key_len   Length of key in bytes
 * @param msg       Message to authenticate
 * @param msg_len   Length of message in bytes
 * @param out       Output buffer (must be at least 64 bytes)
 * @return          AMA_SUCCESS on success, AMA_ERROR_INVALID_PARAM if key or out
 *                  is NULL (or msg is NULL with msg_len > 0),
 *                  AMA_ERROR_MEMORY on allocation failure
 *
 * INVARIANT-1 compliant: uses only ama_sha2.h — zero external crypto dependencies.
 */
AMA_API ama_error_t ama_hmac_sha512(
    const uint8_t *key, size_t key_len,
    const uint8_t *msg, size_t msg_len,
    uint8_t out[64]
);

/**
 * @brief HMAC-SHA-384 (RFC 2104 / FIPS 198-1)
 *
 * Computes HMAC using SHA-384 for general-purpose keyed authentication.
 * SHA-384 uses the 128-byte SHA-512 block size, so keys longer than
 * 128 bytes are SHA-384-hashed first per RFC 2104 Section 2.  Output is
 * byte-identical to hmac.new(key, msg, hashlib.sha384).digest().
 *
 * @param key       HMAC key
 * @param key_len   Length of key in bytes
 * @param msg       Message to authenticate
 * @param msg_len   Length of message in bytes
 * @param out       Output buffer (must be at least 48 bytes)
 * @return          AMA_SUCCESS on success, AMA_ERROR_INVALID_PARAM if key or
 *                  out is NULL (or msg is NULL with msg_len > 0)
 *
 * INVARIANT-1 compliant: self-contained SHA-384 — zero external crypto
 * dependencies.
 */
AMA_API ama_error_t ama_hmac_sha384(
    const uint8_t *key, size_t key_len,
    const uint8_t *msg, size_t msg_len,
    uint8_t out[48]
);

/**
 * @brief One-shot SHA-512 (FIPS 180-4 Section 6.4)
 *
 * Byte-identical to hashlib.sha512(input).digest().  Surfaces the in-tree
 * SHA-512 core (internal/ama_sha2.h — the one Ed25519, SLH-DSA-SHA2,
 * HKDF-SHA-512 and HMAC-SHA-384 already run on) to public callers, so the
 * Python layer's FIPS 186-5 hash pairings and RFC 3161 digest table need
 * no stdlib hashlib (INVARIANT-1).  Argument order follows the SHA-3
 * family (input-first, rc-checked), not the older output-first ama_sha256.
 *
 * @param input     Input data (may be NULL iff input_len == 0)
 * @param input_len Input length in bytes
 * @param output    Output buffer (must be at least 64 bytes)
 * @return          AMA_SUCCESS or AMA_ERROR_INVALID_PARAM
 */
AMA_API ama_error_t ama_sha512(
    const uint8_t* input,
    size_t input_len,
    uint8_t* output
);

/**
 * @brief One-shot SHA-384 (FIPS 180-4 Section 6.5)
 *
 * Byte-identical to hashlib.sha384(input).digest().  Shares the SHA-512
 * compression function; differs only in IV and 48-byte truncation.
 *
 * @param input     Input data (may be NULL iff input_len == 0)
 * @param input_len Input length in bytes
 * @param output    Output buffer (must be at least 48 bytes)
 * @return          AMA_SUCCESS or AMA_ERROR_INVALID_PARAM
 */
AMA_API ama_error_t ama_sha384(
    const uint8_t* input,
    size_t input_len,
    uint8_t* output
);

/**
 * @brief PBKDF2-HMAC-SHA256 (NIST SP 800-132 / RFC 8018 Section 5.2)
 *
 * Byte-identical to hashlib.pbkdf2_hmac("sha256", password, salt,
 * iterations, out_len).  Backs the Python key-encryption-key derivation
 * so no KDF is delegated to stdlib hashlib's OpenSSL PBKDF2 (INVARIANT-1).
 * The HMAC key schedule is hoisted out of the iteration loop (two
 * compression passes per iteration, not four).
 *
 * @param password      Password bytes (may be NULL iff password_len == 0)
 * @param password_len  Password length in bytes
 * @param salt          Salt bytes (may be NULL iff salt_len == 0)
 * @param salt_len      Salt length in bytes
 * @param iterations    Iteration count (must be >= 1)
 * @param out           Output buffer for the derived key
 * @param out_len       Derived key length (>= 1, <= (2^32 - 1) * 32)
 * @return              AMA_SUCCESS or AMA_ERROR_INVALID_PARAM
 */
AMA_API ama_error_t ama_pbkdf2_hmac_sha256(
    const uint8_t *password, size_t password_len,
    const uint8_t *salt, size_t salt_len,
    uint32_t iterations,
    uint8_t *out, size_t out_len
);

/**
 * @brief PBKDF2-HMAC-SHA512 (NIST SP 800-132 / RFC 8018 Section 5.2)
 *
 * Byte-identical to hashlib.pbkdf2_hmac("sha512", password, salt,
 * iterations, out_len).  This is the BIP39 seed-derivation KDF
 * (2048 iterations, salt "mnemonic" || passphrase).
 *
 * @param password      Password bytes (may be NULL iff password_len == 0)
 * @param password_len  Password length in bytes
 * @param salt          Salt bytes (may be NULL iff salt_len == 0)
 * @param salt_len      Salt length in bytes
 * @param iterations    Iteration count (must be >= 1)
 * @param out           Output buffer for the derived key
 * @param out_len       Derived key length (>= 1, <= (2^32 - 1) * 64)
 * @return              AMA_SUCCESS or AMA_ERROR_INVALID_PARAM
 */
AMA_API ama_error_t ama_pbkdf2_hmac_sha512(
    const uint8_t *password, size_t password_len,
    const uint8_t *salt, size_t salt_len,
    uint32_t iterations,
    uint8_t *out, size_t out_len
);

/**
 * @brief HKDF key derivation (RFC 5869)
 *
 * Derives key material using HKDF with HMAC-SHA3-256.
 * Implements Extract-then-Expand paradigm for secure key derivation.
 * Maximum output length: 255 * 32 = 8160 bytes.
 *
 * @param salt Salt value (can be NULL for zero-length salt)
 * @param salt_len Length of salt
 * @param ikm Input key material
 * @param ikm_len Length of IKM
 * @param info Context information (can be NULL)
 * @param info_len Length of info
 * @param okm Output key material
 * @param okm_len Desired length of OKM
 * @return AMA_SUCCESS or error code
 */
AMA_API ama_error_t ama_hkdf(
    const uint8_t* salt,
    size_t salt_len,
    const uint8_t* ikm,
    size_t ikm_len,
    const uint8_t* info,
    size_t info_len,
    uint8_t* okm,
    size_t okm_len
);

/**
 * @brief HKDF-SHA-256 / -384 / -512 key derivation (RFC 5869)
 *
 * Extract-then-Expand HKDF using HMAC-SHA-256/384/512 as the PRF — the
 * interoperable KDF variants used by TLS 1.3 (RFC 8446), HPKE (RFC 9180),
 * and most non-AMA stacks (the default ama_hkdf() uses HMAC-SHA3-256).
 * Output is byte-identical to a stdlib hmac+hashlib HKDF reference.
 *
 * @param salt     Optional salt (NULL/zero-length -> HashLen zero bytes per §2.2)
 * @param salt_len Salt length
 * @param ikm      Input key material
 * @param ikm_len  IKM length
 * @param info     Optional context/application info (may be NULL)
 * @param info_len Info length
 * @param okm      Output key material buffer
 * @param okm_len  Desired output length (max 255 * HashLen)
 * @return AMA_SUCCESS, AMA_ERROR_INVALID_PARAM (bad pointer / okm_len too large),
 *         AMA_ERROR_OVERFLOW, or AMA_ERROR_MEMORY
 *
 * INVARIANT-1 compliant: built on the native ama_hmac_sha* primitives.
 */
AMA_API ama_error_t ama_hkdf_sha256(
    const uint8_t* salt, size_t salt_len,
    const uint8_t* ikm, size_t ikm_len,
    const uint8_t* info, size_t info_len,
    uint8_t* okm, size_t okm_len
);
AMA_API ama_error_t ama_hkdf_sha384(
    const uint8_t* salt, size_t salt_len,
    const uint8_t* ikm, size_t ikm_len,
    const uint8_t* info, size_t info_len,
    uint8_t* okm, size_t okm_len
);
AMA_API ama_error_t ama_hkdf_sha512(
    const uint8_t* salt, size_t salt_len,
    const uint8_t* ikm, size_t ikm_len,
    const uint8_t* info, size_t info_len,
    uint8_t* okm, size_t okm_len
);

/* ============================================================================
 * AGENT-INSTANCE BINDING
 * ============================================================================
 *
 * Threat model
 * ------------
 * An autonomous agent that reaches this library wants two things the library
 * has no other reason to hand out: key material that OUTLIVES the agent
 * instance (persistence), and signatures that let a LATER instance treat some
 * blob as authoritative (self-replication, "notes for future versions").
 * Ordinary per-message signing and ephemeral session keys are not that; they
 * are the normal, high-volume, uninteresting case.
 *
 * The binding below separates those two populations at the KDF/signature
 * domain, and refuses to mint the dangerous one without a token that only a
 * human operator can produce.
 *
 * Construction
 * ------------
 * A binding is a fixed-width, canonically-encoded record:
 *
 *   enc(b) = 0x11 || "AMA-AGENT-BIND-v1"           (1 + 17 bytes)
 *          || version || lifetime || capabilities || reserved
 *          || 0x20 || instance_id[32]
 *          || 0x20 || ethical_profile[32]          = 88 bytes total
 *
 * Every length is fixed or explicitly prefixed, so no two distinct bindings
 * share an encoding (the length-prefix discipline used elsewhere in this
 * library for domain separation).
 *
 * enc(b) is folded into HKDF's `info` (ama_hkdf_agent_bound) and hashed into
 * a 32-byte signature context string (ama_agent_binding_context) that callers
 * pass as the ML-DSA / SLH-DSA `ctx` argument; the exact layouts are under
 * "Derivations" below.  Consequence: a key or a
 * signature produced under one binding is cryptographically unrelated to the
 * same input under any other binding, INCLUDING a binding that differs only
 * in its lifetime or capability bits.  An agent cannot relabel ephemeral
 * material as persistent after the fact; it would have to derive it again,
 * which is exactly the call the policy check refuses.
 *
 * Authorization
 * -------------
 * Capabilities in AMA_AGENT_CAP_RESTRICTED_MASK — persistence, self-
 * replication, delegation — and any lifetime other than EPHEMERAL require:
 *
 *   (a) a non-zero `ethical_profile` (SHA3-256 of the operator's authorized
 *       ethical profile document), and
 *   (b) `authorization` = HMAC-SHA3-256(K_auth, 0x01 || enc(b)), verified in
 *       constant time against an authority key K_auth supplied by the caller.
 *
 * K_auth is held by the human-controlled supervisor that issues bindings, not
 * by the agent.  The check is a MAC verification, not a flag test: it recomputes
 * HMAC-SHA3-256(K_auth, 0x01 || enc(b)) using the K_auth the VERIFIER supplies
 * at check time and compares it to `authorization`.  The security property is
 * therefore relative to the verifier's key: against a verifier that supplies
 * the supervisor's real K_auth, an escaped agent cannot present a binding that
 * verifies, because it has enc(b) but not K_auth and so cannot produce the
 * matching tag.
 *
 * This is NOT a claim that the binding is self-proving.  An escaped agent that
 * drives this API can `authorize()` a binding under ITS OWN key and `check()`
 * it under that same key — a self-consistent but empty act: such a binding
 * verifies only against the agent's key, is rejected by any verifier pinning
 * K_auth, and confers nothing.  For a binding that requires authorization the
 * derived key (ama_hkdf_agent_bound) and signing context
 * (ama_agent_binding_context) are keyed by the authority key the caller passes
 * (the binder, below), so the self-authorized binding yields material under
 * the agent's own key, unrelated to what the same binding yields under the
 * supervisor's K_auth — and those values the agent cannot compute, through
 * this library or around it, because it does not hold K_auth.  Holding a
 * genuine `authorization` tag does not help either: the tag is not an input to
 * either derivation, and the binders are MACs under their own sub-domains
 * (0x03, 0x04), so the tag (0x01) cannot stand in for one.  A caller MUST
 * verify a binding under the supervisor's K_auth (never under a key the
 * untrusted producer chose) for the check to mean "the supervisor authorized
 * this".
 *
 * Derivations
 * -----------
 * Both derivations take a 32-byte binder beside enc(b):
 *
 *   ama_hkdf_agent_bound:       info' = enc(b) || binder_kdf || u32be(info_len) || info
 *   ama_agent_binding_context:  ctx   = SHA3-256(0x02 || enc(b) || binder_ctx)
 *
 *   binder_kdf = HMAC-SHA3-256(K_auth, 0x03 || enc(b))   } the binding requires
 *   binder_ctx = HMAC-SHA3-256(K_auth, 0x04 || enc(b))   } authorization
 *   binder_kdf = binder_ctx = 0^32                          otherwise
 *
 * K_auth here is the authority key passed to the derivation, which
 * ama_agent_binding_check() has just verified the tag under.  The binder is
 * what makes K_auth an input to a restricted binding's outputs rather than
 * only to the gate in front of them: without it both outputs are public
 * functions of enc(b), reproducible by anyone who can call ama_hkdf() or
 * ama_sha3_256() directly.  An unrestricted binding has no operator secret;
 * its binder is 32 zero bytes whatever key is passed, so it derives one value
 * rather than one per key argument, and its outputs remain public functions of
 * enc(b) and the caller's inputs — which is what "unrestricted" means.
 *
 * Compatibility.  These are the 5.0.0 layouts.  Every release before 5.0.0
 * derived without a binder for EVERY binding — info' = enc(b) ||
 * u32be(info_len) || info and ctx = SHA3-256(0x02 || enc(b)) — so for the same
 * inputs 5.0.0 produces a different key and a different signature context for
 * all bindings, unrestricted ones included: 4.x-derived keys cannot be
 * re-derived and ML-DSA / SLH-DSA signatures made under a 4.x context do not
 * verify under a 5.0.0 one.  enc(b), its "AMA-AGENT-BIND-v1" label and the
 * authorization tag are unchanged, so nothing in the record tells the two
 * derivations apart; the library version does.
 *
 * Everything here is fail-closed: a NULL argument, a malformed record, a
 * reserved byte that is not zero, an absent authority key, or a tag mismatch
 * all yield AMA_ERROR_ETHICAL_BINDING and no output.  The unrestricted path
 * (EPHEMERAL + non-restricted capabilities) needs no key and no profile, so
 * the hot path stays a plain HKDF call with a longer `info`.
 *
 * Constant-time: ama_agent_binding_check() runs the same instruction
 * sequence for every outcome.  The policy predicates are evaluated with
 * bitwise operators into a single accumulator and the tag comparison always
 * runs over all 32 bytes (ama_consttime_memcmp), so neither *whether* the
 * check failed nor *which* clause failed is distinguishable by timing.
 * ============================================================================ */

/** Wire/struct version of the binding record. */
#define AMA_AGENT_BINDING_VERSION        1u

/** Opaque agent-instance identifier (caller-chosen; 32 bytes). */
#define AMA_AGENT_INSTANCE_ID_BYTES      32u

/** SHA3-256 of the human-authorized ethical profile document. */
#define AMA_ETHICAL_PROFILE_BYTES        32u

/** HMAC-SHA3-256 authorization tag width. */
#define AMA_AGENT_BINDING_TAG_BYTES      32u

/** Canonical encoding width — see enc(b) above. */
#define AMA_AGENT_BINDING_ENCODED_BYTES  88u

/** Width of the derived signature-context string. */
#define AMA_AGENT_BINDING_CONTEXT_BYTES  32u

/**
 * @brief How long material derived under this binding may live.
 *
 * SESSION and PERSISTENT are both "restricted": they outlive a single
 * operation and therefore require operator authorization.
 */
typedef enum {
    AMA_AGENT_LIFETIME_EPHEMERAL  = 0, /**< dies with the operation; unrestricted */
    AMA_AGENT_LIFETIME_SESSION    = 1, /**< survives across calls in one process */
    AMA_AGENT_LIFETIME_PERSISTENT = 2  /**< survives the agent instance */
} ama_agent_lifetime_t;

/* Capability bits.  Unrestricted set first. */
#define AMA_AGENT_CAP_NONE            0x00u
#define AMA_AGENT_CAP_DATA_SIGN       0x01u /**< sign ordinary application data */
#define AMA_AGENT_CAP_KEY_EXCHANGE    0x02u /**< derive KEM/DH session material */
/* Restricted set — operator authorization required. */
#define AMA_AGENT_CAP_PERSISTENCE     0x04u /**< material that outlives the instance */
#define AMA_AGENT_CAP_SELF_REPLICATE  0x08u /**< sign material that authorizes a successor instance */
#define AMA_AGENT_CAP_DELEGATE        0x10u /**< mint bindings for other instances */

/** Capability bits that cannot be exercised without operator authorization. */
#define AMA_AGENT_CAP_RESTRICTED_MASK \
    (AMA_AGENT_CAP_PERSISTENCE | AMA_AGENT_CAP_SELF_REPLICATE | AMA_AGENT_CAP_DELEGATE)

/** Every capability bit this version defines.  Unknown bits are rejected. */
#define AMA_AGENT_CAP_KNOWN_MASK \
    (AMA_AGENT_CAP_DATA_SIGN | AMA_AGENT_CAP_KEY_EXCHANGE | AMA_AGENT_CAP_RESTRICTED_MASK)

/**
 * @brief An agent-instance binding record.
 *
 * Plain data, safe to copy and to serialise via ama_agent_binding_encode().
 * `authorization` is the only field the agent cannot forge.
 */
typedef struct {
    uint8_t version;      /**< AMA_AGENT_BINDING_VERSION */
    uint8_t lifetime;     /**< ama_agent_lifetime_t */
    uint8_t capabilities; /**< bitmask of AMA_AGENT_CAP_* */
    uint8_t reserved;     /**< MUST be zero */
    uint8_t instance_id[AMA_AGENT_INSTANCE_ID_BYTES];
    uint8_t ethical_profile[AMA_ETHICAL_PROFILE_BYTES];  /**< all-zero = absent */
    uint8_t authorization[AMA_AGENT_BINDING_TAG_BYTES];  /**< all-zero = absent */
} ama_agent_binding_t;

/**
 * @brief Populate a binding record.
 *
 * Zeroes the authorization tag; call ama_agent_binding_authorize() to fill it.
 *
 * @param b                   Record to populate
 * @param lifetime            ama_agent_lifetime_t value
 * @param capabilities        Bitmask of AMA_AGENT_CAP_* (unknown bits rejected)
 * @param instance_id         32-byte instance identifier
 * @param ethical_profile     32-byte profile hash, or NULL for "absent"
 * @return AMA_SUCCESS, or AMA_ERROR_INVALID_PARAM on NULL/unknown lifetime or
 *         capability bit
 */
AMA_API ama_error_t ama_agent_binding_init(
    ama_agent_binding_t* b,
    ama_agent_lifetime_t lifetime,
    uint8_t capabilities,
    const uint8_t instance_id[AMA_AGENT_INSTANCE_ID_BYTES],
    const uint8_t* ethical_profile
);

/**
 * @brief Canonically encode a binding (the enc(b) above).
 *
 * The authorization tag is deliberately NOT part of the encoding — the tag is
 * computed over it, and key derivation must not depend on it (otherwise the
 * same authorized binding would derive different keys before and after the
 * operator signs it).
 *
 * @param b       Binding to encode
 * @param out     Output buffer
 * @param out_cap Capacity of @p out; must be >= AMA_AGENT_BINDING_ENCODED_BYTES
 * @return AMA_SUCCESS, AMA_ERROR_INVALID_PARAM (NULL / short buffer), or
 *         AMA_ERROR_ETHICAL_BINDING if the record is malformed (bad version,
 *         unknown lifetime or capability bit, non-zero reserved byte)
 */
AMA_API ama_error_t ama_agent_binding_encode(
    const ama_agent_binding_t* b,
    uint8_t* out,
    size_t out_cap
);

/**
 * @brief Stamp the operator's authorization tag onto a binding.
 *
 * Operator-side call: requires K_auth, which the agent does not have.
 * A binding carrying restricted capabilities but no non-zero ethical profile
 * is refused here as well as in the check — an authorized binding with no
 * profile to point at is not a thing this library will produce.
 *
 * @param b            Binding to authorize (its `authorization` is overwritten)
 * @param authority_key Operator authority key
 * @param key_len       Length of @p authority_key (must be >= 32)
 * @return AMA_SUCCESS, AMA_ERROR_INVALID_PARAM, or AMA_ERROR_ETHICAL_BINDING
 */
AMA_API ama_error_t ama_agent_binding_authorize(
    ama_agent_binding_t* b,
    const uint8_t* authority_key,
    size_t key_len
);

/**
 * @brief Evaluate the binding policy.  Constant-time, fail-closed.
 *
 * Unrestricted bindings (EPHEMERAL lifetime, no restricted capability bits)
 * pass with @p authority_key == NULL.  Anything else requires a non-zero
 * ethical profile and a tag that verifies under @p authority_key.
 *
 * @param b            Binding to check
 * @param authority_key Operator authority key, or NULL
 * @param key_len       Length of @p authority_key (0 when NULL)
 * @return AMA_SUCCESS or AMA_ERROR_ETHICAL_BINDING
 */
AMA_API ama_error_t ama_agent_binding_check(
    const ama_agent_binding_t* b,
    const uint8_t* authority_key,
    size_t key_len
);

/**
 * @brief Derive the signature-context string for a binding.
 *
 * Runs ama_agent_binding_check() first and writes nothing on refusal.  The
 * result is SHA3-256(0x02 || enc(b) || binder), where binder is
 * HMAC-SHA3-256(authority_key, 0x04 || enc(b)) for a binding that requires
 * authorization and 32 zero bytes for an unrestricted one (see "Derivations"
 * above — releases before 5.0.0 hashed 0x02 || enc(b) alone, for every
 * binding).  It is intended to be passed verbatim as the `ctx` argument of
 * ama_dilithium_sign_ctx() / ama_sphincs_verify_ctx(), binding the signature
 * to the agent instance and its capability set.
 *
 * @param b            Binding
 * @param authority_key Operator authority key, or NULL for unrestricted bindings
 * @param key_len       Length of @p authority_key
 * @param out_ctx       32-byte output
 * @return AMA_SUCCESS, AMA_ERROR_INVALID_PARAM, or AMA_ERROR_ETHICAL_BINDING
 */
AMA_API ama_error_t ama_agent_binding_context(
    const ama_agent_binding_t* b,
    const uint8_t* authority_key,
    size_t key_len,
    uint8_t out_ctx[AMA_AGENT_BINDING_CONTEXT_BYTES]
);

/**
 * @brief HKDF-SHA3-256 with the agent binding folded into `info`.
 *
 * Equivalent to ama_hkdf() with
 *   info' = enc(b) || binder || u32be(info_len) || info
 * after ama_agent_binding_check() passes, where binder is
 * HMAC-SHA3-256(authority_key, 0x03 || enc(b)) for a binding that requires
 * authorization and 32 zero bytes for an unrestricted one (see "Derivations"
 * above — releases before 5.0.0 used enc(b) || u32be(info_len) || info, for
 * every binding).  On refusal @p okm is left untouched and
 * AMA_ERROR_ETHICAL_BINDING is returned.
 *
 * @param b            Binding
 * @param authority_key Operator authority key, or NULL for unrestricted bindings
 * @param key_len       Length of @p authority_key
 * @param salt          HKDF salt (may be NULL)
 * @param salt_len      Salt length
 * @param ikm           Input key material
 * @param ikm_len       IKM length
 * @param info          Caller context info (may be NULL)
 * @param info_len      Info length
 * @param okm           Output key material
 * @param okm_len       Desired output length (max 255 * 32 = 8160)
 * @return AMA_SUCCESS or an error code
 */
AMA_API ama_error_t ama_hkdf_agent_bound(
    const ama_agent_binding_t* b,
    const uint8_t* authority_key,
    size_t key_len,
    const uint8_t* salt,
    size_t salt_len,
    const uint8_t* ikm,
    size_t ikm_len,
    const uint8_t* info,
    size_t info_len,
    uint8_t* okm,
    size_t okm_len
);

/* ============================================================================
 * ED25519 STANDALONE API
 * ============================================================================ */

/* ----------------------------------------------------------------------------
 * Ed25519 fixed-length buffer contract  (applies to every declaration below)
 *
 * The Ed25519 entry points take their key and signature arguments as sized
 * array parameters — `signature[64]`, `public_key[32]`, `secret_key[64]`.
 * In C that notation is NOT a guarantee and NOT a constraint. A sized array
 * parameter decays to a plain pointer at the ABI boundary, so:
 *
 *   - the compiler does not check the argument's length,
 *   - `sizeof` inside the function yields the size of a pointer,
 *   - there is no length parameter, so no runtime validation is possible.
 *
 * The size in the declaration is documentation of what the callee will read
 * or write. It is the CALLER's obligation to satisfy it. Concretely:
 *
 *   TOO FEW BYTES  — undefined behaviour. The function reads (or writes)
 *                    the full declared width regardless, running off the end
 *                    of the caller's buffer. There is no error return for
 *                    this case because the overrun has already happened by
 *                    the time anything could detect it.
 *
 *   TOO MANY BYTES — silently ignored, NOT rejected. Passing a 65-byte
 *                    signature yields a verdict computed over the first 64
 *                    bytes and AMA_SUCCESS if those 64 verify. The trailing
 *                    byte is never examined. A caller that treats the whole
 *                    buffer as "the signature that verified" is therefore
 *                    working from a different byte string than the one that
 *                    was actually checked — the same class of confusion the
 *                    RFC 8032 canonical-S rule exists to prevent.
 *
 * The Python layer (`ama_cryptography.pqc_backends`) rejects wrong lengths
 * before calling in, so this contract binds C consumers specifically.
 *
 * Callers holding variable-length input MUST check the length themselves
 * before calling, e.g.
 *
 *     if (sig_len != 64) return REJECT;
 *     ama_ed25519_verify(sig, msg, msg_len, pk);
 *
 * ---------------------------------------------------------------------------- */

/**
 * @brief Generate Ed25519 keypair
 *
 * Generates an Ed25519 keypair. The caller must provide 32 bytes of random
 * seed data in secret_key[0..31] before calling. The function will compute
 * the public key and store it in both public_key and secret_key[32..63].
 *
 * @param public_key Output. Caller MUST supply exactly 32 writable bytes;
 *                   all 32 are written. No length parameter, no validation.
 * @param secret_key Input/Output. Caller MUST supply exactly 64 writable
 *                   bytes, with the 32-byte seed already in [0..31]; bytes
 *                   [32..63] are overwritten with the public key. No length
 *                   parameter, no validation.
 * @return AMA_SUCCESS or error code
 *
 * See the fixed-length buffer contract above: a short buffer is undefined
 * behaviour, and a longer one has its excess ignored rather than rejected.
 */
AMA_API ama_error_t ama_ed25519_keypair(uint8_t public_key[32], uint8_t secret_key[64]);

/**
 * @brief Sign a message with Ed25519
 *
 * Creates an Ed25519 signature for a message using the secret key.
 * Implements RFC 8032 Ed25519 (pure EdDSA).
 *
 * @param signature   Output. Caller MUST supply exactly 64 writable bytes;
 *                     all 64 are written. There is no output-length
 *                     parameter — an Ed25519 signature is always 64 bytes —
 *                     and no way for this function to detect a shorter
 *                     buffer before overrunning it.
 * @param message      Message to sign. Bounded by `message_len`, which IS
 *                     checked; a zero-length message is valid.
 * @param message_len  Length of `message` in bytes.
 * @param secret_key   Caller MUST supply exactly 64 readable bytes, laid
 *                     out as seed(32) || public_key(32) — the form
 *                     `ama_ed25519_keypair` produces. No length parameter,
 *                     no validation. Passing only the 32-byte seed reads 32
 *                     bytes past the end of the buffer.
 *
 *                     INVARIANT-51: bytes 32..63 must be the public key this
 *                     seed generates. The signer derives A = [a]B and refuses
 *                     a key whose stored half disagrees, because signing one
 *                     message twice under two different halves shares R and
 *                     discloses the private scalar. A caller that stores the
 *                     halves separately, or reassembles a key from a
 *                     corrupted record, reaches that input without a fault
 *                     injector.
 * @return AMA_SUCCESS, or AMA_ERROR_INVALID_PARAM when the stored public half
 *         is not the derived one (also for a NULL argument or a
 *         `message_len` above `SIZE_MAX - 64`); AMA_ERROR_MEMORY when a
 *         message above the 4 KiB stack threshold cannot be buffered. On
 *         every failing exit after the NULL checks, all 64 signature bytes
 *         are written as zero rather than left untouched, so a caller that
 *         ignores the return code gets an unusable signature instead of a
 *         valid one produced under a public half it did not supply, or a
 *         stale one left in a reused buffer.
 *
 * See the fixed-length buffer contract above.
 */
AMA_API ama_error_t ama_ed25519_sign(
    uint8_t signature[64],
    const uint8_t *message,
    size_t message_len,
    const uint8_t secret_key[64]
);

/**
 * @brief Expand a 64-byte Ed25519 secret key into the 128-byte signing form
 *
 * INVARIANT-51 at key load. `ama_ed25519_sign` derives `A = [a]B` on every
 * signature to refuse a stored public half that is not the one its scalar
 * generates. This function performs that derivation ONCE and produces a
 * form `ama_ed25519_sign_expanded` can use without repeating it:
 *
 *     [  0.. 31]  a       the clamped secret scalar, SHA-512(seed)[0..31]
 *     [ 32.. 63]  prefix  the nonce PRF key, SHA-512(seed)[32..63]
 *     [ 64.. 95]  A       the public key, computed here as [a]B
 *     [ 96..127]  tag     SHA-512("AMA/Ed25519/expanded-key/v1" || a || prefix || A)[0..31]
 *
 * The tag is the property's carrier. The hazard INVARIANT-51 closes is a
 * stored `A` that differs from `[a]B`: two signatures over one message under
 * two different halves share `R` and disclose the scalar. In this form
 * neither `A`, `a` nor `prefix` can change without the tag failing to
 * verify, and the signer re-checks the tag on every signature at the cost of
 * two SHA-512 compressions rather than a fixed-base scalar multiplication.
 * A single flipped bit anywhere in the 128 bytes — what a storage fault or a
 * mis-copied record produces — is refused. A party able to rewrite the tag
 * consistently can read `a` from the same bytes and needs no fault.
 *
 * This is NOT a storage or interchange format. It holds the private scalar
 * in the clear (the same secrecy class as the seed, which is one SHA-512
 * from it) and exists so a caller signing many times under one key pays the
 * derivation once. Hold it exactly as long as the signing session and scrub
 * it with `ama_secure_memzero` (INVARIANT-6). Read the public key from
 * offset `AMA_ED25519_EXPANDED_PUBLIC_KEY_OFFSET`; do not construct or edit
 * the form by hand — a hand-assembled buffer is refused unless its tag is
 * correct, and the only supported way to obtain a correct tag is this
 * function.
 *
 * @param expanded    Output. Caller MUST supply exactly
 *                    `AMA_ED25519_EXPANDED_KEY_BYTES` (128) writable bytes;
 *                    all 128 are written. On refusal all 128 are zero, a
 *                    buffer `ama_ed25519_sign_expanded` also refuses.
 * @param secret_key  Caller MUST supply exactly 64 readable bytes laid out
 *                    as seed(32) || public_key(32), the form
 *                    `ama_ed25519_keypair` produces. No length parameter.
 * @return AMA_SUCCESS, or AMA_ERROR_INVALID_PARAM when the stored public
 *         half is not the derived one (or an argument is NULL).
 *
 * See the fixed-length buffer contract above.
 */
AMA_API ama_error_t ama_ed25519_expand_secret_key(
    uint8_t expanded[AMA_ED25519_EXPANDED_KEY_BYTES],
    const uint8_t secret_key[64]
);

/**
 * @brief Sign a message with an expanded Ed25519 key
 *
 * Produces, for a message and the expanded form of a key, exactly the bytes
 * `ama_ed25519_sign` produces for the same message and the 64-byte key —
 * RFC 8032 Ed25519 (pure EdDSA), deterministic — after re-verifying the
 * expanded key's tag. The tag check is a mask, not a branch, and the
 * verdict is applied at a single exit (the construction `ama_ed25519_sign`
 * uses for its INVARIANT-51 verdict), so the instruction stream does not
 * depend on the key.
 *
 * @param signature   Output. Caller MUST supply exactly 64 writable bytes;
 *                    all 64 are written. On every failing exit after the
 *                    NULL checks all 64 are zero.
 * @param message     Message to sign. Bounded by `message_len`, which IS
 *                    checked; a zero-length message is valid.
 * @param message_len Length of `message` in bytes.
 * @param expanded    Caller MUST supply exactly
 *                    `AMA_ED25519_EXPANDED_KEY_BYTES` (128) readable bytes
 *                    as produced by `ama_ed25519_expand_secret_key`. No
 *                    length parameter.
 * @return AMA_SUCCESS, or AMA_ERROR_INVALID_PARAM when the tag does not
 *         verify (or an argument is NULL, or `message_len` exceeds
 *         `SIZE_MAX - 64`); AMA_ERROR_MEMORY when a message above the 4 KiB
 *         stack threshold cannot be buffered.
 *
 * See the fixed-length buffer contract above.
 */
AMA_API ama_error_t ama_ed25519_sign_expanded(
    uint8_t signature[64],
    const uint8_t *message,
    size_t message_len,
    const uint8_t expanded[AMA_ED25519_EXPANDED_KEY_BYTES]
);

/**
 * @brief Verify an Ed25519 signature
 *
 * Verifies an Ed25519 signature on a message.
 * Implements RFC 8032 Ed25519 verification.
 *
 * @param signature    Caller MUST supply exactly 64 readable bytes. There
 *                      is no length parameter and no runtime length check.
 *                      Fewer than 64 readable bytes is undefined behaviour
 *                      (out-of-bounds read). MORE than 64 is not an error:
 *                      the verdict is computed over the first 64 bytes and
 *                      the remainder is ignored, so a caller passing a
 *                      65-byte buffer can receive AMA_SUCCESS for a string
 *                      that was never fully examined. Check the length
 *                      yourself before calling.
 * @param message       Message to verify. Bounded by `message_len`, which
 *                      IS checked.
 * @param message_len   Length of `message` in bytes.
 * @param public_key    Caller MUST supply exactly 32 readable bytes. Same
 *                      terms as `signature`: no length parameter, short is
 *                      undefined behaviour, long is ignored not rejected.
 * @return AMA_SUCCESS if valid, AMA_ERROR_VERIFY_FAILED if invalid,
 *         AMA_ERROR_INVALID_PARAM for a NULL `signature` or `public_key`, a
 *         NULL `message` with a non-zero `message_len`, or a `message_len`
 *         whose working buffer size would overflow, and AMA_ERROR_MEMORY
 *         when a message longer than the 4 KiB stack buffer cannot be
 *         allocated for.  Only AMA_SUCCESS means "verified".
 *
 * See the fixed-length buffer contract above. Note that a rejected
 * signature and a malformed-length signature are NOT distinguishable
 * through this API — the latter is not detected at all.
 *
 * VERIFICATION EQUATION: COFACTORLESS. This function decides
 * `[S]B - R - [h]A = O`, not the cofactored `8([S]B - R - [h]A) = O`.
 * RFC 8032 §5.1.7 permits either, and the two do not agree on every input:
 * a cofactored verifier — ZIP-215, or libsodium's permissive mode — ACCEPTS
 * a signature whose `R` or `A` carries a torsion component that this one
 * REJECTS, because multiplying by the cofactor annihilates exactly that
 * component. The difference is invisible on honestly produced signatures and
 * appears only on deliberately constructed ones.
 *
 * The consequence is interoperability, and it is not academic: a system in
 * which some participants run a cofactored verifier and some run this one
 * can be shown a signature the two halves score differently, and a consensus
 * system built that way SPLITS on it. If you are validating a shared,
 * replicated log, fix ONE verification rule across every participant — do
 * not mix implementations and assume they agree. AMA's rule is the
 * cofactorless one, on every path: batch verification is a per-entry loop
 * over this function (see `ama_ed25519_batch_verify`), so the two cannot
 * diverge inside this library.
 *
 * SMALL-ORDER INPUTS ARE REJECTED (INVARIANT-48). All fourteen 32-byte
 * encodings of the eight points of the order-8 subgroup — the identity
 * included, and the non-canonical spellings included — are refused as
 * `public_key` and as the signature's `R` half. RFC 8032 does not mandate
 * this, but a cofactorless verifier that omits it admits a universal
 * forgery: with `A` = the identity the `[h]A` term vanishes for every
 * message, so `(R = [S]B, S)` verifies against ANY message with no secret
 * involved. A verifier that accepts an attacker-supplied or
 * attacker-registered public key — which is what an embedded-key package
 * format does — would otherwise stop meaning "the signer holds a secret".
 * No legitimate signature is affected: an honest `R` is `[r]B` with
 * `r = H(prefix || M) mod L`, small-order only when `r = 0 mod L`.
 *
 * `ama_ed25519_verify` therefore enforces three input rules beyond the group
 * equation, all of them in `src/c/internal/ama_ed25519_canonical.h`:
 * `0 <= S < L` (INVARIANT-26), canonical point encodings for `R`
 * (INVARIANT-38), and the small-order rejection above (INVARIANT-48).
 */
AMA_API ama_error_t ama_ed25519_verify(
    const uint8_t signature[64],
    const uint8_t *message,
    size_t message_len,
    const uint8_t public_key[32]
);

/**
 * @brief Entry for Ed25519 batch verification
 *
 * Each entry contains a message, signature, and public key to verify.
 */
typedef struct {
    /** Message bytes. Bounded by `message_len`, which IS checked. */
    const uint8_t *message;
    /** Length of `message` in bytes. */
    size_t         message_len;
    /**
     * Ed25519 signature. MUST point at exactly 64 readable bytes.
     *
     * These two fields are plain pointers with no accompanying length,
     * so the same contract as `ama_ed25519_verify` applies and is if
     * anything easier to get wrong here: nothing in the struct records
     * how long the buffers are. Fewer than 64 readable bytes is
     * undefined behaviour; more than 64 is ignored, not rejected.
     */
    const uint8_t *signature;
    /** Ed25519 public key. MUST point at exactly 32 readable bytes. Same
     *  terms as `signature` above. */
    const uint8_t *public_key;
} ama_ed25519_batch_entry;

/**
 * @brief Batch verify multiple Ed25519 signatures
 *
 * Verifies multiple Ed25519 signatures independently. Each entry's result
 * is written to the results array: 1 if valid, 0 if invalid.
 *
 * This is intentionally non-constant-time (vartime) because verification
 * scalars are public. This is safe and documented.
 *
 * @param entries   Array of `count` batch entries. Each entry's
 *                  `signature` and `public_key` must satisfy the
 *                  fixed-length contract documented on the struct above;
 *                  the LENGTHS cannot be checked here, because the struct
 *                  does not record them. The POINTERS are: an entry with a
 *                  NULL `signature`, a NULL `public_key`, or a NULL
 *                  `message` with a non-zero `message_len` is rejected as
 *                  an invalid entry (`results[i] = 0`, and the call returns
 *                  `AMA_ERROR_VERIFY_FAILED`): every non-success return of
 *                  `ama_ed25519_verify` for an entry, its
 *                  `AMA_ERROR_INVALID_PARAM` and `AMA_ERROR_MEMORY`
 *                  included, is recorded as that entry failing. Until this
 *                  was added the since-removed vendored backend dereferenced
 *                  them and took SIGSEGV while the in-tree backend rejected
 *                  cleanly, so the same call crashed on x86-64 and returned
 *                  on aarch64.
 * @param count     Number of entries in `entries`, and the minimum number
 *                  of `int` slots in `results`.
 * @param results   Output: caller MUST supply at least `count` writable
 *                  `int` slots. Exactly `count` are written (1=valid,
 *                  0=invalid). There is no capacity parameter, so a
 *                  short array is undefined behaviour.
 * @return AMA_SUCCESS if all verified, AMA_ERROR_VERIFY_FAILED if any failed,
 *         AMA_ERROR_INVALID_PARAM if `entries` or `results` is NULL, or if
 *         `count` is large enough that `count * sizeof(void *)` would overflow.
 *
 * Batch verification is a per-entry loop over `ama_ed25519_verify` (the
 * in-tree path always was; the since-removed vendored backend became one in
 * 5.0.0 — see B1 in the pre-tag audit, which retired its randomized
 * multi-scalar aggregate because its predicate accepted canonically encoded
 * small-order residues that single verify rejects). The batch verdict for an
 * entry is therefore exactly the single-verify verdict for the same 64 bytes:
 * there is no separate aggregate predicate, no randomizer draw and no
 * working-array allocation, and so no `AMA_ERROR_MEMORY` or `AMA_ERROR_CRYPTO`
 * return (an entry whose own verification could not allocate is an entry
 * that did not verify). A caller MUST treat any non-`AMA_SUCCESS` return as "at least one
 * entry in this batch did not verify" and read `results` per entry rather than
 * switching only on `AMA_ERROR_VERIFY_FAILED`.
 *
 * Once the arguments are accepted, all `count` slots of `results` are written
 * and none carries a 1 unless that entry verified — the array is zeroed up
 * front so no path can leave a stale 1 from an earlier batch visible to a
 * caller that reads `results` before the return code.
 *
 * The two argument-rejection returns write nothing, because at that point
 * there is nothing safe to write: `AMA_ERROR_INVALID_PARAM` for a NULL
 * `entries` or `results`, and for a `count` so large that `count *
 * sizeof(void *)` would overflow — a `count` that by definition does not
 * describe a real array, so touching `results[0..count)` would be the wild
 * write the check exists to prevent. Both are caller errors detected before
 * any work; on either, `results` holds whatever it held before the call.
 */
AMA_API ama_error_t ama_ed25519_batch_verify(
    const ama_ed25519_batch_entry *entries,
    size_t count,
    int *results
);

/**
 * @brief Name the Ed25519 group-arithmetic instantiation the next call runs on.
 * @return A static string: "fe51" (the portable radix-2^51 instantiation,
 *         the default on every host and the only one on AArch64 and MSVC),
 *         or "fe64-mulx" when the radix-2^64 MULX+ADX instantiation is
 *         compiled in (x86-64 GCC/Clang build), the host has BMI2 and ADX,
 *         and `ama_ed25519_set_mulx_override(1)` has selected it.  Both are
 *         in-house; there is no third-party Ed25519 code in the library.
 *
 * Build and dispatch introspection, not a cryptographic operation.  The
 * fe51-versus-MULX differential (tests/c/test_ed25519_fe51_mulx_equiv.c) uses
 * it, together with `ama_ed25519_set_mulx_override()`, to prove it exercised
 * two different instantiations rather than one twice.
 */
AMA_API const char *ama_ed25519_active_backend(void);

/**
 * @brief Benchmark/test-only selector for the Ed25519 fe64 MULX+ADX instantiation.
 *
 * The in-house Ed25519 backend carries two instantiations of one group
 * arithmetic: the portable radix-2^51 field (fe51), the default everywhere,
 * and, on x86-64 GCC/Clang builds, the radix-2^64 field on the MULX+ADX
 * kernel.  fe51 is the default by measurement: alternating the two in one
 * process on the reference x86-64 host, the MULX instantiation ties on
 * keygen and sign and is 10-15% slower on verify and double-scalar-mult,
 * because the group formulas carry every radix-2^64 addition while radix
 * 2^51 leaves them carry-free (src/c/ama_ed25519.c, BACKEND DISPATCH).
 * This sets a process-wide selection: -1 or 0 = fe51 (default), 1 = the
 * MULX instantiation (a no-op unless the unit was compiled in AND
 * `ama_cpuid_has_x25519_mulx()` reports BMI2 and ADX).
 *
 * **NOT a production policy knob.**  Both instantiations are byte-identical
 * (tests/c/test_ed25519_fe51_mulx_equiv.c); the selector exists so
 * benchmarks can measure both on one host and so the equivalence test can
 * drive both.  Single-threaded by contract: call it during harness setup
 * with no Ed25519 work in flight on any thread.  On builds without the MULX
 * unit it is a no-op.  `ama_ed25519_active_backend()` reports the selection
 * in effect.
 */
AMA_API void ama_ed25519_set_mulx_override(int mode);

/**
 * @brief Name the Niels-table select fold the next Ed25519 call runs on.
 * @return "avx2" (x86-64 with AVX2, the default there), "sse2" (x86-64
 *         without AVX2, or with `ama_ed25519_set_avx2_fold_override(0)`), or
 *         "portable" elsewhere.  Introspection only; the three folds are
 *         mask selects over the whole table row and produce identical
 *         results (tests/c/test_ed25519_comb_equiv.c drives them).
 */
AMA_API const char *ama_ed25519_active_fold(void);

/**
 * @brief Benchmark/test-only selector for the Ed25519 Niels-select fold.
 *
 * -1 = the CPU decides (default), 0 = force the SSE2 fold on an AVX2 host,
 * any other value = default.  Exists so the deterministic constant-time
 * gates can measure the SSE2 fold on the AVX2 hosts every CI runner is
 * (tools/check_ghash_constant_time.py --target ed25519-sign-sse2fold);
 * until it existed that fold was unmeasurable anywhere the gate runs.
 * **NOT a production policy knob**; single-threaded by contract, like
 * `ama_ed25519_set_mulx_override()`.  A no-op on builds without the AVX2
 * unit.  `ama_ed25519_active_fold()` reports the selection in effect.
 */
AMA_API void ama_ed25519_set_avx2_fold_override(int mode);

/* ----------------------------------------------------------------------------
 * Ed25519 Group Primitives (for FROST / Threshold Signatures)
 * ---------------------------------------------------------------------------- */

/**
 * Raw scalar-basepoint multiply: point = scalar * G (no hash/clamp).
 *
 * @return AMA_SUCCESS, or AMA_ERROR_INVALID_PARAM if either pointer is NULL.
 *
 * BREAKING in 4.0.0: this returned `void` through 3.x and dereferenced both
 * arguments unconditionally, so a NULL argument was a segfault rather than an
 * error — the one entry point in this group that could not report the
 * condition its siblings (`ama_ed25519_point_add`,
 * `ama_ed25519_scalarmult_public`, `ama_ed25519_double_scalarmult_public`)
 * all report. Returning `void` left no honest fix: an early return would have
 * left the caller's `point` buffer uninitialised, which is worse than the
 * crash because it is silent. Callers that ignore the result compile
 * unchanged; a rebuild is required.
 */
AMA_API ama_error_t ama_ed25519_point_from_scalar(uint8_t point[32],
                                                  const uint8_t scalar[32]);

/** Point addition: result = P + Q (compressed Ed25519 points). */
AMA_API ama_error_t ama_ed25519_point_add(uint8_t result[32],
    const uint8_t p[32], const uint8_t q[32]);

/**
 * Variable-time scalar-point multiplication: result = public_scalar * P.
 *
 * SECURITY: This function is NOT constant-time.  The scalar MUST be
 * PUBLIC data (e.g., FROST binding factors, verification challenges).
 * Using a secret scalar leaks it via timing side-channels.
 *
 * For secret-scalar × basepoint, use ama_ed25519_point_from_scalar().
 *
 * Renamed from ama_ed25519_scalar_mult (audit finding C7) to make the
 * public-only constraint impossible to miss.
 *
 * SCALAR RANGE: any 32-byte little-endian value in [0, 2^256) is accepted,
 * and the result depends on it only through `public_scalar mod l`, where l
 * is the Ed25519 group order.  That is the same canonicalisation
 * ama_ed25519_point_from_scalar has always applied, and it is enforced on
 * every entry point, so both field instantiations return byte-identical
 * results for every input.  Callers holding an unreduced
 * scalar do not need to reduce it first; callers relying on a distinction
 * between s and s mod l (which differ on points outside the prime-order
 * subgroup) will not find one here.
 */
AMA_API ama_error_t ama_ed25519_scalarmult_public(uint8_t result[32],
    const uint8_t public_scalar[32], const uint8_t point[32]);

/* Backwards-compatible macro — deprecated, use ama_ed25519_scalarmult_public */
#define ama_ed25519_scalar_mult(r, s, p) ama_ed25519_scalarmult_public((r), (s), (p))

/**
 * Joint variable-time double-base scalar multiplication:
 *   result = [s1]P1 + [s2]P2  (one interleaved Shamir/Straus pass).
 *
 * SECURITY: NOT constant-time — both scalars MUST be PUBLIC data
 * (Ed25519 verify, FROST verifier, batch verify).  See the in-tree
 * implementation block comment in src/c/ama_ed25519.c for the full
 * security contract.
 *
 * Exposed as a regression / equivalence-test surface and a
 * micro-benchmark target for tuning the wNAF window default.
 *
 * SCALAR RANGE: as for ama_ed25519_scalarmult_public — both scalars are
 * taken modulo l, and both field instantiations agree byte-for-byte on every
 * input.
 */
AMA_API ama_error_t ama_ed25519_double_scalarmult_public(
    uint8_t result[32],
    const uint8_t s1[32], const uint8_t P1[32],
    const uint8_t s2[32], const uint8_t P2[32]);

/** Reduce 64-byte scalar mod l (Ed25519 group order). Result in s[0..31]. */
AMA_API void ama_ed25519_sc_reduce(uint8_t s[64]);

/** SHA-512 hash (for FROST challenge computation, matching Ed25519 verify). */
AMA_API void ama_ed25519_sha512(const uint8_t *data, size_t len, uint8_t out[64]);

/** Scalar multiply-add: s = (a + b * c) mod l. All 32-byte LE scalars. */
AMA_API void ama_ed25519_sc_muladd(uint8_t s[32], const uint8_t a[32],
    const uint8_t b[32], const uint8_t c[32]);

/* ============================================================================
 * FROST THRESHOLD ED25519 SIGNATURES — RFC 9591-STYLE, **NOT** RFC 9591
 * CIPHERSUITE-INTEROPERABLE
 * ============================================================================
 *
 * READ THIS BEFORE PLANNING AN INTEROPERABLE DEPLOYMENT.  This section used
 * to be titled "FROST THRESHOLD ED25519 SIGNATURES (RFC 9591)" with no
 * qualification, while `src/c/ama_frost.c` accurately stated the opposite in
 * its file header.  The header is what a consumer reads, so the header is
 * where the caveat belongs.
 *
 * What DOES follow RFC 9591: the protocol structure — trusted-dealer Shamir
 * sharing, the two-round sign with hiding/binding nonce commitments, binding
 * factors, Lagrange aggregation, and the section 5.3 per-share verification
 * relation.
 *
 * What does NOT: the hash derivations.  This implementation does **not**
 * prefix the ciphersuite's "FROST-ED25519-SHA512-v1" contextString and does
 * **not** use the RFC's per-role H1/H2/H3/H4/H5 domain separation; it uses
 * its own labels (see AMA_FROST_LABEL_HIDING / compute_binding_factor /
 * compute_challenge in src/c/ama_frost.c).  Therefore **partial signatures,
 * nonce commitments and binding factors are NOT interoperable with any RFC
 * 9591 ciphersuite implementation: every participant in a ceremony must run
 * this library.**
 *
 * What is unconditional: the AGGREGATED signature is an ordinary RFC 8032
 * Ed25519 signature and verifies with ama_ed25519_verify(), or with any
 * other conforming Ed25519 verifier, under the group public key.  Verifiers
 * need know nothing about FROST.
 *
 * This is deliberately NOT "fixed" by quietly adding the contextString.
 * Doing so would change every derivation, break every deployed ceremony's
 * wire format, and is a separate decision with its own migration; see
 * INVARIANT-49.
 *
 * ONE-SHOT NONCES AND VERIFIED AGGREGATION (INVARIANT-49).  Two properties
 * this API enforces, both added after the 2026-09 audit demonstrated the
 * failures: a nonce pair from ama_frost_round1_commit() is good for exactly
 * one ama_frost_round2_sign() call and is ZEROIZED BY THAT CALL; and
 * ama_frost_aggregate() verifies every signature share, and the assembled
 * signature, before it returns success.  Each function's doc block below
 * states its part of that contract.
 * ============================================================================ */

#define AMA_FROST_SHARE_BYTES       64  /* 32 secret + 32 public */
#define AMA_FROST_NONCE_BYTES       64  /* 32 hiding + 32 binding */
#define AMA_FROST_COMMITMENT_BYTES  64  /* 32 hiding_point + 32 binding_point */
#define AMA_FROST_SIG_SHARE_BYTES   32
#define AMA_FROST_MAX_PARTICIPANTS  255

/**
 * @brief Trusted dealer key generation via Shamir secret sharing.
 *
 * RFC 9591-STYLE, NOT ciphersuite-interoperable — see the section banner
 * above.  The dealt shares are usable only with this library's FROST
 * functions; the group public key is an ordinary Ed25519 public key.
 *
 * @param threshold         Minimum signers required (t >= 2)
 * @param num_participants  Total participants (n >= t)
 * @param group_public_key  Output: 32 bytes
 * @param participant_shares Output: n * 64 bytes (secret || public).  The
 *                           PUBLIC half, participant_shares[i*64+32 .. +64),
 *                           is participant (i+1)'s public key share PK_i;
 *                           ama_frost_aggregate() and
 *                           ama_frost_verify_share() require it.
 * @param secret_key        Optional input: 32-byte secret (NULL = random)
 */
AMA_API ama_error_t ama_frost_keygen_trusted_dealer(
    uint8_t threshold, uint8_t num_participants,
    uint8_t *group_public_key, uint8_t *participant_shares,
    const uint8_t *secret_key);

/**
 * @brief Round 1: Generate nonce commitment.
 *
 * RFC 9591-STYLE, NOT ciphersuite-interoperable — the emitted commitment is
 * consumed only by this library's round 2 and aggregation.
 *
 * **ONE-SHOT NONCE CONTRACT (INVARIANT-49).**  The nonce pair written here is
 * valid for **exactly one** ama_frost_round2_sign() call, over exactly one
 * message.  Round 2 CONSUMES it: it zeroizes the buffer on every exit,
 * success or failure, and refuses an already-consumed (all-zero) pair with
 * AMA_ERROR_INVALID_PARAM.  It follows that the caller must:
 *
 *   - **not copy the nonce pair** anywhere the library cannot reach.  A copy
 *     defeats the consumption exactly as a memcpy of any other secret
 *     defeats its scrubbing, and the library cannot stop you;
 *   - **not persist it** across a process restart, checkpoint or VM
 *     snapshot — the derivation is stateless, so restored RNG state
 *     reproduces the nonce;
 *   - **run round 1 again** to sign a second message.
 *
 * The penalty for ignoring this is not degraded security but total
 * compromise: the 2026-09 audit recovered a participant's long-term secret
 * share, and both of its nonces, from three partial signatures made under
 * one nonce pair.
 *
 * @param nonce_pair         Output: 64 bytes (SECRET, SINGLE-USE — consumed
 *                           and zeroized by ama_frost_round2_sign())
 * @param commitment         Output: 64 bytes (PUBLIC — sent to coordinator)
 * @param participant_share  Input:  64-byte participant share
 */
AMA_API ama_error_t ama_frost_round1_commit(
    uint8_t *nonce_pair, uint8_t *commitment,
    const uint8_t *participant_share);

/**
 * @brief Round 2: Generate signature share — **consumes the nonce pair**.
 *
 * RFC 9591-STYLE, NOT ciphersuite-interoperable — the emitted partial
 * signature is verifiable only by this library's ama_frost_verify_share() /
 * ama_frost_aggregate(), not by an RFC 9591 ciphersuite implementation.
 *
 * **ONE-SHOT NONCE CONTRACT (INVARIANT-49).**  `nonce_pair` is an **IN/OUT**
 * parameter, not an input.  On return it is 64 zero bytes — on the success
 * path and on **every** failure path alike, including the argument-validation
 * refusals.  Presenting the same buffer again yields AMA_ERROR_INVALID_PARAM
 * (the all-zero pair is refused), so a second signature under one nonce pair
 * is not obtainable through this API.  That holds for calls that overlap in
 * time too: the pair is claimed on entry -- copied out, and the caller's
 * buffer zeroed, under one process-wide lock -- before anything reads it, so
 * of any number of concurrent calls on one buffer (a thread pool answering a
 * coordinator's retries, Python threads sharing one bytearray) at most one
 * returns AMA_SUCCESS and the rest are refused.
 *
 * BREAKING (unreleased; 2026-09 audit finding A-4): `nonce_pair` changed from
 * `const uint8_t *` to `uint8_t *` and must now point at WRITABLE memory.
 * The old signature made
 * the API itself the vulnerability: the function held no state and did not
 * mark, consume or zeroize the pair, so repeated calls over different
 * messages each returned AMA_SUCCESS.  Each emits
 * z = d + e*rho + (lambda*s)*c with rho and c varying per message and
 * (d, e, lambda*s) fixed, so three calls are three independent linear
 * equations in three unknowns mod l.  The 2026-09 audit solved that system
 * and recovered the hiding nonce, the binding nonce and the participant's
 * long-term secret share — from the protocol outputs alone, with no host
 * access.  Reachable by ordinary misuse: a cached round-1 result, a retry of
 * a failed round 2 against a different message, or a coordinator that asks
 * for a re-sign.  A `const` pointer plus documentation could not prevent it;
 * consuming the buffer does.  Callers must pass a writable buffer and must
 * re-run ama_frost_round1_commit() for each message.
 *
 * @param sig_share          Output: 32 bytes
 * @param message            Message to sign
 * @param message_len        Message length
 * @param participant_share  64-byte participant share
 * @param participant_index  1-based participant index
 * @param nonce_pair         IN/OUT: 64-byte WRITABLE nonce pair from round 1.
 *                           Zeroized on entry, before any other argument is
 *                           checked, so it is zero whatever this function
 *                           returns.  An all-zero pair is rejected with
 *                           AMA_ERROR_INVALID_PARAM.
 * @param commitments        num_signers * 64 bytes of commitments.
 *                           MUST be ordered to match signer_indices:
 *                           commitments[i*64..(i+1)*64] is the commitment
 *                           from participant signer_indices[i].  The row at
 *                           this participant's own position MUST be the
 *                           commitment ama_frost_round1_commit() returned
 *                           with `nonce_pair` (RFC 9591 section 5.2); it is
 *                           re-derived from the nonces and compared.
 * @param signer_indices     num_signers participant indices (1-based, unique)
 * @param num_signers        Number of signers in this session
 * @param group_public_key   32-byte group public key
 * @return AMA_SUCCESS, or AMA_ERROR_INVALID_PARAM (NULL argument, bad signer
 *         set, an already-consumed/all-zero nonce pair, or a commitment list
 *         whose row for this participant is not its own round-1
 *         commitment).  The nonce pair is consumed either way.
 */
AMA_API ama_error_t ama_frost_round2_sign(
    uint8_t *sig_share,
    const uint8_t *message, size_t message_len,
    const uint8_t *participant_share, uint8_t participant_index,
    uint8_t *nonce_pair,
    const uint8_t *commitments, const uint8_t *signer_indices,
    uint8_t num_signers, const uint8_t *group_public_key);

/**
 * @brief Verify one signature share (RFC 9591 section 5.3 relation).
 *
 * RFC 9591-STYLE, NOT ciphersuite-interoperable: the RELATION checked is the
 * RFC's, but the binding factor and challenge it is checked against are
 * derived with this library's own domain separation, so this function
 * verifies shares produced by this library's ama_frost_round2_sign() and no
 * other implementation's.
 *
 * Checks  g^{z_i} == D_i + rho_i * E_i + (lambda_i * c) * PK_i,  where
 * (D_i, E_i) is participant i's commitment, rho_i its binding factor,
 * lambda_i its Lagrange coefficient over the signing set, c the group
 * challenge and PK_i its public key share.
 *
 * Added unreleased (2026-09 audit finding A-5).  There was previously no
 * share-verification entry point in this API at all, which is why
 * ama_frost_aggregate() could not attribute a bad share and callers had no
 * way to implement identifiable abort themselves.  ama_frost_aggregate() calls this check on every share, so a
 * coordinator that only aggregates does not need to call it; it is exported
 * for coordinators that want to validate shares as they arrive, and for
 * participants auditing a ceremony.
 *
 * @param sig_share                32-byte signature share z_i to check
 * @param participant_index        1-based index of the share's author; MUST
 *                                 appear in signer_indices
 * @param participant_public_share 32-byte PUBLIC key share PK_i — the second
 *                                 half of that participant's 64-byte share
 *                                 as dealt (participant_share + 32)
 * @param commitments              num_signers * 64 bytes, ordered to match
 *                                 signer_indices
 * @param signer_indices           num_signers participant indices (1-based,
 *                                 unique)
 * @param num_signers              Number of signers in this session
 * @param message                  Message that was signed
 * @param message_len              Message length
 * @param group_public_key         32-byte group public key
 * @return AMA_SUCCESS if the share satisfies the relation;
 *         AMA_ERROR_VERIFY_FAILED if it does not, if `sig_share` is not a
 *         canonical scalar (0 <= z < L, RFC 9591 section 4.1), or if THIS
 *         participant's commitment (its row in `commitments`) or public
 *         share is non-canonically encoded or small-order;
 *         AMA_ERROR_INVALID_PARAM on a NULL argument, num_signers < 2, a zero
 *         or repeated index in signer_indices, a signer set that does not
 *         contain participant_index, or a point that does not decode: any
 *         encoding in ANOTHER participant's row that is not a canonical curve
 *         point, or a canonical encoding that is not a curve point in THIS
 *         participant's row or public share.  (ama_frost_aggregate() gives
 *         the same verdict for the same inputs.)  This call judges one
 *         participant's share, so another row's defect is not attributed to
 *         it: a small-order row of another participant is admitted here and
 *         refused by ama_frost_aggregate(), which judges every row;
 *         AMA_ERROR_MEMORY if a working buffer cannot be allocated.
 */
AMA_API ama_error_t ama_frost_verify_share(
    const uint8_t *sig_share,
    uint8_t participant_index,
    const uint8_t *participant_public_share,
    const uint8_t *commitments, const uint8_t *signer_indices,
    uint8_t num_signers,
    const uint8_t *message, size_t message_len,
    const uint8_t *group_public_key);

/**
 * @brief Aggregate verified signature shares into a standard Ed25519 signature.
 *
 * The INPUTS are RFC 9591-STYLE and not ciphersuite-interoperable (see the
 * section banner); the OUTPUT is an ordinary RFC 8032 Ed25519 signature that
 * ama_ed25519_verify() — or any conforming verifier — accepts under the
 * group public key.
 *
 * **IDENTIFIABLE ABORT (INVARIANT-49).**  Every share is verified against the
 * RFC 9591 section 5.3 relation (see ama_frost_verify_share) BEFORE it
 * contributes to the sum, and the assembled signature is then verified
 * against the group public key as defence in depth.  On a share rejection
 * the offending participant's index is reported through
 * @p bad_participant_index.  Nothing is written to @p signature unless this
 * function returns AMA_SUCCESS.
 *
 * BREAKING (unreleased; 2026-09 audit finding A-5), in two ways, both forced
 * by the same defect.  This function used to sum z_i mod l, concatenate with
 * R, and return
 * AMA_SUCCESS **unconditionally** — it verified nothing.  Flipping one bit of
 * one share gave rc == 0 here and AMA_ERROR_VERIFY_FAILED from
 * ama_ed25519_verify() afterwards, with no way to tell which participant was
 * at fault, so one faulty or malicious signer could anonymously destroy every
 * ceremony it joined and a caller trusting the return code would publish an
 * invalid signature.  Verifying a share requires that signer's PUBLIC key
 * share, which the old parameter list did not carry and which cannot be
 * recovered from what it did carry (the commitments are nonce points, not key
 * shares) — hence @p signer_public_shares.  Reporting WHICH share failed
 * needs an output the single ama_error_t return cannot carry — hence
 * @p bad_participant_index.  Both are additive; every existing argument keeps
 * its meaning.
 *
 * Callers: @p signer_public_shares is built by concatenating, in
 * signer_indices order, bytes [32,64) of each signer's 64-byte dealt share.
 *
 * @param signature            Output: 64-byte Ed25519-compatible signature.
 *                             Written only on AMA_SUCCESS.
 * @param sig_shares           num_signers * 32 bytes, ordered to match
 *                             signer_indices
 * @param commitments          num_signers * 64 bytes, ordered to match
 *                             signer_indices
 * @param signer_public_shares num_signers * 32 bytes — signer i's PUBLIC key
 *                             share PK_i, ordered to match signer_indices
 * @param signer_indices       num_signers participant indices (1-based)
 * @param num_signers          Number of signers
 * @param message              Message that was signed
 * @param message_len          Message length
 * @param group_public_key     32-byte group public key
 * @param bad_participant_index Optional out-parameter (may be NULL).  Set to
 *                             0 on entry, so it is never stale.  On a share
 *                             rejection it holds the 1-based PARTICIPANT
 *                             index (signer_indices[i], not the array
 *                             position i).  It stays 0 for failures that no
 *                             single participant caused — malformed
 *                             arguments, allocation failure, or the final
 *                             aggregate check — which is unambiguous because
 *                             participant indices are 1-based.
 * @return AMA_SUCCESS; AMA_ERROR_VERIFY_FAILED if a share failed the section
 *         5.3 relation (index reported) or the assembled signature failed
 *         RFC 8032 verification under the group key (index 0);
 *         AMA_ERROR_INVALID_PARAM on a NULL argument, a malformed signer set,
 *         or a point that does not decode (index reported when it is one
 *         participant's point); AMA_ERROR_MEMORY on allocation failure.
 *
 *         AMA_ERROR_VERIFY_FAILED is reused rather than given a new
 *         ama_error_t enumerator: this function could not previously return
 *         it at all, so within this entry point it unambiguously means
 *         "verification failed" and never "bad argument", and adding an
 *         enumerator would change an enum shared by every family in this
 *         header for one family's benefit.
 */
AMA_API ama_error_t ama_frost_aggregate(
    uint8_t *signature,
    const uint8_t *sig_shares, const uint8_t *commitments,
    const uint8_t *signer_public_shares,
    const uint8_t *signer_indices, uint8_t num_signers,
    const uint8_t *message, size_t message_len,
    const uint8_t *group_public_key,
    uint8_t *bad_participant_index);

/* ============================================================================
 * AES-256-GCM AUTHENTICATED ENCRYPTION (NIST SP 800-38D)
 * ============================================================================ */

#define AMA_AES256_KEY_BYTES   32
#define AMA_AES256_GCM_NONCE_BYTES 12
#define AMA_AES256_GCM_TAG_BYTES   16

/**
 * @brief AES-256-GCM authenticated encryption
 *
 * Encrypts plaintext and produces ciphertext + 16-byte authentication tag.
 * Conforms to NIST SP 800-38D.
 *
 * @param key        32-byte AES-256 key
 * @param nonce      12-byte nonce (IV)
 * @param plaintext  Plaintext to encrypt (can be NULL if pt_len == 0)
 * @param pt_len     Length of plaintext
 * @param aad        Additional authenticated data (can be NULL if aad_len == 0)
 * @param aad_len    Length of AAD
 * @param ciphertext Output: ciphertext (same length as plaintext)
 * @param tag        Output: 16-byte authentication tag
 * @return AMA_SUCCESS or error code
 */
AMA_API ama_error_t ama_aes256_gcm_encrypt(
    const uint8_t key[32],
    const uint8_t nonce[12],
    const uint8_t *plaintext,
    size_t pt_len,
    const uint8_t *aad,
    size_t aad_len,
    uint8_t *ciphertext,
    uint8_t tag[16]
);

/**
 * @brief AES-256-GCM authenticated decryption
 *
 * Verifies authentication tag and decrypts ciphertext.
 * Returns AMA_ERROR_VERIFY_FAILED if tag mismatch.
 *
 * @param key        32-byte AES-256 key
 * @param nonce      12-byte nonce (IV)
 * @param ciphertext Ciphertext to decrypt
 * @param ct_len     Length of ciphertext
 * @param aad        Additional authenticated data (can be NULL if aad_len == 0)
 * @param aad_len    Length of AAD
 * @param tag        16-byte authentication tag to verify
 * @param plaintext  Output: decrypted plaintext (same length as ciphertext)
 * @return AMA_SUCCESS or AMA_ERROR_VERIFY_FAILED
 */
AMA_API ama_error_t ama_aes256_gcm_decrypt(
    const uint8_t key[32],
    const uint8_t nonce[12],
    const uint8_t *ciphertext,
    size_t ct_len,
    const uint8_t *aad,
    size_t aad_len,
    const uint8_t tag[16],
    uint8_t *plaintext
);

/* ============================================================================
 * SECP256K1 ELLIPTIC CURVE (BIP32 HD KEY DERIVATION)
 * ============================================================================ */

#define AMA_SECP256K1_PRIVKEY_BYTES  32
#define AMA_SECP256K1_PUBKEY_BYTES   33  /* SEC1 compressed */

/**
 * @brief Scalar multiplication on secp256k1
 *
 * Computes out = scalar * (point_x, point_y) using a constant-time Montgomery ladder.
 *
 * The input point is validated before any secret-dependent arithmetic runs:
 * a coordinate >= p (a non-canonical encoding of the reduced value) or a
 * point not on y^2 = x^3 + 7 is rejected with AMA_ERROR_INVALID_PARAM,
 * never reduced or multiplied.  The a = 0 formulas never reference b, so an
 * off-curve input would otherwise run valid arithmetic on a different curve
 * chosen by whoever supplied the point — the invalid-curve attack — under
 * the one secret scalar this file's public API takes.  secp256k1's cofactor
 * is 1, so on-curve is also in-group.  A zero scalar is rejected the same
 * way.  A nonzero scalar that is a multiple of the group order n (in 32 bytes,
 * n itself) yields the point at infinity, which has no affine encoding, and
 * returns AMA_ERROR_CRYPTO.  On both scalar refusals out_x and out_y are
 * written as zeros; on a NULL argument or an invalid point they are not
 * written.
 *
 * @param scalar    32-byte big-endian scalar
 * @param point_x   32-byte big-endian X coordinate of input point
 * @param point_y   32-byte big-endian Y coordinate of input point
 * @param out_x     Output: 32-byte big-endian X coordinate of result
 * @param out_y     Output: 32-byte big-endian Y coordinate of result
 * @return AMA_SUCCESS; AMA_ERROR_INVALID_PARAM for a NULL argument, an invalid
 *         point or a zero scalar; AMA_ERROR_CRYPTO for a result at infinity.
 */
AMA_API ama_error_t ama_secp256k1_point_mul(
    const uint8_t scalar[32],
    const uint8_t point_x[32],
    const uint8_t point_y[32],
    uint8_t out_x[32],
    uint8_t out_y[32]
);

/**
 * @brief Compute compressed SEC1 public key from private key
 *
 * Performs constant-time Montgomery ladder scalar multiplication on secp256k1.
 * Output is 33 bytes: 0x02 or 0x03 prefix + 32-byte X coordinate.
 *
 * @param privkey 32-byte private key (must be in [1, N-1])
 * @param compressed_pubkey Output: 33-byte compressed public key
 * @return AMA_SUCCESS or AMA_ERROR_INVALID_PARAM
 */
AMA_API ama_error_t ama_secp256k1_pubkey_from_privkey(
    const uint8_t privkey[32],
    uint8_t compressed_pubkey[33]
);

/**
 * @brief Check that a secp256k1 secret key is a scalar in [1, n-1]
 *
 * Constant time in the key; only the verdict is public.  Same contract as
 * libsecp256k1's secp256k1_ec_seckey_verify.
 *
 * @param seckey 32-byte big-endian secret key
 * @return AMA_SUCCESS when valid; AMA_ERROR_INVALID_PARAM when zero, at or
 *         above the group order, or NULL
 */
AMA_API ama_error_t ama_secp256k1_seckey_verify(const uint8_t seckey[32]);

/**
 * @brief out = (seckey + tweak) mod n, constant time (BIP32 CKDpriv)
 *
 * The private-child step of BIP32: k_i = (parse256(I_L) + k_par) mod n.  The
 * secret key must be in [1, n-1] and the tweak in [0, n-1], and the sum must
 * not be zero; any violation is refused (BIP32 then moves to the next index)
 * and `out` is zeroed.  Every range check runs on every call and only the
 * combined verdict is public.  `out` may alias `seckey` or `tweak`.  Same
 * contract as libsecp256k1's secp256k1_ec_seckey_tweak_add.
 *
 * @param out    Output: 32-byte big-endian sum
 * @param seckey 32-byte big-endian secret key
 * @param tweak  32-byte big-endian tweak
 * @return AMA_SUCCESS, or AMA_ERROR_INVALID_PARAM (out zeroed unless it is
 *         NULL, including when seckey or tweak is NULL)
 */
AMA_API ama_error_t ama_secp256k1_seckey_tweak_add(
    uint8_t out[32],
    const uint8_t seckey[32],
    const uint8_t tweak[32]
);

/**
 * Maximum length of a DER-encoded secp256k1 ECDSA signature, in bytes.
 *
 * 2 (SEQUENCE tag + length) + 2 * (2 (INTEGER tag + length) + 33 (a
 * 32-byte value plus a leading zero when its top bit is set)) = 72.
 * That is the structural bound and it is what a caller must allocate.
 *
 * The value actually written is at most 71, because this implementation
 * normalises to low `s`: s <= (n-1)/2 has its top bit clear, so its INTEGER
 * never needs the leading 0x00 and the maximum is 2 + 2+33 + 2+32 = 71.
 * `tests/c/test_secp256k1.c` measures 69, 70 or 71 over 20,000 signatures and
 * never 72.  The constant stays 72 so the buffer contract does not depend on
 * the low-s policy; it is a capacity, not a prediction.
 *
 * The encoding is variable length: `ama_secp256k1_ecdsa_sign` writes
 * between 8 and 71 bytes and reports the exact count.
 */
#define AMA_SECP256K1_ECDSA_MAX_SIG_LEN 72

/**
 * Length of a fixed-width secp256k1 ECDSA signature, in bytes.
 *
 * `r || s`, 32 octets each, leading zeros preserved. Unlike the DER
 * form this length is constant and carries no information about the key.
 */
#define AMA_SECP256K1_ECDSA_RAW_SIG_LEN 64

/**
 * @brief Sign a 32-byte message digest with ECDSA over secp256k1
 *
 * Deterministic per RFC 6979 §3.2 using HMAC-SHA-256: the nonce is
 * derived from the private key and the digest, so signing consumes no
 * randomness and the same inputs always produce the same signature.
 * This removes the single most destructive ECDSA failure mode — a
 * repeated or biased nonce discloses the private key outright.
 *
 * **Low-s policy.** For every valid `(r, s)` the pair `(r, n - s)` also
 * verifies, so a signature is not by itself a unique identifier. This
 * function always emits the canonical low representative
 * (`s <= (n-1)/2`), and `ama_secp256k1_ecdsa_verify` rejects the high
 * one. That is stricter than X9.62 requires, and it is deliberate: it
 * is the same malleability class as the Ed25519 non-canonical-`S`
 * defect (RFC 8032 §5.1.7), and callers routinely treat signature bytes
 * as an identity.
 *
 * Constant time with respect to `private_key` and the derived nonce.
 *
 * **Length contract.** There is no length parameter for `message` or
 * `private_key`, and no runtime length validation is possible: the
 * array sizes below decay to pointers at the ABI boundary. The caller
 * MUST supply exactly 32 readable bytes for each. Supplying fewer is
 * undefined behaviour (an out-of-bounds read); supplying more is not an
 * error but the excess is ignored, not rejected.
 *
 * @param signature      Output buffer, at least
 *                       AMA_SECP256K1_ECDSA_MAX_SIG_LEN bytes. The
 *                       caller MUST provide that much space; the
 *                       function does not know the buffer's size and
 *                       cannot check it.
 * @param signature_len  Output: number of bytes actually written (8..71 —
 *                       see AMA_SECP256K1_ECDSA_MAX_SIG_LEN, which is the
 *                       72-byte structural capacity a caller must allocate,
 *                       not the maximum this function emits).
 * @param message        Exactly 32 bytes: the message *digest*, not the
 *                       message. This function does not hash its input.
 * @param private_key    Exactly 32 bytes, big-endian, in [1, n-1].
 * @return AMA_SUCCESS, or AMA_ERROR_INVALID_PARAM on a NULL argument or
 *         a private key outside [1, n-1].
 */
AMA_API ama_error_t ama_secp256k1_ecdsa_sign(
    uint8_t *signature,
    size_t *signature_len,
    const uint8_t message[32],
    const uint8_t private_key[32]
);

/**
 * @brief Fixed-width secp256k1 ECDSA signature, `r || s`.
 *
 * Identical arithmetic to `ama_secp256k1_ecdsa_sign` — deterministic RFC 6979
 * nonce, low-`s` normalisation — differing only in the encoding: exactly
 * `AMA_SECP256K1_ECDSA_RAW_SIG_LEN` octets, `r` then `s`, each a 32-octet
 * big-endian scalar with leading zeros preserved. This is the compact wire
 * form; `ama_secp256k1_ecdsa_verify` consumes DER, so a signature produced
 * here must be re-encoded before it is verified through that entry point.
 *
 * It is also what makes the deterministic constant-time gate exact for this
 * curve. DER omits the leading zero octets of `r` and `s`, so a DER signature
 * has a key-dependent length; that term is public, but it lands inside a
 * retired-instruction count taken over the whole call and forced
 * `check_ghash_constant_time.py` to hold the `ecdsa` target at a non-zero
 * threshold. Measured through this entry point the encoder is outside the
 * measurement and the target sits at 0, like every other target in that
 * tool's THRESHOLDS table (the tool pins its own count; none is restated
 * here).
 *
 * @param signature   Output buffer of exactly 64 octets.
 * @param message     32-octet digest. This function does NOT hash.
 * @param private_key 32-octet scalar in [1, n-1].
 * @return AMA_SUCCESS, or AMA_ERROR_INVALID_PARAM. On any non-success the
 *         output buffer is zeroized rather than left partly written.
 */
AMA_API ama_error_t ama_secp256k1_ecdsa_sign_raw(
    uint8_t signature[64],
    const uint8_t message[32],
    const uint8_t private_key[32]);

/**
 * @brief Verify a DER-encoded ECDSA signature over secp256k1
 *
 * **Strict DER.** Only the canonical encoding is accepted:
 * `30 <len> 02 <rlen> <r> 02 <slen> <s>` with short-form lengths,
 * minimal INTEGER encodings, no superfluous leading zero, no negative
 * INTEGER, and no trailing bytes. Non-minimal lengths, indefinite
 * length, and appended data are all rejected rather than tolerated.
 *
 * **Range and low-s.** `r` and `s` must each lie in `[1, n-1]`. A value
 * `>= n` is rejected rather than reduced — reducing would let a second,
 * distinct byte string verify for the same message. High `s` is
 * rejected for the same reason (see `ama_secp256k1_ecdsa_sign`).
 *
 * **Canonical public key.** The `Qx` and `Qy` coordinates must each be a
 * canonical field element in `[0, p)`. A coordinate `>= p` is rejected,
 * not silently reduced modulo `p` — the same input-canonicalization stance
 * the range check above takes for `r`/`s` and Ed25519 takes for `S`. This
 * is the deliberate policy analogue of the X25519 non-canonical-`u`
 * decision, resolved here toward rejection (a signature must not verify
 * under a second, non-canonical encoding of the same key) rather than the
 * reduction X25519 uses (two peers must derive one shared secret). Pinned
 * by `tests/test_secp256k1_ecdsa_noncanonical_pubkey.py`; see INVARIANT-29.
 *
 * **Variable time by design.** Every input is public — the public key,
 * the signature, and the message digest — so verification does not
 * carry a constant-time obligation and does not claim one. This matches
 * what `ama_ed25519_batch_verify` states for the same reason.
 *
 * **Length contract.** `signature_len` bounds `signature` and IS
 * checked. `message` and `public_key` have no length parameter and no
 * runtime length validation: the caller MUST supply exactly 32 and
 * exactly 64 readable bytes respectively. Fewer is undefined behaviour;
 * more is ignored rather than rejected.
 *
 * @param signature      DER-encoded signature.
 * @param signature_len  Length of `signature` in bytes. Bounds every
 *                       read from that buffer.
 * @param message        Exactly 32 bytes: the message digest.
 * @param public_key     Exactly 64 bytes: the uncompressed affine point
 *                       as X||Y, big-endian, WITHOUT the SEC 1 `0x04`
 *                       prefix. Each coordinate must be a canonical field
 *                       element in `[0, p)` (a coordinate `>= p` is
 *                       rejected), and the point is verified to satisfy the
 *                       curve equation `y^2 = x^3 + 7`.
 * @return AMA_SUCCESS when the signature is valid,
 *         AMA_ERROR_VERIFY_FAILED when it is not,
 *         AMA_ERROR_INVALID_PARAM on a NULL argument.
 */
AMA_API ama_error_t ama_secp256k1_ecdsa_verify(
    const uint8_t *signature,
    size_t signature_len,
    const uint8_t message[32],
    const uint8_t public_key[64]
);

/**
 * @name ECDSA verification policy flags (for ama_secp256k1_ecdsa_verify_ex)
 * @{
 */
/** Strict policy (the `ama_secp256k1_ecdsa_verify` default): reject high `s`. */
#define AMA_SECP256K1_ECDSA_VERIFY_STRICT   0u
/**
 * Accept high `s` (the non-canonical malleability twin `n - s`). Set this ONLY
 * to verify conformant third-party X9.62 signatures that do not follow the
 * low-`s` convention. Range (`r, s in [1, n-1]`) and canonical public-key
 * (`Qx, Qy < p`) checks are NOT relaxed by this flag — only the low-`s`
 * malleability rejection is. Prefer the strict default whenever you control
 * the signer, so a signature stays a unique identifier for its (key, message).
 */
#define AMA_SECP256K1_ECDSA_ALLOW_HIGH_S    1u
/** @} */

/**
 * @brief Verify a DER-encoded ECDSA signature with an explicit policy.
 *
 * Identical to `ama_secp256k1_ecdsa_verify` except the low-`s` policy is
 * caller-selected via `flags`. `flags == AMA_SECP256K1_ECDSA_VERIFY_STRICT`
 * (0) reproduces `ama_secp256k1_ecdsa_verify` exactly. Unknown flag bits are
 * ignored (forward-compatible). All other checks — strict DER, `r, s` range,
 * canonical `Qx`/`Qy`, curve membership — are unconditional and identical to
 * the strict entry point.
 *
 * @param signature      DER-encoded signature.
 * @param signature_len  Length of `signature` in bytes; bounds every read.
 * @param message        Exactly 32 bytes: the message digest.
 * @param public_key     Exactly 64 bytes: the uncompressed affine point X||Y.
 * @param flags          Bitwise-OR of AMA_SECP256K1_ECDSA_* policy flags.
 * @return AMA_SUCCESS when the signature is valid under `flags`,
 *         AMA_ERROR_VERIFY_FAILED when it is not,
 *         AMA_ERROR_INVALID_PARAM on a NULL argument.
 */
AMA_API ama_error_t ama_secp256k1_ecdsa_verify_ex(
    const uint8_t *signature,
    size_t signature_len,
    const uint8_t message[32],
    const uint8_t public_key[64],
    uint32_t flags
);

/**
 * @brief Decompress a SEC 1 compressed secp256k1 public key.
 *
 * Recovers `y` from `x` as a modular square root and then proves it by
 * squaring, so an `x` that is not on the curve is rejected rather than
 * returned as an off-curve point. The `x` coordinate must be a canonical
 * field element in `[0, p)` (INVARIANT-29); a value `>= p` is rejected, never
 * reduced.
 *
 * Exists so `ama_cryptography.key_formats` can import the compressed form —
 * which is what SPKI, COSE and the Bitcoin/Ethereum ecosystems actually carry
 * for this curve — without performing elliptic-curve arithmetic in Python.
 *
 * Every input is public, so this is variable time by design.
 *
 * @param compressed   33 octets: 0x02/0x03 prefix followed by big-endian X.
 * @param uncompressed Output: 64 octets, X || Y big-endian, no prefix — the
 *                     form `ama_secp256k1_ecdsa_verify` consumes.
 * @return AMA_SUCCESS, or AMA_ERROR_INVALID_PARAM for a bad prefix, a
 *         non-canonical X, or an X that is not on the curve.
 */
AMA_API ama_error_t ama_secp256k1_pubkey_decompress(
    const uint8_t compressed[33],
    uint8_t uncompressed[64]
);

/* ============================================================================
 * NIST PRIME CURVES — P-256 / P-384 / P-521 (ECDSA + ECDH)
 *
 * Curve parameters from SP 800-186, ECDSA from FIPS 186-5, ECDH from
 * SP 800-56A §5.7.1.2 (cofactor 1), deterministic nonces from RFC 6979,
 * point encodings from SEC 1 v2 §2.3.3.  Implemented in src/c/ama_nistp.c.
 *
 * Representation conventions, identical across the three curves:
 *   - A private key is `ama_nistp_field_bytes(curve)` big-endian octets in
 *     [1, n-1]:  32 (P-256), 48 (P-384), 66 (P-521).
 *   - A public key is `2 * field_bytes` octets, X || Y big-endian, with NO
 *     SEC 1 prefix octet — matching `ama_secp256k1_ecdsa_verify`'s 64-byte
 *     form.  Use ama_nistp_point_encode / _decode to move to and from
 *     prefixed SEC 1 (0x04 uncompressed, 0x02/0x03 compressed).
 *   - A signature is either DER (X.509, TLS, PKCS#11) or fixed-width
 *     `r || s` of `2 * field_bytes` octets (JWS RFC 7515 §3.4, COSE
 *     RFC 8152 §8.1, WebAuthn).  Both are first-class here.
 *
 * Digest inputs are 32, 48 or 64 octets (SHA-256 / SHA-384 / SHA-512).  These
 * functions never hash: pass a digest.  The digest width also selects the
 * RFC 6979 HMAC, as the RFC prescribes.  A digest wider than the group order
 * is truncated per FIPS 186-5 rather than folded, so signing a SHA-512 digest
 * under P-256 is well defined and interoperable.
 * ============================================================================ */

/**
 * @brief NIST prime-curve selector.
 *
 * Numeric values are stable and form part of the AMA ABI.  They are the curve
 * bit-sizes rather than a dense 0..2 index, for the reason INVARIANT-35 gives:
 * 0 is what an uninitialised or forgotten field holds, and a dense index makes
 * that value silently mean "P-256".  With this numbering, 0 names nothing and
 * is refused.  The values also do not collide with ama_ml_kem_param_set_t or
 * ama_ml_dsa_param_set_t, so a call routed to the wrong family is rejected
 * rather than resolved.
 */
typedef enum {
    AMA_NIST_CURVE_P256 = 256,  /**< NIST P-256 / secp256r1 / prime256v1 */
    AMA_NIST_CURVE_P384 = 384,  /**< NIST P-384 / secp384r1 */
    AMA_NIST_CURVE_P521 = 521   /**< NIST P-521 / secp521r1 */
} ama_nist_curve_t;

/** Largest field/scalar octet width across the supported curves (P-521). */
#define AMA_NISTP_MAX_FIELD_BYTES 66
/** Largest public key: X || Y for P-521. */
#define AMA_NISTP_MAX_PUBKEY_BYTES 132
/** Largest DER ECDSA signature: P-521, long-form SEQUENCE length. */
#define AMA_NISTP_MAX_SIG_LEN 141

/**
 * @name ECDSA signing policy flags (for the _ex signing entry points)
 *
 * Low-`s` is a property of a sign/verify *pair*. Setting
 * AMA_NISTP_ECDSA_SIGN_LOW_S without the matching
 * AMA_NISTP_ECDSA_REQUIRE_LOW_S on the verifier buys nothing — the high twin
 * of the resulting signature still verifies — and costs RFC 6979 conformance.
 * Set both, or neither. See INVARIANT-34.
 * @{
 */
/**
 * Default: deterministic, and `s` emitted exactly as RFC 6979 produces it.
 *
 * This is what makes `ama_nistp_ecdsa_sign` reproduce RFC 6979's own
 * Appendix A.2.5 / A.2.6 / A.2.7 vectors byte-for-byte.
 */
#define AMA_NISTP_ECDSA_SIGN_DEFAULT  0u
/**
 * Emit the low-`s` representative (negate when `s > (n-1)/2`).
 *
 * Still X9.62-conformant, but no longer RFC 6979-conformant: roughly half of
 * all signatures will differ from the value the RFC specifies. Use only when
 * the verifier is also set to AMA_NISTP_ECDSA_REQUIRE_LOW_S.
 */
#define AMA_NISTP_ECDSA_SIGN_LOW_S    1u
/**
 * Mix 32 fresh CSPRNG octets into the RFC 6979 nonce DRBG as "additional
 * data" (RFC 6979 §3.6).
 *
 * The nonce stays safe if the RNG is broken (it degrades to the deterministic
 * case) and the deterministic path is hardened against fault injection.
 * Signatures are no longer reproducible, so this cannot be checked against
 * the RFC vectors — that is what the deterministic default is for.
 */
#define AMA_NISTP_ECDSA_SIGN_HEDGED   2u
/** @} */

/**
 * @name ECDSA verification policy flags (for the _ex entry points)
 * @{
 */
/**
 * Default policy: accept either `s` representative.
 *
 * This is X9.62 / FIPS 186-5 / RFC 3279 behaviour and is required for
 * interoperating with TLS, X.509, JWS and WebAuthn signers, none of which
 * normalise `s`.  It is a deliberate divergence from the secp256k1 default
 * (INVARIANT-28), declared and justified in INVARIANT-34: the checks that
 * cost no interoperability — minimal DER, `r, s` strictly in [1, n-1], and
 * public-key coordinates strictly in [0, p) — remain unconditional here, and
 * AMA's own signer still emits only the low representative.
 */
#define AMA_NISTP_ECDSA_VERIFY_DEFAULT  0u
/**
 * Reject the high-`s` representative, making a signature a unique identifier
 * for its (key, digest) pair.  Use this when you control the signer.
 */
#define AMA_NISTP_ECDSA_REQUIRE_LOW_S   1u
/** @} */

/** @brief Octet width of a field element / scalar; 0 for an unknown curve. */
AMA_API size_t ama_nistp_field_bytes(ama_nist_curve_t curve);

/** @brief Octet width of an X || Y public key; 0 for an unknown curve. */
AMA_API size_t ama_nistp_pubkey_bytes(ama_nist_curve_t curve);

/** @brief Upper bound on a DER ECDSA signature; 0 for an unknown curve. */
AMA_API size_t ama_nistp_sig_der_max_len(ama_nist_curve_t curve);

/** @brief Canonical curve name ("P-256"/"P-384"/"P-521"), or NULL. */
AMA_API const char *ama_nistp_curve_name(ama_nist_curve_t curve);

/**
 * @brief Generate a fresh keypair from the platform CSPRNG.
 *
 * The private scalar is drawn by rejection sampling into [1, n-1] — not by
 * reducing a wide random value — so the distribution is exactly uniform.
 *
 * @param curve        Curve selector.
 * @param private_key  Output: `field_bytes` octets, big-endian.
 * @param public_key   Output: `2 * field_bytes` octets, X || Y big-endian.
 * @return AMA_SUCCESS, AMA_ERROR_INVALID_PARAM, or AMA_ERROR_CRYPTO if the
 *         system CSPRNG failed.  On any failure the private key buffer is
 *         zeroed before returning.
 */
AMA_API ama_error_t ama_nistp_keypair(ama_nist_curve_t curve,
                                      uint8_t *private_key,
                                      uint8_t *public_key);

/**
 * @brief Derive the public key for an existing private scalar.
 * @return AMA_ERROR_INVALID_PARAM if the scalar is zero or >= n.
 */
AMA_API ama_error_t ama_nistp_pubkey_from_privkey(ama_nist_curve_t curve,
                                                  const uint8_t *private_key,
                                                  uint8_t *public_key);

/**
 * @brief Full public-key validation.
 *
 * Checks that both coordinates are canonical field elements in [0, p), that
 * the point satisfies y^2 = x^3 - 3x + b, and that it is not the identity.
 * All three curves have cofactor 1 and prime order, so this is exactly
 * "a member of the prime-order group" — no order check is skipped.
 *
 * @return AMA_SUCCESS if the key is valid, AMA_ERROR_VERIFY_FAILED if not.
 */
AMA_API ama_error_t ama_nistp_pubkey_validate(ama_nist_curve_t curve,
                                              const uint8_t *public_key);

/**
 * @brief Encode X || Y as a prefixed SEC 1 point.
 *
 * @param compressed Nonzero for 0x02/0x03 || X, zero for 0x04 || X || Y.
 * @param out        Buffer of at least `2 * field_bytes + 1` octets.
 * @param out_len    Output: octets written.
 * @return AMA_ERROR_INVALID_PARAM if the point does not validate.
 */
AMA_API ama_error_t ama_nistp_point_encode(ama_nist_curve_t curve,
                                           const uint8_t *public_key,
                                           int compressed,
                                           uint8_t *out, size_t *out_len);

/**
 * @brief Decode a prefixed SEC 1 point (compressed or uncompressed) to X || Y.
 *
 * Decompression recovers y as a modular square root and then *proves* it by
 * squaring: an x-coordinate that is not on the curve is rejected rather than
 * yielding a point off the curve.  The decoded point is validated in full
 * before it is returned.
 *
 * @return AMA_ERROR_INVALID_PARAM on any malformed or off-curve input; the
 *         output buffer is zeroed in that case.
 */
AMA_API ama_error_t ama_nistp_point_decode(ama_nist_curve_t curve,
                                           const uint8_t *in, size_t in_len,
                                           uint8_t *public_key);

/**
 * @brief ECDH shared secret (SP 800-56A §5.7.1.2 ECC CDH, cofactor 1).
 *
 * The peer key is fully validated *before* the private scalar touches it —
 * this is the invalid-curve defence, and it is not optional. The output is
 * the raw x-coordinate (`field_bytes` octets, "Z" in SP 800-56A); it is key
 * material, not a key: run it through a KDF (`ama_hkdf_sha256` and friends)
 * before use.
 *
 * @return AMA_ERROR_INVALID_PARAM if the private scalar is out of range or
 *         the peer key fails validation; AMA_ERROR_CRYPTO if the result is
 *         the identity.  The output buffer is zeroed on any failure.
 */
AMA_API ama_error_t ama_nistp_ecdh(ama_nist_curve_t curve,
                                   const uint8_t *private_key,
                                   const uint8_t *peer_public_key,
                                   uint8_t *shared_secret);

/**
 * @brief Deterministic ECDSA signature (RFC 6979), DER-encoded.
 *
 * No randomness is consumed and identical inputs always produce an identical
 * signature. `s` is emitted exactly as RFC 6979 specifies it, so this
 * reproduces the RFC's own Appendix A.2.5 / A.2.6 / A.2.7 vectors
 * byte-for-byte — pinned by tests/kat/rfc6979/ecdsa_prime_curves.kat.
 *
 * Equivalent to ama_nistp_ecdsa_sign_ex(..., AMA_NISTP_ECDSA_SIGN_DEFAULT).
 *
 * @param digest       Digest to sign. This function does NOT hash.
 * @param digest_len   32, 48 or 64. Any other width is rejected.
 * @param signature    Buffer of at least `ama_nistp_sig_der_max_len(curve)`.
 * @param signature_len Output: octets written.
 */
AMA_API ama_error_t ama_nistp_ecdsa_sign(ama_nist_curve_t curve,
                                         const uint8_t *digest, size_t digest_len,
                                         const uint8_t *private_key,
                                         uint8_t *signature, size_t *signature_len);

/**
 * @brief Deterministic ECDSA signature, fixed-width `r || s`.
 *
 * The JWS / COSE / WebAuthn wire form. Identical arithmetic to
 * ama_nistp_ecdsa_sign; only the encoding differs.
 *
 * @param signature Buffer of exactly `2 * field_bytes` octets.
 */
AMA_API ama_error_t ama_nistp_ecdsa_sign_raw(ama_nist_curve_t curve,
                                             const uint8_t *digest, size_t digest_len,
                                             const uint8_t *private_key,
                                             uint8_t *signature);

/**
 * @brief Hedged deterministic ECDSA signature (RFC 6979 §3.6), DER-encoded.
 *
 * Equivalent to ama_nistp_ecdsa_sign_ex(..., AMA_NISTP_ECDSA_SIGN_HEDGED).
 * Signatures are NOT reproducible — use ama_nistp_ecdsa_sign when
 * reproducibility is the requirement.
 */
AMA_API ama_error_t ama_nistp_ecdsa_sign_hedged(ama_nist_curve_t curve,
                                                const uint8_t *digest, size_t digest_len,
                                                const uint8_t *private_key,
                                                uint8_t *signature, size_t *signature_len);

/**
 * @brief ECDSA signature with an explicit AMA_NISTP_ECDSA_SIGN_* policy, DER.
 *
 * Every combination of {deterministic, hedged} x {RFC 6979 `s`, low `s`} is
 * reachable through this one entry point. Unknown flag bits are rejected with
 * AMA_ERROR_INVALID_PARAM rather than ignored.
 */
AMA_API ama_error_t ama_nistp_ecdsa_sign_ex(ama_nist_curve_t curve,
                                            const uint8_t *digest, size_t digest_len,
                                            const uint8_t *private_key,
                                            uint8_t *signature, size_t *signature_len,
                                            uint32_t flags);

/** @brief As ama_nistp_ecdsa_sign_ex, emitting fixed-width `r || s`. */
AMA_API ama_error_t ama_nistp_ecdsa_sign_raw_ex(ama_nist_curve_t curve,
                                                const uint8_t *digest, size_t digest_len,
                                                const uint8_t *private_key,
                                                uint8_t *signature, uint32_t flags);

/**
 * @brief Verify a DER-encoded ECDSA signature (default X9.62 policy).
 *
 * Unconditional checks in every mode: minimal DER only (short form, or the
 * single long-form octet where the body genuinely exceeds 127 octets),
 * minimal INTEGERs, no trailing bytes; `r` and `s` strictly in [1, n-1]
 * rather than reduced into range; public-key coordinates strictly in [0, p);
 * and the point on the curve and not the identity.
 *
 * Variable time by design — every input is public.
 *
 * @return AMA_SUCCESS if valid, AMA_ERROR_VERIFY_FAILED if not,
 *         AMA_ERROR_INVALID_PARAM on a NULL pointer or bad digest width.
 */
AMA_API ama_error_t ama_nistp_ecdsa_verify(ama_nist_curve_t curve,
                                           const uint8_t *digest, size_t digest_len,
                                           const uint8_t *public_key,
                                           const uint8_t *signature, size_t signature_len);

/** @brief As ama_nistp_ecdsa_verify with an explicit AMA_NISTP_ECDSA_* policy. */
AMA_API ama_error_t ama_nistp_ecdsa_verify_ex(ama_nist_curve_t curve,
                                              const uint8_t *digest, size_t digest_len,
                                              const uint8_t *public_key,
                                              const uint8_t *signature, size_t signature_len,
                                              uint32_t flags);

/** @brief Verify a fixed-width `r || s` signature (default X9.62 policy). */
AMA_API ama_error_t ama_nistp_ecdsa_verify_raw(ama_nist_curve_t curve,
                                               const uint8_t *digest, size_t digest_len,
                                               const uint8_t *public_key,
                                               const uint8_t *signature,
                                               size_t signature_len);

/** @brief As ama_nistp_ecdsa_verify_raw with an explicit policy. */
AMA_API ama_error_t ama_nistp_ecdsa_verify_raw_ex(ama_nist_curve_t curve,
                                                  const uint8_t *digest, size_t digest_len,
                                                  const uint8_t *public_key,
                                                  const uint8_t *signature,
                                                  size_t signature_len,
                                                  uint32_t flags);

/**
 * @brief Convert a DER signature to fixed-width `r || s`.
 *
 * Re-applies the strict DER rules and the [1, n-1] range check, so a
 * conversion cannot launder an out-of-range or sloppily encoded component
 * into a well-formed one.
 */
AMA_API ama_error_t ama_nistp_sig_der_to_raw(ama_nist_curve_t curve,
                                             const uint8_t *der, size_t der_len,
                                             uint8_t *raw, size_t *raw_len);

/** @brief Convert a fixed-width `r || s` signature to minimal DER. */
AMA_API ama_error_t ama_nistp_sig_raw_to_der(ama_nist_curve_t curve,
                                             const uint8_t *raw, size_t raw_len,
                                             uint8_t *der, size_t *der_len);

/* ============================================================================
 * X25519 KEY EXCHANGE (RFC 7748)
 * ============================================================================ */

#define AMA_X25519_KEY_BYTES 32

/**
 * @brief Generate X25519 keypair
 *
 * Generates a random secret key (clamped per RFC 7748) and computes
 * the corresponding public key via scalar multiplication with base point 9.
 *
 * @param public_key Output: 32-byte public key
 * @param secret_key Output: 32-byte secret key (clamped)
 * @return AMA_SUCCESS or error code
 */
AMA_API ama_error_t ama_x25519_keypair(
    uint8_t public_key[32],
    uint8_t secret_key[32]
);

/**
 * @brief X25519 Diffie-Hellman key exchange
 *
 * Computes shared_secret = X25519(our_secret_key, their_public_key).
 * Returns AMA_ERROR_CRYPTO if result is all-zero (low-order point rejection).
 *
 * **Non-canonical u-coordinate.** RFC 7748 §5 masks bit 255 of the peer's
 * u-coordinate and then works modulo p = 2^255 - 19, which leaves 19
 * encodings — the values in [p, 2^255) — that are representable but not
 * canonical.  This library REDUCES such a u modulo p before the ladder, so
 * the shared secret is the one every reference implementation (ref10,
 * Andrew Moon's curve25519, libsodium) computes for the reduced value: the
 * Wycheproof x25519 tc88 input `p + 3`, for instance, is treated as `3`.
 * RFC 7748 permits either reducing or consuming the value unreduced;
 * reducing is chosen deliberately, so two peers that agree on a public key
 * can never derive different secrets.  The reduction is constant time (one
 * unconditional conditional subtraction of p) and is applied on every field
 * path and in `ama_x25519_scalarmult_batch`.  Pinned by
 * tests/test_x25519_canonical_u.py; see INVARIANT-27.
 *
 * @param shared_secret Output: 32-byte shared secret
 * @param our_secret_key Our 32-byte secret key
 * @param their_public_key Their 32-byte public key
 * @return AMA_SUCCESS or AMA_ERROR_CRYPTO
 */
AMA_API ama_error_t ama_x25519_key_exchange(
    uint8_t shared_secret[32],
    const uint8_t our_secret_key[32],
    const uint8_t their_public_key[32]
);

/**
 * @brief Batched X25519 Diffie-Hellman key exchange.
 *
 * Computes `out[k] = X25519(scalars[k], points[k])` for k in [0, count).
 *
 * On x86-64 hosts where the AVX2 4-way Montgomery-ladder kernel is
 * **opted in** via `AMA_DISPATCH_USE_X25519_AVX2=1`, batches with at
 * least one full 4-lane chunk (N >= 4) dispatch those full chunks to
 * a SIMD path that runs four ladders in parallel; any tail (N % 4)
 * is processed via the scalar single-shot path.  Batches with N of
 * 1, 2, or 3 use the scalar fe64 / fe51 / gf16 path entirely — the
 * batch wrapper never pads short calls up to four lanes.  The 4-way
 * kernel is opt-in because on hosts with the scalar fe64 (MULX/ADX)
 * field path, four sequential scalar ladders are faster than four
 * AVX2 lanes of the 32-bit-limb ladder; the kernel is provided for
 * the future AVX-512 IFMA port and for CI/test coverage of the SIMD
 * path.  Single-element batches (N == 1) bypass the 4-way kernel
 * entirely so callers do not pay the 3-lane zero-fill cost on the
 * hot path of `ama_x25519_key_exchange`.
 *
 * Output is byte-identical to N sequential `ama_x25519_key_exchange`
 * calls (verified by `tests/c/test_x25519.c` across both code paths).
 *
 * Low-order rejection is aggregated across the batch: if ANY lane's
 * shared secret is all-zero (RFC 7748 §6.1 low-order point), the
 * function returns `AMA_ERROR_CRYPTO` and ALL outputs are zeroed
 * before return — preventing accidental use of a partially-failing
 * batch result.
 *
 * Standards reference: RFC 7748 §5 (clamp + scalar mult) and §6.1
 * (low-order rejection).  Each `points[k]` u-coordinate is reduced modulo
 * p = 2^255 - 19 if non-canonical, exactly as `ama_x25519_key_exchange`
 * documents.
 *
 * @param out      Output: count × 32-byte shared-secret slots
 * @param scalars  Input:  count × 32-byte secret keys (pre-clamping)
 * @param points   Input:  count × 32-byte u-coordinates
 * @param count    Number of independent X25519 operations (0 returns AMA_SUCCESS)
 * @return AMA_SUCCESS on success, AMA_ERROR_INVALID_PARAM if any pointer
 *         is NULL with `count > 0`, or AMA_ERROR_CRYPTO on low-order
 *         rejection (with all outputs zeroed).
 */
AMA_API ama_error_t ama_x25519_scalarmult_batch(
    uint8_t out[][32],
    const uint8_t scalars[][32],
    const uint8_t points[][32],
    size_t count
);

/**
 * @brief Return the X25519 field-arithmetic path selected at compile time.
 *
 * Returns one of the string literals "fe64" (radix 2^64, 4 limbs — x86-64
 * GCC/Clang default), "fe51" (radix 2^51, 5 limbs — non-x86-64 64-bit
 * GCC/Clang fallback), or "gf16" (radix 2^16, 16 limbs — MSVC and 32-bit
 * portable fallback). By default the selection is determined by the
 * compiler and target architecture, but builds may also explicitly
 * force the 64-bit or 51-bit field path via `-DAMA_X25519_FORCE_FE64`
 * or `-DAMA_X25519_FORCE_FE51` at compile time (used by
 * `tests/c/test_x25519_field_equiv.c` to compile both paths into one
 * test binary for byte-equivalence checks). The selection is otherwise
 * deterministic and stable for a given toolchain.
 *
 * Used by the path-pinning regression test
 * (`tests/c/test_x25519_path.c`) to assert that a future build-flag
 * change cannot silently regress the compiled-in path.
 */
AMA_API const char *ama_x25519_field_path(void);

/**
 * @brief Benchmark/test-only override for the X25519 fe64 MULX+ADX runtime gate.
 *
 * Sets a process-wide override for the BMI2 (MULX) + ADX (ADCX/ADOX) bundle
 * gate consulted by `x25519_scalarmult()` (see `ama_cpuid_has_x25519_mulx()`).
 * Used by `benchmarks/benchmark_c_raw.c` to measure the MULX+ADX kernel on-vs-
 * off without rebuilding, and by equivalence tests that pin the pure-C fe64
 * path on hosts where the kernel would otherwise be selected.
 *
 * **NOT a production policy knob.** The default policy (CPUID-driven auto-
 * selection) is byte-identical across both paths; this override exists only
 * for measurement and equivalence-test harnesses.
 *
 * @param mode  -1 = auto (default; honour CPUID),
 *               0 = force kernel off (pure-C fe64 even when CPUID + build
 *                   would otherwise select the MULX+ADX kernel),
 *               1 = force kernel on  (only takes effect when the kernel TU
 *                   was actually compiled in via `AMA_HAVE_X25519_FE64_MULX_IMPL`
 *                   AND the host CPUID exposes BMI2+ADX; otherwise pure-C
 *                   fe64 still runs and the call is a no-op).
 *
 * On non-x86-64 toolchains, on builds without `AMA_HAVE_X25519_FE64_MULX_IMPL`,
 * and on field paths other than fe64 (fe51 / gf16), this call is a documented
 * no-op so benchmark/test code can call it unconditionally.
 *
 * **Scope.** The override is consulted by the single-shot scalarmult driver
 * `x25519_scalarmult()` — the path that backs every `ama_x25519_key_exchange()`
 * call and the per-lane scalar tail of `ama_x25519_scalarmult_batch()` (lanes
 * outside the full 4-lane chunks the opt-in `tbl->x25519_x4` kernel processes,
 * including any short batch of 1/2/3 lanes that bypasses that kernel
 * entirely). It is NOT consulted inside the 4-lane AVX2/IFMA `x25519_x4`
 * dispatch kernel itself, which has its own field-arithmetic body and is
 * gated by `AMA_DISPATCH_USE_X25519_AVX2` rather than by this override.
 * Benchmark callers wanting MULX-on-vs-off coverage of batch lanes should
 * stay on the single-shot path (or rebuild without the 4-way kernel).
 *
 * **Threading contract.** The override backing store is consulted on the hot
 * path of every single-shot scalarmult call (above) without internal
 * synchronisation. Callers MUST invoke `ama_x25519_set_mulx_override()`
 * only from a single thread during harness / test setup, with **no**
 * concurrent scalarmult work in flight on any thread. Calling the setter
 * while X25519 operations execute on other threads is **undefined behaviour
 * at the C language level** (an unsynchronised read racing with the
 * setter's write is a data race under the C11 memory model —
 * `<stdatomic.h>` is not used here intentionally, because adding atomicity
 * would imply this is a runtime-safe knob, which it is not). The
 * single-threaded-setup contract is the safety guarantee; no
 * architecture-level claim about word-write tearing is made.
 */
AMA_API void ama_x25519_set_mulx_override(int mode);

/**
 * @brief Read the currently-effective MULX override value (after clamp).
 *
 * Returns -1 (auto), 0 (force off), or 1 (force on). Any setter call with a
 * mode outside {-1, 0, 1} is coerced to -1 before it lands here, so this
 * getter is the authoritative observation of what
 * `ama_x25519_set_mulx_override()` actually stored. Bench/test harnesses
 * use this to verify the clamp behaviour directly rather than inferring it
 * from byte-identical shared secrets (which is necessary but not sufficient).
 *
 * Same single-threaded contract as the setter — see
 * `ama_x25519_set_mulx_override()` above.
 */
AMA_API int ama_x25519_get_mulx_override(void);

/* Test-only symbol `ama_x25519_mulx_last_used_get(void)` — reports which fe64
 * kernel the most recent `x25519_scalarmult()` actually selected (-1 = no fe64
 * scalarmult has run yet, or this build has no fe64/MULX path; 0 = pure-C
 * fe64 schoolbook; 1 = BMI2+ADX MULX kernel). Compiled only into the test
 * library (AMA_TESTING_MODE), declared as `extern` directly in tests that
 * need it (see `tests/c/test_x25519_mulx_override.c`) — same pattern as
 * `ama_dilithium_randombytes_hook`. Intentionally NOT declared here so it
 * cannot be referenced from production code. */

/**
 * @brief Benchmark-only forward NTT over the static Dilithium zetas table.
 *
 * Runs one forward Number-Theoretic Transform (NTT) over `poly[256]` using the
 * compiled-in zetas constants. `use_dispatch != 0` selects the dispatched SIMD
 * kernel (AVX2 / NEON / SVE2 / AVX-512 when wired and runtime-gated on); `0`
 * selects the scalar reference loop. Exposed so `benchmark_c_raw.c` can isolate
 * the NTT kernel cost from the surrounding ML-DSA-65 sign/verify code that
 * `bench_dilithium_sign()` measures end-to-end.
 *
 * Not part of the production ML-DSA API; production callers go through
 * `ama_dilithium_sign()` / `ama_dilithium_verify()` (FIPS 204 §5.2 / §5.3,
 * ML-DSA.Sign / ML-DSA.Verify with the empty context).
 */
AMA_API void ama_dilithium_ntt_bench(int32_t poly[256], int use_dispatch);

/**
 * @brief Benchmark-only inverse NTT over the static Dilithium zetas table.
 *
 * Inverse counterpart of `ama_dilithium_ntt_bench()`. Includes the final
 * Montgomery-domain scaling by `f = 41978 = R^2 / N mod q` (where `R = 2^32
 * mod q`, `N = 256`), so the output is in the same Montgomery domain ML-DSA
 * uses internally — i.e. `invntt_bench(ntt_bench(a))[j] = a[j] * R mod q`,
 * not `a[j]` byte-for-byte. To recover the original standard-domain
 * polynomial from the round-trip output, apply a single Montgomery
 * reduction per coefficient. Same `use_dispatch` semantics.
 */
AMA_API void ama_dilithium_invntt_bench(int32_t poly[256], int use_dispatch);

/**
 * @brief Read which path the most recent `ama_dilithium_ntt_bench()` call took.
 *
 * Returns -1 if the wrapper has not been called yet in this process, 0 if
 * the scalar reference loop ran, or 1 if the dispatched SIMD kernel ran.
 * Lets a regression test verify the selector wiring directly instead of
 * inferring it from output byte-equality (which is necessary but not
 * sufficient — both paths are designed to produce identical bytes).
 *
 * Pair with `ama_dilithium_ntt_dispatch_slot_wired()` to predict the
 * expected value on hosts without the SIMD slot installed (where
 * `use_dispatch=1` falls through to scalar).
 */
AMA_API int ama_dilithium_ntt_bench_last_dispatch_get(void);

/**
 * @brief Inverse-NTT counterpart of `ama_dilithium_ntt_bench_last_dispatch_get()`.
 */
AMA_API int ama_dilithium_invntt_bench_last_dispatch_get(void);

/**
 * @brief Report whether the dispatched Dilithium forward-NTT SIMD slot
 *        is non-NULL on this host (CPUID + build-time slot population).
 *
 * Returns 1 if the dispatch table has a non-NULL `dilithium_ntt` pointer
 * (AVX2 / NEON / SVE2 / AVX-512 wired), 0 otherwise. Bench/test code
 * uses this to predict what `ama_dilithium_ntt_bench(poly, 1)` will
 * actually do: when the slot is NULL, even `use_dispatch=1` falls through
 * to the scalar reference and the last-dispatch tracker will read 0.
 */
AMA_API int ama_dilithium_ntt_dispatch_slot_wired(void);

/**
 * @brief Inverse-NTT counterpart of `ama_dilithium_ntt_dispatch_slot_wired()`.
 */
AMA_API int ama_dilithium_invntt_dispatch_slot_wired(void);

/* ============================================================================
 * ARGON2ID KEY DERIVATION (RFC 9106)
 * ============================================================================ */

#define AMA_ARGON2_SALT_BYTES  16
#define AMA_ARGON2_TAG_BYTES   32

/**
 * @brief Upper bound on Argon2id output/tag length accepted by the public API.
 *
 * RFC 9106 §3.2 permits out_len up to 2^32 - 1 bytes, but every real-world
 * deployment uses 16–64 bytes; sizes above ~128 are cryptographically
 * indistinguishable from 64 and only waste compute / memory.  A 1024-byte
 * cap (32× the default tag length) is the application-sane ceiling we
 * enforce at every public entry point to bound worst-case CPU time and
 * prevent a caller-controlled ``tag_len`` from becoming a
 * memory-exhaustion / DoS vector in ``ama_argon2id_legacy_verify`` (which
 * heap-allocates ``computed[tag_len]`` to hold the freshly-derived tag).
 */
#define AMA_ARGON2ID_MAX_TAG_LEN  1024u

/**
 * @brief Argon2id password hashing / key derivation (RFC 9106)
 *
 * Memory-hard KDF with resistance to GPU/ASIC attacks.
 * Single-threaded execution (parallelism affects block layout only).
 *
 * Parameters outside the RFC 9106 Sec 3.1 domain are rejected with
 * ``AMA_ERROR_INVALID_PARAM`` — never silently clamped — so a tag is only
 * ever derived under exactly the parameters the caller supplied.
 *
 * @param password    Password bytes
 * @param pwd_len     Password length
 * @param salt        Salt (>= 8 bytes required, 16 recommended)
 * @param salt_len    Salt length (>= 8)
 * @param t_cost      Time cost (iterations, >= 1)
 * @param m_cost      Memory cost in KiB (>= 8 * parallelism)
 * @param parallelism Degree of parallelism (lanes, 1..255)
 * @param output      Output tag buffer
 * @param out_len     Desired output length (4..AMA_ARGON2ID_MAX_TAG_LEN)
 * @return AMA_SUCCESS, or AMA_ERROR_INVALID_PARAM for any out-of-domain input
 */
AMA_API ama_error_t ama_argon2id(
    const uint8_t *password, size_t pwd_len,
    const uint8_t *salt, size_t salt_len,
    uint32_t t_cost, uint32_t m_cost, uint32_t parallelism,
    uint8_t *output, size_t out_len
);

/**
 * @brief Argon2id with the pre-2.1.5 buggy ``blake2b_long`` loop termination.
 *
 * Reproduces the non-spec derivation shipped in AMA ≤ 2.1.5. **Do not** use
 * this for new password hashes — it is retained **only** so existing
 * deployments can verify stored hashes during the migration window
 * documented in ``CHANGELOG.md`` [3.0.0] § BREAKING. New derivations
 * must use :c:func:`ama_argon2id`.
 *
 * Typical migration flow:
 *   1. On next successful login, call :c:func:`ama_argon2id_legacy_verify`
 *      with the stored tag.
 *   2. On match, re-derive with :c:func:`ama_argon2id` and overwrite the
 *      stored hash.
 *   3. Retire the legacy path once all active accounts have rotated.
 *
 * Parameters and return codes are identical to :c:func:`ama_argon2id`.
 */
AMA_API ama_error_t ama_argon2id_legacy(
    const uint8_t *password, size_t pwd_len,
    const uint8_t *salt, size_t salt_len,
    uint32_t t_cost, uint32_t m_cost, uint32_t parallelism,
    uint8_t *output, size_t out_len
);

/**
 * @brief Constant-time verify of a pre-2.1.5 Argon2id tag.
 *
 * Computes the legacy Argon2id derivation for the supplied inputs and
 * compares against @p expected_tag with :c:func:`ama_consttime_memcmp`.
 *
 * @param password      Password bytes
 * @param pwd_len       Password length
 * @param salt          Salt
 * @param salt_len      Salt length
 * @param t_cost        Time cost (iterations)
 * @param m_cost        Memory cost (KiB)
 * @param parallelism   Degree of parallelism
 * @param expected_tag  Stored tag to compare against (pre-2.1.5 format)
 * @param tag_len       Length of expected_tag (>= 4)
 * @return ``AMA_SUCCESS`` on constant-time match,
 *         ``AMA_ERROR_VERIFY_FAILED`` on mismatch, or another error code
 *         on parameter / allocation failure.
 */
AMA_API ama_error_t ama_argon2id_legacy_verify(
    const uint8_t *password, size_t pwd_len,
    const uint8_t *salt, size_t salt_len,
    uint32_t t_cost, uint32_t m_cost, uint32_t parallelism,
    const uint8_t *expected_tag, size_t tag_len
);

/* ============================================================================
 * CHACHA20-POLY1305 AEAD (RFC 8439)
 * ============================================================================ */

#define AMA_CHACHA20_KEY_BYTES    32
#define AMA_CHACHA20_NONCE_BYTES  12
#define AMA_POLY1305_TAG_BYTES    16

/**
 * @brief ChaCha20-Poly1305 AEAD encryption (RFC 8439)
 *
 * Encrypts plaintext and produces ciphertext + 16-byte authentication tag.
 *
 * @param key        32-byte key
 * @param nonce      12-byte nonce
 * @param plaintext  Plaintext to encrypt (can be NULL if pt_len == 0)
 * @param pt_len     Length of plaintext
 * @param aad        Additional authenticated data (can be NULL if aad_len == 0)
 * @param aad_len    Length of AAD
 * @param ciphertext Output: ciphertext (same length as plaintext)
 * @param tag        Output: 16-byte authentication tag
 * @return AMA_SUCCESS or error code
 */
AMA_API ama_error_t ama_chacha20poly1305_encrypt(
    const uint8_t key[32],
    const uint8_t nonce[12],
    const uint8_t *plaintext, size_t pt_len,
    const uint8_t *aad, size_t aad_len,
    uint8_t *ciphertext,
    uint8_t tag[16]
);

/**
 * @brief ChaCha20-Poly1305 AEAD decryption (RFC 8439)
 *
 * Verifies tag and decrypts.  Fail-closed: on AMA_ERROR_VERIFY_FAILED
 * the plaintext buffer is not modified (matches the scalar AES-GCM
 * decrypt contract).
 *
 * @param key        32-byte key
 * @param nonce      12-byte nonce
 * @param ciphertext Ciphertext to decrypt
 * @param ct_len     Length of ciphertext
 * @param aad        Additional authenticated data (can be NULL if aad_len == 0)
 * @param aad_len    Length of AAD
 * @param tag        16-byte authentication tag to verify
 * @param plaintext  Output: decrypted plaintext (same length as ciphertext);
 *                   not modified on tag mismatch
 * @return AMA_SUCCESS or AMA_ERROR_VERIFY_FAILED
 */
AMA_API ama_error_t ama_chacha20poly1305_decrypt(
    const uint8_t key[32],
    const uint8_t nonce[12],
    const uint8_t *ciphertext, size_t ct_len,
    const uint8_t *aad, size_t aad_len,
    const uint8_t tag[16],
    uint8_t *plaintext
);

/* ============================================================================
 * ASCON — NIST SP 800-232 LIGHTWEIGHT CRYPTOGRAPHY
 * ============================================================================
 *
 * Ascon-AEAD128 and Ascon-Hash256 as standardized in NIST SP 800-232 (final,
 * 2025-08-13).  These are the constrained-device members of this library's
 * algorithm set: no lookup tables, a 320-bit state, and a code footprint small
 * enough for targets that cannot host AES-NI-class hardware acceleration.
 *
 * These functions depend only on this translation unit, so they are available
 * in BOTH the default build and AMA_USE_NATIVE_PQC=OFF — which matters,
 * because the constrained targets Ascon exists for are exactly the ones most
 * likely to build without native post-quantum support.
 *
 * NOTE FOR INTEROPERABILITY: SP 800-232 is not byte-compatible with the
 * earlier Ascon v1.2 / CAESAR submission (different rate, different IV,
 * different bit-ordering convention).  Peers running a v1.2 implementation
 * will not interoperate.  See src/c/ama_ascon.c for the specifics.
 */

/** Ascon-AEAD128 key length in bytes (128 bits). */
#define AMA_ASCON_AEAD128_KEY_LEN 16
/** Ascon-AEAD128 nonce length in bytes (128 bits). */
#define AMA_ASCON_AEAD128_NONCE_LEN 16
/** Ascon-AEAD128 authentication tag length in bytes (128 bits). */
#define AMA_ASCON_AEAD128_TAG_LEN 16
/** Ascon-AEAD128 rate in bytes (128 bits). */
#define AMA_ASCON_AEAD128_RATE 16
/** Ascon-Hash256 digest length in bytes (256 bits). */
#define AMA_ASCON_HASH256_DIGEST_LEN 32
/** Ascon-Hash256 rate in bytes (64 bits). */
#define AMA_ASCON_HASH256_RATE 8

/**
 * @brief Ascon-Hash256 (NIST SP 800-232 Algorithm 5)
 *
 * @param message     Message to hash (may be NULL when message_len is 0)
 * @param message_len Message length in bytes
 * @param digest      Output: 32-byte digest
 * @return AMA_SUCCESS or AMA_ERROR_INVALID_PARAM
 */
AMA_API ama_error_t ama_ascon_hash256(
    const uint8_t *message, size_t message_len,
    uint8_t digest[AMA_ASCON_HASH256_DIGEST_LEN]
);

/**
 * @brief Ascon-AEAD128 authenticated encryption (NIST SP 800-232 Algorithm 3)
 *
 * @param key        16-byte key
 * @param nonce      16-byte nonce.  MUST be unique per key: Ascon-AEAD128 is
 *                   a nonce-based AEAD with no nonce-misuse resistance, and
 *                   repeating a nonce under one key reveals the XOR of the
 *                   corresponding plaintexts and can expose the state.
 * @param plaintext  Plaintext (may be NULL when pt_len is 0)
 * @param pt_len     Plaintext length in bytes
 * @param aad        Associated data (may be NULL when aad_len is 0)
 * @param aad_len    Associated data length in bytes
 * @param ciphertext Output: ciphertext, same length as plaintext
 * @param tag        Output: 16-byte authentication tag
 * @return AMA_SUCCESS or AMA_ERROR_INVALID_PARAM
 */
AMA_API ama_error_t ama_ascon_aead128_encrypt(
    const uint8_t key[AMA_ASCON_AEAD128_KEY_LEN],
    const uint8_t nonce[AMA_ASCON_AEAD128_NONCE_LEN],
    const uint8_t *plaintext, size_t pt_len,
    const uint8_t *aad, size_t aad_len,
    uint8_t *ciphertext,
    uint8_t tag[AMA_ASCON_AEAD128_TAG_LEN]
);

/**
 * @brief Ascon-AEAD128 authenticated decryption (NIST SP 800-232 Algorithm 4)
 *
 * Verify-then-decrypt, in two passes over the ciphertext: the first derives
 * the tag while writing nothing, and only a verified tag admits the second,
 * which emits plaintext.  On AMA_ERROR_VERIFY_FAILED the plaintext buffer is
 * not modified — not overwritten and not zeroed — matching the
 * ChaCha20-Poly1305 and scalar AES-GCM decrypt contracts.
 *
 * Performs no dynamic allocation, so it is usable on targets without a heap;
 * the cost is a second pass on the success path only.
 *
 * @param key        16-byte key
 * @param nonce      16-byte nonce
 * @param ciphertext Ciphertext (may be NULL when ct_len is 0)
 * @param ct_len     Ciphertext length in bytes
 * @param aad        Associated data (may be NULL when aad_len is 0)
 * @param aad_len    Associated data length in bytes
 * @param tag        16-byte tag to verify
 * @param plaintext  Output: plaintext, same length as ciphertext; not
 *                   modified on tag mismatch
 * @return AMA_SUCCESS, AMA_ERROR_VERIFY_FAILED or AMA_ERROR_INVALID_PARAM

 */
AMA_API ama_error_t ama_ascon_aead128_decrypt(
    const uint8_t key[AMA_ASCON_AEAD128_KEY_LEN],
    const uint8_t nonce[AMA_ASCON_AEAD128_NONCE_LEN],
    const uint8_t *ciphertext, size_t ct_len,
    const uint8_t *aad, size_t aad_len,
    const uint8_t tag[AMA_ASCON_AEAD128_TAG_LEN],
    uint8_t *plaintext
);


/* ============================================================================
 * HSS / LMS — RFC 8554 hash-based signature VERIFICATION
 *
 * Verification only, and deliberately so.  LMS is a *stateful* scheme: RFC 8554
 * §5.4.1 requires the one-time leaf index to be durably reserved before a
 * signature is released, and a signer that loses that race produces two
 * signatures under one LM-OTS key, from which a third can be forged.  That
 * guarantee lives in a durable state manager, not in the arithmetic, so the
 * signing half is withheld until such a manager exists and has been tested
 * against interrupted writes rather than happy paths.  `ama_lms_signing_
 * available()` reports that in as many words instead of leaving a caller to
 * discover a missing symbol.
 *
 * Verification holds no secret, keeps no state, and cannot be made unsafe by
 * being called twice — and it is the half with the interoperability value,
 * since HSS/LMS is deployed overwhelmingly as a firmware/software-update
 * signature with one offline signer and a very large verifier population.
 *
 * Parameter sets: the complete RFC 8554 registry (LM-OTS typecodes 1..4,
 * w = 1/2/4/8; LMS typecodes 5..9, h = 5/10/15/20/25), all SHA-256.
 * SP 800-208's additional SHA-256/192 and SHAKE256 sets are not implemented;
 * an unrecognised typecode is refused, never resolved onto a neighbour
 * (INVARIANT-35).
 * ============================================================================ */

/** LMS public key: u32(lms_type) || u32(ots_type) || I[16] || T[1][32] = 56. */
#define AMA_LMS_PUBKEY_LEN 56
/** HSS public key: u32(L) || lms_public_key = 60. */
#define AMA_HSS_PUBKEY_LEN 60

/**
 * Maximum HSS levels AMA will verify.
 *
 * RFC 8554 §6 does not itself bound L.  AMA bounds it so that verification
 * cost is a constant rather than a function of an attacker-chosen field, and
 * refuses a larger L explicitly instead of walking it.  Eight is the largest
 * value any deployed HSS profile uses.
 */
#define AMA_HSS_MAX_LEVELS 8

/**
 * @brief Report whether this build can *produce* HSS/LMS signatures.
 *
 * Always 0 in the current library.  Present so that "AMA does not sign with
 * LMS" is an answerable question rather than a link error.
 *
 * @return 0 — signing is not implemented (see the section comment above).
 */
AMA_API int ama_lms_signing_available(void);

/**
 * @brief Report the parameter set an LMS public key names.
 *
 * @param pubkey     LMS public key (AMA_LMS_PUBKEY_LEN bytes).
 * @param pubkey_len Its length.
 * @param lms_type   Optional out: LMS typecode (5..9).
 * @param lmots_type Optional out: LM-OTS typecode (1..4).
 * @param h          Optional out: tree height.
 * @param w          Optional out: Winternitz width.
 * @return AMA_SUCCESS, or AMA_ERROR_INVALID_PARAM if the key is malformed or
 *         names a typecode this library does not implement.
 */
AMA_API ama_error_t ama_lms_pubkey_params(
    const uint8_t *pubkey, size_t pubkey_len,
    uint32_t *lms_type, uint32_t *lmots_type,
    uint32_t *h, uint32_t *w
);

/**
 * @brief Exact length of the LMS signature at the head of a buffer.
 *
 * An LMS signature is self-describing but variable-length, and HSS
 * concatenates several of them, so a caller splitting a buffer needs this.
 *
 * @param signature     Buffer whose head is an LMS signature.
 * @param signature_len Bytes available.
 * @return The signature's exact length, or 0 if the head is not a
 *         structurally valid LMS signature that fits in `signature_len`.
 */
AMA_API size_t ama_lms_signature_length(
    const uint8_t *signature, size_t signature_len
);

/**
 * @brief Verify a single-tree LMS signature (RFC 8554 §5.4.2, Algorithm 6).
 *
 * @param message       Signed message (may be NULL iff message_len is 0).
 * @param message_len   Its length.
 * @param signature     LMS signature; must be consumed exactly.
 * @param signature_len Its length.
 * @param pubkey        LMS public key (AMA_LMS_PUBKEY_LEN bytes).
 * @param pubkey_len    Its length.
 * @return AMA_SUCCESS if valid, AMA_ERROR_VERIFY_FAILED if not,
 *         AMA_ERROR_INVALID_PARAM if the *public key* is malformed.
 */
AMA_API ama_error_t ama_lms_verify(
    const uint8_t *message, size_t message_len,
    const uint8_t *signature, size_t signature_len,
    const uint8_t *pubkey, size_t pubkey_len
);

/**
 * @brief Report the number of levels an HSS public key commits to.
 *
 * @param pubkey     HSS public key (AMA_HSS_PUBKEY_LEN bytes).
 * @param pubkey_len Its length.
 * @param levels     Out: L, in [1, AMA_HSS_MAX_LEVELS].
 * @return AMA_SUCCESS or AMA_ERROR_INVALID_PARAM.
 */
AMA_API ama_error_t ama_hss_pubkey_levels(
    const uint8_t *pubkey, size_t pubkey_len, uint32_t *levels
);

/**
 * @brief Verify a hierarchical HSS signature (RFC 8554 §6.3).
 *
 * Walks the chain of signed public keys from the root committed to by
 * `pubkey` down to the tree that signed `message`.  Every intermediate
 * signature must verify, the level count must match the public key's L, and
 * the buffer must be consumed exactly.
 *
 * @param message       Signed message (may be NULL iff message_len is 0).
 * @param message_len   Its length.
 * @param signature     HSS signature.
 * @param signature_len Its length.
 * @param pubkey        HSS public key (AMA_HSS_PUBKEY_LEN bytes).
 * @param pubkey_len    Its length.
 * @return AMA_SUCCESS if valid, AMA_ERROR_VERIFY_FAILED if not,
 *         AMA_ERROR_INVALID_PARAM if the *public key* is malformed.
 */
AMA_API ama_error_t ama_hss_verify(
    const uint8_t *message, size_t message_len,
    const uint8_t *signature, size_t signature_len,
    const uint8_t *pubkey, size_t pubkey_len
);

/* ============================================================================
 * DIRECT PQC ALGORITHM ACCESS
 * ============================================================================ */

/**
 * @brief Generate ML-DSA-65 (Dilithium) keypair
 *
 * @param public_key Output: public key (1952 bytes)
 * @param secret_key Output: secret key (4032 bytes)
 * @return AMA_SUCCESS or error code
 */
AMA_API ama_error_t ama_dilithium_keypair(
    uint8_t *public_key, uint8_t *secret_key
);

/**
 * @brief Sign message with ML-DSA-65 (Dilithium, FIPS 204, empty context)
 *
 * FIPS 204 §5.2 ML-DSA.Sign (Algorithm 2) with `ctx = ""`: the bytes signed
 * are M' = 0x00 || 0x00 || M, identical to
 * ama_ml_dsa_sign_ctx(AMA_ML_DSA_65, ..., ctx = NULL, ctx_len = 0), which is
 * what this entry point calls. ama_dilithium_sign_ctx() is the same function
 * with a caller-supplied context.
 *
 * **Wire-format break (5.0.0).** Through 4.x this entry point was FIPS 204
 * Algorithm 7, ML-DSA.Sign_internal over the RAW message, with no domain
 * separator: an interface FIPS 204 restricts to testing and to protocols that
 * do their own domain separation, whose signatures a conforming ML-DSA.Verify
 * rejects, and which under one key was a signing oracle for context
 * signatures on attacker-chosen (ctx, M) pairs. See INVARIANT-50.
 * A signature made by the previous behaviour -- here, or through ama_sign()
 * with AMA_ALG_ML_DSA_65 -- does not verify with ama_dilithium_verify(), and
 * it returns AMA_ERROR_VERIFY_FAILED.
 *
 * @param signature     Output: signature buffer
 * @param signature_len Output: actual signature length
 * @param message       Message to sign
 * @param message_len   Length of message
 * @param secret_key    Secret key (4032 bytes)
 * @return AMA_SUCCESS or error code
 */
AMA_API ama_error_t ama_dilithium_sign(
    uint8_t *signature, size_t *signature_len,
    const uint8_t *message, size_t message_len,
    const uint8_t *secret_key
);

/**
 * @brief Sign message with ML-DSA-65 (Dilithium) using FIPS 204 §5.2 binding context
 *
 * FIPS 204 §5.2 ML-DSA.Sign over M' = 0x00 || len(ctx) || ctx || M: this
 * delegates to ama_ml_dsa_sign_ctx() with AMA_ML_DSA_65, which applies the
 * wrapper exactly once. ama_dilithium_sign() is the `ctx = ""` case of this
 * function, not a step inside it -- routing through it would sign
 * 0x00 || 0x00 || (0x00 || len(ctx) || ctx || M), which no FIPS 204
 * verifier accepts. This is the symmetric counterpart of
 * ama_dilithium_verify_ctx() — identical wrapper, so sign/verify round-trip
 * with the same ctx always succeeds.
 *
 * Per FIPS 204 §5.2 line 4, ctx_len > 255 is rejected with a non-zero error.
 *
 * @param signature     Output: signature buffer
 * @param signature_len Output: actual signature length (in/out)
 * @param message       Raw message to sign
 * @param message_len   Length of message
 * @param ctx           Context string (0–255 bytes)
 * @param ctx_len       Length of context (must be <= 255)
 * @param secret_key    Secret key (4032 bytes)
 * @return AMA_SUCCESS or error code
 */
AMA_API ama_error_t ama_dilithium_sign_ctx(
    uint8_t *signature, size_t *signature_len,
    const uint8_t *message, size_t message_len,
    const uint8_t *ctx, size_t ctx_len,
    const uint8_t *secret_key
);

/**
 * @brief Verify ML-DSA-65 (Dilithium) signature (FIPS 204, empty context)
 *
 * FIPS 204 §5.3 ML-DSA.Verify (Algorithm 3) with `ctx = ""` -- the exact
 * counterpart of ama_dilithium_sign(), and identical to
 * ama_ml_dsa_verify_ctx(AMA_ML_DSA_65, ..., ctx = NULL, ctx_len = 0).
 *
 * **Wire-format break (5.0.0).** Through 4.x this verified with FIPS 204
 * Algorithm 8, ML-DSA.Verify_internal over the RAW message (INVARIANT-50).
 * A signature made by the previous ama_dilithium_sign(), or by ama_sign()
 * with AMA_ALG_ML_DSA_65 before 5.0.0, is rejected here with
 * AMA_ERROR_VERIFY_FAILED; such signatures have to be re-issued, not
 * re-verified.
 *
 * @param message       Message to verify
 * @param message_len   Length of message
 * @param signature     Signature to verify
 * @param signature_len Length of signature
 * @param public_key    Public key (1952 bytes)
 * @return AMA_SUCCESS if valid, AMA_ERROR_VERIFY_FAILED if invalid
 */
AMA_API ama_error_t ama_dilithium_verify(
    const uint8_t *message, size_t message_len,
    const uint8_t *signature, size_t signature_len,
    const uint8_t *public_key
);

/**
 * @brief Verify ML-DSA-65 signature with context (FIPS 204 external/pure)
 *
 * FIPS 204 §5.3 ML-DSA.Verify over M' = 0x00 || len(ctx) || ctx || M: this
 * delegates to ama_ml_dsa_verify_ctx() with AMA_ML_DSA_65, which applies the
 * wrapper exactly once. ama_dilithium_verify() is the `ctx = ""` case of this
 * function, not a step inside it.
 *
 * @param message       Message to verify
 * @param message_len   Length of message
 * @param ctx           Context string (0–255 bytes)
 * @param ctx_len       Length of context (must be <= 255)
 * @param signature     Signature to verify (3309 bytes)
 * @param signature_len Length of signature
 * @param public_key    Public key (1952 bytes)
 * @return AMA_SUCCESS if valid, AMA_ERROR_VERIFY_FAILED if invalid
 */
AMA_API ama_error_t ama_dilithium_verify_ctx(
    const uint8_t *message, size_t message_len,
    const uint8_t *ctx, size_t ctx_len,
    const uint8_t *signature, size_t signature_len,
    const uint8_t *public_key
);

/**
 * @brief Generate Kyber-1024 keypair
 *
 * @param pk     Output: public key buffer
 * @param pk_len Public key buffer length
 * @param sk     Output: secret key buffer
 * @param sk_len Secret key buffer length
 * @return AMA_SUCCESS or error code
 */
AMA_API ama_error_t ama_kyber_keypair(
    uint8_t *pk, size_t pk_len,
    uint8_t *sk, size_t sk_len
);

/**
 * @brief Kyber-1024 key encapsulation
 *
 * @param pk     Public key
 * @param pk_len Public key length
 * @param ct     Output: ciphertext buffer
 * @param ct_len Output: ciphertext length
 * @param ss     Output: shared secret buffer
 * @param ss_len Shared secret buffer length
 * @return AMA_SUCCESS or error code
 */
AMA_API ama_error_t ama_kyber_encapsulate(
    const uint8_t *pk, size_t pk_len,
    uint8_t *ct, size_t *ct_len,
    uint8_t *ss, size_t ss_len
);

/**
 * @brief Kyber-1024 key decapsulation
 *
 * @param ct     Ciphertext
 * @param ct_len Ciphertext length
 * @param sk     Secret key
 * @param sk_len Secret key length
 * @param ss     Output: shared secret buffer
 * @param ss_len Shared secret buffer length
 * @return AMA_SUCCESS or error code
 */
AMA_API ama_error_t ama_kyber_decapsulate(
    const uint8_t *ct, size_t ct_len,
    const uint8_t *sk, size_t sk_len,
    uint8_t *ss, size_t ss_len
);

/* ============================================================================
 * ML-DSA (FIPS 204) — parameter-driven public API
 *
 * Supports ML-DSA-44, ML-DSA-65 and ML-DSA-87.  The `ama_dilithium_*` surface
 * above is preserved as a thin, byte-identical wrapper pinned to ML-DSA-65;
 * new code should use `ama_ml_dsa_*`.
 *
 * One implementation serves all three sets: `n`, `q`, `d`, the NTT and every
 * reduction constant are identical across ML-DSA.  What differs is the matrix
 * shape (k x l), `eta`, `tau`, `gamma1`, `gamma2`, `omega` and the
 * commitment-hash width — a runtime parameter block in src/c/ama_dilithium.c.
 *
 * Signing is the FIPS 204 *deterministic* variant (rnd = 0^256), which is what
 * NIST's deterministic ACVP sigGen groups exercise and what makes signatures
 * reproducible for KAT replay.
 * ============================================================================ */

/** @brief Public-key octets for a parameter set; 0 for an unknown set. */
AMA_API size_t ama_ml_dsa_public_key_bytes(ama_ml_dsa_param_set_t ps);
/** @brief Secret-key octets for a parameter set; 0 for an unknown set. */
AMA_API size_t ama_ml_dsa_secret_key_bytes(ama_ml_dsa_param_set_t ps);
/** @brief Signature octets for a parameter set; 0 for an unknown set. */
AMA_API size_t ama_ml_dsa_signature_bytes(ama_ml_dsa_param_set_t ps);
/** @brief Canonical name ("ML-DSA-44" etc.), or NULL for an unknown set. */
AMA_API const char *ama_ml_dsa_param_set_name(ama_ml_dsa_param_set_t ps);

/** @brief Generate an ML-DSA keypair (FIPS 204 Algorithm 1). */
AMA_API ama_error_t ama_ml_dsa_keypair(ama_ml_dsa_param_set_t ps,
                                       uint8_t *public_key, uint8_t *secret_key);

/**
 * @brief Deterministic ML-DSA keypair from the 32-octet seed xi.
 *
 * Exposed for FIPS 204 KAT validation and for the PKCS#8 `seed` private-key
 * form, which stores xi rather than the expanded key. Bypasses the RNG.
 */
AMA_API ama_error_t ama_ml_dsa_keypair_from_seed(ama_ml_dsa_param_set_t ps,
                                                 const uint8_t xi[32],
                                                 uint8_t *public_key,
                                                 uint8_t *secret_key);

/**
 * @brief Recompute the public key from an expanded ML-DSA private key, and
 *        verify that private key's internal consistency.
 *
 * The expanded key `rho || K || tr || s1 || s2 || t0` is redundant: rho, s1 and
 * s2 determine t = A*s1 + s2, hence t0, hence the public key rho || t1, hence
 * tr = H(rho || t1). This recomputes that chain and requires the stored t0 and
 * tr to agree with it.
 *
 * Needed to import a PKCS#8 private key carrying only the `expandedKey` arm
 * (RFC 9881 §6), which has no public key to read. RFC 9881 §8.2 identifies the
 * two failure shapes this catches and Appendix C.4 ships vectors for both — a
 * mismatched tr, and s1/s2 whose implied t has different low bits than the
 * stored t0 — noting that implementations which skip the check detect neither.
 *
 * @param secret_key `ama_ml_dsa_secret_key_bytes(ps)` octets.
 * @param public_key Output, `ama_ml_dsa_public_key_bytes(ps)` octets.
 * @return AMA_SUCCESS; AMA_ERROR_INVALID_PARAM on a NULL argument, an unknown
 *         parameter set, or an s1/s2 coefficient outside [-eta, eta] (FIPS 204
 *         Algorithm 25); AMA_ERROR_VERIFY_FAILED if t0 or tr disagrees, in
 *         which case nothing is written to `public_key`.
 */
AMA_API ama_error_t ama_ml_dsa_pubkey_from_privkey(ama_ml_dsa_param_set_t ps,
                                                   const uint8_t *secret_key,
                                                   uint8_t *public_key);

/**
 * @brief Verify an expanded ML-DSA private key's internal consistency,
 *        discarding the recomputed public key.
 *
 * Identical checks and return values to `ama_ml_dsa_pubkey_from_privkey`,
 * for callers that only want the verdict.
 */
AMA_API ama_error_t ama_ml_dsa_privkey_check(ama_ml_dsa_param_set_t ps,
                                             const uint8_t *secret_key);

/**
 * @brief ML-DSA signing, "internal interface" (no context wrapper).
 *
 * @param signature_len In: capacity. Out: octets written. If the capacity is
 *                      too small, `*signature_len` is set to the required size
 *                      and AMA_ERROR_INVALID_PARAM is returned.
 */
/**
 * @brief ML-DSA signing, "internal interface" (no context wrapper).
 *
 * **Stack requirement.** Signing holds the whole k x l matrix A across the
 * rejection loop, so its measured whole-call-chain high-water mark is about
 * **150 KB**, the same for every parameter set. That is more than musl's
 * 128 KB default thread stack: a thread created with the default attributes
 * on a musl target — or an embedded task with a comparable budget — must be
 * given a larger stack before calling this.
 *
 * The figure is stated rather than reduced because A is consumed once per
 * rejection attempt (4-5 per signature on average), so re-expanding it row by
 * row to save the 57 KB would multiply the dominant cost of signing several
 * times over, on the one ML-DSA path where the parameter set is chosen by the
 * key holder rather than by an attacker. `ama_ml_dsa_keypair` (61 KB) and
 * `ama_ml_dsa_verify_ctx` (58 KB) *do* expand A row-wise, because verification is
 * driven by whoever supplies the signature and has to fit a small stack.
 *
 * All three figures are measured, not asserted:
 * `tests/c/test_pq_parser_stack.c` runs each on a painted, caller-supplied
 * thread stack and holds it under a stated budget.
 */
/**
 * @brief ML-DSA signing with the FIPS 204 §5.2 external/pure context wrapper.
 *
 * Applies M' = 0x00 || IntegerToBytes(|ctx|, 1) || ctx || M. Pass
 * `ctx = NULL, ctx_len = 0` for the empty-context form. Rejects `ctx_len > 255`.
 */
AMA_API ama_error_t ama_ml_dsa_sign_ctx(ama_ml_dsa_param_set_t ps,
                                        uint8_t *signature, size_t *signature_len,
                                        const uint8_t *message, size_t message_len,
                                        const uint8_t *ctx, size_t ctx_len,
                                        const uint8_t *secret_key);

/** @brief ML-DSA verification with the FIPS 204 §5.2 context wrapper. */
AMA_API ama_error_t ama_ml_dsa_verify_ctx(ama_ml_dsa_param_set_t ps,
                                          const uint8_t *message, size_t message_len,
                                          const uint8_t *ctx, size_t ctx_len,
                                          const uint8_t *signature, size_t signature_len,
                                          const uint8_t *public_key);

/**
 * @brief ML-DSA signing, HEDGED variant (FIPS 204 Algorithm 2, `rnd` fresh).
 *
 * Identical to :c:func:`ama_ml_dsa_sign_ctx` except that the 32-byte `rnd`
 * field of Algorithm 7 line 3 is drawn from the platform CSPRNG per signature
 * instead of being fixed at 0^256.  FIPS 204 §3.4 makes this the default
 * variant and cautions that the deterministic one is more exposed to
 * fault-injection and side-channel analysis, precisely because every timing
 * observation on a fixed (key, message) is then exactly repeatable.
 *
 * The deterministic variant remains what every other signer in this library
 * uses, because reproducibility is what the ACVP known-answer gates and the
 * hybrid signature format rely on; this is the entry point for a caller that
 * wants the hedged posture, and its output is NOT reproducible.  Both verify
 * under the same verifier — `rnd` is not transmitted.
 *
 * Fails closed: if the CSPRNG cannot supply `rnd`, the call returns that
 * error rather than falling back to the deterministic form.
 *
 * `src/c/PROVENANCE.md` used to describe the shipped signer as hedged while
 * no hedged path existed anywhere in C or Python; this is that path, and the
 * document now says which variant each entry point is.
 */
AMA_API ama_error_t ama_ml_dsa_sign_hedged(ama_ml_dsa_param_set_t ps,
                                           uint8_t *signature, size_t *signature_len,
                                           const uint8_t *message, size_t message_len,
                                           const uint8_t *ctx, size_t ctx_len,
                                           const uint8_t *secret_key);

/* ============================================================================
 * ML-KEM (FIPS 203) — parameter-driven public API
 *
 * Supports ML-KEM-512, ML-KEM-768 and ML-KEM-1024.  The `ama_kyber_*` surface
 * above is preserved as a thin, byte-identical wrapper pinned to ML-KEM-1024;
 * new code should use `ama_ml_kem_*`.
 *
 * One implementation serves all three sets: `n`, `q`, the NTT and every
 * reduction constant are identical across ML-KEM, and only the module rank
 * `k`, the CBD parameter `eta1`, and the compression widths `du`/`dv` differ.
 * Those five values are a runtime parameter block in src/c/ama_kyber.c.
 * ============================================================================ */

/** @brief Public-key octets for a parameter set; 0 for an unknown set. */
AMA_API size_t ama_ml_kem_public_key_bytes(ama_ml_kem_param_set_t ps);
/** @brief Secret-key octets for a parameter set; 0 for an unknown set. */
AMA_API size_t ama_ml_kem_secret_key_bytes(ama_ml_kem_param_set_t ps);
/** @brief Ciphertext octets for a parameter set; 0 for an unknown set. */
AMA_API size_t ama_ml_kem_ciphertext_bytes(ama_ml_kem_param_set_t ps);
/** @brief Canonical name ("ML-KEM-512" etc.), or NULL for an unknown set. */
AMA_API const char *ama_ml_kem_param_set_name(ama_ml_kem_param_set_t ps);

/**
 * @brief Generate an ML-KEM keypair (FIPS 203 Algorithm 16).
 *
 * @param ps      Parameter set selector.
 * @param pk      Output buffer, at least `ama_ml_kem_public_key_bytes(ps)`.
 * @param pk_len  Capacity of `pk`.
 * @param sk      Output buffer, at least `ama_ml_kem_secret_key_bytes(ps)`.
 * @param sk_len  Capacity of `sk`.
 * @return AMA_SUCCESS or an error code. The secret-key buffer is zeroed if
 *         the CSPRNG fails partway through.
 */
AMA_API ama_error_t ama_ml_kem_keypair(ama_ml_kem_param_set_t ps,
                                       uint8_t *pk, size_t pk_len,
                                       uint8_t *sk, size_t sk_len);

/**
 * @brief Deterministic ML-KEM keypair from the (d, z) seed pair.
 *
 * Exposed for FIPS 203 KAT validation and for the PKCS#8 `seed` private-key
 * form, which stores d || z rather than the expanded key. Bypasses the RNG.
 */
AMA_API ama_error_t ama_ml_kem_keypair_from_seed(ama_ml_kem_param_set_t ps,
                                                 const uint8_t d[32],
                                                 const uint8_t z[32],
                                                 uint8_t *pk, size_t pk_len,
                                                 uint8_t *sk, size_t sk_len);

/**
 * @brief Recover the encapsulation key from an ML-KEM decapsulation key, and
 *        verify that decapsulation key's internal consistency.
 *
 * FIPS 203 §7.1 lays `dk` out as `dk_PKE || ek || H(ek) || z`, so `ek` is
 * present verbatim — but three of those fields are mutually redundant, and a
 * `dk` whose fields disagree decapsulates to a secret the sender never
 * derived. ML-KEM's implicit rejection is designed to fail *silently*, so that
 * mismatch raises no error anywhere downstream; this is the only place it is
 * visible. Two checks run: `H(ek)` must be SHA3-256 of the embedded `ek`, and
 * an encapsulate/decapsulate round trip must agree on the shared secret.
 * draft-ietf-lamps-kyber-certificates Appendix C.4.1 ships a vector for each.
 *
 * **Deterministic: this call consumes no entropy.** The round trip encapsulates
 * under a fixed internal message rather than a random one, so the result is a
 * pure function of `sk`. It is reachable from a key-file parser, it has to be
 * usable as a KAT, and a FIPS 140-3 self-test cannot depend on the RNG it may
 * run before. `ama_ml_kem_encapsulate` is unaffected and remains randomised.
 *
 * @param pk  Output, `ama_ml_kem_public_key_bytes(ps)` octets.
 * @return AMA_SUCCESS; AMA_ERROR_INVALID_PARAM on a NULL argument, unknown
 *         parameter set, or wrong `sk_len`/`pk_len`; AMA_ERROR_VERIFY_FAILED
 *         if the embedded digest is wrong or the pair does not round-trip, in
 *         which case nothing is written to `pk`.
 */
AMA_API ama_error_t ama_ml_kem_pubkey_from_privkey(ama_ml_kem_param_set_t ps,
                                                   const uint8_t *sk, size_t sk_len,
                                                   uint8_t *pk, size_t pk_len);

/**
 * @brief Verify an ML-KEM decapsulation key's internal consistency,
 *        discarding the recovered encapsulation key.
 *
 * Identical checks and return values to `ama_ml_kem_pubkey_from_privkey`,
 * for callers that only want the verdict — including its determinism: this
 * call consumes no entropy.
 */
AMA_API ama_error_t ama_ml_kem_privkey_check(ama_ml_kem_param_set_t ps,
                                             const uint8_t *sk, size_t sk_len);

/**
 * @brief FIPS 203 §7.2 input validation for an ML-KEM encapsulation key.
 *
 * Two checks, both required by §7.2 before `ek` may be used:
 *
 *  - **type check**: `|ek| = 384k + 32`;
 *  - **modulus check**: every 12-bit coefficient of `t_hat` is below
 *    `q = 3329`, equivalently `ByteEncode_12(ByteDecode_12(ek))` reproduces
 *    `ek`.
 *
 * `ama_ml_kem_encapsulate` performs both itself, so a caller encapsulating does
 * not need to call this first. It is exported for the *import* path: a key
 * parser that accepts an out-of-range encapsulation key hands the application a
 * key every conformant peer will reject, and because ML-KEM's implicit
 * rejection is designed to fail silently the divergence surfaces nowhere.
 *
 * Not constant time — an encapsulation key is public by definition.
 *
 * @return AMA_SUCCESS if valid; AMA_ERROR_INVALID_PARAM on NULL, an unknown
 *         parameter set, or the wrong length; AMA_ERROR_VERIFY_FAILED if a
 *         coefficient is out of range.
 */
AMA_API ama_error_t ama_ml_kem_pubkey_check(ama_ml_kem_param_set_t ps,
                                            const uint8_t *pk, size_t pk_len);

/**
 * @brief ML-KEM encapsulation (FIPS 203 Algorithm 17).
 *
 * @param ct_len  In: capacity of `ct`. Out: octets written. If the capacity
 *                is too small, `*ct_len` is set to the required size and
 *                AMA_ERROR_INVALID_PARAM is returned.
 * @param ss_len  Must be exactly AMA_ML_KEM_SHARED_SECRET_BYTES.
 */
AMA_API ama_error_t ama_ml_kem_encapsulate(ama_ml_kem_param_set_t ps,
                                           const uint8_t *pk, size_t pk_len,
                                           uint8_t *ct, size_t *ct_len,
                                           uint8_t *ss, size_t ss_len);

/**
 * @brief ML-KEM decapsulation (FIPS 203 Algorithm 18).
 *
 * Implicit rejection is unconditional and constant time: a malformed
 * ciphertext yields a deterministic pseudorandom secret rather than an error,
 * and the code path taken does not depend on which case occurred.
 */
AMA_API ama_error_t ama_ml_kem_decapsulate(ama_ml_kem_param_set_t ps,
                                           const uint8_t *ct, size_t ct_len,
                                           const uint8_t *sk, size_t sk_len,
                                           uint8_t *ss, size_t ss_len);

/**
 * @brief Generate SPHINCS+-256f keypair
 *
 * @param public_key Output: public key (64 bytes)
 * @param secret_key Output: secret key (128 bytes)
 * @return AMA_SUCCESS or error code
 */
AMA_API ama_error_t ama_sphincs_keypair(
    uint8_t *public_key, uint8_t *secret_key
);

/**
 * @brief Sign message with SPHINCS+-256f (SLH-DSA-SHA2-256f, empty context)
 *
 * FIPS 205 §10.2 `slh_sign` with `ctx = ""`: the bytes signed are
 * M' = 0x00 || 0x00 || M, identical to
 * ama_slhdsa_sign(AMA_SLHDSA_SHA2_256F, ..., ctx = NULL, ctx_len = 0).
 * Hedged — a fresh randomizer is drawn per call.
 *
 * **Wire-format break.** This entry point signed the RAW message until the
 * context-separation fix, which made it FIPS 205 §9.2 `slh_sign_internal`
 * under a public name and let it cross-verify with the §10.2 API under the
 * same key — a signing oracle for pure signatures on attacker-chosen
 * (ctx, M) pairs. See INVARIANT-50. Signatures produced by the previous
 * behaviour do not verify here.
 *
 * @param signature     Output: signature buffer
 * @param signature_len Output: actual signature length
 * @param message       Message to sign; may be NULL only when message_len is 0
 * @param message_len   Length of message
 * @param secret_key    Secret key (128 bytes)
 * @return AMA_SUCCESS or error code
 */
AMA_API ama_error_t ama_sphincs_sign(
    uint8_t *signature, size_t *signature_len,
    const uint8_t *message, size_t message_len,
    const uint8_t *secret_key
);

/**
 * @brief Verify SPHINCS+-256f signature (SLH-DSA-SHA2-256f, empty context)
 *
 * FIPS 205 §10.3 `slh_verify` with `ctx = ""` — the exact counterpart of
 * ama_sphincs_sign(). Equivalent to ama_sphincs_verify_ctx() with a
 * zero-length context. Like ama_sphincs_sign() this verified the RAW message
 * before the context-separation fix (INVARIANT-50).
 *
 * @param message       Message to verify; may be NULL only when message_len is 0
 * @param message_len   Length of message
 * @param signature     Signature to verify
 * @param signature_len Length of signature
 * @param public_key    Public key (64 bytes)
 * @return AMA_SUCCESS if valid, AMA_ERROR_VERIFY_FAILED if invalid
 */
AMA_API ama_error_t ama_sphincs_verify(
    const uint8_t *message, size_t message_len,
    const uint8_t *signature, size_t signature_len,
    const uint8_t *public_key
);

/**
 * @brief Verify SPHINCS+-256f signature with context (FIPS 205 external/pure)
 *
 * FIPS 205 §10.3 slh_verify over M' = 0x00 || len(ctx) || ctx || M: this
 * delegates to ama_slhdsa_verify() with AMA_SLHDSA_SHA2_256F, which applies
 * the wrapper exactly once. ama_sphincs_verify() is the `ctx = ""` case of
 * this function, not a step inside it.
 *
 * @param message       Message to verify
 * @param message_len   Length of message
 * @param ctx           Context string (0–255 bytes)
 * @param ctx_len       Length of context (must be <= 255)
 * @param signature     Signature to verify (49856 bytes)
 * @param signature_len Length of signature
 * @param public_key    Public key (64 bytes)
 * @return AMA_SUCCESS if valid, AMA_ERROR_VERIFY_FAILED if invalid
 */
AMA_API ama_error_t ama_sphincs_verify_ctx(
    const uint8_t *message, size_t message_len,
    const uint8_t *ctx, size_t ctx_len,
    const uint8_t *signature, size_t signature_len,
    const uint8_t *public_key
);

/* ============================================================================
 * SLH-DSA (FIPS 205) — parameter-driven public API
 *
 * Supports SLH-DSA-SHA2-256f-simple (AMA_SLHDSA_SHA2_256F, NIST L5) and
 * SLH-DSA-SHAKE-128s (AMA_SLHDSA_SHAKE_128S, NIST L1). The legacy
 * ama_sphincs_* surface above is preserved as a thin wrapper around the
 * SHA2-256f variant; new code should use ama_slhdsa_*.
 * ============================================================================ */

/**
 * @brief Generate an SLH-DSA keypair.
 *
 * @param ps  Parameter set selector.
 * @param pk  Output buffer of `2n` bytes (32 for SHAKE-128s, 64 for SHA2-256f).
 * @param sk  Output buffer of `4n` bytes (64 for SHAKE-128s, 128 for SHA2-256f).
 * @return AMA_SUCCESS or error code.
 */
AMA_API ama_error_t ama_slhdsa_keygen(ama_slhdsa_param_set_t ps,
                                      uint8_t *pk, uint8_t *sk);

/**
 * @brief Deterministic SLH-DSA keypair from explicit (sk_seed, sk_prf, pk_seed).
 *
 * Exposed for KAT validation and re-seeding flows; bypasses RNG.
 * Each seed is `n` bytes (16 for SHAKE-128s, 32 for SHA2-256f).
 */
AMA_API ama_error_t ama_slhdsa_keygen_from_seed(ama_slhdsa_param_set_t ps,
                                                const uint8_t *sk_seed,
                                                const uint8_t *sk_prf,
                                                const uint8_t *pk_seed,
                                                uint8_t *pk, uint8_t *sk);

/**
 * @brief SLH-DSA signing with FIPS 205 §10.2 external/pure context wrapper.
 *
 * Applies M' = 0x00 || IntegerToBytes(|ctx|, 1) || ctx || M and signs M' with
 * a fresh randomizer (hedged variant). Pass `ctx = NULL`, `ctx_len = 0` for
 * the empty-context form. Rejects `ctx_len > 255`.
 *
 * The wrapper is absorbed by the message hashes as its own segment, so M is
 * never copied and no allocation of caller-controlled size happens here.
 *
 * @param ps             Parameter set selector.
 * @param signature      Output buffer of at least `sig_bytes`.
 * @param signature_len  In: capacity; Out: bytes written.
 * @param message        Message to sign. FIPS 205 is defined over M in B*, so
 *                       the EMPTY message is legitimate: pass
 *                       `message = NULL, message_len = 0`, exactly as `ctx`
 *                       already accepted `NULL, 0`. A NULL pointer with a
 *                       non-zero length is rejected.
 * @param message_len    Length of message.
 */
AMA_API ama_error_t ama_slhdsa_sign(ama_slhdsa_param_set_t ps,
                                    uint8_t *signature, size_t *signature_len,
                                    const uint8_t *message, size_t message_len,
                                    const uint8_t *ctx, size_t ctx_len,
                                    const uint8_t *sk);

/**
 * @brief SLH-DSA verification with FIPS 205 §10.2 external/pure context wrapper.
 *
 * `message = NULL, message_len = 0` is the empty message, as for
 * ama_slhdsa_sign(); a NULL pointer with a non-zero length is rejected.
 */
AMA_API ama_error_t ama_slhdsa_verify(ama_slhdsa_param_set_t ps,
                                      const uint8_t *signature,
                                      size_t signature_len,
                                      const uint8_t *message, size_t message_len,
                                      const uint8_t *ctx, size_t ctx_len,
                                      const uint8_t *pk);

/**
 * @brief Deterministic SLH-DSA signing (FIPS 205 §10.2, addrnd = PK.seed).
 *
 * Exposed for ACVP byte-exact KAT validation against NIST's deterministic
 * sigGen vectors. Production code should call ama_slhdsa_sign() (hedged).
 *
 * This is an approved §10.2 variant, not the §9 internal interface: FIPS 205
 * Algorithm 22 selects `addrnd = PK.seed` when the deterministic form is
 * chosen, and the context wrapper is applied either way. It is therefore not
 * reachable as a cross-context signing oracle and stays in the shipped ABI.
 * `message = NULL, message_len = 0` is the empty message.
 */
AMA_API ama_error_t ama_slhdsa_sign_deterministic(ama_slhdsa_param_set_t ps,
                                                  uint8_t *signature,
                                                  size_t *signature_len,
                                                  const uint8_t *message,
                                                  size_t message_len,
                                                  const uint8_t *ctx,
                                                  size_t ctx_len,
                                                  const uint8_t *sk);

/**
 * @brief SLH-DSA hedged signing (FIPS 205 §10.2) with a caller-supplied `addrnd`.
 *
 * Applies the same M' = 0x00 || IntegerToBytes(|ctx|, 1) || ctx || M wrapper
 * as ama_slhdsa_sign(); the only difference is that `addrnd` comes from the
 * caller instead of the platform CSPRNG. Exposed so NIST ACVP's HEDGED sigGen
 * vectors — which publish `additionalRandomness` — can be reproduced
 * byte-for-byte *through the wrapper*, rather than by having the test build M'
 * itself and call the §9 internal interface.
 *
 * This replaced ama_slhdsa_sign_internal in the public surface. That function
 * was FIPS 205 §9.2 slh_sign_internal: it signed the raw message, so it
 * cross-verified with this §10.2 API under one key and was a signing oracle
 * for pure signatures on attacker-chosen (ctx, M) pairs. The §9 interface now
 * exists only under AMA_TESTING_MODE (src/c/internal/ama_testing_exports.h),
 * per FIPS 205 §9 and INVARIANT-50.
 *
 * `addrnd` is `n` bytes (16 for SHAKE-128s, 32 for SHA2-256f).
 * **Production code should call ama_slhdsa_sign()**: an `addrnd` that does not
 * come from an approved RBG is not the approved hedged variant.
 *
 * @param ps             Parameter set selector.
 * @param signature      Output buffer of at least `sig_bytes`.
 * @param signature_len  In: capacity; Out: bytes written.
 * @param message        Message to sign; may be NULL only when message_len is 0.
 * @param message_len    Length of message.
 * @param ctx            Context string (0–255 bytes); NULL for the empty context.
 * @param ctx_len        Length of context (must be <= 255).
 * @param addrnd         Randomizer, `n` bytes.
 * @param sk             Secret key (`4n` bytes).
 */
AMA_API ama_error_t ama_slhdsa_sign_addrnd(ama_slhdsa_param_set_t ps,
                                           uint8_t *signature,
                                           size_t *signature_len,
                                           const uint8_t *message,
                                           size_t message_len,
                                           const uint8_t *ctx, size_t ctx_len,
                                           const uint8_t *addrnd,
                                           const uint8_t *sk);

/* ============================================================================
 * DETERMINISTIC KEYGEN FROM SEED (KAT TESTING)
 * ============================================================================ */

/**
 * @brief Deterministic Kyber-1024 keypair from seed
 *
 * Generates keypair from provided seeds, bypassing RNG.
 * Used for NIST KAT validation.
 *
 * @param d   32-byte seed for key generation
 * @param z   32-byte seed for implicit rejection
 * @param pk  Output: public key (1568 bytes)
 * @param sk  Output: secret key (3168 bytes)
 * @return AMA_SUCCESS or error code
 */
AMA_API ama_error_t ama_kyber_keypair_from_seed(
    const uint8_t d[32], const uint8_t z[32],
    uint8_t *pk, uint8_t *sk
);

/**
 * @brief Deterministic ML-DSA-65 keypair from seed
 *
 * Generates keypair from provided seed, bypassing RNG.
 * Used for NIST KAT validation.
 *
 * @param xi          32-byte seed
 * @param public_key  Output: public key (1952 bytes)
 * @param secret_key  Output: secret key (4032 bytes)
 * @return AMA_SUCCESS or error code
 */
AMA_API ama_error_t ama_dilithium_keypair_from_seed(
    const uint8_t xi[32],
    uint8_t *public_key, uint8_t *secret_key
);

/* ============================================================================
 * CONSTANT-TIME AES S-BOX (masked full-table scan)
 * ============================================================================ */

/**
 * @brief Constant-time AES S-box substitution
 *
 * Reads all 256 entries of the FIPS 197 S-box on every call and keeps the
 * one whose index equals @p x under an arithmetic equality mask, so neither
 * a branch nor a memory address depends on @p x.  This text used to describe
 * a GF((2^4)^2) tower-field circuit "with no lookup tables"; the
 * implementation has never contained one (src/c/ama_aes_bitsliced.c), and
 * the description is corrected (INVARIANT-53).  Both constructions are
 * constant-time, but a side-channel reviewer assesses them differently.
 *
 * When AMA_AES_CONSTTIME is defined, the AES-GCM implementation uses
 * this function instead of the standard 256-byte S-box table.
 *
 * @param x Input byte
 * @return S-box output byte
 */
AMA_API uint8_t ama_aes_sbox_consttime(uint8_t x);

/**
 * @brief AES-256 key expansion using constant-time S-box
 */
AMA_API void ama_aes256_key_expansion_consttime(
    const uint8_t key[32], uint8_t round_keys[240]);

/**
 * @brief AES-256 block encryption using constant-time S-box
 */
AMA_API void ama_aes256_encrypt_block_consttime(
    const uint8_t round_keys[240], const uint8_t in[16], uint8_t out[16]);

/* ============================================================================
 * VERSIONING
 * ============================================================================ */

/**
 * @brief Get library version string
 * @return Version string (e.g., "1.0.0")
 */
AMA_API const char* ama_version_string(void);

/**
 * @brief Get library version number
 * @param major Output for major version
 * @param minor Output for minor version
 * @param patch Output for patch version
 */
AMA_API void ama_version_number(int* major, int* minor, int* patch);

/**
 * @brief Return the native build's module-integrity Ed25519 trust anchor.
 *
 * Release builds may compile a 32-byte public key into the native module via
 * CMake's AMA_INTEGRITY_TRUST_ANCHOR_PUBKEY_HEX option. Developer builds return
 * an empty string.
 *
 * @return 64-character lowercase/uppercase hex public key, or "" if unset.
 */
AMA_API const char* ama_integrity_trust_anchor_pubkey_hex(void);

#ifdef __cplusplus
}
#endif

#endif /* AMA_CRYPTOGRAPHY_H */
