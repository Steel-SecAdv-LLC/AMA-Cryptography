# CSRC Standards Mapping — AMA Cryptography Library

**Version:** 5.0.0
**Date:** 2026-07-25
**Organization:** Steel Security Advisors LLC
**Author:** Andrew E. A.

This document maps every cryptographic primitive implemented in AMA Cryptography
to its governing standard, parameter set, and authoritative source URL. Only
algorithms with shipping code are listed — no aspirational entries.

---

## Section 1 — Algorithm-to-Standard Mapping

### 1.1 NIST-Standardized Algorithms (FIPS / SP Publications)

| Algorithm | Standard | Parameter Set | Status | CSRC URL |
|-----------|----------|---------------|--------|----------|
| SHA3-256 | FIPS 202 | SHA3-256 (r=1088, c=512, d=256) | Final | https://csrc.nist.gov/pubs/fips/202/final |
| SHA3-512 | FIPS 202 | SHA3-512 (r=576, c=1024, d=512) | Final | https://csrc.nist.gov/pubs/fips/202/final |
| SHA3-384 | FIPS 202 | SHA3-384 (r=832, c=768, d=384) | Final | https://csrc.nist.gov/pubs/fips/202/final |
| SHAKE128 | FIPS 202 | SHAKE128 (r=1344, c=256, XOF) | Final | https://csrc.nist.gov/pubs/fips/202/final |
| SHAKE256 | FIPS 202 | SHAKE256 (r=1088, c=512, XOF) | Final | https://csrc.nist.gov/pubs/fips/202/final |
| SHA-256 | FIPS 180-4 | SHA-256 (256-bit digest) | Final | https://csrc.nist.gov/pubs/fips/180-4/upd1/final |
| SHA-384 | FIPS 180-4 | SHA-384 (384-bit digest, SHA-512 core) | Final | https://csrc.nist.gov/pubs/fips/180-4/upd1/final |
| SHA-512 | FIPS 180-4 | SHA-512 (512-bit digest) | Final | https://csrc.nist.gov/pubs/fips/180-4/upd1/final |
| PBKDF2-HMAC-SHA256 | NIST SP 800-132 | PBKDF2 with HMAC-SHA-256 PRF | Final | https://csrc.nist.gov/pubs/sp/800/132/final |
| PBKDF2-HMAC-SHA512 | NIST SP 800-132 | PBKDF2 with HMAC-SHA-512 PRF (BIP39 seed KDF) | Final | https://csrc.nist.gov/pubs/sp/800/132/final |
| HMAC-SHA-256 | FIPS 198-1 | HMAC with SHA-256 (key ≤ block size 64 B) | Final | https://csrc.nist.gov/pubs/fips/198-1/final |
| AES-256-GCM | NIST SP 800-38D | AES-256 key (256-bit), 96-bit nonce, 128-bit tag | Final | https://csrc.nist.gov/pubs/sp/800/38/d/final |
| Ascon-AEAD128 | NIST SP 800-232 | 128-bit key, 128-bit nonce, 128-bit tag, rate 128 / capacity 192 | Final | https://csrc.nist.gov/pubs/sp/800/232/final |
| Ascon-Hash256 | NIST SP 800-232 | 256-bit digest, rate 64 / capacity 256 | Final | https://csrc.nist.gov/pubs/sp/800/232/final |
| ML-KEM-1024 (Kyber-1024) | FIPS 203 | ML-KEM-1024 (k=4, n=256, q=3329) | Final | https://csrc.nist.gov/pubs/fips/203/final |
| ML-DSA-65 (Dilithium3) | FIPS 204 | ML-DSA-65 (k=6, l=5, η=4, γ₁=2¹⁹) | Final | https://csrc.nist.gov/pubs/fips/204/final |
| SLH-DSA-SHA2-256f (SPHINCS+-256f) | FIPS 205 | SLH-DSA-SHA2-256f (n=32, h=68, d=17, w=16, fast) | Final | https://csrc.nist.gov/pubs/fips/205/final |
| SLH-DSA-SHAKE-128s | FIPS 205 | SLH-DSA-SHAKE-128s (n=16, h=63, d=7, w=16, small) | Final | https://csrc.nist.gov/pubs/fips/205/final |
| ML-KEM-512 (Kyber-512) | FIPS 203 | ML-KEM-512 (k=2, n=256, q=3329) | Final | https://csrc.nist.gov/pubs/fips/203/final |
| ML-KEM-768 (Kyber-768) | FIPS 203 | ML-KEM-768 (k=3, n=256, q=3329) | Final | https://csrc.nist.gov/pubs/fips/203/final |
| ML-DSA-44 (Dilithium2) | FIPS 204 | ML-DSA-44 (k=4, l=4, eta=2, gamma1=2^17) | Final | https://csrc.nist.gov/pubs/fips/204/final |
| ML-DSA-87 (Dilithium5) | FIPS 204 | ML-DSA-87 (k=8, l=7, eta=2, gamma1=2^19) | Final | https://csrc.nist.gov/pubs/fips/204/final |
| HMAC-SHA-384 | FIPS 198-1 | HMAC with SHA-384 (key <= block size 128 B) | Final | https://csrc.nist.gov/pubs/fips/198-1/final |
| HMAC-SHA-512 | FIPS 198-1 | HMAC with SHA-512 (key <= block size 128 B) | Final | https://csrc.nist.gov/pubs/fips/198-1/final |
| HMAC-SHA3-256 | FIPS 198-1 | HMAC with SHA3-256 as the underlying hash (FIPS 202; key <= block size / rate 136 B) | Final | https://csrc.nist.gov/pubs/fips/198-1/final |
| ECDSA (P-256 / P-384 / P-521) | FIPS 186-5 | secp256r1 / secp384r1 / secp521r1; DER and fixed-width signatures; deterministic, hedged and randomised nonce policies | Final | https://csrc.nist.gov/pubs/fips/186-5/final |
| ECDH (P-256 / P-384 / P-521) | NIST SP 800-56A rev. 3 | Ephemeral-unified and one-pass over the same three curves; cofactor 1 | Final | https://csrc.nist.gov/pubs/sp/800/56/a/r3/final |
| LMS / HSS (verification only) | NIST SP 800-208 | Verification of LMS and HSS signatures; SIGNING IS NOT IMPLEMENTED (`ama_lms_signing_available()` returns 0), because a stateful hash-based signer that loses its one-time-key state forges trivially | Final | https://csrc.nist.gov/pubs/sp/800/208/final |

### 1.2 RFC-Only Algorithms (Not NIST Publications)

The following algorithms are standardized via IETF RFCs and are **not** NIST
FIPS or SP publications. They are included for completeness.

| Algorithm | RFC | Parameter Set | Notes |
|-----------|-----|---------------|-------|
| ChaCha20-Poly1305 | RFC 8439 | 256-bit key, 96-bit nonce, 128-bit tag | IETF AEAD construction; not a NIST publication |
| Ed25519 | RFC 8032 | Curve25519, SHA-512, 256-bit keys, 512-bit signatures | Pure EdDSA (no prehash); not a NIST publication |
| X25519 | RFC 7748 | Curve25519, 256-bit keys | Diffie-Hellman key exchange; not a NIST publication |
| Argon2id | RFC 9106 | Configurable: t_cost, m_cost, parallelism, tag length | Memory-hard KDF; not a NIST publication |
| HKDF (with SHA3-256) | RFC 5869 | Extract-then-Expand with HMAC-SHA3-256, max output 8160 B | KDF construction; not a NIST publication. Uses SHA3-256 as the underlying hash |
| secp256k1 | SEC 2 v2 | 256-bit prime field, compressed SEC1 public keys (33 B) | Certicom/Bitcoin curve; not a NIST publication. Used for BIP-32-**style** HD key derivation: the child KDF follows BIP-32, but the master key uses the HMAC key `"AMA Cryptography Master Key"` where BIP-32 specifies `"Bitcoin seed"`, so the tree is deliberately NOT interoperable with a BIP-32 wallet and no BIP-32 test vector applies |
| FROST(Ed25519, SHA-512) | RFC 9591-style | t-of-n threshold Ed25519, Shamir secret sharing over Ed25519 scalar field | Flexible Round-Optimized Schnorr Threshold signatures; not a NIST publication. Protocol structure per RFC 9591, but the hash derivations omit the ciphersuite's "FROST-ED25519-SHA512-v1" contextString and per-role H1/H2 domain separation (`src/c/ama_frost.c`, Standards note), so partial signatures are not interoperable with RFC 9591 ciphersuite implementations; the aggregated signature is standard RFC 8032 Ed25519 |

---

## Section 2 — Hybrid Construction: NIST IR 8547 Alignment

### 2.1 Hybrid KEM: X25519 + ML-KEM-1024

AMA Cryptography implements a hybrid Key Encapsulation Mechanism combining a
classical Diffie-Hellman component with a post-quantum lattice-based KEM.

| Property | Value |
|----------|-------|
| **Classical component** | X25519 (RFC 7748) |
| **PQC component** | ML-KEM-1024 (FIPS 203) |
| **Combiner** | HKDF-SHA3-256 (RFC 5869 construction with SHA3-256) |
| **Ciphertext binding** | Yes — `salt = classical_ct \|\| pqc_ct` |
| **Public-key binding** | Yes — `info = label \|\| classical_pk \|\| pqc_pk` |
| **Security claim** | IND-CCA2 if **either** component KEM is IND-CCA2 secure |
| **Combined public key size** | 1600 bytes (32 B X25519 + 1568 B ML-KEM-1024) |
| **Combined ciphertext size** | 1600 bytes (32 B X25519 ephemeral + 1568 B ML-KEM-1024) |
| **Shared secret size** | 32 bytes |
| **Domain separation label** | `ama-hybrid-kem-v2` |
| **Implementation** | `ama_cryptography/hybrid_combiner.py` → `HybridCombiner` |

**NIST IR 8547 Reference:** NIST Internal Report 8547, "Transition to
Post-Quantum Cryptography Standards" (November 2024), Section 6, recommends
transitional hybrid combinations pairing a classical algorithm with a
NIST-approved PQC algorithm. The X25519 + ML-KEM-1024 construction follows
this guidance: the classical component provides backward compatibility and
established security assurance, while the PQC component provides quantum
resistance. The binding combiner ensures that compromise of one component does
not weaken the overall construction.

### 2.2 Hybrid Signature: Ed25519 + ML-DSA-65

AMA Cryptography implements a hybrid digital signature scheme combining a
classical EdDSA signature with a post-quantum lattice-based signature.

| Property | Value |
|----------|-------|
| **Classical component** | Ed25519 (RFC 8032) |
| **PQC component** | ML-DSA-65 (FIPS 204) |
| **Construction** | Concatenated dual signatures — both must verify for acceptance |
| **Security claim** | EUF-CMA if **either** component scheme is EUF-CMA secure |
| **Combined public key size** | 1984 bytes (32 B Ed25519 + 1952 B ML-DSA-65) |
| **Combined signature size** | 3373 bytes (64 B Ed25519 + 3309 B ML-DSA-65) |
| **Implementation** | `ama_cryptography/crypto_api.py` → `HybridSignatureProvider` |

**NIST IR 8547 Reference:** Section 6 of NIST IR 8547 similarly applies to
hybrid signature constructions. The concatenated dual-signature approach
ensures that an attacker must forge **both** signatures to break the scheme,
preserving security during the transition period when the classical algorithm
may become vulnerable to quantum cryptanalysis.

### 2.3 Post-Quantum Composite Signature: ML-DSA-87 + SLH-DSA-SHA2-256f

A second signature suite composes two post-quantum signature schemes and no
classical one. It is not the transitional classical-plus-post-quantum pairing
of section 2.2: it is for a deployment whose policy excludes 256-bit elliptic
curves, and it is not a default.

| Property | Value |
|----------|-------|
| **Lattice component** | ML-DSA-87 (FIPS 204), hedged signing |
| **Hash-based component** | SLH-DSA-SHA2-256f (FIPS 205), hedged signing |
| **Construction** | Concatenated dual signatures — both must verify for acceptance |
| **Domain separation** | Both components sign under the FIPS context string `AMA-Cryptography/hybrid-sig-pq/v1/ML-DSA-87+SLH-DSA-SHA2-256f` |
| **Security claim** | EUF-CMA if **either** component scheme is EUF-CMA secure; both components are NIST security category 5 |
| **Combined public key size** | 2656 bytes (2592 B ML-DSA-87 + 64 B SLH-DSA-SHA2-256f) |
| **Combined secret key size** | 5024 bytes (4896 B ML-DSA-87 + 128 B SLH-DSA-SHA2-256f) |
| **Combined signature size** | 54483 bytes (4627 B ML-DSA-87 + 49856 B SLH-DSA-SHA2-256f) |
| **Implementation** | `ama_cryptography/crypto_api.py` → `HybridPQSignatureProvider` |

**What is and is not standardized.** Each component is implemented to its
FIPS and signs with that standard's own context-string mechanism. The
composition of the two is this project's: no NIST or IETF publication
specifies this pairing or this encoding, the "either component" claim is the
standard AND-combiner argument applied to it and not a proof for it, and it is
self-attested (`docs/DESIGN_NOTES.md`, section 5.5, states the claim and where
it stops). There is no C entry point for the pair.

### 2.4 Hybrid KEM on P-384: ECDH P-384 + ML-KEM-1024

A second hybrid KEM keeps the construction of section 2.1 and moves the
classical component from X25519 to NIST P-384. It is not a default.

| Property | Value |
|----------|-------|
| **Classical component** | ECDH on P-384 (NIST SP 800-56A rev. 3, ECC CDH; the shared value is the 48-byte x-coordinate) |
| **PQC component** | ML-KEM-1024 (FIPS 203) |
| **Combiner** | HKDF-SHA3-256 (RFC 5869 construction with SHA3-256), the combiner of section 2.1 |
| **Ciphertext binding** | Yes — the salt carries both ciphertexts, each with its length |
| **Public-key binding** | Yes — the info carries the label and both public keys, each with its length |
| **Security claim** | IND-CCA2 if **either** component KEM is IND-CCA2 secure |
| **Combined public key size** | 1664 bytes (96 B P-384 point `X \|\| Y` + 1568 B ML-KEM-1024) |
| **Combined ciphertext size** | 1664 bytes (96 B P-384 ephemeral public key + 1568 B ML-KEM-1024) |
| **Shared secret size** | 32 bytes |
| **Domain separation label** | `ama-hybrid-kem-v2/P-384+ML-KEM-1024` |
| **Implementation** | `ama_cryptography/crypto_api.py` → `HybridKEMP384Provider`, through `HybridCombiner` |

**What this does and does not add.** P-384 does not survive a
cryptographically relevant quantum computer any more than X25519 does, so
against that adversary this suite rests on ML-KEM-1024 alone, as section
2.1's does. It is not a second post-quantum assumption; it changes the
classical hedge. The combiner is the project's own construction, as in
section 2.1, and `docs/DESIGN_NOTES.md`, section 5.6, states the claim and
where it stops.

---

## Section 3 — What Is NOT Claimed (CAVP Disclaimer)

### 3.1 Statement of Compliance Scope

This library provides **algorithm-compliant implementations** of the
cryptographic primitives listed above. The implementations follow the
specifications in the referenced FIPS, SP, and RFC documents.

**The following is explicitly stated:**

**(a)** This is an algorithm-compliant implementation. It is **not**
CAVP-validated. The implementation has been tested against NIST-published
test vectors for self-attestation purposes only.

**(b)** **No CAVP certificate has been issued** for any algorithm in this
library. The library does not appear on the NIST Cryptographic Algorithm
Validation Program validated algorithms list.

**(c)** **No CMVP certificate has been issued.** This library has not been
submitted to or evaluated by the Cryptographic Module Validation Program.

**(d)** Implements technical controls intended to align with FIPS 140-3
Security Level 1 requirements (self-tests, integrity verification, error
state machine). **NOT formally CAVP/CMVP validated.** This library has
not undergone formal FIPS 140-3 evaluation by an accredited laboratory.

**(e)** **What CAVP/CMVP validation would require:**

1. **Accredited NVLAP CST Laboratory Engagement:** A laboratory accredited
   under the National Voluntary Laboratory Accreditation Program (NVLAP)
   for Cryptographic and Security Testing (CST) must perform the validation
   testing. The laboratory must hold current accreditation from NIST.

2. **Algorithm-Specific ACVP Test Vector Suites:** Each algorithm must be
   validated using the Automated Cryptographic Validation Protocol (ACVP)
   test vectors. This includes Algorithm Functional Tests (AFT), Monte
   Carlo Tests (MCT), and any algorithm-specific test types defined in
   the ACVP specification for that algorithm.

3. **Formal Cryptographic Module Boundary Definition:** A precise definition
   of the cryptographic module boundary must be established, delineating
   which software components, hardware interfaces, and data paths constitute
   the module. This includes identification of all critical security
   parameters (CSPs) and public security parameters (PSPs).

4. **Operational Environment Documentation:** Complete documentation of the
   operating environment(s) in which the module operates, including
   operating system, compiler, hardware platform, and any relevant
   configuration settings that affect cryptographic operation.

5. **Ongoing Compliance Obligations:** After initial validation, the module
   is subject to periodic review, sunset dates on algorithm approvals,
   and must be re-validated if the implementation or operational
   environment changes materially. CMVP validation certificates have a
   defined validity period and historical algorithm transitions (e.g.,
   3DES deprecation) require timely migration.

6. **Approved Random-Bit Generation (SP 800-90A/90B/90C):** Random values are
   drawn from the operating-system CSPRNG (`getrandom`, `getentropy`,
   `BCryptGenRandom`, or a character-device-checked `/dev/urandom`) through
   the library's own `ama_random_bytes`, which writes straight into the
   caller's buffer so a secret drawn from it has no immutable copy. That is
   an interface to the OS generator, not an approved SP 800-90A DRBG
   instantiated inside the module boundary, and there is no entropy source
   with the SP 800-90B startup and continuous health tests (Repetition Count,
   Adaptive Proportion) that FIPS 140-3 requires — the repeated-output check
   in `secure_random_fill` is a defence-in-depth sanity check on the OS
   CSPRNG, not that health-test suite, and POST carries no DRBG KAT. A validated module
   would instantiate an approved SP 800-90A DRBG seeded from an SP 800-90B
   entropy source (SP 800-90C construction) within the boundary and add a DRBG
   KAT to the power-on self-tests.
