# Cryptographic Algorithms - AMA Cryptography

## Document Information

| Property | Value |
|----------|-------|
| Document Version | 5.0.0 |
| Last Updated | 2026-09-19 |
| Classification | Public |
| Maintainer | Steel Security Advisors LLC |

---

This document provides an overview of the cryptographic algorithms used in AMA Cryptography, their security properties, and references to official specifications.

> **Design Note:** AMA Cryptography is built exclusively from standardized cryptographic primitives (NIST FIPS, IETF RFC) — no custom ciphers, hash functions, or signature schemes. The composition protocol (how primitives are combined into the multi-layer defense architecture, double-helix key evolution, and adaptive posture system) is an original design by Steel Security Advisors LLC. Written security arguments for those original constructions are maintained in [`docs/DESIGN_NOTES.md`](docs/DESIGN_NOTES.md). AMA Cryptography is a standalone cryptographic library for any Python project, AI agent, or AI system requiring quantum-resistant security. Its security analysis is self-attested, not independently audited; a deployment that needs third-party assurance commissions its own review.

## Algorithm Summary

| Algorithm | Type | Security category | Standard | Implementation | Status |
|-----------|------|----------------|----------|----------------|--------|
| ML-DSA-65 (Dilithium) | Digital Signature | NIST security category 3 | FIPS 204 | Native C (`ama_dilithium.c`) | Primary PQC |
| ML-KEM-1024 (Kyber) | Key Encapsulation | NIST security category 5 | FIPS 203 | Native C (`ama_kyber.c`) | Backend Ready |
| SPHINCS+-SHA2-256f | Hash-Based Signature | NIST security category 5 | FIPS 205 | Native C (`ama_slhdsa.c`) | Backend Ready |
| AES-256-GCM | Authenticated Encryption | 256-bit | SP 800-38D | Native C (`ama_aes_gcm.c`) | Full |
| Ed25519 | Digital Signature | 128-bit classical | RFC 8032 | Native C (`ama_ed25519.c`) | Classical + Hybrid |
| SHA3-256 | Hash Function | 128-bit collision | FIPS 202 | Native C (`ama_sha3.c`) | Content Hashing |
| HMAC-SHA3-256 | MAC | 256-bit | RFC 2104 | Native C | Authentication |
| HKDF-SHA3-256 | Key Derivation | 256-bit | RFC 5869 | Native C (`ama_hkdf.c`) | Key Management |
| X25519 | Key Exchange | 128-bit classical | RFC 7748 | Native C (`ama_x25519.c`) | Hybrid KEM |
| ChaCha20-Poly1305 | Authenticated Encryption | 256-bit | RFC 8439 | Native C (`ama_chacha20poly1305.c`) | Alternative AEAD |
| Argon2id | Password Hashing | Memory-hard | RFC 9106 | Native C (`ama_argon2.c`) | Key Derivation |
| secp256k1 | Elliptic Curve | 128-bit classical | SEC 2 | Native C (`ama_secp256k1.c`) | HD Key Derivation, ECDSA |
| NIST P-256 | ECDSA + ECDH | 128-bit classical | FIPS 186-5 / SP 800-186 / SP 800-56A | Native C (`ama_nistp.c`) | TLS, X.509, JOSE (ES256), COSE, WebAuthn |
| NIST P-384 | ECDSA + ECDH | 192-bit classical | FIPS 186-5 / SP 800-186 / SP 800-56A | Native C (`ama_nistp.c`) | TLS, X.509, JOSE (ES384), CNSA 1.0 |
| NIST P-521 | ECDSA + ECDH | 256-bit classical | FIPS 186-5 / SP 800-186 / SP 800-56A | Native C (`ama_nistp.c`) | TLS, X.509, JOSE (ES512) |

## Post-Quantum Cryptography (PQC)

### ML-DSA-65 (CRYSTALS-Dilithium)

ML-DSA-65 is the primary post-quantum signature algorithm, at NIST security category 3 (FIPS 204), based on the Module Learning With Errors (MLWE) problem.

**Key Sizes (FIPS 204):**
- Public Key: 1,952 bytes
- Private Key: 4,032 bytes
- Signature: 3,309 bytes

**Security Properties:**
- EUF-CMA secure in the Quantum Random Oracle Model (QROM)
- Based on MLWE hardness assumption
- NIST security category 3: at least as hard to break as a key search on AES-192 (FIPS 204)

**Standard:** NIST FIPS 204 (2024)

**Reference:**
> Ducas, L., et al. (2021). "CRYSTALS-Dilithium: Algorithm Specifications and Supporting Documentation (Version 3.1)." NIST PQC Round 3 Submission.

### ML-KEM-1024 (Kyber lineage)

ML-KEM-1024 provides IND-CCA2 secure key encapsulation for establishing shared secrets.

**Key Sizes:**
- Public Key: 1,568 bytes
- Secret Key: 3,168 bytes
- Ciphertext: 1,568 bytes
- Shared Secret: 32 bytes

**Security Properties:**
- IND-CCA2 secure in the QROM
- Based on MLWE hardness assumption
- NIST security category 5 (FIPS 203)

**Standard:** NIST FIPS 203 (2024)

**Integration Status:** Wired through `ama_cryptography/pqc_backends.py` and exposed via the `KyberProvider` / `SPHINCSProvider` classes in `ama_cryptography/crypto_api.py` and the hybrid KEM combiner.

### SLH-DSA-SHA2-256f (SPHINCS+ lineage)

SLH-DSA (FIPS 205, SPHINCS+ lineage) provides stateless hash-based signatures with security based only on hash function properties.

**Key Sizes:**
- Public Key: 64 bytes
- Secret Key: 128 bytes
- Signature: 49,856 bytes

**Security Properties:**
- EUF-CMA secure based on hash function security
- No state management required (unlike XMSS/LMS)
- Conservative security assumptions

**Standard:** NIST FIPS 205 (2024)

**Integration Status:** Wired through `ama_cryptography/pqc_backends.py` and exposed via the `SPHINCSProvider` class in `ama_cryptography/crypto_api.py` and the adaptive posture system.

### Implementation Provenance

All three post-quantum primitives (`ama_kyber.c`, `ama_dilithium.c`,
`ama_slhdsa.c`) were **written directly from the NIST FIPS 203 / 204 / 205
specifications**. No source-level code is derived from pq-crystals,
PQClean, liboqs, or any other third-party PQC tree. This distinguishes
AMA from the common pattern in the ecosystem (liboqs, AWS-LC,
BoringSSL, OpenSSL 3.5+, CIRCL all derive from pq-crystals or PQClean
and say so in their source trees) and is recorded explicitly so that
readers can audit the derivation status.

| Primitive | File | Provenance | ACVP KAT |
|-----------|------|------------|----------|
| ML-KEM-1024 | `src/c/ama_kyber.c` | Clean-room from FIPS 203 §5–§7 | 25/25 KeyGen, 25/25 EncapDecap |
| ML-DSA-65 | `src/c/ama_dilithium.c` | Clean-room from FIPS 204 §5–§8 | 25/25 KeyGen, 15/15 SigVer (TG3) |
| SLH-DSA-SHA2-256f | `src/c/ama_slhdsa.c` | Clean-room from FIPS 205 §9–§11 | 14/14 SigVer (TG5) |

"Clean-room" here means the C source was written against the FIPS normative
text — it is **not** a claim of independent formal proof. For the
limitations of clean-room transcription (which has produced two
implementation bugs that were caught and fixed by ACVP, not by review),
see [`CSRC_ALIGN_REPORT.md §2.3–§2.5`](docs/compliance/CSRC_ALIGN_REPORT.md). For file-level
provenance statements and known divergences from the reference pseudocode,
see [`src/c/PROVENANCE.md`](src/c/PROVENANCE.md).

Ed25519 is **in-house** on every platform: the radix-2^51 field arithmetic,
the group arithmetic (`src/c/internal/ama_ed25519_ge.h`) and the static
base-point tables (generated in-tree by `tools/gen_ed25519_tables.py` into
`src/c/internal/ama_ed25519_tables.h`) are written against RFC 8032, with no
upstream code copied — with one exception, which is adapted rather than
written from the standard alone: the constant-time field inversion
(`src/c/internal/ama_fe25519_safegcd.h`) follows the batched 62-bit structure
of libsecp256k1's safegcd `modinv64` reference implementation, under its MIT
licence, attributed in [`NOTICE`](NOTICE) and recorded as the `ama_ed25519`
pedigree in the C-library SBOM. Earlier revisions described a vendored public-domain
x86-64 backend; it was removed in the twenty-first maintenance pass (see
CHANGELOG), and its recorded behaviour is replayed against the in-house code
by the frozen oracle `tests/oracle/ed25519_frozen_oracle.txt`. The AMA API
wrapper (API contract, FROST integration, expanded-key fast path) is likewise
in-house.

## Classical Cryptography

### Ed25519

Ed25519 provides classical digital signatures for hybrid mode (Ed25519 + ML-DSA-65).

**Key Sizes:**
- Public Key: 32 bytes
- Private Key: 32 bytes (seed)
- Signature: 64 bytes

**Security Properties:**
- 128-bit classical security
- Deterministic signatures (no RNG needed for signing)
- NOT quantum-resistant (vulnerable to Shor's algorithm)

**Standard:** RFC 8032

**Implementation:** Native C (`ama_ed25519.c` with the group-arithmetic template `src/c/internal/ama_ed25519_ge.h`) with:
- Dedicated `fe51_sq()` field squaring (15 cross-products against 25 for a general multiply) on radix 2^51, with a byte-identical radix-2^64 MULX+ADX instantiation on x86-64 GCC/Clang
- Static precomputed base-point tables (`tools/gen_ed25519_tables.py`), so there is no run-time initialization, no `_Atomic` and no lock on the Ed25519 path
- Sign/verify roundtrip validated against the RFC 8032 §7.1 vectors, the 2,022-record frozen oracle and the Wycheproof corpus
- The same arithmetic on MSVC through `_umul128` / `__umulh` (x64 / ARM64)

**Usage:** Classical signatures and hybrid signatures (Ed25519 + ML-DSA-65).

### AES-256-GCM

AES-256-GCM provides authenticated encryption with associated data (AEAD).

**Parameters:**
- Key: 256 bits
- IV/Nonce: 96 bits
- Tag: 128 bits

**Security Properties:**
- IND-CPA confidentiality under AES-256 PRP assumption
- INT-CTXT authenticity with forgery probability ≤ 2^-128
- 128-bit quantum security (Grover's bound)

**Standard:** NIST SP 800-38D

**Implementation:** Native C (`ama_aes_gcm.c`). The default build (`AMA_AES_CONSTTIME=ON`) uses the constant-time bitsliced S-box (`ama_aes_bitsliced.c`), and the runtime dispatcher promotes to a hardware AES kernel where available (VAES+AVX2, AES-NI+PCLMULQDQ, or ARMv8 AES+PMULL). The cache-timing-unsafe 256-byte lookup table S-box is built only when explicitly opted in via `-DAMA_AES_CONSTTIME=OFF -DAMA_AES_TABLE_INSECURE=ON`; the active backend is reported at runtime by `ama_aes_gcm_active_backend()`.

### SHA3-256

SHA3-256 is used for content hashing throughout the system.

**Properties:**
- 256-bit output
- 128-bit collision resistance
- 256-bit preimage resistance
- Sponge construction (Keccak)

**Standard:** NIST FIPS 202

### HMAC-SHA3-256

HMAC with SHA3-256 provides message authentication.

**Properties:**
- 256-bit tag
- PRF security under key secrecy
- Key search: 2^256 classical operations for a 256-bit key; about 2^128 under Grover's algorithm

**Standard:** RFC 2104 (HMAC construction) with SHA3-256

### HKDF-SHA3-256

HKDF is used for key derivation from master secrets.

**Properties:**
- Extract-then-Expand paradigm
- Domain separation via `info` parameter
- Cryptographically independent derived keys

**Standard:** RFC 5869

## Hybrid Constructions

### Hybrid Signature Scheme

AMA Cryptography supports hybrid signatures combining Ed25519 and ML-DSA-65:

```
D = "AMA-Cryptography/hybrid-sig/v2/Ed25519+ML-DSA-65"

HybridSign(message, sk_ed25519, sk_dilithium):
    sig_ed25519   = Ed25519.Sign(0x00 || len(D) || D || message, sk_ed25519)
    sig_dilithium = ML-DSA-65.Sign(message, sk_dilithium, ctx = D)
    return sig_ed25519 || sig_dilithium

HybridVerify(message, signature, pk_ed25519, pk_dilithium):
    sig_ed, sig_dil = Split(signature)
    return Ed25519.Verify(0x00 || len(D) || D || message, sig_ed, pk_ed25519) AND
           ML-DSA-65.Verify(message, sig_dil, pk_dilithium, ctx = D)
```

**Security:** EUF-CMA if *either* component is; against a quantum adversary
only the ML-DSA-65 half counts.  Both halves must verify.  An informal,
self-attested argument -- the exact claim and where it stops are in
[docs/DESIGN_NOTES.md §5.1](docs/DESIGN_NOTES.md#51-hybrid-signature-ed25519--ml-dsa-65-format-v2).
*(Corrected 2026-11-22: the pseudo-code showed the pre-5.0.0 v1 format, which
signed the raw message with both keys, and the claim read "secure against
both classical and quantum adversaries" without its condition.)*

### Hybrid KEM Combiner

AMA Cryptography supports hybrid key encapsulation combining a classical KEM with a PQC KEM via a binding construction (Bindel et al., PQCrypto 2019):

```
combined_ss = HKDF-SHA3-256(
    salt = I32(|classical_ct|) || classical_ct || I32(|pqc_ct|) || pqc_ct,
    ikm  = classical_ss || pqc_ss,
    info = "ama-hybrid-kem-v2" || 0x02
           || I32(|classical_pk|) || classical_pk || I32(|pqc_pk|) || pqc_pk,
    L    = 32
)        # I32 = 4-byte big-endian length
```

**Security:** IND-CCA2 if at least one component KEM is IND-CCA2, under the
assumption that HMAC-SHA3-256 is a dual PRF (Bindel et al., PQCrypto 2019),
applied informally to this encoding.  The exact claim and where it stops are
in [docs/DESIGN_NOTES.md §5.2](docs/DESIGN_NOTES.md#52-hybrid-kem-combiner-x25519--ml-kem-1024).
*(Corrected 2026-11-22: the formula omitted the length prefixes, the label's
component count and the output length the code uses, and the claim omitted
its assumption.)*

**Implementation:** `ama_cryptography/hybrid_combiner.py` — INVARIANT-7 requires native C HKDF-SHA3-256 (`ama_hkdf`). The `combine()` method refuses to fall back to Python HKDF; the pure-Python `_hkdf_python` static method is retained solely for direct unit testing of the HKDF construction (`TestHKDFEdgeCases`) and is NEVER reached from a production code path.

## Defense-in-Depth Layers

AMA Cryptography applies four independent cryptographic layers, matching the `ama_cryptography.crypto_api` package model (`create_crypto_package()` / `verify_crypto_package()`):

**4-Layer Defense (as implemented in `crypto_api`):**
1. **SHA3-256 Hash** — Content integrity with 128-bit collision resistance (FIPS 202)
2. **HMAC-SHA3-256** — Keyed message authentication (RFC 2104)
3. **Hybrid Ed25519 + ML-DSA-65 Signature** — Combined classical (128-bit, RFC 8032) and quantum-resistant (NIST security category 3, FIPS 204) digital signature
4. **HKDF-SHA3-256 Key Independence** — Key re-derivation and verification ensuring cryptographic key independence (RFC 5869)

**Optional Add-ons (not core layers):**
- **Canonical Encoding** — Deterministic length-prefixed input normalization (prevents concatenation attacks)
- **SLH-DSA / ML-KEM-1024** — Additional post-quantum signature and KEM schemes
- **RFC 3161 Timestamp** — Token bound to content by the §2.4.2 message imprint. Not third-party attestation and not proof of existence: AMA verifies no TSA signature, so `genTime` is unauthenticated (INVARIANT-37)

**Security Bound:** Overall security is bounded by the weakest core layer (~128-bit classical; against a quantum adversary, ML-DSA-65's NIST security category 3 when it is enforced). Defense-in-depth ensures continued protection if any single layer is compromised. See [SECURITY.md](SECURITY.md) for detailed analysis.

### Hash Algorithm Note: RFC 3161 Timestamps

The optional RFC 3161 timestamp add-on uses **SHA-256** instead of SHA3-256 for the TSA request. This is a deliberate design choice for interoperability:

- Most RFC 3161 TSA services (FreeTSA, DigiCert, GlobalSign) do not support SHA3-256
- The SHA-256 hash is only used for the TSA request, not for package integrity
- Package integrity is protected by SHA3-256 across all 4 core layers

This does not weaken security because:
1. The message imprint's only job is to bind a token to a payload. Collision resistance is the property that matters for it, and SHA-256 has it — no practical attack exists.
2. Package integrity is independently verified by SHA3-256, HMAC, and signatures, none of which depend on the timestamp.
3. The timestamp contributes no security bound to weaken. AMA verifies the §2.4.2 binding only and no TSA signature, so the token establishes nothing about *when* the package existed in the first place (INVARIANT-37) — the choice of digest here cannot degrade an assurance that was never claimed.

## Implementation Notes

### Zero-Dependency Architecture (v2.0)

All cryptographic primitives are implemented natively in C with zero external dependencies:

| Source File | Algorithm | Standard |
|-------------|-----------|----------|
| `ama_sha3.c` | SHA3-256, SHAKE128/256 | FIPS 202 |
| `ama_hkdf.c` | HKDF-SHA3-256 | RFC 5869 |
| `ama_ed25519.c` | Ed25519 (static tables, no run-time init) | RFC 8032 |
| `ama_aes_gcm.c` | AES-256-GCM | SP 800-38D |
| `ama_dilithium.c` | ML-DSA-65 | FIPS 204 |
| `ama_kyber.c` | ML-KEM-1024 | FIPS 203 |
| `ama_slhdsa.c` | SLH-DSA-SHA2-256f (SPHINCS+ lineage) | FIPS 205 |
| `ama_consttime.c` | Constant-time utilities | — |
| `ama_platform_rand.c` | Platform CSPRNG | — |
| `ama_x25519.c` | X25519 key exchange | RFC 7748 |
| `ama_chacha20poly1305.c` | ChaCha20-Poly1305 AEAD | RFC 8439 |
| `ama_argon2.c` | Argon2id password hashing | RFC 9106 |
| `ama_secp256k1.c` | secp256k1 curve operations | SEC 2 |
| `ama_nistp.c` | NIST P-256/P-384/P-521 ECDSA + ECDH | FIPS 186-5, SP 800-186, SP 800-56A, RFC 6979, SEC 1 |
| `ama_aes_bitsliced.c` | Bitsliced AES S-box | — (optional) |

### Constant-Time Operations

The C core (`src/c/ama_consttime.c`) provides constant-time utilities:
- `ama_consttime_memcmp()` - Constant-time memory comparison (XOR accumulation)
- `ama_consttime_swap()` - Conditional buffer swap (bitwise masking)
- `ama_consttime_lookup()` - Table lookup (full table scan)
- `ama_consttime_copy()` - Conditional copy (bitwise masking)
- `ama_secure_memzero()` - Compiler-proof memory scrubbing

All verified via dudect-style timing analysis (see [CONSTANT_TIME_VERIFICATION.md](CONSTANT_TIME_VERIFICATION.md)).

### Key Zeroization

Key material is wiped through one kernel. `ama_cryptography.secure_memory.secure_memzero()`
— and `legacy_compat.secure_wipe()`, which delegates to it — calls
`ama_secure_memzero()` in `src/c/ama_consttime.c`, which:

1. writes zeros **once**, through `volatile` 64-bit stores; then
2. issues a compiler barrier.

The barrier is the mechanism, not a repeat count: it denies the compiler the
proof that the stores are dead, which is what dead-store elimination needs.
There is no third "verification" pass on the native path — the barrier makes
one unnecessary, and a read-back would itself be removable.

**Fail-closed, not best-effort.** With no native backend and no
`AMA_ALLOW_PYTHON_MEMZERO=1` opt-in, `secure_memzero()` raises
`SecureMemoryError` rather than degrading to an interpreter loop (INVARIANT-7).
The opt-in fallback is the only path that loops, and it *does* verify, because
it has no barrier to rely on; if it observes a residual non-zero byte it raises.

Until 5.0.x this section described memory barriers and a verification pass that
`secure_wipe()` did not have — it was three plain Python `for` loops
(0x00 / 0xFF / 0x00) with no barrier of any kind. The function now routes
through the native kernel, so the property described here is the property
implemented. `tools/check_crypto_construction_docs.py` holds the two together.

### Backend Selection

PQC is provided by the native C library (`libama_cryptography.so`):
- **ML-DSA-65** - NIST KAT validated (10/10 pass, FIPS 204)
- **ML-KEM-1024** - NIST KAT validated (10/10 pass, FIPS 203)
- **SPHINCS+-SHA2-256f** - Native C (FIPS 205)

Check availability with:

<!-- example: python-run -->
```python
from ama_cryptography.pqc_backends import PQCStatus, get_pqc_status, get_pqc_backend_info

# get_pqc_status() returns a PQCStatus ENUM — it has no per-algorithm
# attributes. The per-algorithm view is get_pqc_backend_info()'s dict.
assert get_pqc_status() is PQCStatus.AVAILABLE

info = get_pqc_backend_info()
print(f"Dilithium: {info['dilithium_available']}")
print(f"Kyber: {info['kyber_available']}")
print(f"SPHINCS+: {info['sphincs_available']}")
```

### Adaptive Cryptographic Posture

The adaptive posture system (`ama_cryptography/adaptive_posture.py`) bridges the 3R monitor with runtime security responses:

| Threat Level | Composite score | Response |
|-------------|-----------------|----------|
| NOMINAL | < 0.15 | No action |
| ELEVATED | 0.15 – 0.45 | Increase monitoring |
| HIGH | 0.45 – 0.80 | Rotate keys |
| CRITICAL | ≥ 0.80 | Rotate keys + switch algorithm + alert |

The boundaries are `PostureEvaluator.DEFAULT_ELEVATED_THRESHOLD` /
`DEFAULT_HIGH_THRESHOLD` / `DEFAULT_CRITICAL_THRESHOLD`
(`adaptive_posture.py:148-150`), calibrated as 3σ / 5σ / 7σ in the composite
score space rather than as round fractions — which is why they are not
0.3 / 0.6 / 0.8. The composite is four weighted signals, not three:
timing 0.45, pattern 0.25, resonance 0.15, Lyapunov 0.15
(`PostureEvaluator.evaluate` in `adaptive_posture.py`).

Algorithm strength ordering (signature ladder): ED25519 (0) → ML_DSA_65 (1) → SPHINCS_256F (2) → HYBRID_SIG (3) → HYBRID_SIG_PQ (4). KEM ladder: KYBER_1024 (0) → HYBRID_KEM (1) → HYBRID_KEM_P384 (2).

## Phase 2 Cryptographic Primitives

### X25519 (Diffie-Hellman Key Exchange)

X25519 provides elliptic curve Diffie-Hellman key exchange on Curve25519.

**Parameters:**
- Public Key: 32 bytes
- Private Key: 32 bytes (clamped scalar)
- Shared Secret: 32 bytes

**Security Properties:**
- 128-bit classical security
- NOT quantum-resistant (vulnerable to Shor's algorithm)
- Used in hybrid KEM combiner (classical component alongside ML-KEM-1024)

**Standard:** RFC 7748

**Implementation:** Native C (`ama_x25519.c`)

### ChaCha20-Poly1305 (Alternative AEAD)

ChaCha20-Poly1305 provides authenticated encryption as an alternative to AES-256-GCM, particularly suitable for environments where AES hardware acceleration is unavailable or cache-timing resistance is required.

**Parameters:**
- Key: 256 bits
- Nonce: 96 bits
- Tag: 128 bits

**Security Properties:**
- IND-CPA confidentiality under ChaCha20 PRP assumption
- INT-CTXT authenticity
- Constant-time by design (no table lookups, no cache-timing concerns)
- 128-bit quantum security (Grover's bound)

**Standard:** RFC 8439

**Implementation:** Native C (`ama_chacha20poly1305.c`). Software-only, constant-time — preferred over AES-GCM in environments without hardware AES acceleration, or in builds where `AMA_AES_CONSTTIME` has been explicitly disabled.

### Argon2id (Password Hashing)

Argon2id provides memory-hard password hashing, combining data-dependent and data-independent memory access patterns for resistance against both GPU and side-channel attacks.

**Parameters:**
- Memory cost: Configurable (recommended: 64 MiB+)
- Time cost: Configurable (recommended: 3+ iterations)
- Parallelism: Configurable
- Output: Variable length (recommended: 32 bytes)

**Security Properties:**
- Memory-hard: Resists GPU/ASIC brute-force attacks
- Hybrid mode: Data-independent first pass + data-dependent second pass
- Winner of the Password Hashing Competition (2015)

**Standard:** RFC 9106

**Implementation:** Native C (`ama_argon2.c`)

### secp256k1 (Elliptic Curve Operations)

secp256k1 provides the elliptic curve operations under BIP32-style hierarchical deterministic (HD) key derivation. The child KDF follows BIP32; the master key is derived with an AMA-specific HMAC key rather than BIP32's `"Bitcoin seed"`, so the derived tree is deliberately not interoperable with a BIP32 wallet.

**Parameters:**
- Private Key: 32 bytes (scalar)
- Public Key: 33 bytes (compressed) or 65 bytes (uncompressed)
- Curve Order: 2^256 - 432420386565659656852420866394968145599

**Security Properties:**
- 128-bit classical security
- NOT quantum-resistant
- Used for BIP32-style HD key derivation (AMA-specific root; NOT BIP32
  interoperable — see the derivation note above)

**Standard:** SEC 2 (Standards for Efficient Cryptography)

**Implementation:** Native C (`ama_secp256k1.c`)

## References

1. NIST FIPS 202 (2015). "SHA-3 Standard: Permutation-Based Hash and Extendable-Output Functions."
2. NIST FIPS 203 (2024). "Module-Lattice-Based Key-Encapsulation Mechanism Standard."
3. NIST FIPS 204 (2024). "Module-Lattice-Based Digital Signature Standard."
4. NIST FIPS 205 (2024). "Stateless Hash-Based Digital Signature Standard."
5. RFC 2104 (1997). "HMAC: Keyed-Hashing for Message Authentication."
6. RFC 5869 (2010). "HMAC-based Extract-and-Expand Key Derivation Function (HKDF)."
7. RFC 8032 (2017). "Edwards-Curve Digital Signature Algorithm (EdDSA)."
8. RFC 3161 (2001). "Internet X.509 Public Key Infrastructure Time-Stamp Protocol (TSP)."
9. RFC 7748 (2016). "Elliptic Curves for Security."
10. RFC 8439 (2018). "ChaCha20 and Poly1305 for IETF Protocols."
11. RFC 9106 (2021). "Argon2 Memory-Hard Function for Password Hashing and Proof-of-Work Applications."

## See Also

- [ARCHITECTURE.md](ARCHITECTURE.md) - System architecture and design
- [SECURITY.md](SECURITY.md) - Detailed security analysis and proofs
- [IMPLEMENTATION_GUIDE.md](IMPLEMENTATION_GUIDE.md) - Deployment and integration guide
