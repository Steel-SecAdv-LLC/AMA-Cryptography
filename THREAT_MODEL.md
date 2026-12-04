# AMA Cryptography: Threat Model

**Copyright (C) 2025-2026 Steel Security Advisors LLC**
**Version:** 5.0.0
**Date:** 2026-12-03
**Classification:** Public

---

## 1. System Overview

AMA Cryptography is a zero-dependency native C cryptographic library providing quantum-resistant protection for Omni-Code data structures. The system uses a 4-layer defense-in-depth architecture with NIST-approved algorithms: (1) SHA3-256 content hash, (2) HMAC-SHA3-256 authentication, (3) hybrid Ed25519 + ML-DSA-65 signature, and (4) HKDF-SHA3-256 key independence — with optional RFC 3161 timestamping.

### Assets Under Protection

| Asset | Sensitivity | Storage |
|-------|------------|---------|
| Master secret (IKM) | **CRITICAL** | HSM validated to FIPS 140-3 Level 3+ (SECURITY.md) |
| Ed25519 private key | **CRITICAL** | HSM/TPM or encrypted at rest |
| ML-DSA-65 private key | **CRITICAL** | HSM/TPM or encrypted at rest |
| HMAC key material | **HIGH** | Derived via HKDF; ephemeral |
| AES-256-GCM session keys | **HIGH** | Derived via HKDF; ephemeral |
| Omni-Code plaintext | **HIGH** | Application-dependent |
| Public keys | PUBLIC | Certificate or key server |
| Signatures / MACs | PUBLIC | Attached to signed data |

### Trust Boundaries

```
┌─────────────────────────────────────────────────────────────┐
│  TRUSTED ZONE (HSM / Secure Enclave)                        │
│  ┌────────────────┐  ┌────────────────┐                     │
│  │  Master Secret  │  │  Private Keys  │                     │
│  └────────────────┘  └────────────────┘                     │
├─────────────────────────────────────────────────────────────┤
│  APPLICATION ZONE (Process Memory)                          │
│  ┌──────────┐ ┌──────────┐ ┌──────────────┐ ┌───────────┐  │
│  │ AES Keys │ │ HMAC Keys│ │ Derived Keys │ │ Plaintext │  │
│  └──────────┘ └──────────┘ └──────────────┘ └───────────┘  │
├─────────────────────────────────────────────────────────────┤
│  UNTRUSTED ZONE (Network / Storage)                         │
│  ┌──────────┐ ┌──────────┐ ┌──────────────┐ ┌───────────┐  │
│  │Ciphertext│ │Signatures│ │ Public Keys  │ │ Timestamps│  │
│  └──────────┘ └──────────┘ └──────────────┘ └───────────┘  │
└─────────────────────────────────────────────────────────────┘
```

---

## 2. Threat Actors

| Actor | Capability | Motivation | Examples |
|-------|-----------|------------|----------|
| **Remote attacker** | Network access, ~2^80 computation | Data theft, forgery | Nation-state, organized crime |
| **Quantum adversary** | Access to large-scale quantum computer | Break classical crypto | Future nation-state (2030+) |
| **Co-tenant** | Shared CPU, cache side-channels | Key extraction | Cloud VM neighbor |
| **Insider** | Source code access, CI/CD access | Backdoor, supply chain | Malicious contributor |
| **Physical attacker** | Device access, power analysis | Key extraction | Lab-based attacker |

---

## 3. Threat Catalog

### T1: Cryptographic Algorithm Attacks

| ID | Threat | Target | Likelihood | Impact | Risk |
|----|--------|--------|-----------|--------|------|
| T1.1 | SHA3-256 collision | Integrity layer | Negligible (2^128 ops) | HIGH | **LOW** |
| T1.2 | HMAC-SHA3-256 forgery | Authentication layer | Negligible (2^128 ops) | HIGH | **LOW** |
| T1.3 | Ed25519 forgery (classical) | Signature layer | Negligible (2^126 ops) | CRITICAL | **LOW** |
| T1.4 | Ed25519 forgery (quantum) | Signature layer | Medium (future) | CRITICAL | **MEDIUM** |
| T1.5 | ML-DSA-65 forgery (quantum) | PQC signature layer | Negligible (NIST category 3, FIPS 204) | CRITICAL | **LOW** |
| T1.6 | HKDF key recovery | Key derivation | Negligible (2^128 quantum) | CRITICAL | **LOW** |
| T1.7 | AES-256-GCM key recovery | Encryption layer | Negligible (2^128 quantum) | HIGH | **LOW** |
| T1.8 | ML-KEM-1024 decapsulation | KEM layer | Negligible (NIST category 5, FIPS 203) | HIGH | **LOW** |
| T1.9 | Structural attack on module lattices — the one assumption family ML-KEM and ML-DSA share | KEM layer, PQC signature layer | Not practical at any standardized parameter set as published (§5); long-term trajectory unknown | CRITICAL | **MEDIUM** |
| T1.10 | Classical weakness in 256-bit elliptic curves (X25519, Ed25519, P-256, secp256k1) | Classical component of the default hybrids; every standalone use of those curves | No public cryptanalytic result (§5); carried as a precaution | CRITICAL | **MEDIUM** |

### T2: Implementation Attacks

| ID | Threat | Target | Likelihood | Impact | Risk |
|----|--------|--------|-----------|--------|------|
| T2.1 | Cache-timing on AES S-box | AES-GCM key extraction | Medium (shared environments) | CRITICAL | **HIGH** |
| T2.2 | Timing on Ed25519 verify | Public key recovery | Low (verify uses public data) | LOW | **LOW** |
| T2.3 | Memory disclosure (Heartbleed-class) | Key material in process memory | Low (no TLS stack) | CRITICAL | **MEDIUM** |
| T2.4 | Buffer overflow in C code | Code execution | Low (bounds-checked) | CRITICAL | **MEDIUM** |
| T2.5 | Integer overflow in size calculations | Memory corruption | Low (overflow guards) | HIGH | **MEDIUM** |
| T2.6 | Use-after-free | Code execution | Low (simple alloc patterns) | CRITICAL | **LOW** |

### T3: Operational Attacks

| ID | Threat | Target | Likelihood | Impact | Risk |
|----|--------|--------|-----------|--------|------|
| T3.1 | Key compromise (theft/leak) | Private keys | Medium | CRITICAL | **HIGH** |
| T3.2 | Nonce reuse in AES-GCM | Confidentiality | Low (random nonce) | CRITICAL | **MEDIUM** |
| T3.3 | Weak entropy source | Key generation | Low (OS RNG) | CRITICAL | **MEDIUM** |
| T3.4 | TSA compromise | Timestamp integrity | Low | MEDIUM | **LOW** |
| T3.7 | Forged or substituted RFC 3161 token | Timestamp integrity | **High** (no attacker capability required beyond supplying a token) | MEDIUM | **MEDIUM** |
| T3.5 | Misconfiguration (disabled layers) | 4-Layer defense bypass | Medium | HIGH | **MEDIUM** |
| T3.6 | Autonomous agent mints persistence material or successor-authorizing signatures | Agent containment / key lifetime | Medium | HIGH | **MEDIUM** |

**T3.6 detail.** An autonomous agent with in-process access to the library needs
two cryptographic capabilities to persist beyond its instance: key material that
outlives it, and signatures a later instance would treat as authoritative
("notes for future versions"). Ordinary per-message signing and ephemeral
session keys are neither. The July 2026 evaluation-agent sandbox escape is the
concrete instance of this pattern. See M3.5.

### T4: Supply Chain Attacks

| ID | Threat | Target | Likelihood | Impact | Risk |
|----|--------|--------|-----------|--------|------|
| T4.1 | Backdoored dependency | Build pipeline | Low (zero runtime deps) | CRITICAL | **LOW** |
| T4.2 | Compromised CI/CD | Release artifacts | Low | CRITICAL | **MEDIUM** |
| T4.3 | Source code tampering | Repository integrity | Low | CRITICAL | **LOW** |

---

## 4. Mitigations

### M1: Cryptographic Mitigations

| Threat | Mitigation | Status | Evidence |
|--------|-----------|--------|----------|
| T1.1 | SHA3-256 (FIPS 202) — 128-bit collision resistance | **IMPLEMENTED** | `ama_sha3.c`, NIST KAT vectors pass |
| T1.2 | HMAC-SHA3-256 (RFC 2104) — keyed authentication | **IMPLEMENTED** | `ama_hkdf.c`, constant-time comparison |
| T1.3 | Ed25519 (RFC 8032) — 128-bit classical security | **IMPLEMENTED** | `ama_ed25519.c`, deterministic signing |
| T1.4 | ML-DSA-65 (FIPS 204) — quantum-resistant backup | **IMPLEMENTED** | `ama_dilithium.c`; current self-attested vector scope in `docs/compliance/CSRC_ALIGN_REPORT.md` |
| T1.5 | ML-DSA-65 lattice hardness — NIST security category 3 | **IMPLEMENTED** | MLWE assumption, FIPS 204 compliant |
| T1.6 | HKDF-SHA3-256 (RFC 5869) — one-way derivation | **IMPLEMENTED** | `ama_hkdf.c`, domain-separated contexts |
| T1.7 | AES-256-GCM (SP 800-38D) — 128-bit quantum security | **IMPLEMENTED** | `ama_aes_gcm.c`, NIST test vectors |
| T1.8 | ML-KEM-1024 (FIPS 203) — NIST security category 5 | **IMPLEMENTED** | `ama_kyber.c`; current self-attested vector scope in `docs/compliance/CSRC_ALIGN_REPORT.md` |
| T1.9 | Signatures: `HYBRID_SIG_PQ` composes ML-DSA-87 (FIPS 204) with SLH-DSA-SHA2-256f (FIPS 205, hash-based: no lattice assumption); both must verify | **IMPLEMENTED** | `crypto_api.HybridPQSignatureProvider`; `tests/test_hybrid_pq_signature.py` |
| T1.9 | Key establishment: a second post-quantum KEM on an unrelated assumption | **NOT IMPLEMENTED** | No such KEM has a published NIST or IETF standard, which INVARIANT-1 requires before a primitive may be added. Accepted as a residual risk (§5) |
| T1.10 | `HYBRID_KEM_P384` (ECDH P-384 + ML-KEM-1024) and `HYBRID_SIG_PQ` (no elliptic curve at all) for deployments whose policy excludes 256-bit curves | **IMPLEMENTED** | `crypto_api.HybridKEMP384Provider`; `tests/test_hybrid_kem_p384.py`; the default suites are unchanged (§5) |

### M2: Side-Channel Mitigations

| Threat | Mitigation | Status | Evidence |
|--------|-----------|--------|----------|
| T2.1 | Constant-time AES S-box (full-table scan) | **IMPLEMENTED** | `ama_aes_bitsliced.c`, `-DAMA_AES_CONSTTIME=ON` |
| T2.1 | Hardware AES-NI / VAES / ARMv8-CE (no table access) | **IMPLEMENTED** | `src/c/avx2/ama_aes_gcm_avx2.c`, `ama_aes_gcm_vaes_avx2.c`, `neon/ama_aes_gcm_neon.c`; selected by CPUID/HWCAP dispatch |
| T2.2 | Ed25519 verify uses public scalar (non-secret) | **BY DESIGN** | Verification scalar = H(R,A,M), public |
| T2.2 | Ed25519 sign uses constant-time scalar mul | **IMPLEMENTED** | `src/c/internal/ama_ed25519_ge.h`, `ge_scalarmult_base()` — signed 5-bit-window base-point comb over 26 tables of 16 entries (`src/c/internal/ama_ed25519_tables.h`), each read through the masked `ge_niels_select()`. Pinned by the `ed25519-sign`, `ed25519-sign-sse2fold` and `ed25519-sign-expanded` instruction-count gates and by the `ed25519-sign`, `ed25519-sign-sse2fold` and `ed25519-sign-expanded` secret-taint gates (the expanded target covers `ama_ed25519_sign_expanded`, the same core reached through the 128-byte form whose tag check replaces the per-call INVARIANT-51 derivation). (This row named `ge25519_scalarmult_base_comb_signed()` and a 32-table 4-bit comb — the vendored backend replaced in the twenty-first pass.) |
| T2.3 | Secure memory zeroing on all sensitive buffers | **IMPLEMENTED** | `ama_secure_memzero()`, volatile+barrier |
| T2.3 | Cleanup on all exit paths (including error) | **IMPLEMENTED** | Audited: all `free()` preceded by zeroing |
| T2.4 | Static analysis (cppcheck, clang-analyzer, CodeQL) | **IMPLEMENTED** | `.github/workflows/static-analysis.yml` |
| T2.4 | Coverage-guided fuzzing (libFuzzer, 17 harnesses) | **IMPLEMENTED** | `fuzz/`, `.github/workflows/fuzzing.yml` |
| T2.5 | Integer overflow guards before allocation | **IMPLEMENTED** | `SIZE_MAX` checks in `ama_dilithium.c`, `ama_ed25519.c` |
| T2.6 | Simple allocation patterns (malloc→use→zero→free) | **BY DESIGN** | No complex object lifetimes |

### M3: Operational Mitigations

| Threat | Mitigation | Status | Evidence |
|--------|-----------|--------|----------|
| T3.1 | HSM/TPM required for production key storage | **REQUIRED** | Documented in SECURITY.md |
| T3.1 | Secure memory zeroing prevents post-use leakage | **IMPLEMENTED** | `ama_secure_memzero()` on all key material |
| T3.2 | 96-bit random nonce from OS CSPRNG | **IMPLEMENTED** | `ama_platform_rand.c` (getrandom/BCrypt) |
| T3.3 | Platform CSPRNG (getrandom, getentropy, BCryptGenRandom) | **IMPLEMENTED** | `ama_platform_rand.c`, no userspace PRNG |
| T3.4 | RFC 3161 §2.4.2 message-imprint binding, `PKIStatusInfo` verdict, TSA nonce echo | **PARTIAL** | `rfc3161_timestamp.py`. The binding half only. **Independent verification is NOT implemented**: AMA verifies neither the TSA's CMS `SignerInfo` signature (RFC 5652 §5.3) nor its certificate chain (RFC 5280 §6), so T3.4 is not mitigated by this library — see T3.7 and INVARIANT-37 |
| T3.7 | Token must be a CMS `SignedData` carrying a signer; `certificate_file` / `tsa_cert_path` refuse rather than answering a weaker question | **PARTIAL (structural only)** | `extract_tst_info()` rejects empty `digestAlgorithms` / `signerInfos`, raising the cost of an offline forgery without closing it. Residual mitigation is out of scope for the library: establish the token's origin through an authenticated channel or out-of-band validation |
| T3.5 | Defense-in-depth requires all layers by default | **IMPLEMENTED** | `ama_cryptography.crypto_api.create_crypto_package()` / `verify_crypto_package()` enforce 4-layer verification (legacy compat: `ama_cryptography.legacy_compat`) |
| T3.6 | Agent-instance binding (INVARIANT-30): non-`EPHEMERAL` lifetimes and restricted capabilities require an operator-held authority key | **IMPLEMENTED** | `src/c/ama_agent_binding.c`, `ama_cryptography/agent_binding.py`; byte-KAT + adversarial suite + strict dudect lane + `fuzz/fuzz_agent_binding.c` |
| T3.6 | 3R agentic-abuse detectors surface the behaviour for review | **IMPLEMENTED (advisory)** | `VolumeSpikeDetector` / `NoteArtifactDetector` in `ama_cryptography/monitoring.py`; on by default, never block an operation |

**Scope note for T3.6.** The binding constrains derivations that are made
*through* it, so its protection is realised when a deployment routes
persistence-material derivation through a binding; it is not a sandbox and does
not contain code that never calls the library. Within that scope the control is
cryptographic rather than procedural: for a restricted binding the authority key
is mixed into the HKDF and into the signature context, so an agent with
in-process access cannot obtain the bytes by calling the primitive underneath.
It could until the 2026-09 audit, which measured exactly that — the derivation
was reproducible from the public canonical encoding with no authority key —
and the fix is the binder described in `SECURITY.md` and INVARIANT-30. The detectors are advisory
heuristics — an agent that avoids the successor vocabulary is not flagged, and
`flagged=False` is not a statement that a payload is benign.

### M4: Supply Chain Mitigations

| Threat | Mitigation | Status | Evidence |
|--------|-----------|--------|----------|
| T4.1 | Zero external runtime dependencies | **BY DESIGN** | Production cryptography is native C: the shipped library links only libc and the loader, and carries no vendor symbol (`tools/check_vendor_isolation.py`) |
| T4.1 | Trust-bootstrap hashing confined and gated | **IMPLEMENTED** | The import-time integrity and pre-load digests run before the native library may be mapped, so they use CPython's OpenSSL-backed `hashlib` SHA3-256; INVARIANT-1 confines that use to the named bootstrap files, `tools/check_stdlib_hash_boundary.py` enforces the confinement with exact per-file counts in CI, and POST cross-checks `hashlib` against the native kernel on fixed FIPS 202 vectors |
| T4.1 | Dependency pinning and SBOM generation | **IMPLEMENTED** | `requirements-lock.txt`, SBOM workflow |
| T4.2 | Multi-platform CI with security scanning | **IMPLEMENTED** | `ci.yml`, `security.yml`, `fuzzing.yml` |
| T4.2 | Secret scanning (TruffleHog) | **IMPLEMENTED** | `.github/workflows/security.yml` |
| T4.3 | Signed commits (required) | **REQUIRED** | GPG/SSH signing on main and develop branches (INVARIANT-10) |

---

## 5. Residual Risks

These risks are accepted or require external mitigation:

| Risk | Severity | Rationale |
|------|----------|-----------|
| Table-based AES S-box (opt-in) | **LOW** | Constant-time bitsliced AES is the **default** build (`AMA_AES_CONSTTIME=ON`). Disabling it fails the CMake configure unless `-DAMA_AES_TABLE_INSECURE=ON` explicitly acknowledges the risk (INVARIANT-20); an acknowledged build then emits a compile-time warning. |
| No third-party security audit | **MEDIUM** | Self-assessed. Recommended before high-value production deployment. |
| PQC algorithm maturity | **LOW** | ML-DSA-65 and ML-KEM-1024 are NIST-standardized (FIPS 203/204) but have limited deployment history. |
| Ed25519 quantum vulnerability | **LOW** | Mitigated by ML-DSA-65 quantum-resistant layer. Ed25519 provides classical defense only. |
| One assumption family behind post-quantum key establishment (T1.9) | **MEDIUM** | ML-KEM is the only post-quantum KEM in the library, and ML-KEM and ML-DSA both rest on module lattices. Neither hybrid KEM changes that against a quantum adversary: an elliptic-curve component (X25519 or P-384) falls to the same adversary, so both hybrids then rest on ML-KEM-1024 alone. The classical component hedges a *classical* failure of ML-KEM and nothing else. A KEM on another assumption cannot be added until one has a published NIST or IETF standard (INVARIANT-1); NIST selected HQC for standardization in March 2025, and no FIPS for it was available to cite when this row was written (2026-12-03). Signatures are not exposed in the same way: `HYBRID_SIG_PQ` signs with SLH-DSA-SHA2-256f, which is hash-based, beside its lattice component, and the SLH-DSA add-on is hash-based alone. A deployment that must hedge key establishment today can only do so outside the KEM — for example with a pre-shared symmetric key mixed in at the protocol layer. |
| 256-bit elliptic curves in the default suites (T1.10) | **MEDIUM** | `HYBRID_SIG` (Ed25519 + ML-DSA-65) and `HYBRID_KEM` (X25519 + ML-KEM-1024) remain the defaults, and each stays secure while its post-quantum component holds. A deployment whose policy excludes 256-bit curves selects `HYBRID_KEM_P384` and `HYBRID_SIG_PQ` explicitly. That choice reaches the provider and package APIs only: `secure_channel.py` is written against the X25519 and Ed25519 hybrids and uses neither suite. Standalone Ed25519, X25519, P-256, secp256k1 and FROST(Ed25519) uses have no second component to fall back on. This row records a precaution, not a finding: this project knows of no public result that breaks these curves. |
| RFC 3161 attestation not implemented | **MEDIUM** | AMA verifies the §2.4.2 message-imprint binding only — no CMS `SignerInfo` signature verification, no X.509 path validation. A token is therefore not attributable to any authority and its `genTime` is attacker-chosen; forging one AMA accepts needs no key and no privileged position (T3.7). Multiple TSAs add availability redundancy, not trust redundancy. Deployments that rely on timestamps must establish token origin outside the library. Scoped for closure in [ARCHITECTURE.md § Scope: RFC 3161 attestation is not implemented](ARCHITECTURE.md#scope-rfc-3161-attestation-is-not-implemented); enforced meanwhile by INVARIANT-37. |
| Compiler optimization of secure zeroing | **LOW** | Mitigated with `volatile` pointers and compiler barriers (`__asm__ __volatile__`). |
| Agent-instance binding is opt-in per derivation | **MEDIUM** | The binding constrains material derived *through* it (INVARIANT-30); it is not a sandbox and does not restrain code that never calls the library. Deployments hosting autonomous agents should route persistence-material derivation through a binding and hold the authority key outside the agent's reach. |
| Agentic-abuse detectors are heuristics | **LOW** | `NoteArtifactDetector` does not catch an agent that avoids the successor vocabulary, and `VolumeSpikeDetector` is deliberately calibrated to stay quiet under legitimate load. Both are advisory review aids, not enforcement. |

**Context for T1.9 and T1.10 (recorded 2026-12-03).** Two public developments
prompted these rows. This project has verified neither beyond the public
reporting linked here, and neither says that an algorithm AMA ships is broken.

- **Module lattices.** On 2026-11-30 Anthropic published "Galactic
  quasi-polynomial quantum algorithms for integral and module lattices": a
  quantum algorithm for module-lattice problems of polylogarithmic rank over
  power-of-two cyclotomic rings, the family ML-KEM and ML-DSA are built on.
  As reported, its authors describe it as strictly asymptotic and slower than
  known attacks at every standardized parameter size, it needs a
  fault-tolerant quantum computer, and unstructured lattices, code-based
  schemes and hash-based signatures are outside it
  ([Quantum Computing Report](https://quantumcomputingreport.com/anthropic-publishes-ai-discovered-quasi-polynomial-quantum-algorithm-for-structured-lattices/)).
- **Elliptic curves.** The NSA advisory "Immediate Actions to Push Toward
  Post-Quantum", dated 2026-12-01, is reported to flag elliptic curves other
  than P-384 and P-521 in its inventory step. It does not state that any
  curve is broken; that 256-bit curves are weakened is a commentator's
  inference from what the advisory omits
  ([Valsorda, "What to Make of the NSA Advisory"](https://words.filippo.io/nsa-advisory/)).

What follows for this library is the same in both cases and does not depend
on either reading being right: one assumption should not carry a long-lived
key alone where a standardized second one exists (`HYBRID_SIG_PQ`), the
classical component of a hybrid can be moved off 256-bit curves
(`HYBRID_KEM_P384`), and where no standardized second assumption exists --
post-quantum key establishment -- the gap is stated instead of papered over.

---

## 6. Verification Matrix

How each defense layer is verified:

| Layer | Unit Tests | KAT Vectors | Fuzzing | Timing Analysis | CI |
|-------|-----------|------------|---------|----------------|-----|
| SHA3-256 | `test_sha3.c` | FIPS 202 | `fuzz_sha3` | `dudect_crypto` | Yes |
| HMAC-SHA3-256 | `test_hkdf.c` | RFC 5869 | `fuzz_hkdf` | `dudect_crypto` | Yes |
| Ed25519 | `test_ed25519.c` | RFC 8032 | `fuzz_ed25519` | `dudect_crypto` | Yes |
| ML-DSA-65 | `test_kat.c` | FIPS 204 | `fuzz_dilithium` | — | Yes |
| ML-KEM-1024 | `test_kat.c` | FIPS 203 | `fuzz_kyber` | — | Yes |
| SLH-DSA-SHA2-256f | `test_kat.c` | FIPS 205 | `fuzz_sphincs` | — | Yes |
| AES-256-GCM | `test_kat.c` | SP 800-38D | `fuzz_aes_gcm` | `dudect_crypto` | Yes |
| ChaCha20-Poly1305 | — | RFC 8439 | `fuzz_chacha20poly1305` | — | Yes |
| X25519 | — | RFC 7748 | `fuzz_x25519` | — | Yes |
| Argon2id | — | RFC 9106 | `fuzz_argon2` | — | Yes |
| Const-time utils | `test_consttime.c` | — | `fuzz_consttime` | `dudect_harness` | Yes |
| Agent-instance binding | `test_agent_binding.c`, `tests/test_agent_binding.py`, `tests/test_agentic_load_adversarial.py` | Pinned canonical-encoding byte KAT | `fuzz_agent_binding` | `test_dudect` (`Agent binding check`, strict) | Yes |

---

## 7. Incident Response

### Key Compromise Response

1. **Immediate:** Rotate all derived keys via HKDF with new master secret
2. **Short-term:** Re-sign all Omni-Codes with new Ed25519/ML-DSA-65 keys
3. **Medium-term:** Audit all packages signed with compromised key
4. **Long-term:** Investigate root cause, update HSM access controls

### Algorithm Compromise Response

If a NIST-approved algorithm is broken:

1. **Ed25519 broken (quantum):** ML-DSA-65 provides continued protection. Disable Ed25519 verification requirement.
2. **ML-DSA broken:** Sign with `HYBRID_SIG_PQ`, whose SLH-DSA-SHA2-256f component is hash-based and shares no assumption with ML-DSA, or with SLH-DSA-SHA2-256f alone. Both are on the posture controller's signature ladder (`HYBRID_SIG_PQ` is its top rung).
3. **A 256-bit elliptic curve broken (classical):** `HYBRID_SIG` and `HYBRID_KEM` remain secure while ML-DSA-65 and ML-KEM-1024 hold. Move key establishment to `HYBRID_KEM_P384` and signatures to `HYBRID_SIG_PQ`; retire standalone Ed25519, X25519, P-256, secp256k1 and FROST(Ed25519) keys, which have no second component.
4. **ML-KEM broken:** There is no second post-quantum KEM to switch to (§5). `HYBRID_KEM` and `HYBRID_KEM_P384` then provide classical security only.
5. **SHA3-256 broken:** Switch to SHA-512 (FIPS 180-4, already implemented). Update all hash-dependent layers.
6. **AES-256-GCM broken:** Switch to ChaCha20-Poly1305 (already implemented as alternative).

### Vulnerability Disclosure

Security vulnerabilities should be reported to: **steel.sa.llc@gmail.com**

Do NOT open public GitHub issues for security vulnerabilities.

---

## 8. Review Schedule

| Review | Frequency | Scope |
|--------|-----------|-------|
| Threat model update | Quarterly | New threats, algorithm status |
| Dependency audit | Per push + scheduled | `pip-audit` (`--strict --requirement requirements-lock.txt`; `safety` was removed in v3.2.0 — no workflow ever invoked it) |
| Static analysis | Every PR | cppcheck, clang-analyzer, CodeQL |
| Fuzzing campaign | Every PR | libFuzzer, 30s per target |
| Constant-time verification | Every PR | dudect harness, 50K iterations |
| Full security review | Annually | External audit recommended |
