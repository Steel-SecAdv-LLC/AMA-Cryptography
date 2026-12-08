# AMA Cryptography Enhanced Features

## Document Information

| Property | Value |
|----------|-------|
| Document Version | 5.0.0 |
| Last Updated | 2026-08-24 |
| Classification | Public |
| Maintainer | Steel Security Advisors LLC |

---

## Overview

AMA Cryptography features a zero-dependency, multi-language architecture that combines the security of native C cryptographic primitives with the usability of Python. All cryptographic operations are implemented natively — no external cryptographic libraries required. This document describes the enhanced features available in the current release.

---

## Multi-Language Architecture

### Architecture Overview

```
+-------------------------------------------------------------+
|                     APPLICATION LAYER                       |
|                    (Python / CLI / Web)                     |
+------------------------------+------------------------------+
                               |
+------------------------------v------------------------------+
|                  PYTHON BINDINGS & API                      |
|            ama_cryptography/  (High-level interface)            |
+----+--------------------------------------------+------------+
     |                                            |
+----v----------------------------+   +-----------v-----------+
|   CYTHON OPTIMIZATION LAYER     |   |  PURE PYTHON FALLBACK |
|   src/cython/math_engine.pyx    |   |  (for portability)    |
|   - 3R monitoring math kernels  |   |                       |
|   - NTT O(n log n)              |   |                       |
|   - Matrix operations           |   |                       |
+----+----------------------------+   +-----------------------+
     |
+----v--------------------------------------------------------+
|              C CORE LIBRARY (libama_cryptography)               |
|                  src/c/  include/                           |
|  - Constant-time cryptographic primitives                   |
|  - ML-DSA-65, ML-KEM-1024, SLH-DSA-SHA2-256f (FIPS 203/204/205)  |
|  - AES-256-GCM, Ed25519, SHA3-256, HKDF-SHA3-256            |
|  - pthread_once / InitOnceExecuteOnce dispatch init         |
|  - Memory-safe context management                           |
|  - SIMD optimizations (AVX2)                                |
+-------------------------------------------------------------+
```

## Performance Enhancements

### Cython Mathematical Engine

No speed-up ratio is published for this engine. The range and the
per-kernel table this section carried until 5.0.0 had no benchmark, results
file or history entry behind them anywhere in the tree, and were removed
rather than restated (INVARIANT-36). `python benchmarks/performance_suite.py`
measures two of the kernels against their NumPy baselines on your own host —
the Lyapunov function (`lyapunov_function_fast`) and the 500 x 500
matrix-vector product (`matrix_vector_multiply`) — and prints the ratio; it
times helix evolution in Python only, and nothing in the tree compares the
NTT against a Python implementation.

Optimized operations:
- Polynomial arithmetic (add, sub, multiply)
- Number Theoretic Transform (NTT) - O(n log n)
- Matrix-vector multiplication
- Lyapunov function evaluation
- Helix evolution steps

### C Constant-Time Primitives

Secret-dependent comparisons, scrubbing, and swaps route through dedicated constant-time primitives:

1. **ama_consttime_memcmp()**: Timing-attack resistant comparison
   - Volatile pointer usage prevents optimization
   - Data-independent control flow
   - Bitwise accumulation instead of branching

2. **ama_secure_memzero()**: Compiler-proof memory scrubbing
   - Memory barrier to prevent optimization
   - Guaranteed zeroing of sensitive data

3. **ama_consttime_swap()**: Conditional data-independent swap
   - XOR-based swap without branches
   - Mask-based selection

### SIMD Optimizations

Hand-written SIMD implementations for all 8 core cryptographic algorithms across 3 architectures:

#### AVX2 (x86-64) — `src/c/avx2/`

| Algorithm | File | Key Optimizations |
|-----------|------|-------------------|
| ML-KEM-1024 | `ama_kyber_avx2.c` | Vectorized NTT butterfly (16 coefficients/cycle), Barrett reduction, CBD sampling |
| ML-DSA-65 | `ama_dilithium_avx2.c` | Vectorized NTT and inverse NTT (q=8380417, 8 coefficients/YMM), pointwise multiplication, rejection sampling |
| SLH-DSA-SHA2-256f | — | No vector kernel is shipped. The SHA2 parameter sets' SHA-256 compressions go through `src/c/ama_sha256.c`'s runtime-selected compress (SHA-NI where the CPU has it); their SHA-512 calls are scalar. The SHAKE sets accelerate indirectly through the dispatched `keccak_f1600` slot. `src/c/avx2/ama_sphincs_avx2.c` is a placeholder TU; its header records what it used to hold and why that was removed. |
| SHA3/Keccak | `ama_sha3_avx2.c` | Keccak-f[1600] with vectorized theta/rho/pi/chi/iota, 4-way parallel hashing |
| AES-256-GCM | `ama_aes_gcm_avx2.c` | Pipelined AES-NI (8 blocks), PCLMULQDQ GHASH with Karatsuba, interleaved CTR+GHASH. Needs no AVX2 — no 256-bit intrinsic appears in it; it is built with `-maes -mpclmul -mssse3 -msse4.1` from `AMA_X86_AESNI_SOURCES` and lives in `src/c/avx2/` for historical layout only |
| AES-256-GCM (VAES) | `ama_aes_gcm_vaes_avx2.c` | VAES + VPCLMULQDQ on YMM registers, no AVX-512: four counter blocks per iteration packed two per YMM, 4-lane Karatsuba GHASH. Dispatched only when `ama_cpuid_has_vaes_aesgcm()` reports VAES, VPCLMULQDQ, PCLMULQDQ, AVX2 and AES-NI with OS-enabled AVX state |
| X25519 (batch) | `ama_x25519_avx2.c` | 4-way Montgomery ladder (RFC 7748), radix-2^25.5 field arithmetic packed as 10 x `__m256i`. Opt-in (`AMA_DISPATCH_USE_X25519_AVX2=1`) and additive: only full 4-lane chunks of `ama_x25519_scalarmult_batch` reach it — `ama_x25519_key_exchange` and short batches stay on the scalar fe64/fe51 path. Ed25519's AVX2 unit is the next row. |
| Ed25519 (signing comb) | `ama_ed25519_select_avx2.c` | Constant-time row fold for the fixed-base comb: selects one of the sixteen precomputed Niels points of a table row by the **secret** 5-bit digit, reading and masking every entry on YMM registers. Called from `src/c/ama_ed25519.c` when `ama_has_avx2()` reports AVX2 with OS-enabled AVX state; otherwise the 128-bit SSE2 fold in `src/c/internal/ama_ed25519_ge.h` does the same operation. `ama_ed25519_active_fold()` reports which one runs |
| ChaCha20-Poly1305 | `ama_chacha20poly1305_avx2.c` | 8-way parallel quarter-rounds, vectorized Poly1305 with lazy reduction |
| Argon2 | `ama_argon2_avx2.c` | Vectorized block compression G: each BlaMka round's four column-like G operations, then its four diagonal-like ones, run as one 4-lane 256-bit G sequence apiece (RFC 9106 §3.5). Blake2b (H, H') stays scalar |

#### ARM NEON (AArch64) — `src/c/neon/`

128-bit vector equivalents using `<arm_neon.h>` intrinsics:
- `uint32x4_t` / `uint64x2_t` vector types for polynomial and field arithmetic
- ARM Crypto Extensions (`vaeseq_u8`, `vaesmcq_u8`) for AES operations
- `vqtbl1q_u8` for efficient permutations
- NEON-optimized NTT butterfly operations for lattice-based algorithms

#### ARM SVE2 (AArch64) — `src/c/sve2/`

Scalable Vector Extension 2 implementations (stretch goal).  Wired
surface in this release:

| Slot | Source | Status |
|------|--------|--------|
| `keccak_f1600` | `ama_sha3_sve2.c` | wired (single-state Keccak permutation) |
| `sha3_256` | — | removed in 5.0.0 with the dispatch table's `sha3_256` member: `ama_sha3_256` absorbs inline and dispatches only `keccak_f1600` |
| `kyber_ntt` / `kyber_invntt` | `ama_kyber_sve2.c` | wired (ML-KEM hot loop). No SVE2 basemul kernel ships: `kyber_pointwise` keeps the NEON kernel on an SVE2 host |
| `kyber_poly_add` / `kyber_poly_sub` / `kyber_poly_reduce` | `ama_kyber_sve2.c` | wired (VL-agnostic `svadd_s16_x` / `svsub_s16_x` plus the Barrett reduction reused from the wired NTT path; auto-tune lockstep-reverts these slots if the SVE2 codegen tier regresses on a particular host) |
| `dilithium_ntt` / `dilithium_invntt` / `dilithium_pointwise` | `ama_dilithium_sve2.c` | wired (ML-DSA-65 hot loop) |
| AES-GCM / ChaCha20 / Argon2 / SPHINCS+ / Ed25519 | placeholder TUs | **not wired** — see below |

The five placeholder TUs (`ama_aes_gcm_sve2.c`,
`ama_chacha20poly1305_sve2.c`, `ama_argon2_sve2.c`,
`ama_sphincs_sve2.c`, `ama_ed25519_sve2.c`) document — in their per-file
headers — the concrete preconditions a future SVE2 kernel must meet
before being wired (matching dispatch signature, byte-identity KAT
under SVE-aware CI, real production caller, algorithmic correctness
versus the relevant FIPS / RFC).  AArch64 hosts on SVE2 hardware
currently dispatch those algorithms to the validated NEON kernels
(`src/c/neon/`), which is a strict upgrade over the previous "generic
C" state.  The SVE2 Keccak permutation underneath is reached
indirectly by every SHAKE-driven algorithm (SLH-DSA, FROST, HKDF).

Implementation notes for the wired SVE2 surface:
- Variable-length SIMD using SVE2 predicated operations
- `svint16_t` / `svint32_t` for hardware-adaptive vector widths
  (VL=128/256/512 are all covered by the same binary)
- VL-agnostic loops stepping one whole vector under a constant `svptrue`
  predicate; a vector length that is not a power of two takes the scalar
  path. No `WHILE*` or `CNTP` (neither is on Arm's DIT list), and no
  auto-vectoriser in these files: `tools/check_ct_operand.py --static`
  reads the objects against the list in CI, because Valgrind cannot execute
  SVE

#### Runtime Dispatch — `src/c/dispatch/ama_dispatch.c`

Automatic best-implementation selection at initialization:
- **x86-64**: CPUID leaf 7 detection → AVX-512 > AVX2 > generic
- **AArch64**: `getauxval(AT_HWCAP2)` detection → SVE2 > NEON > generic
- `ama_get_dispatch_info()` API for querying the **detected** capability tier
  per subsystem. It is not a report of the kernel that was wired — ISA-bundle
  gates, the `AMA_DISPATCH_NO_*` opt-outs, `AMA_DISPATCH_ONLY` and the
  auto-tune reverts can all leave a slot on the portable path while detection
  still reads SIMD. To ask what is actually running, NULL-check the slot in
  `ama_get_dispatch_table()`, or call `ama_aes_gcm_active_backend()` /
  `ama_dispatch_active_slot()`. See `include/ama_dispatch.h`.
- CPU feature detection via extended `ama_cpuid.c`
- Set `AMA_DISPATCH_VERBOSE=1` to enable diagnostic output during init
- Set `AMA_DISPATCH_NO_AUTOTUNE=1` to skip the Keccak-f[1600]
  SIMD-vs-scalar microbench at init (the auto-tune is already
  best-of-5 with a 10 % hysteresis band, so opting out is only
  needed when init latency itself matters more than Keccak
  throughput selection)
- Set `AMA_DISPATCH_NO_CHACHA_AVX2=1` or `AMA_DISPATCH_NO_ARGON2_AVX2=1`
  to force the scalar path for ChaCha20-Poly1305 or Argon2id
  without a rebuild — useful for A/B benchmarking and for
  smoke-testing the scalar fallback in a production binary

> **Phase 2 Complete:** SIMD implementations are compiled, verified via KAT
> tests, and wired into the runtime dispatch table.  API calls automatically
> route to the optimal SIMD implementation (AVX2, NEON, or SVE2) based on
> detected CPU features, with graceful fallback to generic C (INVARIANT-4).

## Cryptographic Algorithms

### ML-DSA-65 (CRYSTALS-Dilithium)

**NIST FIPS 204 — Native C Implementation**

- Public key: 1,952 bytes
- Secret key: 4,032 bytes
- Signature: ~3,309 bytes
- Security: NIST security category 3 (FIPS 204)
- Constant-time implementation
- NIST-vector scope: see `docs/compliance/CSRC_ALIGN_REPORT.md`

### ML-KEM-1024

**NIST FIPS 203 — Native C Implementation**

> **Integration Status:** Backend implemented in `ama_cryptography/pqc_backends.py`. Available via hybrid KEM combiner (`ama_cryptography/hybrid_combiner.py`).

- Public key: 1,568 bytes
- Secret key: 3,168 bytes
- Ciphertext: 1,568 bytes
- Shared secret: 32 bytes
- Security: NIST security category 5 (FIPS 203)
- IND-CCA2 secure (Fujisaki-Okamoto transform)
- NIST-vector scope: see `docs/compliance/CSRC_ALIGN_REPORT.md`

### SLH-DSA-SHA2-256f (SPHINCS+ lineage)

**NIST FIPS 205 — Native C Implementation**

> **Integration Status:** Backend implemented in `ama_cryptography/pqc_backends.py`. Available via adaptive posture system (`ama_cryptography/adaptive_posture.py`).

- Public key: 64 bytes
- Secret key: 128 bytes
- Signature: 49,856 bytes
- Security: NIST security category 5 (FIPS 205); hash-based, no lattice assumptions
- Stateless — no state management required (unlike XMSS/LMS)
- WOTS+ one-time signatures, FORS few-time signatures, hypertree (d=17)

### AES-256-GCM

**NIST SP 800-38D — Native C Implementation**

- Key: 256 bits
- IV/Nonce: 96 bits
- Tag: 128 bits
- Security: IND-CPA + INT-CTXT (128-bit quantum via Grover's bound)
- **Note:** Constant-time by default — `AMA_AES_CONSTTIME=ON` builds the bitsliced (masked full-scan) S-box, and AES-NI / VAES / ARMv8-Crypto hardware kernels dispatch where available; the cache-timing-unsafe table S-box is built only by explicit opt-out (`-DAMA_AES_CONSTTIME=OFF` plus the `-DAMA_AES_TABLE_INSECURE=ON` acknowledgement, INVARIANT-20)

### X25519 (Key Exchange)

**RFC 7748 — Native C Implementation**

- Public key: 32 bytes
- Private key: 32 bytes (clamped scalar)
- Shared secret: 32 bytes
- Security: 128-bit classical (NOT quantum-resistant)
- Used as classical component in hybrid KEM combiner

### ChaCha20-Poly1305 (Alternative AEAD)

**RFC 8439 — Native C Implementation**

- Key: 256 bits
- Nonce: 96 bits
- Tag: 128 bits
- Security: IND-CPA + INT-CTXT (128-bit quantum via Grover's bound)
- **Constant-time by design** — no table lookups, no cache-timing concerns
- Alternative AEAD to AES-256-GCM (whose default build is likewise constant-time via `AMA_AES_CONSTTIME=ON`)

### Argon2id (Password Hashing)

**RFC 9106 — Native C Implementation**

- Memory cost: Configurable (recommended: 64 MiB+)
- Time cost: Configurable (recommended: 3+ iterations)
- Output: Variable length (recommended: 32 bytes)
- Memory-hard: Resists GPU/ASIC brute-force attacks
- Winner of Password Hashing Competition (2015)

### secp256k1 (HD Key Derivation)

**SEC 2 — Native C Implementation**

- Private key: 32 bytes
- Public key: 33 bytes (compressed) / 65 bytes (uncompressed)
- Security: 128-bit classical (NOT quantum-resistant)
- BIP32-style hierarchical deterministic key derivation over an AMA-specific root (the child KDF follows BIP32; the master HMAC key does not, so the tree is not interoperable with a BIP32 wallet)

---

## Adaptive Cryptographic Posture System (v2.0)

**Module:** `ama_cryptography/adaptive_posture.py`

The adaptive posture system bridges the 3R runtime anomaly monitor with the cryptographic API for dynamic security responses.

**Components:**
- **PostureEvaluator** — Weighted scoring over **four** signals: timing 0.45,
  pattern 0.25, resonance 0.15, Lyapunov stability 0.15
  (`PostureEvaluator.evaluate` in `adaptive_posture.py`), with exponential decay on the accumulated
  score. The Lyapunov term is the double-helix engine's divergence signal.
- **CryptoPostureController** — Key rotation, algorithm switching, cooldown enforcement (300s default)

<!-- claim-check: quoting-retired-wording -->
An earlier revision of this section described a three-signal 0.50/0.30/0.20
model. That has not been the construction since the fourth signal was added,
and `tools/check_crypto_construction_docs.py` now parses the weights out of
`adaptive_posture.py` so the pair cannot drift again.

**Threat Levels:**

| Level | Composite score | Automated Response |
|-------|-----------------|--------------------|
| NOMINAL | < 0.15 | No action |
| ELEVATED | 0.15 – 0.45 | Increase monitoring frequency |
| HIGH | 0.45 – 0.80 | Rotate keys |
| CRITICAL | ≥ 0.80 | Rotate keys + switch algorithm + alert |

The thresholds are `DEFAULT_ELEVATED_THRESHOLD` = 0.15,
`DEFAULT_HIGH_THRESHOLD` = 0.45 and `DEFAULT_CRITICAL_THRESHOLD` = 0.80
(`adaptive_posture.py:148-150`) — 3σ, 5σ and 7σ mapped into the composite score
space, which is why they are not the 0.3 / 0.6 / 0.8 this table used to show.
Lowering the documented ELEVATED boundary from 0.3 to the implemented 0.15
matters in the direction that counts: the implementation escalates *earlier*
than the old table promised, so a reader calibrating alerts against 0.3 was
under-reading their own monitor.

**Algorithm Strength Ordering:**
Signature ladder: ED25519 (0) → ML_DSA_65 (1) → SPHINCS_256F (2) → HYBRID_SIG (3) → HYBRID_SIG_PQ (4)

KEM ladder: KYBER_1024 (0) → HYBRID_KEM (1) → HYBRID_KEM_P384 (2)

---

## Hybrid KEM Combiner (v2.0)

**Module:** `ama_cryptography/hybrid_combiner.py`

Binding construction for hybrid key encapsulation (classical + PQC) per Bindel et al. (PQCrypto 2019):

```
combined_ss = HKDF-SHA3-256(
    salt = classical_ct || pqc_ct,         # Ciphertext binding
    ikm  = classical_ss || pqc_ss,         # Combined key material
    info = label || classical_pk || pqc_pk  # Context binding
)
```

**Security Properties:**
- IND-CCA2 secure if **either** component KEM remains unbroken
- Ciphertext binding prevents mix-and-match attacks
- Uses native C HKDF-SHA3-256. **There is no Python fallback.**
  `HybridCombiner.combine()` raises `RuntimeError` when `ama_hkdf` is
  unavailable (the final `raise` of `combine()` in `hybrid_combiner.py`), per INVARIANT-7. The
  `_hkdf_python` static method still exists, but it is test-only: it raises
  unless the caller passes an explicit keyword-only opt-in, and `combine()`
  never reaches for it. An earlier revision of this line advertised the
  fallback as a feature; a fallback here would be a non-constant-time HKDF
  silently substituted into secret-dependent key combination, which is the
  substitution INVARIANT-7 exists to forbid.

---

## Agent-Instance Binding (INVARIANT-30)

**Modules:** `src/c/ama_agent_binding.c`, `ama_cryptography/agent_binding.py`

Binds derived key material and signature contexts to a named agent instance, so
the library will not mint the two capabilities an autonomous agent needs to
outlive its instance — persistence material and successor-authorizing
signatures — without a human-held operator key.

**Record.** A fixed 88-byte canonical encoding:

```
enc(b) = 0x11 || "AMA-AGENT-BIND-v1"
       || version || lifetime || capabilities || reserved
       || 0x20 || instance_id[32]
       || 0x20 || ethical_profile[32]
```

`enc(b)` is folded into HKDF's `info` (`ama_hkdf_agent_bound`) and hashed into a
32-byte ML-DSA / SLH-DSA signature context (`ama_agent_binding_context`).

**Policy.** Any lifetime other than `EPHEMERAL`, or any capability in
`{PERSISTENCE, SELF_REPLICATE, DELEGATE}`, requires a non-zero ethical-profile
hash **and** `HMAC-SHA3-256(K_auth, 0x01 || enc(b))` verifying under an
operator-supplied authority key.

**Security Properties:**
- Material derived under one binding is cryptographically unrelated to the same
  input under any other — including one differing in a single capability bit
- Fail-closed: refusal yields no output bytes, a distinct error code, no partial state
- Constant-time verdict (single arithmetic exit; the HMAC runs even with no key),
  so neither *whether* nor *which* clause refused is visible by timing
- No new algorithm — domain separation and policy over existing SHA3-256 /
  HMAC-SHA3-256 / HKDF (INVARIANT-1 intact)
- Requires only SHA3/HMAC/HKDF, so it builds in the `AMA_USE_NATIVE_PQC=OFF`
  configuration as well as the default

**Companion detectors** (`ama_cryptography/monitoring.py`, on by default,
advisory-only): `VolumeSpikeDetector` for anomalous KEM/signature bursts and
`NoteArtifactDetector` for signed payloads shaped like instructions to a later
instance. Both surface behaviour for review; neither blocks an operation.

---

## Build System

### CMake (C Library)

Full-featured cross-platform build:

```bash
cmake .. \
  -DCMAKE_BUILD_TYPE=Release \
  -DAMA_BUILD_SHARED=ON \
  -DAMA_BUILD_STATIC=ON \
  -DAMA_ENABLE_AVX2=ON \
  -DAMA_ENABLE_LTO=ON
```

Options:
- Shared/static library builds
- SIMD optimizations (AVX2, NEON, SVE2) with runtime dispatch
- Sanitizers (ASan, UBSan, MSan)
- Link-time optimization
- Custom install prefix

### Python setup.py

Integrated build system:

```bash
# Build with all optimizations
python setup.py build_ext --inplace

# Development mode
python setup.py develop

# Create distribution
python setup.py sdist bdist_wheel
```

Environment variables:
- `AMA_NO_CYTHON=1`: Disable Cython (pure Python)
- `AMA_NO_C_EXTENSIONS=1`: Disable C extensions
- `AMA_DEBUG=1`: Debug symbols and checks
- `AMA_COVERAGE=1`: Coverage instrumentation

### Makefile

Convenient targets:

```bash
make all          # Build everything
make c            # C library only
make python       # Python package
make test         # Run all tests
make benchmark    # Performance benchmarks
make docker       # Build Docker images
make docs         # Generate documentation
make install      # System-wide installation
```

## Testing Infrastructure

### C Test Suite

Location: `tests/c/`

Tests:
- `test_consttime.c`: Constant-time operation validation (structural correctness)
- `test_dudect.c`: Empirical constant-time verification via dudect (Welch's t-test)
- `test_core.c`: Context and lifecycle management
- `test_kat.c`: ML-KEM / ML-DSA / SLH-DSA byte-exact KATs (FIPS 203/204/205 vectors)
- `test_kyber_cpa.c`, `test_dilithium_*.c`: ML-KEM CPA-PKE and ML-DSA sampling-equivalence tests
- `test_agent_binding.c`: Agent-instance binding (INVARIANT-30) — pins the canonical
  encoding as a byte KAT and covers structural refusals, foreign-key tags, single-bit
  tag flips and capability escalation

Run with:
```bash
cd build
ctest --output-on-failure

# Run dudect empirical timing tests
cmake -B build -DAMA_ENABLE_DUDECT=ON && cmake --build build
./build/bin/test_dudect --measurements 1000000
```

### Fuzzing Infrastructure

Location: `fuzz/`

17 libFuzzer fuzz targets with seed corpora and dictionaries:
- Core: SHA3, Ed25519, AES-GCM, HKDF, consttime, agent-binding, Ascon, HSS/LMS
- PQC: Dilithium, Kyber, SPHINCS+, ChaCha20-Poly1305, X25519, Argon2, secp256k1, NIST P-curves, FROST

The OSS-Fuzz submission files in `oss-fuzz/` are built and checked by
OSS-Fuzz's own driver on every push (`tools/test_oss_fuzz_build.sh`), and
ClusterFuzzLite runs them nightly on GitHub-hosted runners (`ubuntu-26.04`,
`.github/workflows/clusterfuzzlite.yml`), building the fuzzers in OSS-Fuzz's
`base-builder` image, with the corpus persisted between runs as workflow
artifacts. The project is not onboarded to OSS-Fuzz itself, so nothing runs on
OSS-Fuzz's infrastructure. See [docs/oss-fuzz-onboarding.md](docs/oss-fuzz-onboarding.md).

### Python Test Suite

Location: `tests/`

Tests:
- Algorithm correctness
- Mathematical framework verification
- Integration tests
- Performance benchmarks

Run with:
```bash
pytest tests/ -v --cov=ama_cryptography
```

## Docker Support

### Ubuntu-based Image

Full-featured production image:

```dockerfile
FROM ubuntu:22.04
# ~200MB final size
```

Build and run:
```bash
docker build -t ama-cryptography -f docker/Dockerfile .
docker run --rm ama-cryptography
```

### Alpine-based Image

Minimal production image:

```dockerfile
FROM alpine:3.23
# ~50MB final size
```

`docker/Dockerfile.alpine` pins that base by `@sha256:` digest as well as by
tag; see the file for the current digest.

Build and run:
```bash
docker build -t ama-cryptography:alpine -f docker/Dockerfile.alpine .
docker run --rm ama-cryptography:alpine
```

### Docker Compose

Multi-service deployment:

The compose file lives in `docker/`, and its `context: ..` and `../data`
paths resolve relative to it, so pass it with `-f` from the repository root
(or `cd docker` first):

```bash
docker compose -f docker/docker-compose.yml up -d     # Start all services
docker compose -f docker/docker-compose.yml down      # Stop all services
docker compose -f docker/docker-compose.yml ps        # Check status
```

Services:
- `ama-cryptography`: Main service
- `ama-monitor`: Monitoring service
- `ama-benchmark`: Periodic benchmarks

## Documentation

### C API Documentation (Doxygen)

Generate with:
```bash
cd build
doxygen ../docs/Doxyfile
```

Output: `build/docs/html/index.html`

Features:
- Complete API reference
- Call graphs and dependency diagrams
- Source code browser
- XML output for Sphinx integration

### Python API Documentation (Sphinx)

Generate with:
```bash
cd docs
sphinx-build -b html . _build/html
```

Output: `docs/_build/html/index.html`

Features:
- Automatic API documentation
- Type hints support
- Mathematical notation (MathJax)
- Interactive examples

## CI/CD Pipeline

GitHub Actions workflows:

### Build and Test (`ci-build-test.yml`)

Runs on:
- Ubuntu (GCC, Clang)
- macOS (GCC, Clang)
- Windows (MSVC)
- Python 3.10-3.14

Tests:
- C library compilation and tests
- Python package builds
- Cross-platform compatibility
- Code coverage

### Security (`security.yml`)

Jobs: Python Security Audit, SBOM Generation (CycloneDX), Secret Scanning, and
the Security Gate that requires all three.

Checks:
- Dependency vulnerabilities (pip-audit)
- Code security (bandit)
- Secret scanning
- CycloneDX SBOM

Static analysis is a separate workflow, not part of this one:
`static-analysis.yml` runs cppcheck, clang-tidy, the Clang Static Analyzer,
CodeQL, the sanitizer lanes and the strict-warnings lanes. There is no
license-compliance check in this repository — the only `License` string in
`security.yml` is its own SPDX header.

### Docker (the `docker` job in `ci-build-test.yml`)

There is no standalone Docker workflow file. The Docker build is a job inside
`ci-build-test.yml`, and the Build and Test Gate requires it.

Builds and smoke-tests two images on the runner's own architecture:
- Ubuntu-based (`docker/Dockerfile`)
- Alpine-based (`docker/Dockerfile.alpine`)

It is **not** multi-architecture and runs **no** image scanner: the job sets
no `platforms:`, installs no QEMU, and invokes no scanning action.
`docker/Dockerfile.c-api` is not built in CI either — it is covered by the
digest-pin, version-consistency, header and vendor-isolation gates instead.

## Performance Benchmarking

Comprehensive benchmarking suite:

```bash
# Run all benchmarks
python benchmarks/performance_suite.py

# Run specific benchmarks
pytest tests/ --benchmark-only

# Profile with cProfile
make profile
```

Metrics tracked:
- Operations per second
- Memory usage
- Cache efficiency
- SIMD utilization
- Speedup ratios

Results saved to:
- `benchmarks/performance_results.json`
- `benchmark_results.json` (legacy)

## Cross-Platform Support

### Linux

Full support on:
- Ubuntu 18.04+
- Debian 10+
- CentOS 8+
- Fedora 32+
- Arch Linux

### macOS

Supported versions:
- macOS 10.15 (Catalina)+
- Apple Silicon (M1/M2) native
- Intel x86_64

### Windows

Supported compilers:
- MSVC 2019+
- MinGW-w64
- Clang on Windows

Note: C extensions may require additional setup on Windows.

## Security Guarantees

### Constant-Time Operations

Constant-time execution is guaranteed for — and scoped to — the surfaces verified in
[CONSTANT_TIME_VERIFICATION.md](CONSTANT_TIME_VERIFICATION.md); operations whose
inputs are public, such as Ed25519 signature verification, are variable-time by design:

✓ Memory comparisons (ama_consttime_memcmp)
✓ Conditional swaps (ama_consttime_swap)
✓ Array lookups (ama_consttime_lookup)
✓ Ed25519 signing (key-independent timing)
✓ AES-GCM tag verification / HMAC-SHA256 verification comparison
✓ ML-KEM-1024 decapsulation (constant-time implicit rejection)

### Memory Safety

✓ Secure memory wiping (ama_secure_memzero)
✓ Magic number context validation
✓ Bounds checking in debug mode
✓ Sanitizer support (ASan, UBSan, MSan)
✓ No use-after-free vulnerabilities

### Side-Channel Resistance

✓ Data-independent control flow
✓ Constant-time conditional operations
✓ Cache-timing attack mitigation
✓ Power analysis resistance (algorithmic level)
✓ Fault injection detection

### Empirical Constant-Time Verification (dudect)

All security-critical functions are empirically verified using the dudect methodology
(Welch's t-test on execution times with percentile cropping, |t| < 5.0 threshold —
calibrated for the max-over-21-rungs statistic; a single Welch t would use 4.5):

✓ `ama_consttime_memcmp` — memory comparison
✓ `ama_consttime_swap` — conditional swap
✓ `ama_consttime_copy` — conditional copy
✓ `ama_consttime_lookup` — table lookup
✓ `ama_secure_memzero` — memory zeroing
✓ Ed25519 signing (key-independent timing)
✓ AES-GCM tag verification
✓ HKDF key derivation (IKM-independent)
✓ HMAC-SHA256 verification comparison
✓ ML-KEM-1024 decapsulation (constant-time implicit rejection)

See [docs/constant-time-testing.md](docs/constant-time-testing.md) for methodology and usage.

### Continuous Fuzzing (ClusterFuzzLite and OSS-Fuzz)

17 libFuzzer fuzz targets with seed corpora and fuzzing dictionaries. They run
nightly under [ClusterFuzzLite](https://google.github.io/clusterfuzzlite/)
(batch mode, ASan/UBSan/MSan, corpus kept between runs, weekly prune and
coverage report), the per-PR lane keeps and merges its corpus across runs,
and the [OSS-Fuzz](https://github.com/google/oss-fuzz) submission files are
built and checked by OSS-Fuzz's driver on every push:

✓ All fuzz targets have `LLVMFuzzerTestOneInput` entry points
✓ No hardcoded paths or environment dependencies
✓ Seed corpora for improved fuzzing efficiency
✓ Algorithm-specific fuzzing dictionaries
✓ Multi-engine support (libFuzzer, AFL, Honggfuzz)
✓ Multi-sanitizer support (ASan, MSan, UBSan)

See [docs/oss-fuzz-onboarding.md](docs/oss-fuzz-onboarding.md) for onboarding details.

## Migration Guide

### From Pure Python

The new multi-language architecture is fully backward compatible:

<!-- example: python-run -->
```python
# Old code still works
from ama_cryptography import AmaEquationEngine
engine = AmaEquationEngine(state_dim=100)
```

No changes required! The system automatically uses:
1. C library (if available)
2. Cython optimizations (if compiled)
3. Pure Python (fallback)

### Enabling C/Cython

To get maximum performance:

```bash
# Install build tools
pip install Cython

# Build extensions
python setup.py build_ext --inplace

# Verify
python -c "from ama_cryptography.math_engine import benchmark_matrix_operations; print(benchmark_matrix_operations())"
```

## Version Compatibility

| Component | Version | Notes |
|-----------|---------|-------|
| Python | 3.10-3.14 | Type hints support |
| NumPy | 1.24+ | Optional (equations/monitoring) |
| Cython | 0.29.30+ | Optional (for speedup) |
| CMake | 3.15+ | C library build |
| GCC | 9+ | C11 support (required for atomics) |
| Clang | 10+ | C11 support |
| MSVC | 2019+ | Windows builds (volatile fallback for atomics) |

**Note:** OpenSSL is **no longer required** as of v2.0. All cryptographic primitives (SHA3, HKDF, Ed25519, AES-256-GCM, ML-DSA-65, ML-KEM-1024, SLH-DSA, X25519, ChaCha20-Poly1305, Argon2, secp256k1) are implemented natively in C.

---

## Document History

| Version | Date | Changes |
|---------|------|---------|
| 1.0.0 | 2025-11-26 | Initial professional release |
| 1.1.0 | 2026-01-09 | Version alignment |
| 2.0.0 | 2026-03-08 | Zero-dependency native C, AES-256-GCM, adaptive posture, hybrid KEM combiner, Ed25519 atomics, FIPS 203/204/205, KAT validation, Phase 2 primitives, fuzzing harnesses, threat model, Mercury Agent integration |
| 2.1.0 | 2026-03-25 | Hand-written AVX2/NEON/SVE2 SIMD for 8 algorithms, runtime dispatch, security fixes S1-S6, professional dashboard/chart overhaul |
| 2.1.5 | 2026-04-17 | HSM support via PyKCS11, security audit fixes (length-prefixed HKDF encoding, constant-time ops), secure channel protocol v2, comprehensive test coverage expansion |
| 4.0.0 | 2026-08-01 | Trust-anchor enforcement end to end, constant-time scalar GHASH with an instruction-invariance gate, Ed25519 canonical-`y` (INVARIANT-38), KDF cost + algorithm floor, per-epoch AEAD nonce budget, no key material in serialization or reprs, RFC 8439 length limit. BREAKING ×6 — see CHANGELOG `[4.0.0]`. (This table skips 3.x; CHANGELOG.md is the complete record.) |

---

Copyright 2025-2026 Steel Security Advisors LLC. Licensed under Apache License 2.0.
