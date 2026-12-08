# Hybrid Cryptography

Documentation for AMA Cryptography's hybrid classical + post-quantum cryptographic constructions, including the hybrid KEM combiner and hybrid signature scheme.

---

## Motivation

**Why hybrid?**

1. **Defense-in-depth:** If either the classical or PQC component is compromised, the hybrid scheme retains the security of the other.
2. **Migration:** Systems can verify with classical keys today and add PQC verification as it becomes standard.
3. **Regulatory compliance:** Some standards require classical algorithms; others mandate PQC. Hybrid satisfies both.
4. **Conservative posture:** The security of ML-KEM and ML-DSA rests on lattice hardness assumptions. SPHINCS+-based hybrids add a second assumption based only on hash functions.

---

## Hybrid KEM Combiner

The `HybridCombiner` class implements a binding construction combining X25519 (classical ECDH) and ML-KEM-1024 (post-quantum), following the dual-PRF HKDF approach of Bindel et al. (PQCrypto 2019).

### Security Guarantee

> **IND-CCA2 hybrid security:** The combined shared secret is indistinguishable from random as long as at least one of the two component KEMs is IND-CCA2 secure. An adversary must break **both** X25519 and ML-KEM-1024 simultaneously to compromise the combined secret.

### Construction

```
# Exact layout as implemented by HybridCombiner.combine()
# (ama_cryptography/hybrid_combiner.py, the body of combine()). All length fields are
# u32-big-endian (via struct.pack(">I", ...)) except the component count,
# which is a single u8 (struct.pack(">B", 2)).

salt = u32be(|ct_c|) || ct_c || u32be(|ct_p|) || ct_p           # ciphertexts
ikm  = ss_c || ss_p                                             # shared secrets (no prefix)
info = label || u8(2)                                           # component_count
       || u32be(|pk_c|) || pk_c
       || u32be(|pk_p|) || pk_p                                 # public keys
label = b"ama-hybrid-kem-v2"                                    # default (v2; v1 was pre-PR #224)

combined_ss = HKDF-SHA3-256(salt, ikm, info, output_len)
```

Length-prefix rationale: every variable-length field uses a fixed-size
length prefix (`u32be` for ciphertexts/public keys, `u8` for the
component count) so concatenation is unambiguous. The `u8(2)` component
header together with the `u32be(len)` prefixes prevents the
component-stripping attack reported in audit finding C6 (PR #224,
v2.1.5) — an attacker cannot reshape the HKDF input to look like a
single-component (classical- or PQC-only) KEM output.

Binding rationale: ciphertexts live in `salt` and public keys live in
`info` so the HKDF output is cryptographically bound to **both** the
transport-time encapsulation (`ct_c`, `ct_p`) and the identities of the
key-holders (`pk_c`, `pk_p`). Shared secrets go in `ikm` on their own
because they are the only fields the attacker must not be able to
truncate — HKDF's `ikm` is processed through the Extract step whole.

### `HybridCombiner` API

`HybridCombiner` is KEM-agnostic: you pass in the `encapsulate` /
`decapsulate` callables for each half, so the same class drives
X25519 ∥ ML-KEM-1024, ECDH ∥ ML-KEM, or any pairing. The
`AmaCryptography(AlgorithmType.HYBRID_KEM)` entry point wires this up
for the default X25519 + ML-KEM-1024 pair.

<!-- example: python-run -->
```python
from ama_cryptography.hybrid_combiner import HybridCombiner, HybridEncapsulation
from ama_cryptography.crypto_api import AmaCryptography, AlgorithmType, KyberProvider

# ---- Option A: the algorithm-agnostic dispatcher (recommended)
hybrid = AmaCryptography(algorithm=AlgorithmType.HYBRID_KEM)
recipient = hybrid.generate_keypair()
enc = hybrid.encapsulate(recipient.public_key)                # EncapsulatedSecret
shared = hybrid.decapsulate(enc.ciphertext, recipient.secret_key)
assert shared == enc.shared_secret

# ---- Option B: drive the combiner directly with explicit providers
from ama_cryptography.pqc_backends import (
    generate_kyber_keypair,
    kyber_encapsulate,
    kyber_decapsulate,
)

# HybridCombiner expects bare-tuple callables:
#   encapsulate_fn(pk) -> (ciphertext: bytes, shared_secret: bytes)
#   decapsulate_fn(ct, sk) -> shared_secret: bytes
#
# AMA's Kyber API returns dataclasses, so wrap to expose the tuple shape:
def _kyber_encaps(pk: bytes):
    enc = kyber_encapsulate(pk)                 # KyberEncapsulation
    return enc.ciphertext, enc.shared_secret    # (bytes, bytes)

# kyber_decapsulate already returns bytes, so no adapter is needed.

# The classical half: ephemeral X25519. The "ciphertext" of a DH-as-KEM is the
# ephemeral public key.
from ama_cryptography.pqc_backends import (
    native_x25519_keypair,
    native_x25519_key_exchange,
)


def my_x25519_encapsulate(their_pk: bytes):
    """(pk) -> (ciphertext, shared_secret)."""
    ephemeral_pk, ephemeral_sk = native_x25519_keypair()
    return ephemeral_pk, native_x25519_key_exchange(ephemeral_sk, their_pk)


def my_x25519_decapsulate(ciphertext: bytes, our_sk: bytes) -> bytes:
    """(ct, sk) -> shared_secret."""
    return native_x25519_key_exchange(our_sk, ciphertext)


combiner = HybridCombiner()

classical_pk, classical_sk = native_x25519_keypair()   # (public, secret)
pqc_kp   = generate_kyber_keypair()             # KyberKeyPair dataclass
pqc_pk   = pqc_kp.public_key
pqc_sk   = pqc_kp.secret_key

encapsulation: HybridEncapsulation = combiner.encapsulate_hybrid(
    classical_encapsulate=my_x25519_encapsulate,   # (pk) -> (ct, ss)
    pqc_encapsulate=_kyber_encaps,                 # dataclass adapter above
    classical_pk=classical_pk,
    pqc_pk=pqc_pk,
)

recovered = combiner.decapsulate_hybrid(
    classical_decapsulate=my_x25519_decapsulate,   # (ct, sk) -> ss
    pqc_decapsulate=kyber_decapsulate,             # (ct, sk) -> ss (already bytes)
    classical_ct=encapsulation.classical_ciphertext,
    pqc_ct=encapsulation.pqc_ciphertext,
    classical_sk=classical_sk,
    pqc_sk=pqc_sk,
    classical_pk=classical_pk,
    pqc_pk=pqc_pk,
)
assert recovered == encapsulation.combined_secret
print("hybrid KEM agreement:", recovered.hex()[:16], "...")
```

### `HybridEncapsulation` Object

<!-- example: python-names module=ama_cryptography.hybrid_combiner -->
```python
@dataclass
class HybridEncapsulation:
    combined_secret: bytes          # 32 bytes — derived by HKDF
    classical_ciphertext: bytes     # X25519 ephemeral public key
    pqc_ciphertext: bytes           # ML-KEM-1024 ciphertext (1568 bytes)
    classical_shared_secret: bytes  # X25519 shared secret (32 bytes)
    pqc_shared_secret: bytes        # Kyber shared secret (32 bytes)
```

---

## Hybrid Signature Scheme

The Ed25519 + ML-DSA-65 dual-signature scheme is the recommended
production default. It is exposed through the unified
`AmaCryptography` entry point (`AlgorithmType.HYBRID_SIG`) and backed by
`HybridSignatureProvider` in `ama_cryptography.crypto_api`.

### Security Guarantee

> **Dual-signature security:** Both Ed25519 and ML-DSA-65 signatures must independently verify for the package to be accepted. An attacker must forge **both** simultaneously — an Ed25519 forgery (about 2^128 classical operations) and an ML-DSA-65 forgery (NIST category 3: at least as hard as a key search on AES-192).

**That guarantee depends on domain separation, and format v1 did not have it.**

In **v2** — the shipped format — each half signs the message bound to
`HYBRID_SIG_DOMAIN`
(`b"AMA-Cryptography/hybrid-sig/v2/Ed25519+ML-DSA-65"`, defined in `crypto_api.py`).
ML-DSA-65 carries it as its FIPS 204 §5.2 context string; Ed25519 (RFC 8032
pure, which has no context parameter) signs the identical
`0x00 || len(label) || label || M` wrapper by hand, via
`hybrid_classical_input()`. Both halves therefore bind the same prefix, and
neither half is a valid standalone signature over the raw message.

In **v1** both components signed the raw message. Against a key reused across
contexts that is a splicing hazard in both directions: a standalone Ed25519
signature over `M` was *also* a valid classical half of a hybrid signature over
`M`, and a standalone ML-DSA-65 signature over `M` was a valid quantum half. An
attacker holding one standalone signature and one component forgery could
assemble an accepted hybrid signature without forging both halves of the hybrid
— which is the guarantee above, defeated. Signatures made by the v1 format do
not verify under v2, deliberately: the label is part of the format, and
changing it changes every signature.

`tests/test_hybrid_signature_domain_separation.py` pins both directions —
neither a standalone Ed25519 nor a standalone ML-DSA-65 signature can be
spliced into a v2 hybrid signature.

### Hybrid signing API

<!-- example: python-run -->
```python
from ama_cryptography.crypto_api import AmaCryptography, AlgorithmType

crypto = AmaCryptography(algorithm=AlgorithmType.HYBRID_SIG)

kp = crypto.generate_keypair()     # KeyPair.public_key  = Ed25519_pk || ML-DSA_pk
                                   # KeyPair.secret_key  = Ed25519_sk || ML-DSA_sk

message = b"Data requiring quantum-resistant protection"
sig     = crypto.sign(message, kp.secret_key)        # Signature.signature = Ed25519_sig || ML-DSA_sig
valid   = crypto.verify(message, sig, kp.public_key) # True only if BOTH verify
```

The `KeyPair.public_key` / `KeyPair.secret_key` fields are fixed-size
concatenations (32 + 1952 bytes public, 32 + 4032 bytes secret) and the
`Signature.signature` is a 64 + 3309 byte concatenation. If you need to
drive the two layers independently, construct `Ed25519Provider` and
`MLDSAProvider` directly — they share the same `CryptoProvider` contract
as the hybrid.

---

## Suites Without a 256-bit Curve

Two further suites exist for a deployment whose policy excludes 256-bit
elliptic curves. Neither is a default, `secure_channel.py` uses neither, and
neither has a C entry point: both are composed in `crypto_api.py` from the
native primitives. The constructions, what each claims and where each claim
stops are in `docs/DESIGN_NOTES.md`, sections 5.5 and 5.6; this is the
summary.

### Post-quantum composite signature (`HYBRID_SIG_PQ`)

ML-DSA-87 (FIPS 204) and SLH-DSA-SHA2-256f (FIPS 205), exposed through
`AmaCryptography` (`AlgorithmType.HYBRID_SIG_PQ`) and backed by
`HybridPQSignatureProvider`. Both signatures must verify, and both
verifications run before the verdicts are combined.

| | ML-DSA-87 | SLH-DSA-SHA2-256f | Combined |
|---|---|---|---|
| Public key | 2,592 B | 64 B | 2,656 B |
| Secret key | 4,896 B | 128 B | 5,024 B |
| Signature | 4,627 B | 49,856 B | 54,483 B |

- **Domain separation.** Each half signs the message under
  `HYBRID_SIG_PQ_DOMAIN`
  (`b"AMA-Cryptography/hybrid-sig-pq/v1/ML-DSA-87+SLH-DSA-SHA2-256f"`) as its
  FIPS context string, so neither half verifies as a standalone signature
  under any other context and a standalone signature cannot be spliced in.
- **What is claimed.** A forgery has to forge both components. The two rest
  on unrelated assumptions (module lattices; the hash function alone), both
  are NIST category 5, and no elliptic curve is involved.
- **Where the claim stops.** That is the standard AND-combiner argument
  applied to this encoding, not a proof for it. Strong unforgeability is not
  claimed. Both signers are hedged, so a signature is not reproducible from
  its inputs; verification is deterministic. Neither signer runs in fixed
  time (ML-DSA is INVARIANT-12's carve-out); the taint gates that hold them
  are named in section 5.5.
- **What it is for.** Long-lived signing keys, where a 54,483-byte signature
  and SLH-DSA's signing cost are acceptable. It may be named as a package's
  `signature_algorithm`; inside a package the SHA3-256 collision bound,
  category 2, still sets the level.

<!-- example: python-run -->
```python
from ama_cryptography.crypto_api import AmaCryptography, AlgorithmType

crypto = AmaCryptography(algorithm=AlgorithmType.HYBRID_SIG_PQ)

kp = crypto.generate_keypair()     # KeyPair.public_key = ML-DSA-87_pk || SLH-DSA_pk
assert len(kp.public_key) == 2656 and len(kp.secret_key) == 5024

message = b"release manifest"
sig = crypto.sign(message, kp.secret_key)          # ML-DSA-87_sig || SLH-DSA_sig
assert len(sig.signature) == 54483
assert crypto.verify(message, sig, kp.public_key)  # True only if BOTH verify
assert not crypto.verify(b"another manifest", sig, kp.public_key)

# One half altered is a rejection, whichever half it is.
for index in (0, len(sig.signature) - 1):
    altered = bytearray(sig.signature)
    altered[index] ^= 1
    assert not crypto.verify(message, bytes(altered), kp.public_key)
```

### Hybrid KEM on P-384 (`HYBRID_KEM_P384`)

ECDH on NIST P-384 (SP 800-56A rev. 3, ECC CDH) and ML-KEM-1024 (FIPS 203),
through the same `HybridCombiner` as the default hybrid KEM above, under its
own label (`b"ama-hybrid-kem-v2/P-384+ML-KEM-1024"`). Exposed through
`AmaCryptography` (`AlgorithmType.HYBRID_KEM_P384`) and backed by
`HybridKEMP384Provider`.

| | P-384 | ML-KEM-1024 | Combined |
|---|---|---|---|
| Public key | 96 B (`X \|\| Y`) | 1,568 B | 1,664 B |
| Secret key | 48 B scalar + 96 B public | 3,168 B + 1,568 B public | 4,880 B |
| Ciphertext | 96 B (ephemeral public key) | 1,568 B | 1,664 B |
| Shared secret | 48 B (x-coordinate) | 32 B | 32 B (HKDF-SHA3-256 output) |

- **What is claimed.** What the default hybrid KEM claims, with the classical
  component on P-384 in place of X25519: the combined secret holds while
  either component does. The label differs, so a secret derived under one
  suite is not a secret of the other.
- **Where the claim stops.** It is not a second post-quantum assumption.
  P-384 does not survive a cryptographically relevant quantum computer any
  more than X25519 does; against that adversary the suite rests on
  ML-KEM-1024 alone. What changes is the classical hedge.
- **Input handling.** Every length is checked before a component is used; a
  wrong-length key or ciphertext raises `ValueError`. An invalid or off-curve
  peer point is refused with an error, which is observable: implicit
  rejection is the ML-KEM half's alone.

<!-- example: python-run -->
```python
from ama_cryptography.crypto_api import AmaCryptography, AlgorithmType

kem = AmaCryptography(algorithm=AlgorithmType.HYBRID_KEM_P384)

recipient = kem.generate_keypair()
assert len(recipient.public_key) == 1664 and len(recipient.secret_key) == 4880

enc = kem.encapsulate(recipient.public_key)        # EncapsulatedSecret
assert len(enc.ciphertext) == 1664
shared = kem.decapsulate(enc.ciphertext, recipient.secret_key)
assert shared == enc.shared_secret and len(shared) == 32

# A ciphertext of the wrong length is refused, not split at whatever offset.
try:
    kem.decapsulate(enc.ciphertext[:-1], recipient.secret_key)
except ValueError:
    pass
else:
    raise AssertionError("a short ciphertext was accepted")
```

---

## Using the Multi-Layer Package (Full Hybrid)

The legacy orchestrator still exposes the historical codes+helix package
flow — which internally uses hybrid Ed25519 + ML-DSA-65 signatures at
layer 3. It lives in `ama_cryptography.legacy_compat` (new code should
prefer `AmaCryptography(AlgorithmType.HYBRID_SIG)` above):

<!-- example: python-run -->
```python
from ama_cryptography.legacy_compat import (
    generate_key_management_system,
    create_crypto_package,
    verify_crypto_package,
)

codes = "1. example\n"
helix_params = [(20.0, 0.7), (15.0, 1.1)]

kms = generate_key_management_system("MyOrg")
# `author` is a REQUIRED fourth argument; the result is a CryptoPackage
# dataclass, not a dict.
package = create_crypto_package(codes, helix_params, kms, author="MyOrg")

results = verify_crypto_package(codes, helix_params, package, kms.hmac_key)

# Check both classical and quantum signatures
print(f"Ed25519 valid: {results['ed25519']}")
print(f"ML-DSA-65 valid: {results['dilithium']}")
```

---

## Algorithm Selection

<!-- example: python-run -->
```python
from ama_cryptography.crypto_api import AmaCryptography, AlgorithmType

# Classical only (Ed25519)
crypto = AmaCryptography(algorithm=AlgorithmType.ED25519)

# Quantum-resistant only (ML-DSA-65)
crypto = AmaCryptography(algorithm=AlgorithmType.ML_DSA_65)

# Hybrid (Ed25519 + ML-DSA-65) — recommended for production
crypto = AmaCryptography(algorithm=AlgorithmType.HYBRID_SIG)

# Post-quantum composite (ML-DSA-87 + SLH-DSA-SHA2-256f), no elliptic curve
crypto = AmaCryptography(algorithm=AlgorithmType.HYBRID_SIG_PQ)

# Hybrid KEM with the classical half on P-384 (ECDH P-384 + ML-KEM-1024)
kem = AmaCryptography(algorithm=AlgorithmType.HYBRID_KEM_P384)
```

---

## Thread Safety and Serialization

`HybridCombiner` and the `HybridSignatureProvider` behind
`AlgorithmType.HYBRID_SIG` are stateless — all state is local to each
method call, so they are safe to use concurrently from multiple threads.

`HybridEncapsulation` objects are serializable (can be converted to/from `bytes` or JSON for transmission).

---

## Integration with Adaptive Posture

The [Adaptive Posture](Adaptive-Posture) system can automatically switch
between algorithm choices based on threat level — e.g., elevating from
`HYBRID_SIG` to `ML_DSA_65` when timing anomalies signal potential
classical compromise:

<!-- example: python-run -->
```python
from ama_cryptography.adaptive_posture import (
    CryptoPostureController,
    PostureEvaluator,
    PostureAction,
    ThreatLevel,
)
from ama_cryptography.crypto_api import AmaCryptography, AlgorithmType
from ama_cryptography.key_management import KeyRotationManager
from ama_cryptography_monitor import AmaCryptographyMonitor

# The controller wires monitor → evaluator → response internally.
# It exposes `evaluate_and_respond()` (no public `execute_action`).
monitor    = AmaCryptographyMonitor(enabled=True)
controller = CryptoPostureController(monitor=monitor)
crypto     = AmaCryptography(algorithm=AlgorithmType.HYBRID_SIG)
key_mgr    = KeyRotationManager()

evaluation = controller.evaluate_and_respond()  # returns PostureEvaluation

# PostureEvaluation.action is the applied action (NOT `.recommended_action`).
# Direct use of PostureEvaluator is only needed when you want to evaluate a
# raw monitor_report dict without driving the controller:
#     evaluator = PostureEvaluator()
#     evaluation = evaluator.evaluate(monitor_report)   # positional arg
if evaluation.action != PostureAction.NONE:
    # Surface the action in your application logs / alerting. The controller
    # has already updated the crypto stance by the time this returns.
    print("posture action applied:", evaluation.action)
```

---

## References

- Bindel, N., Brendel, J., Fischlin, M., Goncalves, B., Stebila, D. (2019). *Hybrid Key Encapsulation Mechanisms and Authenticated Key Exchange.* PQCrypto 2019.
- NIST SP 800-56C Rev. 2 — Recommendation for Key-Derivation Methods in Key-Establishment Schemes
- NIST FIPS 203 — Module-Lattice-Based Key-Encapsulation Mechanism Standard
- NIST FIPS 204 — Module-Lattice-Based Digital Signature Standard

---

*See [Post-Quantum Cryptography](Post-Quantum-Cryptography) for PQC algorithm details, or [Adaptive Posture](Adaptive-Posture) for runtime algorithm switching.*
