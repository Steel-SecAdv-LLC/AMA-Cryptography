# Copyright (C) 2025-2026 Steel Security Advisors LLC
# SPDX-License-Identifier: Apache-2.0
"""The post-quantum composite signature (ML-DSA-87 + SLH-DSA-SHA2-256f).

``AlgorithmType.HYBRID_SIG_PQ`` composes a lattice signature with a hash-based
one so that a forgery has to defeat both.  What that is worth depends on four
properties, each tested here against the shipped provider:

* **Conjunction.**  The verdict is ``lattice AND hash``: breaking either half
  alone must fail the composite.
* **Domain separation.**  Each half is signed under
  :data:`HYBRID_SIG_PQ_DOMAIN` as its FIPS 204 / FIPS 205 context, so neither
  half is a standalone signature over the raw message and no standalone
  signature can be spliced in under key reuse.
* **Strict framing.**  Every length is fixed; a signature or key of any other
  length is invalid, never split at a mismatched offset.
* **Format stability.**  The label, the sizes and the enum values are pinned:
  each is part of the wire format.

Assertion classes (AGENTS.md section 6.4) are recorded in the pull request
that added this file, from the mutations run against it.
"""

from __future__ import annotations

import pytest

from ama_cryptography import crypto_api
from ama_cryptography.crypto_api import (
    HYBRID_SIG_PQ_DOMAIN,
    AlgorithmType,
    AmaCryptography,
    CryptoPackageConfig,
    HybridPQSignatureProvider,
    KeyPair,
    create_crypto_package,
    get_pqc_capabilities,
    verify_crypto_package,
)
from ama_cryptography.pqc_backends import (
    ML_DSA_87,
    ML_DSA_NATIVE_AVAILABLE,
    SPHINCS_AVAILABLE,
    native_ml_dsa_sign,
    native_ml_dsa_verify,
    slhdsa_sign,
    slhdsa_verify,
)

pytestmark = pytest.mark.skipif(
    not (ML_DSA_NATIVE_AVAILABLE and SPHINCS_AVAILABLE),
    reason="native ML-DSA and SLH-DSA backends required",
)

MESSAGE = b"composite domain separation: the message every component sees"
SLH = "SHA2-256f"

LATTICE_PK = HybridPQSignatureProvider.ML_DSA_PK_SIZE
LATTICE_SK = HybridPQSignatureProvider.ML_DSA_SK_SIZE
LATTICE_SIG = HybridPQSignatureProvider.ML_DSA_SIG_SIZE


@pytest.fixture(scope="module")
def provider() -> HybridPQSignatureProvider:
    return HybridPQSignatureProvider()


@pytest.fixture(scope="module")
def keys(provider: HybridPQSignatureProvider) -> KeyPair:
    return provider.generate_keypair()


@pytest.fixture(scope="module")
def signature(provider: HybridPQSignatureProvider, keys: KeyPair) -> bytes:
    return provider.sign(MESSAGE, keys.secret_key).signature


def _flip(data: bytes, index: int) -> bytes:
    out = bytearray(data)
    out[index] ^= 0x01
    return bytes(out)


# ---------------------------------------------------------------------------
# Format
# ---------------------------------------------------------------------------


def test_domain_string_is_pinned() -> None:
    assert HYBRID_SIG_PQ_DOMAIN == (
        b"AMA-Cryptography/hybrid-sig-pq/v1/ML-DSA-87+SLH-DSA-SHA2-256f"
    )
    # FIPS 204 Sec 5.2 and FIPS 205 Sec 10.2 both bound the context at 255.
    assert len(HYBRID_SIG_PQ_DOMAIN) <= 255
    assert crypto_api.HYBRID_SIG_PQ_DOMAIN is HYBRID_SIG_PQ_DOMAIN


def test_sizes_are_the_fips_204_and_205_sizes() -> None:
    """FIPS 204 Table 2 (ML-DSA-87) and FIPS 205 Table 2 (SLH-DSA-SHA2-256f)."""
    assert (LATTICE_PK, LATTICE_SK, LATTICE_SIG) == (2592, 4896, 4627)
    assert HybridPQSignatureProvider.SLH_DSA_PK_SIZE == 64
    assert HybridPQSignatureProvider.SLH_DSA_SK_SIZE == 128
    assert HybridPQSignatureProvider.SLH_DSA_SIG_SIZE == 49856
    assert HybridPQSignatureProvider.PUBLIC_KEY_BYTES == 2656
    assert HybridPQSignatureProvider.SECRET_KEY_BYTES == 5024
    assert HybridPQSignatureProvider.SIGNATURE_BYTES == 54483


def test_existing_algorithm_values_did_not_move() -> None:
    """The new members are appended; ``auto()`` numbers by position."""
    assert [m.name for m in AlgorithmType] == [
        "ML_DSA_65",
        "KYBER_1024",
        "SPHINCS_256F",
        "ED25519",
        "AES_256_GCM",
        "HYBRID_SIG",
        "HYBRID_KEM",
        "HYBRID_SIG_PQ",
        "HYBRID_KEM_P384",
    ]
    assert [m.value for m in AlgorithmType] == list(range(1, 10))


def test_keypair_and_signature_have_the_fixed_lengths(keys: KeyPair, signature: bytes) -> None:
    assert len(keys.public_key) == HybridPQSignatureProvider.PUBLIC_KEY_BYTES
    assert len(keys.secret_key) == HybridPQSignatureProvider.SECRET_KEY_BYTES
    assert isinstance(keys.secret_key, bytearray)  # wipeable (INVARIANT-6)
    assert keys.algorithm is AlgorithmType.HYBRID_SIG_PQ
    assert len(signature) == HybridPQSignatureProvider.SIGNATURE_BYTES


# ---------------------------------------------------------------------------
# Round trip and conjunction
# ---------------------------------------------------------------------------


def test_round_trip(provider: HybridPQSignatureProvider, keys: KeyPair, signature: bytes) -> None:
    assert provider.verify(MESSAGE, signature, keys.public_key)
    assert not provider.verify(MESSAGE + b"x", signature, keys.public_key)


def test_signing_is_hedged_and_every_signature_verifies(
    provider: HybridPQSignatureProvider, keys: KeyPair, signature: bytes
) -> None:
    again = provider.sign(MESSAGE, keys.secret_key)
    assert again.metadata["domain"] == HYBRID_SIG_PQ_DOMAIN.decode("ascii")
    # Both halves draw fresh randomness, so neither half repeats.
    assert again.signature[:LATTICE_SIG] != signature[:LATTICE_SIG]
    assert again.signature[LATTICE_SIG:] != signature[LATTICE_SIG:]
    assert provider.verify(MESSAGE, again.signature, keys.public_key)


def test_breaking_only_the_lattice_half_fails_the_composite(
    provider: HybridPQSignatureProvider, keys: KeyPair, signature: bytes
) -> None:
    broken = _flip(signature, 0)
    # The hash-based half is untouched and still valid on its own ...
    assert slhdsa_verify(
        MESSAGE,
        broken[LATTICE_SIG:],
        keys.public_key[LATTICE_PK:],
        ctx=HYBRID_SIG_PQ_DOMAIN,
        param_set=SLH,
    )
    # ... and the composite still refuses.
    assert not provider.verify(MESSAGE, broken, keys.public_key)


def test_breaking_only_the_hash_based_half_fails_the_composite(
    provider: HybridPQSignatureProvider, keys: KeyPair, signature: bytes
) -> None:
    broken = _flip(signature, len(signature) - 1)
    # The lattice half is untouched and still valid on its own ...
    assert native_ml_dsa_verify(
        ML_DSA_87,
        MESSAGE,
        broken[:LATTICE_SIG],
        keys.public_key[:LATTICE_PK],
        ctx=HYBRID_SIG_PQ_DOMAIN,
    )
    # ... and the composite still refuses.
    assert not provider.verify(MESSAGE, broken, keys.public_key)


def test_a_signature_does_not_verify_under_another_key(
    provider: HybridPQSignatureProvider, signature: bytes
) -> None:
    other = provider.generate_keypair()
    assert not provider.verify(MESSAGE, signature, other.public_key)


# ---------------------------------------------------------------------------
# Domain separation
# ---------------------------------------------------------------------------


def test_lattice_half_is_not_a_standalone_signature(keys: KeyPair, signature: bytes) -> None:
    half, pk = signature[:LATTICE_SIG], keys.public_key[:LATTICE_PK]
    assert not native_ml_dsa_verify(ML_DSA_87, MESSAGE, half, pk)
    # It is a valid ML-DSA-87 signature under the composite's context only.
    assert native_ml_dsa_verify(ML_DSA_87, MESSAGE, half, pk, ctx=HYBRID_SIG_PQ_DOMAIN)


def test_hash_based_half_is_not_a_standalone_signature(keys: KeyPair, signature: bytes) -> None:
    half, pk = signature[LATTICE_SIG:], keys.public_key[LATTICE_PK:]
    assert not slhdsa_verify(MESSAGE, half, pk, param_set=SLH)
    assert slhdsa_verify(MESSAGE, half, pk, ctx=HYBRID_SIG_PQ_DOMAIN, param_set=SLH)


def test_standalone_ml_dsa_signature_cannot_be_spliced_in(
    provider: HybridPQSignatureProvider, keys: KeyPair, signature: bytes
) -> None:
    standalone = native_ml_dsa_sign(ML_DSA_87, MESSAGE, keys.secret_key[:LATTICE_SK])
    assert native_ml_dsa_verify(ML_DSA_87, MESSAGE, standalone, keys.public_key[:LATTICE_PK])
    spliced = standalone + signature[LATTICE_SIG:]
    assert not provider.verify(MESSAGE, spliced, keys.public_key)


def test_standalone_slh_dsa_signature_cannot_be_spliced_in(
    provider: HybridPQSignatureProvider, keys: KeyPair, signature: bytes
) -> None:
    standalone = slhdsa_sign(MESSAGE, keys.secret_key[LATTICE_SK:], param_set=SLH)
    assert slhdsa_verify(MESSAGE, standalone, keys.public_key[LATTICE_PK:], param_set=SLH)
    spliced = signature[:LATTICE_SIG] + standalone
    assert not provider.verify(MESSAGE, spliced, keys.public_key)


# ---------------------------------------------------------------------------
# Strict framing
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("delta", [-1, 1])
def test_a_signature_of_any_other_length_is_invalid_not_an_error(
    provider: HybridPQSignatureProvider, keys: KeyPair, signature: bytes, delta: int
) -> None:
    resized = signature[:-1] if delta < 0 else signature + b"\x00"
    assert provider.verify(MESSAGE, resized, keys.public_key) is False


@pytest.mark.parametrize("delta", [-1, 1])
def test_a_public_key_of_any_other_length_is_invalid_not_an_error(
    provider: HybridPQSignatureProvider, keys: KeyPair, signature: bytes, delta: int
) -> None:
    resized = keys.public_key[:-1] if delta < 0 else keys.public_key + b"\x00"
    assert provider.verify(MESSAGE, signature, resized) is False


@pytest.mark.parametrize("delta", [-1, 1])
def test_a_secret_key_of_any_other_length_is_refused(
    provider: HybridPQSignatureProvider, keys: KeyPair, delta: int
) -> None:
    resized = keys.secret_key[:-1] if delta < 0 else keys.secret_key + b"\x00"
    with pytest.raises(ValueError, match="HYBRID_SIG_PQ secret key must be 5024 bytes"):
        provider.sign(MESSAGE, resized)


# ---------------------------------------------------------------------------
# Through the public surfaces
# ---------------------------------------------------------------------------


def test_the_facade_resolves_the_composite(keys: KeyPair) -> None:
    crypto = AmaCryptography(algorithm=AlgorithmType.HYBRID_SIG_PQ)
    assert isinstance(crypto.provider, HybridPQSignatureProvider)
    sig = crypto.sign(MESSAGE, keys.secret_key)
    assert sig.algorithm is AlgorithmType.HYBRID_SIG_PQ
    assert crypto.verify(MESSAGE, sig, keys.public_key)
    assert not crypto.verify(MESSAGE + b"x", sig, keys.public_key)


def test_capabilities_report_the_composite() -> None:
    caps = get_pqc_capabilities()
    assert caps["algorithms"]["HYBRID_SIG_PQ"] is True
    assert caps["security_levels"]["HYBRID_SIG_PQ"] == 5


def test_a_package_signed_with_the_composite_verifies_only_when_anchored(keys: KeyPair) -> None:
    content = b"long-lived release manifest"
    config = CryptoPackageConfig(
        signature_algorithm=AlgorithmType.HYBRID_SIG_PQ,
        signing_keypair=(keys.public_key, keys.secret_key),
    )
    package = create_crypto_package(content, config)
    assert package.metadata["signature_algorithm"] == "HYBRID_SIG_PQ"
    assert len(package.primary_signature.signature) == HybridPQSignatureProvider.SIGNATURE_BYTES

    anchored = verify_crypto_package(content, package, expected_public_key=keys.public_key)
    assert anchored["primary_signature"] and anchored["key_pinned"] and anchored["all_valid"]

    # The caller's key is the caller's: creating a package must not wipe it.
    assert any(keys.secret_key)

    tampered = verify_crypto_package(content + b"!", package, expected_public_key=keys.public_key)
    assert not tampered["primary_signature"] and not tampered["all_valid"]

    package.primary_signature.signature = _flip(package.primary_signature.signature, 0)
    broken = verify_crypto_package(content, package, expected_public_key=keys.public_key)
    assert not broken["primary_signature"] and not broken["all_valid"]
