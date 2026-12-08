# Copyright (C) 2025-2026 Steel Security Advisors LLC
# SPDX-License-Identifier: Apache-2.0
"""The P-384 hybrid KEM suite (ECDH P-384 + ML-KEM-1024).

``AlgorithmType.HYBRID_KEM_P384`` is the INVARIANT-19 combiner with its
classical component on NIST P-384 instead of X25519.  The construction is not
new and must not become new by accident, so this file pins the transcript the
suite derives a secret from, independently of the provider:

* the secret a round trip yields is recomputed from the two component secrets
  with the test-only RFC 5869 reference in ``hybrid_combiner`` and the
  transcript written out here by hand (label, component count, length-prefixed
  ciphertexts in ``salt``, length-prefixed public keys in ``info``, bare
  concatenation of the two fixed-width secrets as IKM);
* a fixed-input vector pins the same transcript against a literal;
* the suite's label keeps it apart from the X25519 suite on identical inputs.

The rest covers the properties a caller relies on: every length is checked,
an invalid peer point is refused before the private scalar is used, and a
modified ciphertext never yields the sender's secret.

Assertion classes (AGENTS.md section 6.4) are recorded in the pull request
that added this file, from the mutations run against it.
"""

from __future__ import annotations

import struct
from typing import Any

import pytest

from ama_cryptography import crypto_api, pqc_backends
from ama_cryptography.crypto_api import (
    HYBRID_KEM_P384_LABEL,
    AlgorithmType,
    AmaCryptography,
    HybridKEMP384Provider,
    KeyPair,
    get_pqc_capabilities,
)
from ama_cryptography.hybrid_combiner import _HYBRID_LABEL, HybridCombiner
from ama_cryptography.pqc_backends import (
    KYBER_AVAILABLE,
    KYBER_CIPHERTEXT_BYTES,
    KYBER_PUBLIC_KEY_BYTES,
    KYBER_SECRET_KEY_BYTES,
    NISTP_NATIVE_AVAILABLE,
    kyber_decapsulate,
    native_nistp_ecdh,
    native_nistp_pubkey_validate,
)

pytestmark = pytest.mark.skipif(
    not (NISTP_NATIVE_AVAILABLE and KYBER_AVAILABLE),
    reason="native NIST-curve and ML-KEM backends required",
)

SCALAR = 48  # P-384 private scalar, bytes
POINT = 96  # P-384 public point, raw X || Y


@pytest.fixture(scope="module")
def provider() -> HybridKEMP384Provider:
    return HybridKEMP384Provider()


@pytest.fixture(scope="module")
def keys(provider: HybridKEMP384Provider) -> KeyPair:
    return provider.generate_keypair()


def _salt(classical_ct: bytes, pqc_ct: bytes) -> bytes:
    return (
        struct.pack(">I", len(classical_ct))
        + classical_ct
        + struct.pack(">I", len(pqc_ct))
        + pqc_ct
    )


def _info(label: bytes, classical_pk: bytes, pqc_pk: bytes) -> bytes:
    return (
        label
        + struct.pack(">B", 2)
        + struct.pack(">I", len(classical_pk))
        + classical_pk
        + struct.pack(">I", len(pqc_pk))
        + pqc_pk
    )


def _reference_secret(
    label: bytes,
    classical_ss: bytes | bytearray,
    pqc_ss: bytes | bytearray,
    classical_ct: bytes,
    pqc_ct: bytes,
    classical_pk: bytes,
    pqc_pk: bytes,
) -> bytes:
    """The INVARIANT-19 transcript, through the in-repo RFC 5869 reference."""
    return HybridCombiner._hkdf_python(
        salt=_salt(classical_ct, pqc_ct),
        ikm=bytes(classical_ss) + bytes(pqc_ss),
        info=_info(label, classical_pk, pqc_pk),
        okm_len=32,
        _test_only_allow_python=True,
    )


# ---------------------------------------------------------------------------
# Format
# ---------------------------------------------------------------------------


def test_label_is_pinned_and_distinct_from_the_x25519_suite() -> None:
    assert HYBRID_KEM_P384_LABEL == b"ama-hybrid-kem-v2/P-384+ML-KEM-1024"
    assert HYBRID_KEM_P384_LABEL != _HYBRID_LABEL
    assert crypto_api.HYBRID_KEM_P384_LABEL is HYBRID_KEM_P384_LABEL


def test_sizes_are_the_component_sizes() -> None:
    assert (KYBER_PUBLIC_KEY_BYTES, KYBER_SECRET_KEY_BYTES, KYBER_CIPHERTEXT_BYTES) == (
        1568,
        3168,
        1568,
    )
    assert HybridKEMP384Provider.PUBLIC_KEY_BYTES == POINT + 1568
    assert HybridKEMP384Provider.SECRET_KEY_BYTES == SCALAR + POINT + 3168 + 1568
    assert HybridKEMP384Provider.CIPHERTEXT_BYTES == POINT + 1568


def test_keypair_layout(keys: KeyPair) -> None:
    assert len(keys.public_key) == HybridKEMP384Provider.PUBLIC_KEY_BYTES
    assert len(keys.secret_key) == HybridKEMP384Provider.SECRET_KEY_BYTES
    assert isinstance(keys.secret_key, bytearray)  # wipeable (INVARIANT-6)
    assert keys.algorithm is AlgorithmType.HYBRID_KEM_P384
    # The public halves embedded in the secret key are the public key's.
    assert bytes(keys.secret_key[SCALAR : SCALAR + POINT]) == keys.public_key[:POINT]
    assert bytes(keys.secret_key[SCALAR + POINT + 3168 :]) == keys.public_key[POINT:]
    assert native_nistp_pubkey_validate(384, keys.public_key[:POINT])


# ---------------------------------------------------------------------------
# Round trip, and the transcript it must come from
# ---------------------------------------------------------------------------


def test_round_trip(provider: HybridKEMP384Provider, keys: KeyPair) -> None:
    enc = provider.encapsulate(keys.public_key)
    assert len(enc.ciphertext) == HybridKEMP384Provider.CIPHERTEXT_BYTES
    assert len(enc.shared_secret) == 32
    assert isinstance(enc.shared_secret, bytearray)
    assert provider.decapsulate(enc.ciphertext, keys.secret_key) == enc.shared_secret
    # Fresh ephemeral, fresh ML-KEM randomness: no two encapsulations agree.
    assert provider.encapsulate(keys.public_key).shared_secret != enc.shared_secret


@pytest.mark.parametrize("kind", [bytes, bytearray])
@pytest.mark.parametrize("through", ["provider", "facade"])
def test_decapsulation_accepts_either_key_type(keys: KeyPair, kind: type, through: str) -> None:
    """PIN.  ``decapsulate`` is annotated ``Union[bytes, bytearray]`` and must
    work for both.  The ctypes boundary refuses a read-only view of part of a
    buffer, so a ``bytes`` key has to be cut as ``bytes``; viewing it raised
    ``TypeError`` for every ``bytes`` key.  Restoring the ``memoryview``
    slices of the secret parts fails the ``bytes`` cases."""
    kem: Any = (
        HybridKEMP384Provider()
        if through == "provider"
        else AmaCryptography(algorithm=AlgorithmType.HYBRID_KEM_P384)
    )
    enc = kem.encapsulate(keys.public_key)
    recovered = kem.decapsulate(enc.ciphertext, kind(keys.secret_key))
    assert type(recovered) is bytearray
    assert bytes(recovered) == bytes(enc.shared_secret)


def test_decapsulation_lends_a_bytearray_key_without_copying_it(
    provider: HybridKEMP384Provider, monkeypatch: pytest.MonkeyPatch
) -> None:
    """PIN.  Both component calls receive writable ``memoryview`` slices of the
    caller's own ``bytearray``, so wiping the key wipes what they were lent.
    Cutting the key with plain slices instead hands them two independent
    ``bytearray`` copies nothing zeroes (INVARIANT-6), and fails this."""
    own = provider.generate_keypair()
    secret_key = own.secret_key
    enc = provider.encapsulate(own.public_key)
    # Read while the callee holds it: (is a view, length, borrows the caller's
    # buffer, writable).
    handed: list[tuple[bool, int, bool, bool]] = []

    def note(part: Any) -> None:
        view = isinstance(part, memoryview)
        handed.append(
            (view, len(part), view and part.obj is secret_key, view and not part.readonly)
        )

    def ecdh(curve: Any, privkey: Any, peer_pubkey: bytes) -> bytearray:
        note(privkey)
        return native_nistp_ecdh(curve, privkey, peer_pubkey)

    def mlkem(ciphertext: bytes, mlkem_secret_key: Any) -> bytearray:
        note(mlkem_secret_key)
        return kyber_decapsulate(ciphertext, mlkem_secret_key)

    monkeypatch.setattr(crypto_api, "native_nistp_ecdh", ecdh)
    monkeypatch.setattr(crypto_api, "kyber_decapsulate", mlkem)
    recovered = provider.decapsulate(enc.ciphertext, secret_key)
    assert bytes(recovered) == bytes(enc.shared_secret)
    assert sorted(length for _view, length, _own, _rw in handed) == [
        SCALAR,
        KYBER_SECRET_KEY_BYTES,
    ]
    assert all(view and own_buffer and rw for view, _length, own_buffer, rw in handed), handed


def test_the_secret_is_the_invariant_19_transcript_under_the_suite_label(
    provider: HybridKEMP384Provider, keys: KeyPair
) -> None:
    enc = provider.encapsulate(keys.public_key)
    eph_pub, mlkem_ct = enc.ciphertext[:POINT], enc.ciphertext[POINT:]
    p384_sk = keys.secret_key[:SCALAR]
    mlkem_sk = keys.secret_key[SCALAR + POINT : SCALAR + POINT + 3168]
    p384_pub, mlkem_pub = keys.public_key[:POINT], keys.public_key[POINT:]

    # The component secrets, recovered with the primitives directly.
    z = native_nistp_ecdh(384, p384_sk, eph_pub)
    k = kyber_decapsulate(mlkem_ct, mlkem_sk)
    assert (len(z), len(k)) == (48, 32)  # fixed widths: the IKM split is unambiguous

    expected = _reference_secret(
        HYBRID_KEM_P384_LABEL, z, k, eph_pub, mlkem_ct, p384_pub, mlkem_pub
    )
    assert bytes(enc.shared_secret) == expected

    # Same component values, the X25519 suite's label: a different secret.
    other_suite = _reference_secret(_HYBRID_LABEL, z, k, eph_pub, mlkem_ct, p384_pub, mlkem_pub)
    assert other_suite != expected


def test_fixed_input_transcript_vector() -> None:
    """A literal, so the transcript cannot move without this test moving.

    Derived with the in-repo RFC 5869 reference over fixed component values
    and checked against the native combiner; neither is another library's
    output (INVARIANT-36).
    """
    classical_ss = bytes(range(48))
    pqc_ss = bytes(range(100, 132))
    classical_ct = bytes((7 * i) % 251 for i in range(96))
    pqc_ct = bytes((11 * i) % 253 for i in range(1568))
    classical_pk = bytes((13 * i) % 241 for i in range(96))
    pqc_pk = bytes((17 * i) % 239 for i in range(1568))

    native = HybridCombiner(label=HYBRID_KEM_P384_LABEL).combine(
        classical_ss=classical_ss,
        pqc_ss=pqc_ss,
        classical_ct=classical_ct,
        pqc_ct=pqc_ct,
        classical_pk=classical_pk,
        pqc_pk=pqc_pk,
    )
    reference = _reference_secret(
        HYBRID_KEM_P384_LABEL, classical_ss, pqc_ss, classical_ct, pqc_ct, classical_pk, pqc_pk
    )
    assert bytes(native) == reference
    assert reference.hex() == FIXED_VECTOR_HEX


#: Filled from the reference above; see ``test_fixed_input_transcript_vector``.
FIXED_VECTOR_HEX = "419ad0c4aeec90f29fed55e9d272fdea13348008e4b4271e5429271245063db0"


# ---------------------------------------------------------------------------
# Tampering and refusals
# ---------------------------------------------------------------------------


def test_a_modified_ml_kem_ciphertext_never_yields_the_senders_secret(
    provider: HybridKEMP384Provider, keys: KeyPair
) -> None:
    enc = provider.encapsulate(keys.public_key)
    tampered = bytearray(enc.ciphertext)
    tampered[-1] ^= 0x01
    assert provider.decapsulate(bytes(tampered), keys.secret_key) != enc.shared_secret


def test_a_substituted_ephemeral_point_never_yields_the_senders_secret(
    provider: HybridKEMP384Provider, keys: KeyPair
) -> None:
    first = provider.encapsulate(keys.public_key)
    second = provider.encapsulate(keys.public_key)
    # A valid point, but not the one this ML-KEM ciphertext was sent with.
    spliced = second.ciphertext[:POINT] + first.ciphertext[POINT:]
    recovered = provider.decapsulate(spliced, keys.secret_key)
    assert recovered != first.shared_secret
    assert recovered != second.shared_secret


def test_an_invalid_peer_point_is_refused_on_encapsulation(
    provider: HybridKEMP384Provider, keys: KeyPair
) -> None:
    off_curve = bytes(POINT) + keys.public_key[POINT:]
    with pytest.raises(ValueError, match="not a valid point"):
        provider.encapsulate(off_curve)


def test_an_invalid_ephemeral_point_is_refused_on_decapsulation(
    provider: HybridKEMP384Provider, keys: KeyPair
) -> None:
    enc = provider.encapsulate(keys.public_key)
    off_curve = bytes(POINT) + enc.ciphertext[POINT:]
    with pytest.raises(ValueError, match="not a valid point"):
        provider.decapsulate(off_curve, keys.secret_key)


@pytest.mark.parametrize("failing_half", ["ecdh", "ml-kem"])
def test_a_failed_decapsulation_does_not_pin_the_callers_key(
    provider: HybridKEMP384Provider, monkeypatch: pytest.MonkeyPatch, failing_half: str
) -> None:
    """PIN.  A component that raises must not leave the caller's key pinned
    against ``clear()`` by the exception's traceback: the public-key view is
    released before either call, the loan of the secret parts ends with the
    block, and the finished callee frames are cleared.  Leaving a plain view
    in the frame, or lending plain views instead of ``_Borrowed``, raises
    ``BufferError`` here for as long as the caller holds the exception."""
    own = provider.generate_keypair()
    secret_key = own.secret_key
    assert isinstance(secret_key, bytearray)
    ciphertext = provider.encapsulate(own.public_key).ciphertext
    expected: type[Exception]
    if failing_half == "ecdh":
        # The library's own refusal: an ephemeral share that is not a point.
        ciphertext = bytes(POINT) + ciphertext[POINT:]
        expected = ValueError
    else:

        def refuse(kyber_ciphertext: bytes, mlkem_secret_key: Any) -> bytearray:
            array_over_the_loan = pqc_backends._borrow(mlkem_secret_key)
            # This local keeps the ctypes array alive in the raising frame:
            # the traceback holding it is exactly what the test pins.
            assert len(array_over_the_loan) == KYBER_SECRET_KEY_BYTES
            raise RuntimeError("decapsulation refused")

        monkeypatch.setattr(crypto_api, "kyber_decapsulate", refuse)
        expected = RuntimeError
    with pytest.raises(expected) as caught:
        provider.decapsulate(ciphertext, secret_key)
    secret_key.clear()
    assert len(secret_key) == 0 and caught.value is not None


@pytest.mark.parametrize("delta", [-1, 1])
def test_a_public_key_of_any_other_length_is_refused(
    provider: HybridKEMP384Provider, keys: KeyPair, delta: int
) -> None:
    resized = keys.public_key[:-1] if delta < 0 else keys.public_key + b"\x00"
    with pytest.raises(ValueError, match="HYBRID_KEM_P384 public key must be 1664 bytes"):
        provider.encapsulate(resized)


@pytest.mark.parametrize("delta", [-1, 1])
def test_a_ciphertext_of_any_other_length_is_refused(
    provider: HybridKEMP384Provider, keys: KeyPair, delta: int
) -> None:
    enc = provider.encapsulate(keys.public_key)
    resized = enc.ciphertext[:-1] if delta < 0 else enc.ciphertext + b"\x00"
    with pytest.raises(ValueError, match="HYBRID_KEM_P384 ciphertext must be 1664 bytes"):
        provider.decapsulate(resized, keys.secret_key)


@pytest.mark.parametrize("delta", [-1, 1])
def test_a_secret_key_of_any_other_length_is_refused(
    provider: HybridKEMP384Provider, keys: KeyPair, delta: int
) -> None:
    enc = provider.encapsulate(keys.public_key)
    resized = keys.secret_key[:-1] if delta < 0 else keys.secret_key + b"\x00"
    with pytest.raises(ValueError, match="HYBRID_KEM_P384 secret key must be 4880 bytes"):
        provider.decapsulate(enc.ciphertext, resized)


# ---------------------------------------------------------------------------
# Through the public surfaces
# ---------------------------------------------------------------------------


def test_the_facade_resolves_the_suite(keys: KeyPair) -> None:
    crypto = AmaCryptography(algorithm=AlgorithmType.HYBRID_KEM_P384)
    assert isinstance(crypto.provider, HybridKEMP384Provider)
    enc = crypto.encapsulate(keys.public_key)
    assert enc.algorithm is AlgorithmType.HYBRID_KEM_P384
    assert crypto.decapsulate(enc.ciphertext, keys.secret_key) == enc.shared_secret


def test_capabilities_report_the_suite() -> None:
    caps = get_pqc_capabilities()
    assert caps["algorithms"]["HYBRID_KEM_P384"] is True
    assert caps["security_levels"]["HYBRID_KEM_P384"] == 5
