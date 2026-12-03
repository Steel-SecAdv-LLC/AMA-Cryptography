# Copyright (C) 2025-2026 Steel Security Advisors LLC
# SPDX-License-Identifier: Apache-2.0
"""A package is verified as the algorithm it names, or not at all (INVARIANT-35).

``verify_crypto_package`` reads the signature algorithm from the package's own
metadata.  It used to resolve that name with ``AlgorithmType[name]`` and fall
back to ``HYBRID_SIG`` on ``KeyError``, which had two consequences measured on
the tree before this file existed:

* a package naming an algorithm the library does not have was run through
  Ed25519 + ML-DSA-65 verification against whatever key sat under that name,
  and reported ``key_pinned`` True for a check the package never asked for;
* a name that was not hashable (a list) escaped the ``except`` and raised
  ``TypeError`` out of the verifier, which documents that a malformed package
  fails a layer rather than raising.

The signature still failed in the first case, because the metadata is under
it -- so this is not a forgery.  It is a selector resolving onto a real choice
for input that names nothing, which is the shape INVARIANT-35 forbids whether
or not something else happens to catch it.
"""

from __future__ import annotations

import contextlib
from typing import Any

import pytest

from ama_cryptography.crypto_api import (
    AlgorithmType,
    CryptoPackageResult,
    _describe_package_name,
    _package_name_text,
    _resolve_package_signature_algorithm,
    create_crypto_package,
    verify_crypto_package,
)
from ama_cryptography.pqc_backends import DILITHIUM_AVAILABLE

CONTENT = b"a package is held to the algorithm it names"

UNRECOGNISED: tuple[Any, ...] = (
    "NOT_AN_ALGORITHM",
    "hybrid_sig",  # right word, wrong case: names nothing
    "HYBRID_SIG ",
    "",
    7,
    6,  # the VALUE of HYBRID_SIG is not its name
    None,
    True,
    b"HYBRID_SIG",
    ("HYBRID_SIG",),
    ["HYBRID_SIG"],  # unhashable: this one used to raise
    {"name": "HYBRID_SIG"},
)


@pytest.mark.parametrize("name", UNRECOGNISED, ids=repr)
def test_the_resolver_returns_nothing_for_a_name_that_names_nothing(name: Any) -> None:
    assert _resolve_package_signature_algorithm(name) is None


def test_the_resolver_returns_exactly_the_member_named() -> None:
    for member in AlgorithmType:
        assert _resolve_package_signature_algorithm(member.name) is member


@pytest.fixture()
def package() -> CryptoPackageResult:
    if not DILITHIUM_AVAILABLE:
        pytest.skip("ML-DSA-65 backend unavailable")
    return create_crypto_package(CONTENT)


@pytest.mark.parametrize("name", UNRECOGNISED, ids=repr)
def test_a_package_naming_no_algorithm_fails_layer_3_and_pins_nothing(
    package: CryptoPackageResult, name: Any
) -> None:
    signing = package.keypairs["HYBRID_SIG"]
    package.metadata["signature_algorithm"] = name
    # Give the old fallback everything it needed: the hybrid key, stored under
    # the unrecognised name.  An unhashable name cannot be a dict key, so for
    # those the store is refused with TypeError and the lookup has nothing to
    # find either way.
    with contextlib.suppress(TypeError):
        package.keypairs[name] = signing

    result = verify_crypto_package(CONTENT, package, expected_public_key=signing.public_key)

    assert result["primary_signature"] is False
    # No signature was evaluated and no key compared, so nothing was pinned.
    assert result["key_pinned"] is False
    assert result["core_valid"] is False
    assert result["all_valid"] is False


def _nested(depth: int) -> list[Any]:
    outer: list[Any] = []
    inner = outer
    for _ in range(depth):
        deeper: list[Any] = []
        inner.append(deeper)
        inner = deeper
    return outer


def test_a_name_too_deep_to_print_fails_layer_3_and_does_not_raise(
    package: CryptoPackageResult,
) -> None:
    """A malformed package fails a layer; it does not raise out of the verifier.

    The refusal used to log ``ascii(name)[:80]``, which builds the whole
    representation first.  For a list nested past the recursion limit that
    raised ``RecursionError`` out of ``verify_crypto_package``.
    """
    package.metadata["signature_algorithm"] = _nested(100_000)

    result = verify_crypto_package(CONTENT, package)

    assert result["primary_signature"] is False
    assert result["key_pinned"] is False
    assert result["all_valid"] is False


class _Recording:
    """Counts how often something asks for its representation."""

    def __init__(self) -> None:
        self.asked = 0

    def __repr__(self) -> str:
        self.asked += 1
        return "recorded"


class _RecordingStr(str):
    asked = 0

    def __repr__(self) -> str:
        type(self).asked += 1
        return "recorded"


def test_the_refusal_never_asks_a_package_value_for_its_representation(
    package: CryptoPackageResult,
) -> None:
    """Bounded work, not only bounded output: nothing the package supplied is
    formatted whole, whether or not it is a string."""
    not_a_string = _Recording()
    package.metadata["signature_algorithm"] = not_a_string
    assert verify_crypto_package(CONTENT, package)["primary_signature"] is False
    assert not_a_string.asked == 0

    _RecordingStr.asked = 0
    package.metadata["signature_algorithm"] = _RecordingStr("NOT_AN_ALGORITHM")
    assert verify_crypto_package(CONTENT, package)["primary_signature"] is False
    assert _RecordingStr.asked == 0


@pytest.mark.parametrize(
    "name",
    ["NOT_AN_ALGORITHM", "\u03a9" * 10_000, "\U0001f512" * 10_000, 7, None, ["HYBRID_SIG"], {}],
    ids=["ascii", "greek", "astral", "int", "none", "list", "dict"],
)
def test_the_description_of_a_package_name_is_short_and_ascii(name: Any) -> None:
    """INVARIANT-43: the line must survive a cp1252 handler, at any input size."""
    described = _describe_package_name(name)
    assert len(described) <= 80
    assert described.isascii()
    described.encode("cp1252")


def test_the_description_keeps_the_start_of_a_string_and_the_type_of_anything_else() -> None:
    assert _describe_package_name("NOT_AN_ALGORITHM") == "'NOT_AN_ALGORITHM'"
    assert _describe_package_name(["HYBRID_SIG"]) == "a value of type 'list'"
    assert _describe_package_name("A" * 500) == "'" + "A" * 79


def _refuse(*_args: Any) -> Any:
    raise RuntimeError("this name will not cooperate")


class _Liar(str):
    """Spells one thing; hashes and compares as another."""

    def __hash__(self) -> int:
        return hash("HYBRID_SIG")

    def __eq__(self, other: object) -> bool:
        return True


# Built with type() because each is a deliberate violation of what a class may
# declare, which is the point of them:
# a string that cannot be hashed;
_Unhashable = type("_Unhashable", (str,), {"__hash__": None})
# a string that cannot be cut;
_Unsliceable = type("_Unsliceable", (str,), {"__getitem__": _refuse})
# not a string, though isinstance(_, str) says it is;
_ClaimsToBeStr = type("_ClaimsToBeStr", (), {"__class__": property(lambda _self: str)})
# and a value whose type will not give its name.
_NamelessMeta = type("_NamelessMeta", (type,), {"__name__": property(_refuse)})
_Nameless = _NamelessMeta("_Nameless", (), {})


def _hostile_names() -> dict[str, Any]:
    return {
        "unhashable": _Unhashable("NOT_AN_ALGORITHM"),
        "unsliceable": _Unsliceable("NOT_AN_ALGORITHM"),
        "liar": _Liar("NOT_AN_ALGORITHM"),
        "claims-to-be-str": _ClaimsToBeStr(),
        "nameless-type": _Nameless(),
    }


@pytest.mark.parametrize("kind", sorted(_hostile_names()))
def test_a_name_that_misbehaves_fails_layer_3_and_does_not_raise(
    package: CryptoPackageResult, kind: str
) -> None:
    """Neither the lookup nor the refusal runs code the name supplies.

    Measured before the change: the unhashable, unsliceable, claims-to-be-str
    and nameless-type names each raised out of ``verify_crypto_package``, and
    the liar resolved to ``HYBRID_SIG`` while spelling something else.
    """
    name = _hostile_names()[kind]
    package.metadata["signature_algorithm"] = name
    # Caught here and reported by kind, not left to propagate: pytest cannot
    # print a traceback through a frame holding one of these values, since
    # printing it is one of the things they refuse.
    try:
        resolved = _resolve_package_signature_algorithm(name)
        described = _describe_package_name(name)
        result = verify_crypto_package(CONTENT, package)
    except (RuntimeError, TypeError) as exc:
        raised = type(exc).__name__
        del exc, name, package
        pytest.fail(f"a {kind} name raised {raised} out of the verifier", pytrace=False)

    assert resolved is None
    assert len(described) <= 80 and described.isascii()
    assert result["primary_signature"] is False
    assert result["key_pinned"] is False


def test_a_string_subclass_is_read_by_its_characters_alone(
    package: CryptoPackageResult,
) -> None:
    """A subclass keeps the meaning its characters have, and no other.

    The control for the test above: the refusals are not a refusal of every
    subclass.  An unhashable subclass that spells a member resolves to that
    member, because its characters are read and its methods are not.
    """
    text = _package_name_text(_Unhashable("HYBRID_SIG"))
    assert text == "HYBRID_SIG" and type(text) is str
    assert _package_name_text(_ClaimsToBeStr()) is None
    assert _package_name_text(7) is None

    spelled = _Unhashable("HYBRID_SIG")
    assert _resolve_package_signature_algorithm(spelled) is AlgorithmType.HYBRID_SIG
    package.metadata["signature_algorithm"] = spelled
    pk = package.keypairs["HYBRID_SIG"].public_key
    result = verify_crypto_package(CONTENT, package, expected_public_key=pk)
    assert result["primary_signature"] and result["key_pinned"]


def test_an_untampered_package_still_verifies(package: CryptoPackageResult) -> None:
    """The control: the refusals above are not the verifier refusing everything."""
    pk = package.keypairs["HYBRID_SIG"].public_key
    result = verify_crypto_package(CONTENT, package, expected_public_key=pk)
    assert result["primary_signature"] and result["key_pinned"] and result["all_valid"]
