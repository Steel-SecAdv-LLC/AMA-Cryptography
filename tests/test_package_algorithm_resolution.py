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

import collections
import contextlib
import types
from typing import Any, Callable

import pytest

from ama_cryptography.crypto_api import (
    _PACKAGE_SIGNATURE_ALGORITHMS,
    AlgorithmType,
    CryptoPackageConfig,
    CryptoPackageResult,
    _describe_package_name,
    _package_entry,
    _package_name_text,
    _resolve_package_signature_algorithm,
    create_crypto_package,
    verify_crypto_package,
)
from ama_cryptography.pqc_backends import DILITHIUM_AVAILABLE, KYBER_AVAILABLE, SPHINCS_AVAILABLE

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
    for member in _PACKAGE_SIGNATURE_ALGORITHMS:
        assert _resolve_package_signature_algorithm(member.name) is member


def test_a_member_that_does_not_sign_is_not_a_signature_algorithm() -> None:
    """``KYBER_1024`` is a member of the enum and signs nothing.

    The resolver used to return any member, so a package naming a KEM or the
    AEAD went on to the trust-anchor comparison and the verifier, and failed
    there for a reason the log misdescribed.  It is malformed, and is refused
    as that.
    """
    others = set(AlgorithmType) - _PACKAGE_SIGNATURE_ALGORITHMS
    assert {m.name for m in others} == {
        "KYBER_1024",
        "AES_256_GCM",
        "HYBRID_KEM",
        "HYBRID_KEM_P384",
    }
    for member in others:
        assert _resolve_package_signature_algorithm(member.name) is None


def test_the_signing_members_are_the_posture_controllers_signature_ladder() -> None:
    """One list of what signs: a new signature algorithm cannot join the
    ladder and be unverifiable in a package, or the reverse."""
    from ama_cryptography.adaptive_posture import CryptoPostureController

    ladder = CryptoPostureController.ALGORITHM_FAMILIES["signature"]
    assert {m.name for m in _PACKAGE_SIGNATURE_ALGORITHMS} == set(ladder)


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

    The depth is not ``sys.getrecursionlimit()`` plus a margin, because that
    is not the limit ``ascii()`` of a nested list meets.  Measured on CPython
    3.13.18 with the limit at 1,000: a list 1,050 deep and one 5,000 deep are
    both represented without error, and the first ``RecursionError`` comes
    between 5,000 and 20,000, from the interpreter's C-level bound, which
    differs by version and platform.  At 1,050 this test passes with the old
    ``ascii(name)[:80]`` restored and so pins nothing; at 100,000 it fails.
    Building the list takes about 0.1 s.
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


# The malformations go through ``Any``: the point of each is a value the
# field's type forbids, which a deserialiser or a hand-built package can
# still put there.
def _no_metadata(package: Any) -> None:
    package.metadata = None


def _metadata_a_list(package: Any) -> None:
    package.metadata = ["signature_algorithm"]


def _no_keypairs(package: Any) -> None:
    package.keypairs = None


def _keypair_entry_none(package: Any) -> None:
    package.keypairs["HYBRID_SIG"] = None


def _public_key_none(package: Any) -> None:
    package.keypairs["HYBRID_SIG"].public_key = None


def _public_key_text(package: Any) -> None:
    package.keypairs["HYBRID_SIG"].public_key = "not bytes"


@pytest.mark.parametrize(
    "malform",
    [
        _no_metadata,
        _metadata_a_list,
        _no_keypairs,
        _keypair_entry_none,
        _public_key_none,
        _public_key_text,
    ],
    ids=lambda f: f.__name__.lstrip("_"),
)
def test_a_package_of_the_wrong_shape_fails_layer_3_and_does_not_raise(
    package: CryptoPackageResult, malform: Any
) -> None:
    """``verify_crypto_package`` documents that a malformed package fails a
    layer rather than raising.  Each of these raised ``AttributeError`` or
    ``TypeError`` out of it (measured 2026-12-04 on the suite's first head),
    with the trust anchor supplied: the anchored call is the one a verifier
    of untrusted input makes."""
    anchor = bytes(package.keypairs["HYBRID_SIG"].public_key)
    malform(package)

    result = verify_crypto_package(CONTENT, package, expected_public_key=anchor)

    assert result["primary_signature"] is False
    assert result["key_pinned"] is False
    assert result["all_valid"] is False


def test_an_untampered_package_still_verifies(package: CryptoPackageResult) -> None:
    """The control: the refusals above are not the verifier refusing everything."""
    pk = package.keypairs["HYBRID_SIG"].public_key
    result = verify_crypto_package(CONTENT, package, expected_public_key=pk)
    assert result["primary_signature"] and result["key_pinned"] and result["all_valid"]


# ---------------------------------------------------------------------------
# The two dict fields, read without running anything the package supplies.
# ---------------------------------------------------------------------------
# Review of 8b892cf (Copilot) read "a keypairs field that is not a mapping
# fails the layer" against ``isinstance(keypairs, dict)``.  The verifier does
# hold both fields to ``dict``, which is their declared type, and the wording
# now says so.  Probing that boundary found what the wording had hidden: with
# an add-on layer present, ``keypairs`` of ``None`` or an ``int`` raised
# ``TypeError`` out of ``verify_crypto_package`` (from ``in``), and a ``dict``
# subclass whose ``get`` or ``__contains__`` raised did the same, in both
# fields: 7 of 44 probed shapes, measured on 8b892cf.
class _GetRaises(dict[Any, Any]):
    def get(self, *args: Any, **kwargs: Any) -> Any:
        raise RuntimeError("the package's get() was called")


class _ContainsRaises(dict[Any, Any]):
    def __contains__(self, key: object) -> bool:
        raise RuntimeError("the package's __contains__() was called")


class _CollidesAndRaises:
    """A key that lands in the bucket of a name and refuses to be compared."""

    def __init__(self, name: str) -> None:
        self._hash = hash(name)

    def __hash__(self) -> int:
        return self._hash

    def __eq__(self, other: object) -> bool:
        raise RuntimeError("the package's key was compared")


class _EqualsEverything(str):
    def __eq__(self, other: object) -> bool:
        raise RuntimeError("the package's key was compared")

    __hash__ = str.__hash__


# Not a dict, though isinstance(_, dict) says it is (built with type(), as
# _ClaimsToBeStr is above).
_ClaimsToBeADict = type("_ClaimsToBeADict", (), {"__class__": property(lambda _self: dict)})


def _with_addons() -> CryptoPackageResult:
    return create_crypto_package(
        CONTENT, CryptoPackageConfig(use_kyber=True, use_sphincs=True, include_kem=True)
    )


@pytest.fixture(params=["four layers", "every add-on"])
def any_package(request: pytest.FixtureRequest) -> CryptoPackageResult:
    if not (DILITHIUM_AVAILABLE and KYBER_AVAILABLE and SPHINCS_AVAILABLE):
        pytest.skip("ML-DSA-65, ML-KEM-1024 or SLH-DSA backend unavailable")
    return create_crypto_package(CONTENT) if request.param == "four layers" else _with_addons()


_NOT_A_DICT: dict[str, Callable[[Any], Any]] = {
    "None": lambda held: None,
    "an int": lambda held: 7,
    "a string": lambda held: "HYBRID_SIG",
    "a list": list,
    "a mapping proxy": types.MappingProxyType,
    "a UserDict": collections.UserDict,
    "a claim to be a dict": lambda held: _ClaimsToBeADict(),
}


@pytest.mark.parametrize("field", ["metadata", "keypairs"])
@pytest.mark.parametrize("shape", sorted(_NOT_A_DICT))
def test_a_field_that_is_not_a_dict_fails_the_package_and_does_not_raise(
    any_package: CryptoPackageResult, field: str, shape: str
) -> None:
    """Neither field is read unless it is a ``dict``, whatever layers are present.

    ``keypairs`` of ``None`` and of an ``int`` raised ``TypeError`` here when
    the package carried an add-on, from ``"SPHINCS_256F" not in keypairs``:
    the earlier wrong-shape test built its package without one.
    """
    anchor = bytes(any_package.keypairs["HYBRID_SIG"].public_key)
    setattr(any_package, field, _NOT_A_DICT[shape](getattr(any_package, field)))

    result = verify_crypto_package(CONTENT, any_package, expected_public_key=anchor)

    assert result["primary_signature"] is False
    assert result["key_pinned"] is False
    assert result["all_valid"] is False


@pytest.mark.parametrize("field", ["metadata", "keypairs"])
@pytest.mark.parametrize(
    "kind", [collections.OrderedDict, _GetRaises, _ContainsRaises], ids=lambda k: k.__name__
)
def test_a_dict_subclass_is_read_from_its_storage_not_through_its_methods(
    any_package: CryptoPackageResult, field: str, kind: Any
) -> None:
    """A ``dict`` subclass is a ``dict``: what it stores is what is verified.

    Every layer still passes, so no overridden method was called on the way:
    one that had been would have raised, and a raise either escapes or fails
    the layer it is in.
    """
    anchor = bytes(any_package.keypairs["HYBRID_SIG"].public_key)
    setattr(any_package, field, kind(getattr(any_package, field)))

    result = verify_crypto_package(CONTENT, any_package, expected_public_key=anchor)

    assert result["primary_signature"] is True
    assert result["key_pinned"] is True
    assert result["all_valid"] is True


@pytest.mark.parametrize("name", ["HYBRID_SIG", "SPHINCS_256F", "KYBER_1024"])
def test_a_key_that_refuses_comparison_is_passed_over(name: str) -> None:
    """Only an exact ``str`` key is compared, so no key's ``__eq__`` runs.

    ``dict.get`` would call it: a key with the name's hash is compared with
    the name before the lookup can say it is absent.
    """
    assert _package_entry({_CollidesAndRaises(name): "theirs"}, name) is None
    assert _package_entry({_CollidesAndRaises(name): "theirs"}, name, "ours") == "ours"
    assert _package_entry({_EqualsEverything(name): "theirs"}, name) is None
    assert _package_entry({_EqualsEverything("other"): "theirs", name: "stored"}, name) == "stored"


def test_the_reader_returns_what_is_stored_or_the_default() -> None:
    assert _package_entry({"a": 1}, "a") == 1
    assert _package_entry({"a": None}, "a", "default") is None
    assert _package_entry({"a": 1}, "b") is None
    assert _package_entry({"a": 1}, "b", "default") == "default"
    assert _package_entry(collections.OrderedDict(a=1), "a") == 1
    for not_a_dict in (None, 7, "a", ["a"], types.MappingProxyType({"a": 1}), _ClaimsToBeADict()):
        assert _package_entry(not_a_dict, "a", "default") == "default"


def test_a_package_with_a_key_that_refuses_comparison_does_not_raise(
    package: CryptoPackageResult,
) -> None:
    """End to end, on a package with no add-on, so the name is not yet a key.

    The add-on pass looks ``SPHINCS_256F`` up in every package.  The hostile
    key is also in the signed transcript's way, so Layer 3 fails.
    """
    anchor = bytes(package.keypairs["HYBRID_SIG"].public_key)
    keypairs: Any = package.keypairs
    keypairs[_CollidesAndRaises("SPHINCS_256F")] = None

    result = verify_crypto_package(CONTENT, package, expected_public_key=anchor)

    assert result["primary_signature"] is False
    assert result["all_valid"] is False
