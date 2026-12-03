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


def test_an_untampered_package_still_verifies(package: CryptoPackageResult) -> None:
    """The control: the refusals above are not the verifier refusing everything."""
    pk = package.keypairs["HYBRID_SIG"].public_key
    result = verify_crypto_package(CONTENT, package, expected_public_key=pk)
    assert result["primary_signature"] and result["key_pinned"] and result["all_valid"]
