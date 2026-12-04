#!/usr/bin/env python3
# Copyright (C) 2025-2026 Steel Security Advisors LLC
# SPDX-License-Identifier: Apache-2.0
"""
Every keypair function hands back its public half first, or by name.
====================================================================

This is an API-shape gate, and it exists because the shape has already gone
wrong once. ``native_nistp_keypair`` was written returning
``(private_key, public_key)`` while every other keypair function in the library
returns ``(public_key, secret_key)``. In a codebase where both appear:

.. code-block:: python

    pub, priv = native_x25519_keypair()
    pub, priv = native_nistp_keypair("P-256")   # actually (priv, pub)

the second line lands a private key in the variable the caller is about to
publish. Nothing in the type system, the linter or any behavioural test
notices: both values are 32-or-more opaque bytes, and the code runs.

Docstrings are not enough -- the inconsistent function had a docstring stating
its (wrong) order accurately. So every keypair function is *called*, and what
it returned is judged by behaviour: the half offered as public must work as the
public key of the half offered as secret (a re-derivation, a signature that
verifies, an encapsulation that decapsulates), and must not when the two are
exchanged.

WHAT THIS MODULE USED TO EXEMPT (issue #442)
--------------------------------------------
Discovery was by name, and so was the judgement.  A function whose name began
``generate_`` was assumed to return a dataclass and was never called; two of
the five were looked at, by a test that skipped a name it could not find.  The
six ``*_keypair_from_seed`` functions were said to be "covered transitively"
and were not discovered at all, because the pattern asked for a name *ending*
in ``_keypair``.  A new ``generate_other_keypair`` returning
``(secret, public)`` passed.

Nothing is classified by its name now.  Discovery reads the package's syntax
tree for every public function and public method with ``keypair`` in its name;
each must have a row in ``CASES`` and each row is executed.  A row is either a
call whose result is judged by :func:`_judge`, or a statement that the method
is abstract, which is checked against the class.  The discovery itself stays a
naming convention -- a function called ``make_keys`` is not found -- and that
limit is this sentence, not a comment beside an exemption.
"""

from __future__ import annotations

import ast
import ctypes
import dataclasses
import inspect
import sys
from functools import partial
from pathlib import Path
from typing import Any, Callable, Union

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import ama_cryptography.crypto_api as api  # noqa: E402 -- sys.path insert above (KPC-001)
import ama_cryptography.legacy_compat as lc  # noqa: E402 -- sys.path insert above (KPC-001)
import ama_cryptography.pqc_backends as pb  # noqa: E402 -- sys.path insert above (KPC-001)

PACKAGE = REPO_ROOT / "ama_cryptography"
MESSAGE = b"keypair convention"
X25519_BASEPOINT = bytes([9]) + b"\x00" * 31

#: ``prove(public, secret)`` returns only if ``public`` behaves as the public
#: key of ``secret``.  Every proof below is one the wrong way round cannot
#: pass, and :func:`_judge` runs it both ways to hold it to that.
Prove = Callable[[Any, Any], None]

#: What a proof run the wrong way round is allowed to do: fail its assertion,
#: or be refused by the primitive for a key of the wrong size or form.
_REFUSALS = (AssertionError, ValueError, TypeError, RuntimeError)

needs_native = pytest.mark.skipif(pb._native_lib is None, reason="native library not built")


# ---------------------------------------------------------------------------
# Proofs: one per family, each by the family's own public operation.
# ---------------------------------------------------------------------------


def _x25519(public: Any, secret: Any) -> None:
    # X25519(k, 9) is the public key of k.
    assert bytes(pb.native_x25519_key_exchange(secret, X25519_BASEPOINT)) == bytes(public)


def _nistp(curve: str) -> Prove:
    def prove(public: Any, secret: Any) -> None:
        assert bytes(pb.native_nistp_pubkey_from_privkey(curve, secret)) == bytes(public)

    return prove


def _ed25519(public: Any, secret: Any) -> None:
    assert pb.native_ed25519_verify(pb.native_ed25519_sign(MESSAGE, secret), MESSAGE, public)


def _ml_kem(ps: str) -> Prove:
    def prove(public: Any, secret: Any) -> None:
        ciphertext, shared = pb.native_ml_kem_encapsulate(ps, public)
        assert bytes(pb.native_ml_kem_decapsulate(ps, ciphertext, secret)) == bytes(shared)

    return prove


def _ml_dsa(ps: str) -> Prove:
    def prove(public: Any, secret: Any) -> None:
        signature = pb.native_ml_dsa_sign(ps, MESSAGE, secret)
        assert pb.native_ml_dsa_verify(ps, MESSAGE, signature, public)

    return prove


def _kyber(public: Any, secret: Any) -> None:
    sealed = pb.kyber_encapsulate(public)
    assert bytes(pb.kyber_decapsulate(sealed.ciphertext, secret)) == bytes(sealed.shared_secret)


def _dilithium(public: Any, secret: Any) -> None:
    assert pb.dilithium_verify(MESSAGE, pb.dilithium_sign(MESSAGE, secret), public)


def _sphincs(public: Any, secret: Any) -> None:
    assert pb.sphincs_verify(MESSAGE, pb.sphincs_sign(MESSAGE, secret), public)


def _slhdsa(param_set: str) -> Prove:
    def prove(public: Any, secret: Any) -> None:
        signature = pb.slhdsa_sign(MESSAGE, secret, b"", param_set)
        assert pb.slhdsa_verify(MESSAGE, signature, public, b"", param_set)

    return prove


def _legacy_dilithium(public: Any, secret: Any) -> None:
    assert lc.dilithium_verify(MESSAGE, lc.dilithium_sign(MESSAGE, secret), public)


def _legacy_ed25519(public: Any, secret: Any) -> None:
    assert lc.ed25519_verify(MESSAGE, lc.ed25519_sign(MESSAGE, secret), public)


def _signs(provider: Any) -> Prove:
    """A signature provider's own sign and verify."""

    def prove(public: Any, secret: Any) -> None:
        made = provider.sign(MESSAGE, secret)
        assert provider.verify(MESSAGE, getattr(made, "signature", made), public)

    return prove


def _encapsulates(provider: Any) -> Prove:
    """A KEM provider's own encapsulate and decapsulate."""

    def prove(public: Any, secret: Any) -> None:
        sealed = provider.encapsulate(public)
        if isinstance(sealed, tuple):
            ciphertext, shared = sealed
        else:
            ciphertext, shared = sealed.ciphertext, sealed.shared_secret
        assert bytes(provider.decapsulate(ciphertext, secret)) == bytes(shared)

    return prove


# ---------------------------------------------------------------------------
# The judgement: by what came back, never by what the function is called.
# ---------------------------------------------------------------------------


def _judge(returned: Any, prove: Prove) -> str:
    """Hold one returned keypair to the convention; say which form it took.

    A tuple must be exactly ``(public, secret)``.  Anything else must be a
    dataclass that cannot be unpacked by position and names its halves
    ``public_key`` and ``secret_key`` (or ``private_key``); the names are then
    held to the same proof, because a field called ``public_key`` that holds
    the secret is the original defect with a label on it.
    """
    if isinstance(returned, tuple):
        assert len(returned) == 2, f"a keypair tuple of {len(returned)} elements"
        public, secret = returned
        form = "tuple"
    else:
        assert dataclasses.is_dataclass(returned) and not isinstance(
            returned, type
        ), f"{type(returned).__name__} is neither a (public, secret) pair nor a dataclass"
        assert not hasattr(returned, "__iter__") and not hasattr(
            returned, "__getitem__"
        ), f"{type(returned).__name__} can be unpacked by position"
        names = {field.name for field in dataclasses.fields(returned)}
        secret_names = sorted(names & {"secret_key", "private_key"})
        assert "public_key" in names, f"{type(returned).__name__} names no public_key"
        assert len(secret_names) == 1, f"{type(returned).__name__} secret fields: {secret_names}"
        named: Any = returned  # is_dataclass() narrowed it to a type with no fields
        public, secret = named.public_key, getattr(named, secret_names[0])
        form = "named"
    assert bytes(public) != bytes(secret), "the two halves are the same bytes"
    prove(public, secret)
    try:
        prove(secret, public)
    except _REFUSALS:
        return form
    raise AssertionError("the proof accepts the halves either way round, so it proves nothing")


@dataclasses.dataclass(frozen=True)
class Call:
    """One way of calling a keypair function, and the proof for what it returns."""

    label: str
    make: Callable[[], Any]
    prove: Callable[[], Prove]
    form: str


@dataclasses.dataclass(frozen=True)
class Abstract:
    """A method that returns nothing because a subclass must supply it."""

    owner: type
    method: str


def _fixed(prove: Prove) -> Callable[[], Prove]:
    return lambda: prove


@dataclasses.dataclass
class _Buffers:
    """The two caller-supplied buffers of ``AmaContext.keypair_generate``,
    under the names of the parameters they were passed as."""

    public_key: bytes
    secret_key: bytes


def _context_fill() -> _Buffers:
    public_len, secret_len = pb.DILITHIUM_PUBLIC_KEY_BYTES, pb.DILITHIUM_SECRET_KEY_BYTES
    public = ctypes.create_string_buffer(public_len)
    secret = ctypes.create_string_buffer(secret_len)
    with pb.AmaContext(pb.AmaContext.ALG_ML_DSA_65) as context:
        assert context.keypair_generate(public, public_len, secret, secret_len) == 0
    return _Buffers(public_key=public.raw, secret_key=secret.raw)


def _provider_calls(
    cls: Callable[[], Any], proof: Callable[[Any], Prove], label: str = ""
) -> tuple[Call, ...]:
    """A provider is built once per call and proves with its own operations."""
    made: list[Any] = []

    def make() -> Any:
        made.append(cls())
        return made[-1].generate_keypair()

    return (Call(label, make, lambda: proof(made[-1]), "named"),)


SEED = bytes(range(32))
SEED_2 = bytes(range(32, 64))
N16 = (bytes(range(16)), bytes(range(16, 32)), bytes(range(32, 48)))

#: Every public function and method the package defines with ``keypair`` in
#: its name, by the name discovery gives it.  ``test_the_registry_is_exactly_
#: what_discovery_finds`` holds this to the tree in both directions.
CASES: dict[str, Union[tuple[Call, ...], Abstract]] = {
    # --- pqc_backends: tuple-returning ------------------------------------
    "pqc_backends.native_x25519_keypair": (
        Call("", pb.native_x25519_keypair, _fixed(_x25519), "tuple"),
    ),
    "pqc_backends.native_ed25519_keypair": (
        Call("", pb.native_ed25519_keypair, _fixed(_ed25519), "tuple"),
    ),
    "pqc_backends.native_ed25519_keypair_from_seed": (
        Call("", lambda: pb.native_ed25519_keypair_from_seed(SEED), _fixed(_ed25519), "tuple"),
    ),
    "pqc_backends.native_nistp_keypair": tuple(
        Call(curve, partial(pb.native_nistp_keypair, curve), _fixed(_nistp(curve)), "tuple")
        for curve in ("P-256", "P-384", "P-521")
    ),
    "pqc_backends.native_ml_kem_keypair": tuple(
        Call(str(ps), partial(pb.native_ml_kem_keypair, ps), _fixed(_ml_kem(ps)), "tuple")
        for ps in pb.ML_KEM_PARAM_SETS
    ),
    "pqc_backends.native_ml_kem_keypair_from_seed": tuple(
        Call(
            str(ps),
            partial(pb.native_ml_kem_keypair_from_seed, ps, SEED, SEED_2),
            _fixed(_ml_kem(ps)),
            "tuple",
        )
        for ps in pb.ML_KEM_PARAM_SETS
    ),
    "pqc_backends.native_ml_dsa_keypair": tuple(
        Call(str(ps), partial(pb.native_ml_dsa_keypair, ps), _fixed(_ml_dsa(ps)), "tuple")
        for ps in pb.ML_DSA_PARAM_SETS
    ),
    "pqc_backends.native_ml_dsa_keypair_from_seed": tuple(
        Call(
            str(ps),
            partial(pb.native_ml_dsa_keypair_from_seed, ps, SEED),
            _fixed(_ml_dsa(ps)),
            "tuple",
        )
        for ps in pb.ML_DSA_PARAM_SETS
    ),
    "pqc_backends.native_kyber_keypair_from_seed": (
        Call("", lambda: pb.native_kyber_keypair_from_seed(SEED, SEED_2), _fixed(_kyber), "tuple"),
    ),
    "pqc_backends.native_dilithium_keypair_from_seed": (
        Call("", lambda: pb.native_dilithium_keypair_from_seed(SEED), _fixed(_dilithium), "tuple"),
    ),
    # --- pqc_backends: the generate_* surface, which names its halves ------
    "pqc_backends.generate_kyber_keypair": (
        Call("", pb.generate_kyber_keypair, _fixed(_kyber), "named"),
    ),
    "pqc_backends.generate_dilithium_keypair": (
        Call("", pb.generate_dilithium_keypair, _fixed(_dilithium), "named"),
    ),
    "pqc_backends.generate_sphincs_keypair": (
        Call("", pb.generate_sphincs_keypair, _fixed(_sphincs), "named"),
    ),
    "pqc_backends.generate_slhdsa_keypair": tuple(
        Call(ps, partial(pb.generate_slhdsa_keypair, ps), _fixed(_slhdsa(ps)), "named")
        for ps in ("SHAKE-128s", "SHA2-256f")
    ),
    "pqc_backends.generate_slhdsa_keypair_from_seed": (
        Call(
            "SHAKE-128s",
            lambda: pb.generate_slhdsa_keypair_from_seed(*N16, "SHAKE-128s"),
            _fixed(_slhdsa("SHAKE-128s")),
            "named",
        ),
        Call(
            "SHA2-256f",
            lambda: pb.generate_slhdsa_keypair_from_seed(SEED, SEED_2, SEED, "SHA2-256f"),
            _fixed(_slhdsa("SHA2-256f")),
            "named",
        ),
    ),
    # --- pqc_backends: methods ---------------------------------------------
    "pqc_backends.DilithiumProvider.generate_keypair": _provider_calls(
        lambda: pb.DilithiumProvider(), _signs
    ),
    "pqc_backends.KyberProvider.generate_keypair": _provider_calls(
        lambda: pb.KyberProvider(), _encapsulates
    ),
    # Writes into two caller buffers and returns a status: the "halves" are
    # the buffers, under the names of the parameters they were passed as.
    "pqc_backends.AmaContext.keypair_generate": (
        Call("ML-DSA-65", _context_fill, _fixed(_dilithium), "named"),
    ),
    # --- legacy_compat ------------------------------------------------------
    "legacy_compat.generate_dilithium_keypair": (
        Call("", lc.generate_dilithium_keypair, _fixed(_legacy_dilithium), "named"),
    ),
    "legacy_compat.generate_ed25519_keypair": (
        Call("random", lc.generate_ed25519_keypair, _fixed(_legacy_ed25519), "named"),
        Call(
            "seeded",
            lambda: lc.generate_ed25519_keypair(bytearray(SEED)),
            _fixed(_legacy_ed25519),
            "named",
        ),
    ),
    # --- crypto_api: the providers and the facade over them -----------------
    "crypto_api.CryptoProvider.generate_keypair": Abstract(api.CryptoProvider, "generate_keypair"),
    "crypto_api.KEMProvider.generate_keypair": Abstract(api.KEMProvider, "generate_keypair"),
    "crypto_api.MLDSAProvider.generate_keypair": _provider_calls(
        lambda: api.MLDSAProvider(), _signs
    ),
    "crypto_api.Ed25519Provider.generate_keypair": _provider_calls(
        lambda: api.Ed25519Provider(), _signs
    ),
    "crypto_api.SphincsProvider.generate_keypair": _provider_calls(
        lambda: api.SphincsProvider(), _signs
    ),
    "crypto_api.HybridSignatureProvider.generate_keypair": _provider_calls(
        lambda: api.HybridSignatureProvider(), _signs
    ),
    "crypto_api.KyberProvider.generate_keypair": _provider_calls(
        lambda: api.KyberProvider(), _encapsulates
    ),
    "crypto_api.HybridKEMProvider.generate_keypair": _provider_calls(
        lambda: api.HybridKEMProvider(), _encapsulates
    ),
    "crypto_api.HybridKEMP384Provider.generate_keypair": _provider_calls(
        lambda: api.HybridKEMP384Provider(), _encapsulates
    ),
    "crypto_api.HybridPQSignatureProvider.generate_keypair": _provider_calls(
        lambda: api.HybridPQSignatureProvider(), _signs
    ),
    "crypto_api.AmaCryptography.generate_keypair": (
        *_provider_calls(
            lambda: api.AmaCryptography(api.AlgorithmType.ED25519), _signs, "signature"
        ),
        *_provider_calls(
            lambda: api.AmaCryptography(api.AlgorithmType.KYBER_1024), _encapsulates, "kem"
        ),
    ),
}

CALLS = [
    pytest.param(call, id=f"{name}[{call.label}]" if call.label else name)
    for name, case in sorted(CASES.items())
    if not isinstance(case, Abstract)
    for call in case
]


# ---------------------------------------------------------------------------
# Discovery: the syntax tree of the package, not the names a module exports.
# ---------------------------------------------------------------------------


def discover(package: Path) -> set[str]:
    """Every public function and public method under ``package`` with
    ``keypair`` in its name, as ``module.function`` or ``module.Class.method``.

    Read from source, so a function is found whether or not anything imports
    it, and a re-export is not counted twice.  A leading underscore on the
    function or on its class is what "not public" means here.
    """
    found: set[str] = set()
    for path in sorted(package.rglob("*.py")):
        module = ".".join(path.relative_to(package).with_suffix("").parts)
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                if _is_public_keypair_name(node.name):
                    found.add(f"{module}.{node.name}")
            elif isinstance(node, ast.ClassDef) and not node.name.startswith("_"):
                for member in node.body:
                    if isinstance(
                        member, (ast.FunctionDef, ast.AsyncFunctionDef)
                    ) and _is_public_keypair_name(member.name):
                        found.add(f"{module}.{node.name}.{member.name}")
    return found


def _is_public_keypair_name(name: str) -> bool:
    return "keypair" in name.lower() and not name.startswith("_")


def coverage_gaps(discovered: set[str], registered: set[str]) -> tuple[list[str], list[str]]:
    """``(unregistered, stale)``: found with no row, and rows for nothing found."""
    return sorted(discovered - registered), sorted(registered - discovered)


def test_the_registry_is_exactly_what_discovery_finds() -> None:
    """A new keypair function has no row and fails here; so does a row whose
    function was renamed or removed, which would otherwise test nothing."""
    unregistered, stale = coverage_gaps(discover(PACKAGE), set(CASES))
    assert not unregistered, f"keypair function(s) nothing calls: {unregistered}"
    assert not stale, f"CASES row(s) for no function in the tree: {stale}"


def test_every_row_does_something() -> None:
    """No row is an empty tuple, and every label within a row is distinct."""
    for name, case in CASES.items():
        if isinstance(case, Abstract):
            continue
        assert case, f"{name} has a row and no call"
        labels = [call.label for call in case]
        assert len(set(labels)) == len(labels), f"{name} repeats a label: {labels}"


@needs_native
@pytest.mark.parametrize("call", CALLS)
def test_a_keypair_is_public_first_or_named(call: Call) -> None:
    """The function is called, and what it returned is judged by behaviour."""
    assert _judge(call.make(), call.prove()) == call.form, (
        "the keypair is well-formed but changed form: a tuple where callers "
        "read fields, or fields where callers unpack"
    )


@pytest.mark.parametrize(
    "name", sorted(name for name, case in CASES.items() if isinstance(case, Abstract))
)
def test_a_row_called_abstract_is_abstract(name: str) -> None:
    """The one kind of row that is not executed is checked against the class:
    the method is abstract and the class cannot be instantiated to call it."""
    case = CASES[name]
    assert isinstance(case, Abstract)
    assert getattr(getattr(case.owner, case.method), "__isabstractmethod__", False), name
    assert inspect.isabstract(case.owner), name


# ---------------------------------------------------------------------------
# The gate against itself: each hole of issue #442, planted and refused.
# ---------------------------------------------------------------------------


def test_discovery_finds_a_function_whatever_its_name_begins_or_ends_with(
    tmp_path: Path,
) -> None:
    """``generate_other_keypair`` was exempt by prefix, ``*_keypair_from_seed``
    by suffix.  Both are found, as functions and as methods; private ones and
    names without the word are not."""
    package = tmp_path / "pkg"
    (package / "sub").mkdir(parents=True)
    (package / "mod.py").write_text(
        "def generate_other_keypair():\n    return (b's', b'p')\n"
        "def native_other_keypair_from_seed(seed):\n    return (b's', b'p')\n"
        "async def fetch_keypair():\n    return (b's', b'p')\n"
        "def _private_keypair():\n    return None\n"
        "def unrelated():\n    return None\n"
        "class Provider:\n"
        "    def generate_keypair(self):\n        return None\n"
        "    def _keypair_helper(self):\n        return None\n"
        "class _Hidden:\n"
        "    def generate_keypair(self):\n        return None\n",
        encoding="utf-8",
    )
    (package / "sub" / "deep.py").write_text(
        "def KeyPair_from_bytes(raw):\n    return raw\n", encoding="utf-8"
    )
    found = discover(package)
    assert found == {
        "mod.generate_other_keypair",
        "mod.native_other_keypair_from_seed",
        "mod.fetch_keypair",
        "mod.Provider.generate_keypair",
        "sub.deep.KeyPair_from_bytes",
    }
    unregistered, stale = coverage_gaps(found | set(CASES), set(CASES))
    assert unregistered == sorted(found) and stale == []
    assert coverage_gaps(set(CASES) - {"pqc_backends.native_x25519_keypair"}, set(CASES)) == (
        [],
        ["pqc_backends.native_x25519_keypair"],
    )


@needs_native
@pytest.mark.parametrize("call", CALLS)
def test_the_same_keypair_secret_first_is_refused(call: Call) -> None:
    """Every row's proof, against the defect it exists for.

    The halves each function really returned, handed to the judgement the
    wrong way round in both forms: as a ``(secret, public)`` tuple, and as a
    dataclass whose ``public_key`` field holds the secret.
    """
    returned = call.make()
    prove = call.prove()
    if isinstance(returned, tuple):
        public, secret = returned
    else:
        public = returned.public_key
        secret = getattr(returned, "secret_key", None) or returned.private_key
    with pytest.raises(_REFUSALS):
        _judge((secret, public), prove)
    with pytest.raises(_REFUSALS):
        _judge(_Buffers(public_key=secret, secret_key=public), prove)
    # And the right way round is accepted in both forms, so the two refusals
    # above are about the order and not about the wrapper.
    assert _judge((public, secret), prove) == "tuple"
    assert _judge(_Buffers(public_key=public, secret_key=secret), prove) == "named"


def test_the_judgement_refuses_what_is_neither_form() -> None:
    """A triple, a mapping, a positional container, a dataclass that iterates,
    one with no public name, and a proof that cannot tell the halves apart."""

    def accept(public: Any, secret: Any) -> None:
        assert public == b"p" and secret == b"s"

    assert _judge((b"p", b"s"), accept) == "tuple"

    @dataclasses.dataclass
    class Iterable:
        public_key: bytes
        secret_key: bytes

        def __iter__(self) -> Any:
            return iter((self.secret_key, self.public_key))

    @dataclasses.dataclass
    class Unnamed:
        first: bytes
        second: bytes

    @dataclasses.dataclass
    class TwoSecrets:
        public_key: bytes
        secret_key: bytes
        private_key: bytes

    for wrong in (
        (b"p", b"s", b"x"),
        [b"p", b"s"],
        {"public_key": b"p", "secret_key": b"s"},
        Iterable(b"p", b"s"),
        Unnamed(b"p", b"s"),
        TwoSecrets(b"p", b"s", b"s"),
        _Buffers,
    ):
        with pytest.raises(AssertionError):
            _judge(wrong, accept)
    with pytest.raises(AssertionError, match="same bytes"):
        _judge((b"p", b"p"), accept)
    with pytest.raises(AssertionError, match="proves nothing"):
        _judge((b"p", b"s"), lambda public, secret: None)
