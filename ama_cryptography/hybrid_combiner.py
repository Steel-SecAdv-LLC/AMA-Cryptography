#!/usr/bin/env python3
# Copyright (C) 2025-2026 Steel Security Advisors LLC
# SPDX-License-Identifier: Apache-2.0
"""
AMA Cryptography - Hybrid Key Combiner
==========================================

Binding construction for hybrid KEM (classical + PQC) shared secrets
using the existing native HKDF-SHA3-256 implementation.

Follows the dual-PRF combiner approach from:
    Bindel, Brendel, Fischlin, Goncalves, Stebila.
    "Hybrid Key Encapsulation Mechanisms and Authenticated Key Exchange"
    (PQCrypto 2019 / IACR ePrint 2018/903)

The claim is that the combined KEM is IND-CCA2 if EITHER component is,
under the assumption that HMAC-SHA3-256 is a dual PRF -- the published
argument, applied informally to this encoding and not independently
reviewed.  The exact claim and where it stops are in docs/DESIGN_NOTES.md
section 5.2.

What "either" covers.  Every classical component AMA pairs here is an
elliptic-curve Diffie-Hellman (X25519, or ECDH on P-384), and none of them
survives a cryptographically relevant quantum computer.  Against that
adversary the combined secret therefore rests on the post-quantum component
alone: the classical half hedges a CLASSICAL failure of the post-quantum
KEM, and is not a second post-quantum assumption.

Construction (length-prefixed encoding for domain separation)::

    combined_ss = HKDF-SHA3-256(
        salt = len(classical_ct) || classical_ct || len(pqc_ct) || pqc_ct,
        ikm  = classical_ss || pqc_ss,
        info = label || component_count(2)
                     || len(classical_pk) || classical_pk
                     || len(pqc_pk) || pqc_pk,
        len  = 32
    )

The length-prefixed ciphertext binding in the salt prevents
mix-and-match and component stripping attacks.

Design decision: This module uses an HKDF-SHA3-256 (RFC 5869) combiner and
nothing else.  Its security argument is a published one (Bindel et al.) and
it is auditable against published specifications; that argument is not a
proof of this module's exact encoding (docs/DESIGN_NOTES.md section 5.2).
The package has no other KEM combiner, and INVARIANT-19 keeps one out of the
production path unless a cryptographic review approves it.

Organization: Steel Security Advisors LLC
Author/Inventor: Andrew E. A.
Version: 5.0.0
"""

import ctypes
import hashlib
import logging
import struct
from dataclasses import dataclass
from typing import Any, ClassVar, List, Tuple, Union

from ama_cryptography._module_state import check_crypto_permitted

# FIPS 140-3 §4.9.2 output inhibition — combine()/encapsulate_hybrid()/
# decapsulate_hybrid() derive shared secrets and must refuse in the error state.
from ama_cryptography._secret_material import (
    SecretMaterial,
    constant_time_equality,
    zeroize,
)

logger = logging.getLogger(__name__)

# Default label for domain separation in hybrid HKDF
_HYBRID_LABEL = b"ama-hybrid-kem-v2"

# Upper bounds for KEM encapsulation/decapsulation output validation.
# These are generous limits — any legitimate KEM produces much smaller
# outputs — but prevent multi-GB allocation from attacker-controlled input.
_MAX_CT_BYTES = 8192  # generous upper bound for any KEM ciphertext
_MAX_SS_BYTES = 256  # generous upper bound for any shared secret


def _check_component_secret(label: str, ss: Any, type_refusal: str) -> None:
    if not isinstance(ss, (bytes, bytearray)):
        raise TypeError(f"{label} {type_refusal}")
    if len(ss) == 0:
        raise ValueError(f"{label} shared secret is empty")
    if len(ss) > _MAX_SS_BYTES:
        raise ValueError(f"{label} shared secret too large ({len(ss)} > {_MAX_SS_BYTES})")


def _check_component_ciphertext(label: str, ct: Any) -> None:
    if not isinstance(ct, bytes):
        raise TypeError(f"{label} encapsulate must return (bytes, bytes or bytearray)")
    if len(ct) == 0:
        raise ValueError(f"{label} ciphertext is empty")
    if len(ct) > _MAX_CT_BYTES:
        raise ValueError(f"{label} ciphertext too large ({len(ct)} > {_MAX_CT_BYTES})")


@constant_time_equality()
@dataclass
class HybridEncapsulation(SecretMaterial):
    """
    Result of a hybrid KEM encapsulation.

    Contains both component ciphertexts/secrets and the combined shared secret.

    Attributes:
        combined_secret: The binding-combined shared secret (32 bytes)
        classical_ciphertext: Classical KEM ciphertext (e.g., X25519 ephemeral public key)
        pqc_ciphertext: PQC KEM ciphertext (e.g., Kyber-1024 ciphertext, 1568 bytes)
        classical_shared_secret: Raw classical shared secret (before combination)
        pqc_shared_secret: Raw PQC shared secret (before combination)
    """

    _SECRET_ATTRS: ClassVar[Tuple[str, ...]] = (
        "combined_secret",
        "classical_shared_secret",
        "pqc_shared_secret",
    )

    combined_secret: Union[bytes, bytearray]
    classical_ciphertext: bytes
    pqc_ciphertext: bytes
    classical_shared_secret: Union[bytes, bytearray]
    pqc_shared_secret: Union[bytes, bytearray]

    def __post_init__(self) -> None:
        self._adopt_secrets()


class HybridCombiner:
    """
    Combines classical and PQC shared secrets via binding HKDF construction.

    Requires the native C HKDF-SHA3-256 (ama_hkdf) backend.  If the native
    library is unavailable, combine() raises RuntimeError per INVARIANT-7
    (no cryptographic fallbacks).  The _hkdf_python static method remains
    available for direct unit testing of the HKDF construction only.

    The combiner is algorithm-agnostic: it accepts raw shared secrets and
    ciphertexts from any classical + PQC KEM pair.

    Security properties:
        - IND-CCA2 secure if either component KEM is IND-CCA2
        - Ciphertext binding prevents substitution attacks
        - Public key binding provides full context binding
        - Domain-separated via configurable label
    """

    def __init__(
        self,
        native_lib: Any = None,
        label: bytes = _HYBRID_LABEL,
    ) -> None:
        """
        Args:
            native_lib: Pre-loaded ctypes CDLL of libama_cryptography
                        (auto-detected from pqc_backends if None)
            label: Domain separation label for HKDF info field
        """
        self.label = label
        self._native_lib = native_lib
        self._has_native = False

        if self._native_lib is None:
            self._native_lib = self._try_load_native()

        if self._native_lib is not None:
            self._has_native = self._setup_hkdf_ctypes(self._native_lib)

    @staticmethod
    def _try_load_native() -> Any:
        """Attempt to load the native library via pqc_backends."""
        try:
            from ama_cryptography.pqc_backends import _native_lib

            return _native_lib
        except (ImportError, AttributeError):
            return None

    @staticmethod
    def _setup_hkdf_ctypes(lib: Any) -> bool:
        """Configure ctypes for ama_hkdf. Returns True on success."""
        try:
            lib.ama_hkdf.argtypes = [
                ctypes.c_void_p,
                ctypes.c_size_t,  # salt, salt_len
                ctypes.c_void_p,
                ctypes.c_size_t,  # ikm, ikm_len
                ctypes.c_void_p,
                ctypes.c_size_t,  # info, info_len
                ctypes.c_void_p,
                ctypes.c_size_t,  # okm, okm_len
            ]
            lib.ama_hkdf.restype = ctypes.c_int
            return True
        except AttributeError:
            return False

    def combine(
        self,
        classical_ss: Union[bytes, bytearray],
        pqc_ss: Union[bytes, bytearray],
        classical_ct: bytes,
        pqc_ct: bytes,
        classical_pk: bytes = b"",
        pqc_pk: bytes = b"",
        output_len: int = 32,
    ) -> bytearray:
        """
        Combine two shared secrets via binding HKDF.

        Args:
            classical_ss: Classical KEM shared secret
            pqc_ss: PQC KEM shared secret
            classical_ct: Classical KEM ciphertext (bound in salt)
            pqc_ct: PQC KEM ciphertext (bound in salt)
            classical_pk: Classical public key (bound in info, optional)
            pqc_pk: PQC public key (bound in info, optional)
            output_len: Desired output length (default 32)

        Returns:
            Combined shared secret of output_len bytes, in a wipeable
            ``bytearray`` (INVARIANT-6)

        The construction uses length-prefixed encoding to provide
        unambiguous domain separation and prevent component stripping::

            salt = len(classical_ct) || classical_ct || len(pqc_ct) || pqc_ct
            ikm  = classical_ss || pqc_ss
            info = label || component_count(2) || len(classical_pk) || classical_pk
                        || len(pqc_pk) || pqc_pk
            output = HKDF(salt, ikm, info, output_len)

        Contract — this is the low-level transcript primitive.  It performs no
        length validation *by design*: :meth:`encapsulate_hybrid` /
        :meth:`decapsulate_hybrid` reject empty and over-long components before
        calling it, and the edge-case suite pins that this method itself stays
        permissive (empty, oversized, and mismatched inputs all return a valid
        digest rather than raising).  The two shared secrets enter the IKM by
        bare concatenation (``ikm = classical_ss || pqc_ss``), which is mandated
        by INVARIANT-19 and is unambiguous *only* when each secret has a fixed
        width: every KEM AMA pairs here emits a fixed-width secret (32 bytes for
        X25519 and for ML-KEM, 48 for ECDH on P-384), so the split point is
        well-defined for every production caller, and each suite binds its own
        label into ``info``.  The ciphertexts and public keys, which are *not*
        fixed-width, are length-prefixed in ``salt`` and ``info`` precisely
        because concatenation alone would be ambiguous for them.  A caller
        wiring :meth:`combine` to variable-length secrets outside the two
        wrappers owns fixing each secret's width — do not length-prefix the IKM
        here, as that would change the transcript and break INVARIANT-19's
        pinned vectors.
        """
        # FIPS 140-3 §4.9.2: this derives a shared secret via native HKDF and
        # must not run while the module is in the error state.  combine()
        # reaches the native library indirectly through _hkdf_native, so the
        # AST error-state gate cannot see it; the guard is placed directly here
        # and the refusal is pinned behaviourally by tests/test_post_failclosed.py.
        check_crypto_permitted()
        # SECURITY FIX (audit finding C6): Use length-prefixed encoding
        # for all variable-length components.  This prevents component
        # stripping / substitution attacks where an attacker manipulates
        # boundaries between classical and PQC ciphertexts or public keys.
        salt = (
            struct.pack(">I", len(classical_ct))
            + classical_ct
            + struct.pack(">I", len(pqc_ct))
            + pqc_ct
        )
        # The IKM is both shared secrets.  Concatenating them minted an
        # immutable bytes holding both that nothing could wipe; it is
        # assembled in a bytearray instead and zeroed once HKDF has run.
        ikm = bytearray(len(classical_ss) + len(pqc_ss))
        ikm[: len(classical_ss)] = classical_ss
        ikm[len(classical_ss) :] = pqc_ss
        # Component count (2) is bound to prevent downgrade to single-component
        info = (
            self.label
            + struct.pack(">B", 2)  # component_count: always 2 for hybrid
            + struct.pack(">I", len(classical_pk))
            + classical_pk
            + struct.pack(">I", len(pqc_pk))
            + pqc_pk
        )

        try:
            if self._has_native:
                return self._hkdf_native(salt, ikm, info, output_len)
        finally:
            memoryview(ikm)[:] = bytes(len(ikm))
        # INVARIANT-7: No cryptographic fallbacks, ever.
        # The Python HKDF is NOT constant-time and MUST NOT be used for
        # secret-dependent key combination.  The _hkdf_python static method
        # remains in the class for direct unit testing of the HKDF construction
        # (see TestHKDFEdgeCases), but combine() refuses to use it.
        raise RuntimeError(
            "INVARIANT-7: Native HKDF-SHA3-256 (ama_hkdf) is unavailable. "
            "The Python fallback is not constant-time and MUST NOT be used "
            "for cryptographic key combination.  Build the native C library: "
            "cmake -B build -DAMA_USE_NATIVE_PQC=ON && cmake --build build"
        )

    def _hkdf_native(
        self, salt: bytes, ikm: Union[bytes, bytearray], info: bytes, okm_len: int
    ) -> bytearray:
        """HKDF via native C ama_hkdf (HMAC-SHA3-256).

        A ``bytearray`` IKM is lent to C in place, never copied.  The combined
        secret is returned in a wipeable ``bytearray`` and the ctypes output
        buffer is zeroed on every path.
        """
        okm_buf = ctypes.create_string_buffer(okm_len)
        ikm_arg = (
            (ctypes.c_char * len(ikm)).from_buffer(ikm)
            if isinstance(ikm, bytearray) and ikm
            else ikm
        )
        try:
            rc = self._native_lib.ama_hkdf(
                salt,
                ctypes.c_size_t(len(salt)),
                ikm_arg,
                ctypes.c_size_t(len(ikm)),
                info,
                ctypes.c_size_t(len(info)),
                okm_buf,
                ctypes.c_size_t(okm_len),
            )
            if rc != 0:
                raise RuntimeError(f"Native HKDF failed with error code {rc}")
            return bytearray(memoryview(okm_buf)[:okm_len])
        finally:
            ctypes.memset(okm_buf, 0, okm_len)

    @staticmethod
    def _hkdf_python(
        salt: bytes,
        ikm: bytes,
        info: bytes,
        okm_len: int,
        *,
        _test_only_allow_python: bool = False,
    ) -> bytes:
        """Internal test-only HKDF reference. Hard-disabled by default.

        This method is reserved for direct unit testing of the HKDF-SHA3-256
        construction (RFC 5869) against the native C backend.  Production
        code MUST NOT call it: the implementation is in pure Python and is
        not constant-time, so it leaks bit-pattern timing for the IKM and
        salt.  ``combine()`` enforces INVARIANT-7 by raising if the native
        backend is unavailable; this method enforces the same invariant
        directly so that an accidental call from any code path (production
        or otherwise) fails closed.

        To use from a unit test, pass the explicit keyword-only opt-in:

            HybridCombiner._hkdf_python(
                salt, ikm, info, okm_len, _test_only_allow_python=True
            )

        Raises:
            RuntimeError: If ``_test_only_allow_python`` is not set to
                ``True``.  This is a deliberate hard failure — the
                production code path forbids any pure-Python KDF, and
                the test-only contract is made explicit at the call site.

        Matches the native C ama_hkdf (HMAC-SHA3-256, RFC 5869).
        SHA3-256 block size (rate) = 136 bytes, digest size = 32 bytes.
        """
        if not _test_only_allow_python:
            raise RuntimeError(
                "INVARIANT-7: HybridCombiner._hkdf_python is a test-only "
                "reference implementation and is disabled by default.  "
                "Production code MUST use the native C HKDF backend "
                "(ama_hkdf).  Tests opt in via the explicit keyword-only "
                "_test_only_allow_python=True flag."
            )
        hash_len = 32  # SHA3-256 digest size
        block_size = 136  # SHA3-256 rate (Keccak sponge rate for SHA3-256)

        def _hmac_sha3_256(key: bytes, data: bytes) -> bytes:
            """HMAC-SHA3-256 per RFC 2104, using SHA3-256 as H."""
            # If key > block_size, hash it first
            if len(key) > block_size:
                key = hashlib.sha3_256(key).digest()
            # Pad key to block_size
            key_padded = key + b"\x00" * (block_size - len(key))
            # ipad / opad
            ipad = bytes(b ^ 0x36 for b in key_padded)
            opad = bytes(b ^ 0x5C for b in key_padded)
            # inner = SHA3-256(ipad || data)
            inner = hashlib.sha3_256(ipad + data).digest()
            # outer = SHA3-256(opad || inner)
            return hashlib.sha3_256(opad + inner).digest()

        # Extract: PRK = HMAC-SHA3-256(salt, IKM)
        if not salt:
            salt = b"\x00" * hash_len
        prk = _hmac_sha3_256(salt, ikm)

        # Expand: OKM = T(1) || T(2) || ... truncated to okm_len
        n = (okm_len + hash_len - 1) // hash_len
        if n > 255:
            raise ValueError("HKDF output length exceeds maximum (255 * hash_len)")

        okm_parts: List[bytes] = []
        t_prev = b""
        for i in range(1, n + 1):
            t_prev = _hmac_sha3_256(prk, t_prev + info + bytes([i]))
            okm_parts.append(t_prev)

        return b"".join(okm_parts)[:okm_len]

    def encapsulate_hybrid(
        self,
        classical_encapsulate: Any,
        pqc_encapsulate: Any,
        classical_pk: bytes,
        pqc_pk: bytes,
    ) -> HybridEncapsulation:
        """
        Perform full hybrid encapsulation.

        Calls both classical and PQC encapsulation functions, then combines
        the shared secrets via the binding construction.

        Args:
            classical_encapsulate: Callable(pk) -> (ciphertext, shared_secret)
            pqc_encapsulate: Callable(pk) -> (ciphertext, shared_secret)
            classical_pk: Classical public key
            pqc_pk: PQC public key

        Returns:
            HybridEncapsulation with combined secret and component data

        Ownership: the shared secrets the two callables return are this
        method's.  If anything after them raises, each one that is a
        ``bytearray`` is zeroed, as is the combined secret; on success the
        returned container holds them.  A callable must therefore return a
        fresh secret -- every KEM in this library does -- and not a buffer it
        keeps using (INVARIANT-6).
        """
        check_crypto_permitted()  # FIPS 140-3 §4.9.2: no output in the ERROR state
        # Zeroed, not "released if unshared": PR #415 first decided ownership
        # by reference count, which CPython 3.14 makes depend on where the
        # count is read (it borrows some loads and not others), so inside this
        # handler the count read high and nothing was zeroed.  Ownership is the
        # contract stated above instead.
        classical_ss: Any = None
        pqc_ss: Any = None
        combined: Any = None
        try:
            classical_ct, classical_ss = classical_encapsulate(classical_pk)
            pqc_ct, pqc_ss = pqc_encapsulate(pqc_pk)

            # SECURITY FIX: Validate encapsulation outputs to prevent injection
            # of zero-length secrets, oversized ciphertexts, or non-bytes types
            # that could cause downstream key compromise or DoS (audit finding
            # H4).
            _check_component_ciphertext("Classical", classical_ct)
            _check_component_ciphertext("PQC", pqc_ct)
            _check_component_secret(
                "Classical", classical_ss, "encapsulate must return (bytes, bytes or bytearray)"
            )
            _check_component_secret(
                "PQC", pqc_ss, "encapsulate must return (bytes, bytes or bytearray)"
            )

            combined = self.combine(
                classical_ss=classical_ss,
                pqc_ss=pqc_ss,
                classical_ct=classical_ct,
                pqc_ct=pqc_ct,
                classical_pk=classical_pk,
                pqc_pk=pqc_pk,
            )

            return HybridEncapsulation(
                combined_secret=combined,
                classical_ciphertext=classical_ct,
                pqc_ciphertext=pqc_ct,
                classical_shared_secret=classical_ss,
                pqc_shared_secret=pqc_ss,
            )
        except BaseException:
            zeroize(classical_ss)
            zeroize(pqc_ss)
            zeroize(combined)
            raise

    def decapsulate_hybrid(
        self,
        classical_decapsulate: Any,
        pqc_decapsulate: Any,
        classical_ct: bytes,
        pqc_ct: bytes,
        classical_sk: Union[bytes, bytearray],
        pqc_sk: Union[bytes, bytearray],
        classical_pk: bytes = b"",
        pqc_pk: bytes = b"",
    ) -> bytearray:
        """
        Perform full hybrid decapsulation.

        Calls both classical and PQC decapsulation functions, then combines
        the recovered shared secrets via the same binding construction.

        Args:
            classical_decapsulate: Callable(ct, sk) -> shared_secret
            pqc_decapsulate: Callable(ct, sk) -> shared_secret
            classical_ct: Classical ciphertext
            pqc_ct: PQC ciphertext
            classical_sk: Classical secret key
            pqc_sk: PQC secret key
            classical_pk: Classical public key (for info binding)
            pqc_pk: PQC public key (for info binding)

        Returns:
            Combined shared secret (must match encapsulate output), in a
            wipeable ``bytearray``.

        Ownership: the shared secrets the two callables return are this
        method's, consumed by the combination.  Each one that is a
        ``bytearray`` is zeroed when this returns or raises, so a callable
        must return a fresh secret -- every KEM in this library does -- and
        not a buffer it keeps using (INVARIANT-6).
        """
        check_crypto_permitted()  # FIPS 140-3 §4.9.2: no output in the ERROR state
        # The guard starts before the first component exists: a raising second
        # decapsulator dropped the first secret intact (PR #415 review).
        classical_ss: Any = None
        pqc_ss: Any = None
        try:
            classical_ss = classical_decapsulate(classical_ct, classical_sk)
            pqc_ss = pqc_decapsulate(pqc_ct, pqc_sk)

            # SECURITY FIX: Validate decapsulation outputs (audit finding H4).
            # Same validation as encapsulate_hybrid — a buggy or
            # attacker-controlled decapsulate callable could return empty,
            # non-bytes, or oversized values.
            _check_component_secret(
                "Classical", classical_ss, "decapsulate must return bytes or bytearray"
            )
            _check_component_secret("PQC", pqc_ss, "decapsulate must return bytes or bytearray")
            return self.combine(
                classical_ss=classical_ss,
                pqc_ss=pqc_ss,
                classical_ct=classical_ct,
                pqc_ct=pqc_ct,
                classical_pk=classical_pk,
                pqc_pk=pqc_pk,
            )
        finally:
            zeroize(classical_ss)
            zeroize(pqc_ss)
