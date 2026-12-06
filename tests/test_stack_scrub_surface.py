# Copyright (C) 2025-2026 Steel Security Advisors LLC
# SPDX-License-Identifier: Apache-2.0
"""Every exported function is accounted for by the stack-scrub structure.

``tests/c/test_stack_scrub.c`` measures what a call leaves on the stack, one
row per entry point.  A measurement says nothing about an entry point that has
no row, and nothing at all on a host where the harness does not run.  This
file reads the same structure from the sources, where it can be read on every
host:

* **Classified.**  An export is a scrubbed entry point (its exit clears the
  stack below it), or it has a row of its own in the harness (the leaf
  helpers, and the forwarders: four generic entry points, named, and every
  export that is one call of a scrubbed one), or it is on the inventory below
  of functions that take no secret, with the reason.  Nothing is on two
  lists and the inventory names nothing that is not exported, so a new export
  is a failure here until it has been put somewhere.
* **Shaped.**  A scrubbed entry point is the two functions
  ``src/c/internal/ama_stack_wipe.h`` describes and nothing more: it calls an
  implementation that is never inlined, clears the stack, and returns what the
  implementation returned.  A statement added to the exported half is a value
  in the one frame nothing clears.
* **Held to its family.**  Each scrubbed entry point has a row in the harness
  that calls it and names the depth family its exit clears.
* **Cleared once.**  Code under ``src/c`` does not name a scrubbed entry
  point: it calls the inner function ``src/c/internal/ama_scrubbed_inner.h``
  declares, which is the same work with nothing cleared, because the entry
  point it runs under clears the whole depth.  The forwarders are the
  exception, and hybrid signing, which is built from two entry points.  Each
  inner function is declared there, kept out of the export table, and reached
  from its entry point through an implementation half that does nothing else.
* **Coherent.**  Both columns of the depth table give every family a depth,
  the unoptimised one never the shallower; every depth has exactly one frame
  function, declared, defined, kept out of the export table and measured by
  ``tests/c/test_stack_wipe_coverage.c``.

The inventory is a classification, not an exemption: the functions on it are
outside the rule because of what they are given, and each group says what
that is.  It was written by reading each prototype's documentation in
``include/ama_cryptography.h`` (2026-11-10).
"""

from __future__ import annotations

import importlib.util
import re
import sys
from pathlib import Path
from types import ModuleType

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
C_ROOT = REPO_ROOT / "src" / "c"
WIPE_HEADER = C_ROOT / "internal" / "ama_stack_wipe.h"
CONSTTIME = C_ROOT / "ama_consttime.c"
#: The wipe of a cl.exe x64 build, which takes none of it from ``CONSTTIME``.
WIPE_MASM = C_ROOT / "ama_stack_wipe_win64.asm"
PUBLIC_HEADER = REPO_ROOT / "include" / "ama_cryptography.h"
EXPORT_MAP = REPO_ROOT / "cmake" / "ama_exports.map"
INNER_HEADER = C_ROOT / "internal" / "ama_scrubbed_inner.h"
HARNESS = REPO_ROOT / "tests" / "c" / "test_stack_scrub.c"
HARNESS_BUILD = REPO_ROOT / "tests" / "c" / "stack_scrub_build.h"
COVERAGE = REPO_ROOT / "tests" / "c" / "test_stack_wipe_coverage.c"

#: The depth of the exported ``ama_secure_stack_wipe()``; not a family.
EXPORTED_WIPE = "EXPORTED_WIPE"

#: The generic entry points of ``src/c/ama_core.c``.  They have rows that name
#: a family's depth and no wipe of their own, because they keep nothing of
#: their own: each hands its caller's pointers to an entry point that clears
#: (``ama_sign``'s hybrid branch through a pair inside it).  Named, so that an
#: entry point that loses its wipe is not taken for one of them.  The other
#: kind of forwarder needs no name: an export whose whole body is one call of
#: a scrubbed entry point (:func:`plain_forwards`), which is what the
#: ``ama_kyber_*`` and ``ama_dilithium_*`` names are to ``ama_ml_kem_*`` and
#: ``ama_ml_dsa_*``.  Those cleared their stack too until the instruction
#: counts showed each call zeroing its depth twice.
GENERIC_FORWARDERS = frozenset(
    {"ama_keypair_generate", "ama_sign", "ama_kem_encapsulate", "ama_kem_decapsulate"}
)

#: The one function that is no export and still calls scrubbed entry points.
#: Hybrid signing is an Ed25519 signature and an ML-DSA one; each of those
#: entry points clears its own depth, and the pair around them clears only
#: what it wrote outside them (the ``HYBRID`` depth, 2 KiB, where an inner
#: call of ML-DSA signing would make it 172).
NESTS_BY_DESIGN = frozenset({"hybrid_sign_body"})

#: Exports that take no secret and leave none, by what they are given.
NO_SECRET: dict[str, tuple[str, ...]] = {
    "verification: a public key, a message and a signature or share": (
        "ama_dilithium_verify",
        "ama_dilithium_verify_ctx",
        "ama_ed25519_batch_verify",
        "ama_ed25519_verify",
        "ama_frost_aggregate",
        "ama_frost_verify_share",
        "ama_hss_verify",
        "ama_lms_verify",
        "ama_ml_dsa_verify_ctx",
        "ama_ml_kem_pubkey_check",
        "ama_nistp_ecdsa_verify",
        "ama_nistp_ecdsa_verify_ex",
        "ama_nistp_ecdsa_verify_raw",
        "ama_nistp_ecdsa_verify_raw_ex",
        "ama_nistp_pubkey_validate",
        "ama_secp256k1_ecdsa_verify",
        "ama_secp256k1_ecdsa_verify_ex",
        "ama_slhdsa_verify",
        "ama_sphincs_verify",
        "ama_sphincs_verify_ctx",
        "ama_verify",
    ),
    "arithmetic documented as public-only, and the NTT benchmark surface": (
        "ama_dilithium_invntt_bench",
        "ama_dilithium_ntt_bench",
        "ama_ed25519_double_scalarmult_public",
        "ama_ed25519_point_add",
        "ama_ed25519_scalarmult_public",
    ),
    "encodings, sizes and names of public values": (
        "ama_agent_binding_encode",
        "ama_agent_binding_init",
        "ama_base64_encoded_len",
        "ama_hss_pubkey_levels",
        "ama_lms_pubkey_params",
        "ama_lms_signature_length",
        "ama_ml_dsa_param_set_name",
        "ama_ml_dsa_public_key_bytes",
        "ama_ml_dsa_secret_key_bytes",
        "ama_ml_dsa_signature_bytes",
        "ama_ml_kem_ciphertext_bytes",
        "ama_ml_kem_param_set_name",
        "ama_ml_kem_public_key_bytes",
        "ama_ml_kem_secret_key_bytes",
        "ama_nistp_curve_name",
        "ama_nistp_field_bytes",
        "ama_nistp_point_decode",
        "ama_nistp_point_encode",
        "ama_nistp_pubkey_bytes",
        "ama_nistp_sig_der_max_len",
        "ama_nistp_sig_der_to_raw",
        "ama_nistp_sig_raw_to_der",
        "ama_secp256k1_pubkey_decompress",
    ),
    "dispatch, build facts and diagnostics": (
        "ama_aes_gcm_active_backend",
        "ama_ct_hw_mode_control",
        "ama_ct_hw_mode_enable",
        "ama_ct_hw_mode_status",
        "ama_dilithium_invntt_bench_last_dispatch_get",
        "ama_dilithium_invntt_dispatch_slot_wired",
        "ama_dilithium_ntt_bench_last_dispatch_get",
        "ama_dilithium_ntt_dispatch_slot_wired",
        "ama_dispatch_active_slot",
        "ama_dispatch_init",
        "ama_dispatch_table_is_sealed",
        "ama_ed25519_active_backend",
        "ama_ed25519_active_fold",
        "ama_ed25519_set_avx2_fold_override",
        "ama_ed25519_set_mulx_override",
        "ama_get_dispatch_info",
        "ama_get_dispatch_table",
        "ama_impl_level_name",
        "ama_integrity_trust_anchor_pubkey_hex",
        "ama_lms_signing_available",
        "ama_print_dispatch_info",
        "ama_version_number",
        "ama_version_string",
        "ama_x25519_field_path",
        "ama_x25519_get_mulx_override",
        "ama_x25519_set_mulx_override",
    ),
    "state set up or released, given no input to absorb": (
        "ama_context_free",
        "ama_context_init",
        "ama_sha3_512_init",
        "ama_sha3_init",
        "ama_shake128_inc_init",
        "ama_shake256_inc_init",
    ),
    "memory utilities: they are given an address, not its contents": (
        "ama_secure_alloc",
        "ama_secure_free",
        "ama_secure_mlock",
        "ama_secure_munlock",
    ),
    "the operating system writes the output into the caller's buffer": ("ama_random_bytes",),
}


def _load_tool(name: str) -> ModuleType:
    """A gate script under ``tools/``, loaded by path (``tools`` is no package)."""
    path = REPO_ROOT / "tools" / f"{name}.py"
    spec = importlib.util.spec_from_file_location(f"_stack_scrub_surface_{name}", path)
    assert spec is not None and spec.loader is not None, path
    module = importlib.util.module_from_spec(spec)
    sys.modules.setdefault(spec.name, module)
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def exports() -> frozenset[str]:
    """The declared ABI: ``AMA_API`` in an installed header, not localised."""
    declared: frozenset[str] = _load_tool("check_export_allowlist").declared_abi(REPO_ROOT)
    return declared


def depth_columns() -> tuple[dict[str, int], dict[str, int]]:
    """The header's two depth tables: (optimised, unoptimised)."""
    text = WIPE_HEADER.read_text(encoding="utf-8")
    table = text.split("#if AMA_SCRUB_OPTIMISED_BUILD\n", 1)[1]
    optimised, rest = table.split("#else\n", 1)
    unoptimised = rest.split("#endif\n", 1)[0]
    row = re.compile(r"^#define AMA_SCRUB_([A-Z0-9_]+)_BYTES (\S+)$", re.MULTILINE)
    columns = []
    for block in (optimised, unoptimised):
        lines = [line for line in block.splitlines() if line.strip()]
        found = row.findall(block)
        assert len(found) == len(lines), "a line of the depth table is not a depth"
        assert all(value.isdigit() for _, value in found), found
        columns.append({family: int(value) for family, value in found})
    return columns[0], columns[1]


def _enclosing_function(lines: list[str], index: int) -> str:
    """The function a line belongs to: the nearest definition header above it."""
    for line in reversed(lines[:index]):
        if line and not line[0].isspace() and not line.startswith(("/", "*", "#", "{", "}")):
            match = re.search(r"\b(\w+)\s*\(", line)
            if match:
                return match.group(1)
    raise AssertionError(f"no function above line {index + 1}")


def wipe_sites() -> dict[str, list[tuple[str, str]]]:
    """function -> [(file, depth name)] for every AMA_STACK_WIPE_BELOW use."""
    use = re.compile(r"AMA_STACK_WIPE_BELOW\(AMA_SCRUB_([A-Z0-9_]+)_BYTES\)")
    sites: dict[str, list[tuple[str, str]]] = {}
    total = 0
    for source in sorted(C_ROOT.rglob("*.c")):
        text = source.read_text(encoding="utf-8")
        lines = text.splitlines()
        for index, line in enumerate(lines):
            match = use.search(line)
            if match:
                sites.setdefault(_enclosing_function(lines, index), []).append(
                    (source.name, match.group(1))
                )
        # "AMA_STACK_WIPE_BELOW()" is how the comments name the macro.
        total += len(re.findall(r"AMA_STACK_WIPE_BELOW\((?!\))", text))
    assert total == sum(
        len(found) for found in sites.values()
    ), "an AMA_STACK_WIPE_BELOW use does not name an AMA_SCRUB_*_BYTES depth"
    return sites


def plain_forwards() -> dict[str, str]:
    """export -> the one function it calls, for exports that do nothing else."""
    shape = re.compile(
        r"^AMA_API [\w \*]+?\b(ama_\w+)\([^;{}]*\)\s*\{\n"
        r"\s+return (ama_\w+)\([^;{}]*\);\n"
        r"\}\n",
        re.MULTILINE,
    )
    forwards: dict[str, str] = {}
    for source in sorted(C_ROOT.rglob("*.c")):
        for name, callee in shape.findall(source.read_text(encoding="utf-8")):
            forwards[name] = callee
    return forwards


def _code(text: str) -> str:
    """C source with comments and string literals blanked, positions kept."""

    def spaces(match: re.Match[str]) -> str:
        return re.sub(r"[^\n]", " ", match.group(0))

    text = re.sub(r"/\*.*?\*/", spaces, text, flags=re.DOTALL)
    text = re.sub(r"//[^\n]*", spaces, text)
    return re.sub(r'"(?:\\.|[^"\\\n])*"', spaces, text)


def mentions_of_scrubbed_entry_points(exports: frozenset[str]) -> list[tuple[str, int, str, str]]:
    """(file, line, entry point, where) for each use of one in ``src/c`` code.

    A use is the name anywhere but at the start of its own declaration or
    definition: a call, a function pointer, or a macro that expands to either
    (``where`` is then ``#define``).
    """
    scrubbed = sorted(n for n in wipe_sites() if n in exports and n != "ama_secure_stack_wipe")
    name = re.compile(
        r"(?<![A-Za-z0-9_])(" + "|".join(map(re.escape, scrubbed)) + r")(?![A-Za-z0-9_])"
    )
    found = []
    for source in sorted([*C_ROOT.rglob("*.c"), *C_ROOT.rglob("*.h")]):
        lines = _code(source.read_text(encoding="utf-8")).splitlines()
        for index, line in enumerate(lines):
            if not line[:1].isspace() and not line.startswith("#"):
                continue  # a declaration, or a definition's first line
            for match in name.finditer(line):
                where = "#define" if line.startswith("#") else _enclosing_function(lines, index)
                found.append((source.name, index + 1, match.group(1), where))
    return found


def inner_functions() -> dict[str, tuple[str, bool]]:
    """inner function -> (file, is static), for every definition in ``src/c``."""
    # At column 0: an indented line that ends a condition looks the same.
    definition = re.compile(
        r"^(static )?\w[\w \*]*?\b(ama_\w+_inner)\([^;{}]*\)\s*\{", re.MULTILINE
    )
    found: dict[str, tuple[str, bool]] = {}
    for source in sorted(C_ROOT.rglob("*.c")):
        for static, name in definition.findall(_code(source.read_text(encoding="utf-8"))):
            assert name not in found, f"{name} is defined twice"
            found[name] = (source.name, bool(static))
    return found


def _arguments(text: str, start: int) -> list[str]:
    """The top-level arguments of the parenthesis opening at ``text[start]``."""
    assert text[start] == "("
    depth, current, found = 0, "", []
    for char in text[start:]:
        if char == "(":
            depth += 1
            if depth == 1:
                continue
        elif char == ")":
            depth -= 1
            if depth == 0:
                found.append(current)
                return found
        if char == "," and depth == 1:
            found.append(current)
            current = ""
        else:
            current += char
    raise AssertionError("unbalanced parenthesis")


def harness_rows() -> dict[str, set[str]]:
    """entry point -> the depths its rows name ("0" for a leaf helper)."""
    text = HARNESS.read_text(encoding="utf-8")
    rows: dict[str, set[str]] = {}
    for match in re.finditer(r"^\s*V?ROW(\()", text, re.MULTILINE):
        arguments = _arguments(text, match.start(1))
        assert len(arguments) >= 4, arguments
        name, depth = arguments[0].strip(), arguments[1].strip()
        called = re.search(r"\b(ama_\w+)\s*\(", ",".join(arguments[3:]))
        assert called, f"row {name} calls no ama_* function"
        family = re.fullmatch(r"scrub_depth_([A-Z0-9_]+)|0", depth)
        assert family, f"row {name} names no depth: {depth!r}"
        assert name.startswith(called.group(1)), f"row {name} calls {called.group(1)}"
        rows.setdefault(called.group(1), set()).add(family.group(1) or "0")
    return rows


def test_both_columns_give_every_family_a_depth() -> None:
    optimised, unoptimised = depth_columns()
    assert optimised and list(optimised) == list(unoptimised)
    shallower = {f for f in optimised if unoptimised[f] < optimised[f]}
    assert not shallower, f"the unoptimised column is shallower for {sorted(shallower)}"
    families = re.search(
        r"#define SCRUB_FAMILIES\(X\)(.*?)\n\n", HARNESS_BUILD.read_text(encoding="utf-8"), re.S
    )
    assert families
    assert sorted(re.findall(r"X\((\w+)\)", families.group(1))) == sorted(optimised)


def test_every_depth_has_exactly_one_frame_function() -> None:
    optimised, unoptimised = depth_columns()
    header = WIPE_HEADER.read_text(encoding="utf-8")
    exported = re.search(r"^#define AMA_SCRUB_EXPORTED_WIPE_BYTES (\d+)$", header, re.MULTILINE)
    public = re.search(
        r"^#define AMA_STACK_WIPE_BYTES (\d+)u$",
        PUBLIC_HEADER.read_text(encoding="utf-8"),
        re.MULTILINE,
    )
    assert exported and public and exported.group(1) == public.group(1)
    depths = sorted({*optimised.values(), *unoptimised.values(), int(exported.group(1))})
    declared = [
        int(d) for d in re.findall(r"^void ama_stack_wipe_frame_(\d+)\(void\);$", header, re.M)
    ]
    defined = [
        int(d)
        for d in re.findall(
            r"^AMA_STACK_WIPE_FRAME\((\d+)\)$", CONSTTIME.read_text(encoding="utf-8"), re.M
        )
    ]
    localised = [
        int(d)
        for d in re.findall(
            r"^\s*ama_stack_wipe_frame_(\d+);$", EXPORT_MAP.read_text(encoding="utf-8"), re.M
        )
    ]
    measured = re.search(
        r"#define WIPE_DEPTHS\(X\)(.*?)\n\n", COVERAGE.read_text(encoding="utf-8"), re.S
    )
    assert measured
    assert declared == defined == localised == depths
    assert [int(d) for d in re.findall(r"X\((\d+)\)", measured.group(1))] == depths
    assert all(depth % 64 == 0 for depth in depths)
    assert assembled_wipe() == (depths, int(exported.group(1)))


def assembled_wipe(text: str | None = None) -> tuple[list[int], int]:
    """The frame functions ``WIPE_MASM`` defines, and its exported wipe's depth.

    A cl.exe x64 library takes its wipe from that file and nothing from
    ``ama_consttime.c``, so the list there is a second one and the public
    depth is written there a second time.  A depth missing from it does not
    link on that compiler alone; a depth that differs there links, and clears
    the wrong amount.
    """
    if text is None:
        text = WIPE_MASM.read_text(encoding="utf-8")
    frames = [int(d) for d in re.findall(r"^AMA_STACK_WIPE_FRAME (\d+)$", text, re.M)]
    public = re.findall(r"^AMA_STACK_WIPE_BODY ama_secure_stack_wipe, (\d+)$", text, re.M)
    assert len(public) == 1, "one exported wipe, at one depth"
    # Each macro is one routine: the name it is given, and the depth it clears.
    assert "AMA_STACK_WIPE_BODY ama_stack_wipe_frame_&depth, depth" in text
    assert "lea     rdx, [rsp - depth]" in text and "mov     ecx, depth / 8" in text
    return frames, int(public[0])


@pytest.mark.parametrize(
    ("old", "new"),
    [
        ("AMA_STACK_WIPE_FRAME 24576\n", ""),
        (
            "AMA_STACK_WIPE_FRAME 24576\n",
            "AMA_STACK_WIPE_FRAME 24576\nAMA_STACK_WIPE_FRAME 32768\n",
        ),
        ("ama_secure_stack_wipe, 4096", "ama_secure_stack_wipe, 2048"),
        ("mov     ecx, depth / 8", "mov     ecx, depth / 16"),
    ],
)
def test_the_assembled_list_is_held_to_the_headers(old: str, new: str) -> None:
    """A frame dropped from, added to, or resized in the cl.exe wipe is seen."""
    optimised, unoptimised = depth_columns()
    depths = sorted({*optimised.values(), *unoptimised.values(), 4096})
    text = WIPE_MASM.read_text(encoding="utf-8")
    assert assembled_wipe(text) == (depths, 4096)
    assert text.count(old) == 1, f"mutation anchor drifted: {old!r}"
    try:
        mutated = assembled_wipe(text.replace(old, new))
    except AssertionError:
        return
    assert mutated != (depths, 4096)


def test_the_build_and_the_header_select_the_assembled_wipe_alike() -> None:
    """CMake adds the assembly for exactly the compiler the header leaves to it.

    The header drops the C frame functions and the cap for cl.exe on x64
    (not clang-cl, not ARM64EC); ``CMakeLists.txt`` adds the assembly, and
    the export of the one public routine in it, under the same conditions.
    Either side alone is a link error on that compiler, which no Linux lane
    would see, so the two are read together here.
    """
    header = WIPE_HEADER.read_text(encoding="utf-8")
    assert (
        "#if !defined(AMA_STACK_WIPE_IS_ASSEMBLED) && defined(_MSC_VER) && defined(_M_X64) \\\n"
        "    && !defined(_M_ARM64EC) && !defined(__clang__)\n"
        "#  define AMA_STACK_WIPE_IS_ASSEMBLED 1\n"
    ) in header
    cmake = (REPO_ROOT / "CMakeLists.txt").read_text(encoding="utf-8")
    assert (
        'if(CMAKE_C_COMPILER_ID STREQUAL "MSVC" AND CMAKE_C_COMPILER_ARCHITECTURE_ID '
        'STREQUAL "x64")\n'
        "    enable_language(ASM_MASM)\n"
        "    add_library(ama_stack_wipe_win64 OBJECT src/c/ama_stack_wipe_win64.asm)\n"
        "    list(APPEND AMA_SOURCES $<TARGET_OBJECTS:ama_stack_wipe_win64>)\n"
        "    set(AMA_STACK_WIPE_WIN64_MASM ON)\n"
    ) in cmake
    assert (
        "    if(AMA_STACK_WIPE_WIN64_MASM)\n"
        in cmake.split(
            "target_compile_definitions(ama_cryptography_shared PRIVATE AMA_BUILDING_SHARED)"
        )[1][:40]
    )
    assert (
        'target_link_options(ama_cryptography_shared PRIVATE "/EXPORT:ama_secure_stack_wipe")'
        in cmake
    )
    consttime = CONSTTIME.read_text(encoding="utf-8")
    assembled, _, compiled = consttime.partition("#if defined(AMA_STACK_WIPE_IS_ASSEMBLED)\n")
    assert compiled, "ama_consttime.c no longer steps aside for the assembled wipe"
    body, closed, rest = compiled.partition("#endif /* AMA_STACK_WIPE_IS_ASSEMBLED */\n")
    assert closed and "AMA_API void ama_secure_stack_wipe(void) {" in body
    assert "AMA_STACK_WIPE_FRAME(1024)" in body and "ama_stack_wipe_cap" in body
    assert "ama_stack_wipe_frame" not in assembled and "ama_stack_wipe_frame" not in rest


def test_every_export_is_classified_once(exports: frozenset[str]) -> None:
    sites = wipe_sites()
    rows = harness_rows()
    scrubbed = {name for name in sites if name in exports}
    inventory = [name for names in NO_SECRET.values() for name in names]
    assert len(inventory) == len(set(inventory)), "a name is on the inventory twice"
    assert all(list(names) == sorted(names) for names in NO_SECRET.values())
    stale = set(inventory) - exports
    assert not stale, f"on the inventory and not exported: {sorted(stale)}"
    both = set(inventory) & (scrubbed | set(rows))
    assert not both, f"on the inventory and also scrubbed or measured: {sorted(both)}"
    unclassified = exports - scrubbed - set(rows) - set(inventory)
    assert not unclassified, (
        "exported, and neither a scrubbed entry point, nor measured by a row of "
        f"tests/c/test_stack_scrub.c, nor on the no-secret inventory: {sorted(unclassified)}"
    )
    unknown = set(rows) - exports
    assert not unknown, f"a row calls something that is not exported: {sorted(unknown)}"


def test_a_scrubbed_entry_point_has_a_row_that_names_its_family(exports: frozenset[str]) -> None:
    optimised, _ = depth_columns()
    sites = wipe_sites()
    rows = harness_rows()
    for name in sorted(n for n in sites if n in exports):
        families = {family for _, family in sites[name]}
        if name == "ama_secure_stack_wipe":
            assert families == {EXPORTED_WIPE}
            assert "ama_secure_stack_wipe()" in COVERAGE.read_text(encoding="utf-8")
            continue
        assert len(sites[name]) == 1, f"{name} clears its stack {len(sites[name])} times"
        assert families <= set(optimised), f"{name} clears a depth that is no family: {families}"
        assert (
            rows.get(name) == families
        ), f"{name} clears {sorted(families)}; its rows name {sorted(rows.get(name, ()))}"
    # A row for a function with no wipe of its own is a leaf helper's, which
    # names no depth, or a forwarder's, which names the depth of what it
    # reaches: a generic entry point, or an export that is one call of a
    # scrubbed one and so clears exactly what that one clears.  Anything else
    # is an entry point whose wipe has gone.
    forwards = plain_forwards()
    plain = 0
    for name, named in rows.items():
        assert named <= set(optimised) | {"0"}, (name, named)
        if name in sites:
            continue
        assert len(named) == 1, (name, named)
        if forwards.get(name) in sites:
            assert named == {family for _, family in sites[forwards[name]]}, (name, named)
            plain += 1
            continue
        generic = name in GENERIC_FORWARDERS
        assert (
            named == {"0"}
        ) != generic, f"{name} has a row naming {sorted(named)} and does not clear its stack"
    assert GENERIC_FORWARDERS <= set(rows), sorted(GENERIC_FORWARDERS - set(rows))
    assert plain >= 11, plain


def test_a_wipe_that_is_not_an_exports_exit_is_accounted_for(exports: frozenset[str]) -> None:
    """A family depth is cleared at the exit of a pair.  Where the pair is not
    itself exported (hybrid signing, inside ``ama_sign``), a row still names
    that family, so the harness measures it.  A wipe issued from anywhere else
    (SLH-DSA's two error exits) uses the exported depth, which promises
    nothing about a family."""
    named = {family for families in harness_rows().values() for family in families}
    for name, found in wipe_sites().items():
        if name in exports:
            continue
        families = {family for _, family in found}
        assert families == {EXPORTED_WIPE} or (len(found) == 1 and families <= named), (
            name,
            found,
        )


def test_a_scrubbed_entry_point_is_two_functions_and_nothing_more() -> None:
    """The exported half calls the implementation, clears, and returns.

    Anything else in it is a value in the one frame nothing clears.  The
    implementation is declared ``AMA_SCRUBBED_BODY``: inlined, its frame would
    be the exported function's own.
    """
    exit_shape = re.compile(
        r"\) \{\n"
        r"    (?:(?:const )?\w[\w ]*?\**\s*rc = )?(?P<body>\w+)\((?P<args>[^;{}]*)\);\n"
        r"    AMA_STACK_WIPE_BELOW\(AMA_SCRUB_(?P<family>[A-Z0-9_]+)_BYTES\);\n"
        r"(?:    return rc;\n)?"
        r"\}\n"
    )
    family_use = re.compile(r"AMA_STACK_WIPE_BELOW\(AMA_SCRUB_(?!EXPORTED_WIPE_)[A-Z0-9_]+_BYTES\)")
    checked = 0
    for source in sorted(C_ROOT.rglob("*.c")):
        text = source.read_text(encoding="utf-8")
        shaped = [m for m in exit_shape.finditer(text) if m.group("family") != EXPORTED_WIPE]
        assert len(shaped) == len(
            family_use.findall(text)
        ), f"{source.name}: a family depth is cleared outside the two-function shape"
        for match in shaped:
            body = match.group("body")
            assert re.search(
                rf"^static AMA_SCRUBBED_BODY [\w \*]+?\b{body}\(", text, re.MULTILINE
            ), f"{source.name}: {body} is not declared AMA_SCRUBBED_BODY"
            assert "&" not in match.group("args"), f"{source.name}: {body} is handed a local"
            checked += 1
    assert checked >= 90, checked


def test_library_code_does_not_call_a_scrubbed_entry_point(exports: frozenset[str]) -> None:
    """One call of the public function clears the stack once.

    A scrubbed entry point named from inside the library clears its depth
    under a caller that will clear it again, or under verification, which has
    nothing to clear.  Measured 2026-11-10 while the public names were still
    what the library called: 24% more instructions for SLH-DSA-SHAKE-128s key
    generation and for its verification, and thirteen wipes for one
    HKDF-SHA3-256 derivation (``src/c/internal/ama_scrubbed_inner.h``).
    """
    forwarders = GENERIC_FORWARDERS | set(plain_forwards()) | NESTS_BY_DESIGN
    nested = [
        f"{file}:{line}: {name} in {where}"
        for file, line, name, where in mentions_of_scrubbed_entry_points(exports)
        if where not in forwarders
    ]
    assert not nested, (
        "library code names a scrubbed entry point; call its inner function "
        "(src/c/internal/ama_scrubbed_inner.h):\n  " + "\n  ".join(nested)
    )
    # The exceptions are in use, or the list above has outlived them.
    used = {where for *_, where in mentions_of_scrubbed_entry_points(exports)}
    assert NESTS_BY_DESIGN <= used and GENERIC_FORWARDERS & used, sorted(used)


def test_an_inner_function_is_the_work_of_one_entry_point(exports: frozenset[str]) -> None:
    """Declared, kept off the ABI, and reached through a half that is only a call.

    The implementation half an entry point calls is never inlined, so that its
    frame is dead when the entry point clears the stack.  An inner function
    carries no such attribute: the half is ``return x_inner(...)`` and nothing
    else, and anything more in it would be work the library's own callers of
    ``x_inner`` do not get.
    """
    inner = inner_functions()
    sites = wipe_sites()
    declared = set(
        re.findall(
            r"^[\w \*]+?\b(ama_\w+_inner)\(", _code(INNER_HEADER.read_text(encoding="utf-8")), re.M
        )
    )
    shared = {name for name, (_, static) in inner.items() if not static}
    assert declared == shared, (
        f"declared in {INNER_HEADER.name} and not defined, or defined for other "
        f"files and not declared: {sorted(declared ^ shared)}"
    )
    localised: frozenset[str] = _load_tool("check_public_api_docs").localised_symbols(REPO_ROOT)
    assert shared <= localised, f"would be exported: {sorted(shared - localised)}"
    assert not shared & exports
    for name, (file, _) in sorted(inner.items()):
        entry = name.removesuffix("_inner")
        assert entry in exports and entry in sites, f"{name}: {entry} is no scrubbed entry point"
        text = (C_ROOT / file).read_text(encoding="utf-8")
        half = re.search(
            rf"^static AMA_SCRUBBED_BODY [\w \*]+?\b{entry}_body\([^;{{}}]*\) \{{\n"
            rf"    (?:return )?{name}\([^;{{}}]*\);\n\}}\n",
            text,
            re.MULTILINE,
        )
        assert half, f"{file}: {entry}_body is not one call of {name}"
        assert not re.search(
            rf"AMA_SCRUBBED_BODY[^;{{}}]*\b{name}\(", text
        ), f"{name} must be free to be inlined into the library's own callers"
    assert len(inner) >= 25, len(inner)


# ---------------------------------------------------------------------------
# The harness runs under every kernel the dispatcher can select
# ---------------------------------------------------------------------------
HARNESS_CMAKE = REPO_ROOT / "tests" / "c" / "CMakeLists.txt"
DISPATCH_C = C_ROOT / "dispatch" / "ama_dispatch.c"
GUARD_TEST = REPO_ROOT / "tests" / "c" / "test_stack_wipe_guard.c"

_STACK_CELL_RE = re.compile(
    r"^ama_stack_sweep_cell\((?P<slot>\S+)\s+(?P<required>\S+)\s+\"(?P<extra>[^\"]*)\"\)", re.M
)
_KAT_CELL_RE = re.compile(
    r"^ama_kat_sweep_cell\((?P<slot>\S+)\s+\S+\s+(?P<required>\S+)\s+\"(?P<extra>[^\"]*)\"\)", re.M
)


def _dispatch_slots() -> set[str]:
    body = re.search(
        r"AMA_DISPATCH_ONLY_SLOTS\[\]\s*=\s*\{(.*?)\};",
        DISPATCH_C.read_text(encoding="utf-8"),
        re.S,
    )
    assert body is not None, "AMA_DISPATCH_ONLY_SLOTS not found"
    return set(re.findall(r'"([^"]+)"', body.group(1)))


def test_the_harness_runs_under_every_dispatch_pin() -> None:
    """A wipe depth is a property of the code that ran.

    The plain ``test_stack_scrub`` run sees the kernels the default selection
    picks.  The opt-in four-way X25519 ladder is not one of them, and it left
    3,457 bytes of ``ama_x25519_scalarmult_batch``'s stack uncleared with
    every lane green (2026-12-04).  One cell per slot the dispatcher can be
    pinned to, so a new kernel cannot arrive without one.
    """
    cells = [
        m.groupdict() for m in _STACK_CELL_RE.finditer(HARNESS_CMAKE.read_text(encoding="utf-8"))
    ]
    slots = [c["slot"] for c in cells]
    assert len(slots) == len(set(slots)), "a slot has two stack cells"
    inventory = _dispatch_slots()
    assert set(slots) == inventory, (
        f"slots with no stack cell: {sorted(inventory - set(slots))}; "
        f"cells naming no slot: {sorted(set(slots) - inventory)}"
    )


def test_a_stack_cell_is_mandated_wherever_its_kat_cell_is() -> None:
    """A cell that may skip where the host must honour the pin measures nothing.

    The known-answer sweep already states, per slot, which builds must honour
    it; a stack cell carries the same mandate and the same extra environment
    (the X25519 opt-in), so the two cannot disagree about what ran.
    """
    text = HARNESS_CMAKE.read_text(encoding="utf-8")
    kat: dict[str, set[tuple[str, str]]] = {}
    for match in _KAT_CELL_RE.finditer(text):
        kat.setdefault(match["slot"], set()).add((match["required"], match["extra"]))
    for match in _STACK_CELL_RE.finditer(text):
        assert (match["required"], match["extra"]) in kat[match["slot"]], match.group(0)
    x25519 = [m for m in _STACK_CELL_RE.finditer(text) if m["slot"] == "x25519-avx2"]
    assert x25519 and "AMA_DISPATCH_USE_X25519_AVX2=1" in x25519[0]["extra"]
    function = re.search(r"function\(ama_stack_sweep_cell.*?endfunction\(\)", text, re.S)
    assert function is not None
    body = function.group(0)
    assert "COMMAND test_stack_scrub" in body
    assert "AMA_DISPATCH_NO_AUTOTUNE=1" in body, "a demoted slot would make the cell scalar"
    assert "AMA_KAT_SWEEP_REQUIRED=1" in body and "SKIP_RETURN_CODE 77" in body


def test_the_harness_refuses_a_pin_the_host_did_not_honour() -> None:
    """Without the guard a cell on a host lacking the kernel passes on the
    scalar path and reports the kernel measured."""
    source = HARNESS.read_text(encoding="utf-8")
    assert '#include "kat_slot_guard.h"' in source
    mains = re.findall(r"^int main\(void\)\s*\{\n(.*?)\n\}", source, re.M | re.S)
    measuring = [body for body in mains if "scrub_scan" in body]
    assert len(measuring) == 1, "the measuring main() was not found"
    first = next(line for line in measuring[0].splitlines() if line.strip())
    assert first.strip() == "KAT_SLOT_GUARD_OR_EXIT();", first


def test_the_batch_entry_point_has_a_depth_of_its_own() -> None:
    """The four-way kernel is deeper than the single-shot ladder's depth.

    Measured 2026-12-04, x86-64: 8,512 to 11,280 bytes optimised over four
    builds, against the 4,096 the X25519 family clears.
    """
    optimised, _ = depth_columns()
    assert optimised["X25519_BATCH"] >= 16384 > optimised["X25519"]
    assert harness_rows()["ama_x25519_scalarmult_batch"] == {"X25519_BATCH"}
    source = (C_ROOT / "ama_x25519.c").read_text(encoding="utf-8")
    wrapper = re.search(r"AMA_API ama_error_t ama_x25519_scalarmult_batch\(.*?\n\}", source, re.S)
    assert wrapper is not None
    assert "AMA_STACK_WIPE_BELOW(AMA_SCRUB_X25519_BATCH_BYTES);" in wrapper.group(0)


def test_the_wipe_touches_its_frame_from_the_top_before_the_wide_store() -> None:
    """On a short stack the first write must land on the guard page.

    ``tests/c/test_stack_wipe_guard.c`` measures it; this holds the two
    assembly forms to the shape that test passes on, on the targets a given
    host does not build, and the test to its registration.
    """
    source = CONSTTIME.read_text(encoding="utf-8")
    x86 = re.search(r"#elif defined\(__x86_64__\).*?#elif defined\(__aarch64__\)", source, re.S)
    arm = re.search(r"#elif defined\(__aarch64__\).*?#else\n", source, re.S)
    assert x86 is not None and arm is not None
    assert x86.group(0).index("sub $4096, %%rdi") < x86.group(0).index("rep stosq")
    assert "lea -8(%0,%1,8), %%rdi" in x86.group(0) and "jae 1b" in x86.group(0)
    assert arm.group(0).index("sub x9, x9, #4096") < arm.group(0).index("stp xzr, xzr, [x9]")
    assert "str xzr, [x9, #-8]" in arm.group(0) and "b.hi 1b" in arm.group(0)
    cmake = HARNESS_CMAKE.read_text(encoding="utf-8")
    assert "add_ama_residue_probe(test_stack_wipe_guard test_stack_wipe_guard.c" in cmake
    guard = GUARD_TEST.read_text(encoding="utf-8")
    assert "ama_stack_wipe_frame_196608();" in guard
    assert guard.count("_exit(0);") == 1, "one way to pass: a fault on the guard, region intact"


# ---------------------------------------------------------------------------
# The registers (INVARIANT-6): what the measurement cannot say on a host
# without the kernel, read from the sources that every host has.
# ---------------------------------------------------------------------------

ROOT_CMAKE = REPO_ROOT / "CMakeLists.txt"
CI_WORKFLOW = REPO_ROOT / ".github" / "workflows" / "ci.yml"
CLEAR_REGS_HEADER = C_ROOT / "internal" / "ama_simd_clear_regs.h"
AVX512_DIR = C_ROOT / "avx512"
REGFILE_HEADER = REPO_ROOT / "tests" / "c" / "residue_regfile.h"


def _workflow_step(job: str, name_prefix: str, workflow: Path = CI_WORKFLOW) -> str:
    """The text of one step of one job of a workflow, from its name to the next."""
    text = workflow.read_text(encoding="utf-8")
    start = text.index(f"\n  {job}:\n")
    following = re.search(r"\n  [A-Za-z0-9_-]+:\n", text[start + 1 :])
    body = text[start : start + 1 + following.start()] if following else text[start:]
    steps = re.split(r"\n {4,6}- name: ", body)
    found = [step for step in steps if step.startswith(name_prefix)]
    assert len(found) == 1, f"{job}: {len(found)} step(s) named {name_prefix!r}"
    return found[0]


def test_every_avx_kernel_states_vzeroupper() -> None:
    """The upper halves of ``%ymm0-15`` are cleared by one instruction.

    An entry point's exit clears ``%xmm0-15`` with legacy-SSE moves, which
    leave bits 128 and up alone.  What clears those is the ``VZEROUPPER`` a
    compiler puts before the return of a function that used them, and that
    is a tuning default.  With it off, thirty-two entry points returned with
    input-dependent bytes there (2026-12-05), so every per-file flag set
    that enables AVX says it.
    """
    text = ROOT_CMAKE.read_text(encoding="utf-8")
    assert text.count('set(AMA_AVX_KERNEL_FLAGS "-mvzeroupper")') == 1
    assert len(re.findall(r"set\(AMA_AVX_KERNEL_FLAGS\b", text)) == 1, "set once, to that"
    flag_sets = re.findall(r'COMPILE_FLAGS\s+"([^"]*)"', text)
    avx = [flags for flags in flag_sets if re.search(r"-mavx|-mvaes|-mvpclmulqdq", flags)]
    assert len(avx) >= 3, avx
    for flags in avx:
        assert "${AMA_AVX_KERNEL_FLAGS}" in flags, flags
        assert "-mno-vzeroupper" not in flags, flags


def test_an_avx512_kernel_clears_all_thirty_two_registers() -> None:
    """Nothing but the kernel can clear ``%zmm16-31``.

    ``zero_call_used_regs("all")`` on a translation unit with AVX-512 does
    not reach them (gcc 13.3: ``VZEROALL``; clang 18.1: ``VXORPS`` on
    ``%ymm0-15``), and a baseline one cannot name them.  Every source under
    ``src/c/avx512`` therefore refuses to build where the header does not
    define the macro and ends its kernel with it.

    The refusal is the header's own condition, negated, and not
    ``#if !defined(AMA_SIMD_CLEAR_REGS_AVX512)``: cppcheck 2.19, which
    enumerates configurations, defined that name itself to get past the
    ``#error`` and then could not parse the statement (2026-12-05).  So the
    two conditions are held together here.
    """
    header = CLEAR_REGS_HEADER.read_text(encoding="utf-8")
    macro = re.search(r"#define AMA_SIMD_CLEAR_REGS_AVX512\(\)(.*?)\n\n", header, re.S)
    assert macro is not None
    body = macro.group(1)
    for n in range(32):
        assert len(re.findall(rf"vpxord? %%xmm{n}, %%xmm{n}, %%xmm{n}\b", body)) == 1, n
        assert f'"xmm{n}"' in body, f"xmm{n} is not named as clobbered"
    condition = re.search(
        r"#if (defined\(__x86_64__\)[^\n]*?) && \\\n"
        r"\s+defined\(__AVX512F__\) && defined\(__AVX512VL__\)\n"
        r"#define AMA_SIMD_CLEAR_REGS_AVX512\(\)",
        header,
    )
    assert condition is not None, "the macro's condition is not where it is read"
    refusal = f"#if !({condition.group(1)})\n#error "
    sources = sorted(AVX512_DIR.glob("*.c"))
    assert sources, "no AVX-512 kernel found"
    for path in sources:
        source = path.read_text(encoding="utf-8")
        assert '#include "../internal/ama_simd_clear_regs.h"' in source, path.name
        assert source.count(refusal) == 1, f"{path.name} builds without the clearing"
        assert not re.search(
            r"#\s*if(?:n?def| !?defined\()\s*AMA_SIMD_CLEAR_REGS_AVX512\b", source
        ), f"{path.name} asks the preprocessor for a function-like macro"
        kernels = re.findall(r"^void (ama_\w+)\([^;{]*\)\s*\{\n(.*?)\n\}", source, re.M | re.S)
        real = [(name, text) for name, text in kernels if "abort();" not in text]
        assert real, path.name
        for name, text in real:
            last = text.rstrip().splitlines()[-1].strip()
            assert last == "AMA_SIMD_CLEAR_REGS_AVX512();", f"{path.name}: {name} ends in {last!r}"


def test_the_harness_stores_the_registers_around_every_row() -> None:
    """One macro makes every row, and it is the macro that measures."""
    source = HARNESS.read_text(encoding="utf-8")
    body = re.search(r"#define SCRUB_ROW_BODY\(name, statement\)(.*?)\n#define ", source, re.S)
    assert body is not None
    lines = [line.rstrip("\\").strip() for line in body.group(1).splitlines()]
    at = lines.index("statement;")
    assert lines[at - 1] == "SCRUB_REGISTERS_RESET();", lines[at - 1]
    assert lines[at + 1] == "SCRUB_REGISTERS_SNAPSHOT();", lines[at + 1]
    assert "#define SCRUB_REGISTERS_RESET() REGFILE_RESET()" in source
    assert "#define SCRUB_REGISTERS_SNAPSHOT() REGFILE_SNAPSHOT()" in source
    verdict = re.search(r"static void scrub_verdict\(.*?\n\}", source, re.S)
    assert verdict is not None and "scrub_registers_verdict(name, row);" in verdict.group(0)
    assert "if (g_reg_rows != g_row) {" in source, "a row that was not judged must not count"
    regfile = REGFILE_HEADER.read_text(encoding="utf-8")
    # A host whose CPU has the state and whose register file leaves it out
    # is a failure of the set-up, not a narrower measurement.
    assert '__builtin_cpu_supports("avx512f") && !(g_regfile_mask & REGFILE_HI16_ZMM)' in regfile


def test_the_avx512_lane_requires_the_registers_it_is_there_for() -> None:
    """No hosted runner is sure to have AVX-512; Intel SDE presents it.

    The harness exits 0 on a host with less and says what it measured, so
    the lane requires the line that names ``%zmm0-31``, under the default
    selection and with the dispatcher pinned to the kernel.
    """
    step = _workflow_step("test-avx512", "Run the stack and register harness under Intel SDE")
    assert '"$SDE" -spr -- ./build/bin/test_stack_scrub' in step
    assert "shell: bash" in step, "without pipefail the exit status is tee's"
    assert r"entry point\(s\): %zmm0-31 and %k0-7 the same on both inputs$" in step
    assert r"entry point\(s\): cleared, and input-independent$" in step
    pinned = re.search(r'run_harness "pinned to sha3-avx512x4"[^\n]*\\\n([^\n]*)\n', step)
    assert pinned is not None
    for assignment in (
        "AMA_DISPATCH_ONLY=sha3-avx512x4",
        "AMA_DISPATCH_NO_AUTOTUNE=1",
        "AMA_KAT_SWEEP_REQUIRED=1",
    ):
        assert assignment in pinned.group(1), assignment
    assert "honoured" in step
    build = _workflow_step("test-avx512", "Build AVX-512 KAT test")
    assert "test_stack_scrub" in build
    configure = _workflow_step("test-avx512", "Configure with AVX-512 enabled")
    assert "-DCMAKE_BUILD_TYPE=Release" in configure and "-DAMA_ENABLE_AVX512=ON" in configure


def test_the_native_build_keeps_avx512_to_its_kernel() -> None:
    """``-march=native`` must not hand the general code ``%zmm16-31``.

    Forty-one entry points left input-dependent bytes there when it did
    (2026-12-05).  The flags that take AVX-512 away differ by compiler and
    one compiler ignores the obvious one, so the build probes for them and
    refuses to configure when none works; the lane that builds this way runs
    the harness on what it built.
    """
    text = ROOT_CMAKE.read_text(encoding="utf-8")
    block = re.search(r"\n    if\(AMA_ENABLE_NATIVE_ARCH\)\n(.*?)\n    endif\(\)\n", text, re.S)
    assert block is not None
    native = block.group(1)
    assert "#if defined(__AVX512F__) || defined(__AVX10_1__)" in native
    assert '"-march=native ${_ama_native_minus} -Werror"' in native, "a warning is a refusal"
    assert "message(FATAL_ERROR" in native and "if(NOT _ama_native_found)" in native
    appended = re.findall(
        r'set\(CMAKE_C_FLAGS_RELEASE "\$\{CMAKE_C_FLAGS_RELEASE\} ([^"]*)"\)', native
    )
    assert appended == ["${AMA_NATIVE_ARCH_FLAGS}"], appended
    assert text.count("-march=native") == native.count("-march=native") + text[
        : block.start()
    ].count("-march=native"), "-march=native is given somewhere the probe does not cover"
    step = _workflow_step(
        "benchmark-regression", "Hold the native build to the stack and register harness"
    )
    assert "-DAMA_ENABLE_NATIVE_ARCH=ON" in step and "-DAMA_BUILD_TESTS=ON" in step
    assert "-DAMA_ENABLE_AVX512=ON" in step and "-DCMAKE_BUILD_TYPE=Release" in step
    assert "./build-harness/bin/test_stack_scrub\n" in step + "\n"
    assert "./build-harness/bin/test_stack_wipe_coverage\n" in step


def test_the_sbox_scan_is_not_vectorised_where_gcc_spills_it() -> None:
    """The one leaf that takes a secret and has no wipe keeps no frame."""
    source = (C_ROOT / "ama_aes_bitsliced.c").read_text(encoding="utf-8")
    assert (
        "#if defined(__AVX__) && defined(__GNUC__) && !defined(__clang__)\n"
        '__attribute__((optimize("no-tree-vectorize", "no-tree-slp-vectorize")))\n'
        "#endif\n"
        "uint8_t ama_aes_sbox_consttime(uint8_t x) {"
    ) in source
    optimised, unoptimised = depth_columns()
    assert optimised["AES"] >= 8192 and unoptimised["AES"] >= optimised["AES"]


BUILD_TEST_WORKFLOW = REPO_ROOT / ".github" / "workflows" / "ci-build-test.yml"
STACK_WIPE_HEADER = C_ROOT / "internal" / "ama_stack_wipe.h"
EXPORTS_MAP = REPO_ROOT / "cmake" / "ama_exports.map"


def test_every_scrubbed_exit_begins_with_the_register_clear() -> None:
    """One macro ends every scrubbed entry point, and the clear is its first act.

    ``zero_call_used_regs("all")`` names the low 128 bits of ``%xmm0-15``
    and nothing above them; the exit clears the rest with what the host was
    detected to have.  The detection is the library's one CPUID path
    (INVARIANT-15), and neither helper is an export.  What each of these
    does is measured by ``tests/c/test_regs_wipe.c`` and the exit row of the
    harness; this holds the wiring they are reached through.
    """
    header = STACK_WIPE_HEADER.read_text(encoding="utf-8")
    assert "#  define AMA_REGS_WIPE() ama_regs_wipe_avx512(ama_regs_wipe_level())\n" in header
    # Three definitions: cl.exe's assembled one is a bare call (it has no
    # routine to make first), and each of the other two is a block.
    forms = re.findall(
        r"#define AMA_STACK_WIPE_BELOW\(bytes\)(.*?)\n#(?:elif|else|endif)", header, re.S
    )
    blocks = [form for form in forms if "do {" in form]
    assert len(forms) == 3 and len(blocks) == 2, forms
    for block in blocks:
        acts = [line.rstrip("\\").strip() for line in block.splitlines()]
        acts = [act for act in acts if act]
        assert acts[:2] == ["do {", "AMA_REGS_WIPE();"], acts
    cpuid = (C_ROOT / "ama_cpuid.c").read_text(encoding="utf-8")
    level = re.search(r"\nunsigned ama_regs_wipe_level\(void\) \{(.*?)\n\}\n", cpuid, re.S)
    assert level is not None
    assert "AMA_CALL_ONCE(cpuid_once, detect_x86_features);" in level.group(1)
    assert "cpuid" not in level.group(1).replace("cpuid_once", ""), "a second detection path"
    local = EXPORTS_MAP.read_text(encoding="utf-8").split("local:", 1)[1]
    for name in ("ama_regs_wipe_avx512;", "ama_regs_wipe_level;"):
        assert name in local, f"{name} is the library's own and must not be exported"


def test_a_probe_is_never_link_time_optimised() -> None:
    """A row must call the entry point, not contain it.

    Where a probe links the static archive of a link-time-optimised build
    (MinGW does), the entry point was inlined into the row: its epilogue,
    and the register zeroing that epilogue carries, were not in what the
    harness measured.  ``row_ama_kem_encapsulate`` held no call instruction
    and the row reported sixty-four bytes in ``%xmm0-5`` (MinGW gcc 13 under
    Wine 9.0, 2026-12-05).  With the flag removed again the harness failed
    on one run of two, so the flag is held here and not by a run.
    """
    text = HARNESS_CMAKE.read_text(encoding="utf-8")
    macro = re.search(r"\nmacro\(add_ama_residue_probe .*?\nendmacro\(\)", text, re.S)
    assert macro is not None
    options = re.findall(r">:([^>]*)>\)", macro.group(0))
    assert len(options) == 1, options
    assert options[0].split() == ["-O2", "-fno-stack-protector", "-fno-lto"], options


def _workflow_job(job: str, workflow: Path = CI_WORKFLOW) -> str:
    """The text of one job of a workflow, from its id to the next job's."""
    text = workflow.read_text(encoding="utf-8")
    start = text.index(f"\n  {job}:\n")
    following = re.search(r"\n  [A-Za-z0-9_-]+:\n", text[start + 1 :])
    return text[start : start + 1 + following.start()] if following else text[start:]


#: The step that runs the exit on the CPUs with AVX, and the one without.
_EXIT_STEP_AVX = ("test-avx512", "Run the public exit's register clear with and without AVX-512")
_EXIT_STEP_PRE_AVX = ("test-regs-wipe-pre-avx", "Run the public exit's register clear without AVX")


def test_the_exit_clear_runs_on_three_cpus_and_as_the_windows_form() -> None:
    """A host takes one path of the routine; the lanes take the others.

    Under Intel SDE it runs as a CPU with AVX-512 (all eight levels), with
    AVX2 only (two) and with neither (one), where an instruction the
    detected level did not license is an illegal instruction.  The first two
    are rows of the AVX-512 lane; the third is a job of its own on another
    image, and :func:`test_the_cpu_without_avx_runs_where_a_process_can_be_one`
    says why.  The MinGW lane runs the Windows form, whose argument arrives
    in another register, under Wine.
    """
    steps = [_workflow_step(*_EXIT_STEP_AVX), _workflow_step(*_EXIT_STEP_PRE_AVX)]
    cpus = [re.findall(r"^        on_cpu (\S+) (\d) '([^']*)'$", step, re.M) for step in steps]
    assert cpus == [
        [("spr", "8", "%zmm0-31 and %k0-7"), ("hsw", "2", "%ymm0-15")],
        [("nhm", "1", "%xmm0-15")],
    ], cpus
    bodies = []
    for step in steps:
        assert "shell: bash" in step, "without pipefail the exit status is tee's"
        assert '"$SDE" "-${chip}" -- ./build/bin/test_regs_wipe | tee "$out" || rc=$?' in step
        assert '"$SDE" "-${chip}" -- ./build/bin/test_stack_scrub | tee "$out" || rc=$?' in step
        assert step.count('if [ "$rc" -ne 0 ]; then') == 2
        assert (
            'grep -Fxq "${levels} level(s) of the register clear checked against the whole file"'
            in step
        )
        assert (
            'grep -Fxq "ok   the public exit clears a word of the input from every register'
            ' (${registers})"' in step
        )
        body = re.search(r"^        on_cpu\(\) \{\n.*?^        \}\n", step, re.M | re.S)
        assert body is not None
        bodies.append(body.group(0))
    assert bodies[0] == bodies[1], "the two jobs no longer judge a CPU by the same lines"
    step = steps[0]
    build = _workflow_step("test-avx512", "Build AVX-512 KAT test")
    assert "test_regs_wipe" in build

    # The kernels' own clears: redundant with the exit in the harness, so
    # held by rows that call a kernel directly, and required of the lane.
    regs = (REPO_ROOT / "tests" / "c" / "test_regs_wipe.c").read_text(encoding="utf-8")
    rows = re.findall(r"^        kernel_row (\S+) '([^']*)'$", step, re.M)
    avx2 = "ama_keccak_f1600_x4_avx2 returns with the upper halves of %ymm0-15 and %zmm0-15 zero"
    avx512 = "ama_keccak_f1600_x4_avx512 returns with %zmm0-31 zero and %k0-7 as loaded"
    assert rows == [("spr", avx512), ("spr", avx2), ("hsw", avx2)], rows
    assert 'grep -Fxq "ok   ${row}" "/tmp/regs_wipe_${chip}.out"' in step
    assert 'printf("ok   %s returns with %s\\n", name, owes);' in regs
    for row in (avx2, avx512):
        name, owes = row.split(" returns with ")
        assert f'check_kernel("{name}", {name}, ' in regs, name
        assert f'"{owes}");' in regs, owes

    # The lines the lanes require are the lines the tests print.
    assert '"%u level(s) of the register clear checked against the whole file\\n"' in regs
    harness = HARNESS.read_text(encoding="utf-8")
    assert "the public exit clears a word of the input from every register" in harness

    mingw = _workflow_step(
        "c-library-no-native-pqc",
        "Stack-scrub tests on the Windows x64 build (MinGW, run under Wine)",
        workflow=BUILD_TEST_WORKFLOW,
    )
    # The whole tree, which holds the four targets run below, and no warning
    # in it; then the suite.  Each of the three lines was removed from the
    # step in turn and this failed (PIN, 2026-12-05).
    assert 'cmake --build build-mingw-tests -j4 2>&1 | tee "$RUNNER_TEMP/mingw-build.txt"' in mingw
    assert "if grep -n 'warning:' \"$RUNNER_TEMP/mingw-build.txt\"; then" in mingw
    assert "ctest --test-dir build-mingw-tests --output-on-failure" in mingw
    assert '"$wine" build-mingw-tests/bin/test_regs_wipe.exe' in mingw
    assert "set -euo pipefail" in mingw, "without pipefail the exit status is tee's"
    assert (
        "grep -Eq '^[1-8] level\\(s\\) of the register clear checked against the whole file$'"
        ' "$RUNNER_TEMP/regs.txt"' in mingw
    )
    assert (
        "grep -q '^ok   the public exit clears a word of the input from every register'"
        ' "$RUNNER_TEMP/scrub.txt"' in mingw
    )


def test_the_cpu_without_avx_runs_where_a_process_can_be_one() -> None:
    """The Nehalem row needs a C runtime that starts on a Nehalem.

    Ubuntu 26.04's packages are the amd64v3 build.  Its dynamic linker runs
    VEX instructions before the program starts, so SDE as Nehalem stopped
    the process inside ``ld-linux-x86-64.so.2`` (the AVX-512 lane on
    f827341), and with the check confined to the test's own image the same
    linker ends it: "Fatal glibc error: CPU does not support x86-64-v3"
    (reproduced 2026-12-05 against libc6 2.43-2ubuntu2.7 amd64v3).  The row
    is therefore a job on Ubuntu 24.04, whose runtime is baseline x86-64,
    gated like every other, and both jobs take the emulator from one pin.
    """
    assert "\n    runs-on: ubuntu-26.04\n" in _workflow_job("test-avx512")
    job = _workflow_job("test-regs-wipe-pre-avx")
    assert "\n    runs-on: ubuntu-24.04\n" in job, "the row left the image it can run on"
    assert not re.search(r"^\s+if:", job, re.M), "its payload is unconditional"
    gate = _workflow_job("ci-gate")
    needs = re.findall(r"^      - (\S+)$", gate[: gate.index("    runs-on:")], re.M)
    assert "test-avx512" in needs and "test-regs-wipe-pre-avx" in needs, needs

    # One build configuration, one emulator.
    avx = _workflow_step("test-avx512", "Configure with AVX-512 enabled")
    pre = _workflow_step("test-regs-wipe-pre-avx", "Configure as the AVX-512 lane does")
    command = re.compile(r"^\s+run: (cmake -S \. -B build .*)$", re.M)
    avx_command, pre_command = command.search(avx), command.search(pre)
    assert avx_command is not None and pre_command is not None
    assert avx_command.group(1) == pre_command.group(1)
    build = _workflow_step("test-regs-wipe-pre-avx", "Build the stack and register harness")
    assert "test_stack_scrub" in build and "test_regs_wipe" in build
    fetch = "run: .github/scripts/fetch-intel-sde.sh\n"
    for job_id in ("test-avx512", "test-regs-wipe-pre-avx"):
        assert fetch in _workflow_step(job_id, "Fetch Intel SDE"), job_id
    for workflow in sorted(CI_WORKFLOW.parent.glob("*.yml")):
        text = workflow.read_text(encoding="utf-8")
        assert not re.search(r"SDE_SHA256|sde-external-|[0-9a-f]{64}\s+\S*sde", text), workflow.name
    script = (REPO_ROOT / ".github" / "scripts" / "fetch-intel-sde.sh").read_text(encoding="utf-8")
    assert len(re.findall(r'^SDE_SHA256="[0-9a-f]{64}"$', script, re.M)) == 1
    assert 'echo "${SDE_SHA256}  ${SDE_TARBALL}" | sha256sum -c -' in script
    assert "set -euo pipefail" in script
    assert script.index("sha256sum -c -") < script.index('tar xf "$SDE_TARBALL"')


def test_the_first_call_is_measured_on_linux_and_never_skipped_there() -> None:
    """The lane requires the lines ``test_first_call_residue`` prints.

    The test is what fails when the library's objects are compiled without
    ``-fno-plt`` (five of its rows, 2026-12-05) and when it is not itself
    bound lazily (the control).  Under ctest its skip is a pass, so the Linux
    lane runs it by name and requires the control's line and the count of
    rows judged, which must be the count the source has.
    """
    source = (REPO_ROOT / "tests" / "c" / "test_first_call_residue.c").read_text(encoding="utf-8")
    table = re.search(r"static const struct row g_rows\[\] = \{\n(.*?)\n\};\n", source, re.S)
    assert table is not None
    rows = re.findall(r'^    \{ "(ama_\w+)", row_\w+ \},$', table.group(1), re.M)
    assert len(rows) == len(set(rows)) == 14, rows
    assert table.group(1).count("\n    {") + 1 == len(rows), "a row this test does not read"
    assert "#define DEAD_BYTES (64u * 1024u)\n" in source
    assert '"ok   control: the lazy-binding trampoline is seen, %zu byte(s)' in source
    assert (
        '"%zu first call(s) under lazy binding: no input-dependent byte in the %u below the "\n'
        '           "caller\\n",\n'
        "           sizeof g_rows / sizeof g_rows[0], DEAD_BYTES);" in source
    )

    step = _workflow_step(
        "c-library",
        "The first call of a process is measured, not skipped (INVARIANT-6)",
        workflow=BUILD_TEST_WORKFLOW,
    )
    assert "if: matrix.os == 'ubuntu-latest'\n" in step
    assert "set -euo pipefail" in step, "without pipefail the exit status is tee's"
    assert './build/bin/test_first_call_residue | tee "$RUNNER_TEMP/first_call.txt"' in step
    assert (
        "grep -q '^ok   control: the lazy-binding trampoline is seen, '"
        ' "$RUNNER_TEMP/first_call.txt"' in step
    )
    assert (
        f"grep -q '^{len(rows)} first call(s) under lazy binding: no input-dependent byte in "
        f"the {64 * 1024} below the caller$'"
        ' "$RUNNER_TEMP/first_call.txt"' in step
    )

    # The lane builds the rows the count names: the native PQC group is on,
    # which is the default its configure step leaves alone.
    configure = _workflow_step("c-library", "Configure CMake", workflow=BUILD_TEST_WORKFLOW)
    assert "-DAMA_BUILD_TESTS=ON" in configure and "AMA_USE_NATIVE_PQC" not in configure
    root = ROOT_CMAKE.read_text(encoding="utf-8")
    assert re.search(r"^option\(AMA_USE_NATIVE_PQC .* ON\)$", root, re.M)
    cmake = HARNESS_CMAKE.read_text(encoding="utf-8")
    assert (
        "if(AMA_USE_NATIVE_PQC)\n"
        "    target_compile_definitions(test_first_call_residue PRIVATE "
        "AMA_FIRST_CALL_PQC_GROUP=1)\n" in cmake
    )


# ---------------------------------------------------------------------------
# SVE named to the assembler (AArch64).
# ---------------------------------------------------------------------------

TESTS_C = REPO_ROOT / "tests" / "c"


def _cmake_code(path: Path) -> str:
    """A CMake file with its comments removed, so prose cannot satisfy a rule."""
    return re.sub(r"(?m)#.*$", "", path.read_text(encoding="utf-8"))


def _c_without_comments(text: str) -> str:
    """C source with its comments removed and its string literals kept."""
    return re.sub(r"/\*.*?\*/", "", text, flags=re.DOTALL)


#: An assembler directive that switches an extension, written in a C string.
_ARCH_DIRECTIVE_RE = re.compile(r'"[^"\n]*\.arch(?:_extension)?\b[^"\n]*"')


def _sve_object_sources() -> set[str]:
    """The sources tests/c/CMakeLists.txt compiles once more with SVE on."""
    text = _cmake_code(HARNESS_CMAKE)
    block = re.search(r"add_library\(ama_residue_sve_build OBJECT([^)]*)\)", text)
    assert block, "tests/c/CMakeLists.txt no longer builds ama_residue_sve_build"
    return set(block.group(1).split())


def _directives_are_behind_the_sve_guard(text: str) -> bool:
    """``#if defined(__ARM_FEATURE_SVE)``, the two names defined empty, any
    further ``#define`` lines, then ``#else`` and the two directives.

    Read a line at a time.  As one regular expression the ``#define`` lines
    between the two halves were a repetition inside a repetition, and a line
    that ends in a backslash and is followed by another ``#define`` matched it
    two ways: exponential backtracking on a file of such lines, which CodeQL
    reported (py/redos, 2026-12-05) and its severity gate refuses.  The
    expression also accepted a last ``#define`` that ends in a backslash,
    which makes the ``#else`` part of that macro; this refuses it.
    """
    head = re.search(
        r'#if defined\(__ARM_FEATURE_SVE\)\n#define (\w+_SVE_ON) ""\n#define (\w+_SVE_OFF) ""\n',
        text,
    )
    if head is None:
        return False
    tail = (
        f'#else\n#define {head.group(1)} ".arch_extension sve\\n\\t"\n'
        f'#define {head.group(2)} ".arch_extension nosve"\n'
    )
    end = text.find(tail, head.end())
    if end < 0:
        return False
    continued = False
    for line in text[head.end() : end].splitlines():
        if not continued and not line.startswith("#define "):
            return False
        continued = line.endswith("\\")
    return not continued


def test_the_instruments_never_switch_sve_off_in_a_unit_compiled_with_it() -> None:
    """``.arch_extension nosve`` holds for the rest of the file.

    The register instruments name SVE to the assembler for their own
    statements.  Compiled with SVE themselves (``-march=native`` on an SVE
    host), the compiler vectorises the file's loops with SVE, and a directive
    that switched it off refuses those: 116 assembler errors in the benchmark
    lane's harness build on 2026-12-05, from directives the run before had
    built on a runner whose CPU has no SVE.  Every directive is therefore
    written once, behind ``__ARM_FEATURE_SVE``, and no statement spells one
    itself.
    """
    owners = {}
    for path in sorted(TESTS_C.glob("*.[ch]")):
        text = _c_without_comments(path.read_text(encoding="utf-8"))
        found = _ARCH_DIRECTIVE_RE.findall(text)
        if found:
            owners[path.name] = (text, found)
    assert set(owners) == {"residue_regfile.h", "test_register_residue.c"}, sorted(owners)
    for name, (text, found) in owners.items():
        assert len(found) == 2, f"{name}: a statement spells its own directive: {found}"
        assert _directives_are_behind_the_sve_guard(
            text
        ), f"{name}: the directives are not behind __ARM_FEATURE_SVE"


def test_every_source_that_names_sve_is_compiled_once_with_sve_on() -> None:
    """The build that failed, on every AArch64 host and not by a runner's CPU.

    ``ama_residue_sve_build`` compiles, with ``-march=armv8-a+sve`` last on
    the command line, every test source that reaches one of those directives:
    the ones that spell them and the ones that include the header that does.
    """
    reaches = set()
    for path in sorted(TESTS_C.glob("*.c")):
        text = _c_without_comments(path.read_text(encoding="utf-8"))
        if _ARCH_DIRECTIVE_RE.search(text) or '#include "residue_regfile.h"' in text:
            reaches.add(path.name)
    assert reaches, "no test source names SVE to the assembler; the rule is vacuous"
    assert _sve_object_sources() == reaches

    text = _cmake_code(HARNESS_CMAKE)
    options = re.search(r"target_compile_options\(ama_residue_sve_build PRIVATE([^)]*)\)", text)
    assert options, "ama_residue_sve_build has no compile options of its own"
    flags = options.group(1).split()
    assert flags[-1] == "-march=armv8-a+sve", flags
    assert "-O3" in flags, "nothing is vectorised below -O3 on every compiler"
    condition = text[: text.index("add_library(ama_residue_sve_build")].rsplit("if(", 1)[1]
    assert 'CMAKE_SYSTEM_NAME STREQUAL "Linux"' in condition
    assert 'CMAKE_SYSTEM_PROCESSOR MATCHES "aarch64|arm64|ARM64"' in condition
    assert 'CMAKE_C_COMPILER_ID MATCHES "GNU|Clang"' in condition


def test_an_assembly_function_on_aarch64_begins_with_a_landing_pad() -> None:
    """``bti c`` first, in every AArch64 function no compiler wrote.

    The build is compiled ``-mbranch-protection=standard``.  Where the C
    runtime carries the BTI note too, the executable is mapped ``PROT_BTI``
    and an indirect call must land on ``bti c``; a file-scope assembly
    function has one only if it is written there.  The first-call test's two
    had none, and its first child died of SIGILL in the QEMU lanes built on
    Ubuntu 26.04 (2026-12-05) while passing wherever the runtime carries no
    note.  That lane is the measurement; this holds the source on every host.
    """
    seen = 0
    for path in sorted(TESTS_C.glob("*.[ch]")) + sorted(C_ROOT.rglob("*.[ch]")):
        text = _c_without_comments(path.read_text(encoding="utf-8"))
        for match in re.finditer(
            r'\.type (\w+), %function\\n"\s*\n\s*"(\w+):\\n"\s*\n\s*"([^"]*)"', text
        ):
            seen += 1
            assert match.group(1) == match.group(2), f"{path.name}: {match.group(0)!r}"
            assert (
                match.group(3) == r"\thint #34\n"
            ), f"{path.name}: {match.group(1)} does not begin with `hint #34` (bti c)"
    assert seen == 2, f"{seen} AArch64 assembly function(s) found; the two of the first-call test"


# ---------------------------------------------------------------------------
# CPU detection can run at a scrubbed exit.
# ---------------------------------------------------------------------------

CPUID_C = C_ROOT / "ama_cpuid.c"


def test_cpu_detection_does_not_take_cpuid_from_the_compilers_header_on_x86_64() -> None:
    """``<cpuid.h>`` saves ``%rbx`` with XCHG under clang; the source says why not.

    Every scrubbed exit asks for ``ama_regs_wipe_level()``, so the first
    detection of a process can run with a secret-handling call's residue in
    the caller-saved registers.  clang's header exchanges ``%rbx`` with a
    register the function never wrote, which reads that residue with an
    instruction Intel's DOIT list does not name (the secret-operand gate's
    clang lane, 2026-12-05, six sites).  The x86-64 path is one statement
    with ``%rbx`` as an output; the header's macros remain for 32-bit only.
    """
    code = _c_without_comments(CPUID_C.read_text(encoding="utf-8"))
    assert "__get_cpuid" not in code, "detection calls <cpuid.h>'s __get_cpuid again"
    uses = [m.start() for m in re.finditer(r"\b__cpuid_count\s*\(", code)]
    assert len(uses) == 1, f"{len(uses)} use(s) of __cpuid_count; the 32-bit arm has the one"
    helper = code[code.index("static void ama_x86_cpuid(") : uses[0]]
    assert re.search(
        r"#if defined\(__x86_64__\)\s.*?__asm__ volatile\(\s*\"cpuid\"\s*:\s*\"=a\"\(a\),\s*"
        r"\"=b\"\(b\),\s*\"=c\"\(c\),\s*\"=d\"\(d\)\s*:\s*\"a\"\(leaf\),\s*\"c\"\(sub\)\);"
        r".*?#else\s",
        helper,
        re.S,
    ), "the x86-64 arm is not the one statement with %rbx as an output"


@pytest.mark.parametrize("compiler", ["gcc", "clang"])
@pytest.mark.parametrize("define", ["", "-DAMA_TESTING_MODE"])
def test_the_detection_object_exchanges_no_register(
    compiler: str, define: str, tmp_path: Path
) -> None:
    """Measured on the object: no XCHG but the assembler's own padding.

    The source rule above is what holds on a host with neither compiler; this
    is the instruction itself.  With ``__get_cpuid`` restored, the clang rows
    fail on six exchanges of ``%rbx``; gcc's header has none on x86-64, so its
    rows are the control that the reading of the listing is not vacuous
    (``cpuid`` must be found).
    """
    import platform
    import shutil
    import subprocess

    if platform.machine().lower() not in ("x86_64", "amd64") or sys.platform != "linux":
        pytest.skip("the x86-64 ELF object is what the gate measures")
    cc, objdump = shutil.which(compiler), shutil.which("objdump")
    if cc is None or objdump is None:
        pytest.skip(f"{compiler} or objdump is not on PATH")
    obj = tmp_path / "ama_cpuid.o"
    command = [cc, "-O2", f"-I{REPO_ROOT / 'include'}", f"-I{C_ROOT}", "-c", str(CPUID_C)]
    built = subprocess.run(
        [*command, *([define] if define else []), "-o", str(obj)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert built.returncode == 0, built.stderr
    listing = subprocess.run(
        [objdump, "-d", "--no-show-raw-insn", "-M", "intel", str(obj)],
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    mnemonics = [line.split("\t")[1].split() for line in listing.splitlines() if "\t" in line]
    assert sum(1 for m in mnemonics if m and m[0] == "cpuid") >= 3, "no CPUID in the listing"
    exchanges = [" ".join(m) for m in mnemonics if m and m[0] == "xchg" and m[1:] != ["ax,ax"]]
    assert exchanges == [], f"{compiler} {define}: {exchanges}"


# ---------------------------------------------------------------------------
# A document that states the rule says where it stops.
# ---------------------------------------------------------------------------

#: Where a reader is told that the library clears its dead stack: the
#: invariant, the public header's account at ``ama_secure_stack_wipe()``, and
#: the wiki's security model.
STATES_THE_RULE = (
    REPO_ROOT / "INVARIANTS.md",
    PUBLIC_HEADER,
    REPO_ROOT / "wiki" / "Security-Model.md",
)

_UNOPTIMISED_RE = re.compile(r"\bunoptimi[sz]ed\b", re.IGNORECASE)


def leaf_helpers() -> frozenset[str]:
    """The exports every one of whose rows names depth 0.

    These are the entry points the harness holds to "wrote nothing of its
    input" in place of "cleared its family's depth", and the only rows it
    leaves unjudged in an unoptimised library (``scrub_verdict``).
    """
    return frozenset(name for name, depths in harness_rows().items() if depths == {"0"})


def _passages(text: str) -> list[str]:
    """``text`` as passages: paragraphs, with each list item one of its own.

    A C comment's ``*`` gutter is removed first, so a paragraph of the public
    header's comment is a paragraph here.
    """
    plain = re.sub(r"^[ \t]*/?\*+/?[ \t]?", "", text, flags=re.MULTILINE)
    return [
        " ".join(item.split())
        for block in re.split(r"\n[ \t]*\n", plain)
        for item in re.split(r"\n(?=- )", block)
    ]


def limit_left_unsaid(text: str, leaves: frozenset[str]) -> list[str]:
    """The leaf helpers no passage of ``text`` names beside the unoptimised build.

    The passage that comes closest decides: the one that says "unoptimised"
    (either spelling) and leaves the fewest helpers unnamed.  A helper is
    named by its own name, or by ``ama_consttime_*`` for the four that share
    the prefix.  With no such passage every helper is left unsaid.
    """
    best = sorted(leaves)
    for passage in _passages(text):
        if not _UNOPTIMISED_RE.search(passage):
            continue
        unnamed = sorted(
            name
            for name in leaves
            if not re.search(rf"\b{re.escape(name)}\b", passage)
            and not (name.startswith("ama_consttime_") and "ama_consttime_*" in passage)
        )
        if len(unnamed) < len(best):
            best = unnamed
    return best


def test_the_leaf_helpers_are_the_rows_the_harness_leaves_unjudged() -> None:
    """Depth 0 is what the unjudged branch keys on, and it has members."""
    leaves = leaf_helpers()
    assert {"ama_aes_sbox_consttime", "ama_consttime_swap", "ama_consttime_lookup"} <= leaves
    harness = _c_without_comments(HARNESS.read_text(encoding="utf-8"))
    assert harness.count("if (depth == 0 && !scrub_library_is_optimised) {") == 1
    assert harness.count("g_unjudged++;") == 1


@pytest.mark.parametrize("document", STATES_THE_RULE, ids=lambda path: str(path.name))
def test_a_statement_of_the_rule_names_what_is_outside_it(document: Path) -> None:
    """Each document names every leaf helper where it says "unoptimised".

    "Every secret-handling entry point clears the stack it used" is true of
    the scrubbed entry points.  The leaf helpers are not wrapped, and in an
    unoptimised library three of them leave input-dependent bytes in their own
    frames (re-measured 2026-12-06, gcc 13.3 with no ``-O``: one after the
    swap, three after the lookup, three after the S-box).  ``INVARIANTS.md``
    said so; the wiki and the public header stated the rule without it until
    that date.  The set is read from the harness, so a helper that joins it
    is a failure here until all three documents name it.
    """
    unsaid = limit_left_unsaid(document.read_text(encoding="utf-8"), leaf_helpers())
    assert not unsaid, (
        f"{document.relative_to(REPO_ROOT)} states the stack-clearing rule and no passage "
        f"of it names these beside the unoptimised build: {unsaid}"
    )


_LEAVES = frozenset({"ama_consttime_swap", "ama_consttime_lookup", "ama_aes_sbox_consttime"})


@pytest.mark.parametrize(
    ("text", "unsaid"),
    [
        pytest.param(
            "Unoptimised, ama_consttime_swap, ama_consttime_lookup and\n"
            "ama_aes_sbox_consttime keep their arguments.",
            [],
            id="named in one paragraph",
        ),
        pytest.param(
            "In an unoptimized build the helpers (`ama_consttime_*`,\n"
            "`ama_aes_sbox_consttime`) keep their arguments.",
            [],
            id="the shared prefix and the other spelling",
        ),
        pytest.param(
            " * In an unoptimised build ama_consttime_swap,\n"
            " * ama_consttime_lookup and ama_aes_sbox_consttime keep theirs.\n"
            " *\n"
            " * Another paragraph.",
            [],
            id="a C comment's gutter is not text",
        ),
        pytest.param(
            " * ama_consttime_swap, ama_consttime_lookup, ama_aes_sbox_consttime.\n"
            " *\n"
            " * An unoptimised build is slower.",
            sorted(_LEAVES),
            id="named in another paragraph of a C comment",
        ),
        pytest.param(
            "In an unoptimised build the `ama_consttime_*` helpers keep theirs.",
            ["ama_aes_sbox_consttime"],
            id="the shared prefix names only its own",
        ),
        pytest.param(
            "Unoptimised, ama_consttime_swap and ama_consttime_lookup keep theirs.",
            ["ama_aes_sbox_consttime"],
            id="one helper missing",
        ),
        pytest.param(
            "ama_consttime_swap, ama_consttime_lookup, ama_aes_sbox_consttime.\n"
            "\n"
            "An unoptimised build is slower.",
            sorted(_LEAVES),
            id="named in another paragraph",
        ),
        pytest.param(
            "- ama_consttime_swap, ama_consttime_lookup, ama_aes_sbox_consttime\n"
            "- an unoptimised build is slower",
            sorted(_LEAVES),
            id="named in another list item",
        ),
        pytest.param(
            "Unoptimised, ama_consttime_swapped and ama_consttime_lookup_all and\n"
            "ama_aes_sbox_consttime keep theirs.",
            ["ama_consttime_lookup", "ama_consttime_swap"],
            id="a longer name is not the name",
        ),
        pytest.param("Every entry point clears its stack.", sorted(_LEAVES), id="not said at all"),
    ],
)
def test_the_limit_is_read_passage_by_passage(text: str, unsaid: list[str]) -> None:
    assert limit_left_unsaid(text, _LEAVES) == unsaid
