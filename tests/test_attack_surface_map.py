# Copyright (C) 2025-2026 Steel Security Advisors LLC
# SPDX-License-Identifier: Apache-2.0
"""``docs/ATTACK_SURFACE.md`` matches the tree, and the gap list is empty.

The 2026-10-08 diagnostics recorded two open items: no document mapped the
attack surface to its defences, and 13 exported entry points were reached
by no C test and no fuzz harness.  ``tools/measure_attack_surface.py``
generates the document, ``tests/c/test_export_coverage.c`` closed the 13,
and this gate holds both end states: the committed page is a pure function
of the tree (fixpoint), and no exported entry point is reached by neither
suite.  Deleting the C suite, or adding an ``AMA_API`` declaration with no
test or harness, fails this gate.

A reference is an identifier in C code.  Until 2026-12-05 it was any
mention in a file's text, and the gap list was empty by a comment:
``ama_print_dispatch_info`` was called by no C test and no fuzz harness,
and a sentence describing it in one test file was the credit.  The tests
at the end of this module hold the corrected rule.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

from tools.measure_attack_surface import (
    DOC,
    c_code,
    declared_abi,
    gaps,
    main,
    measure,
    render,
)

REPO = Path(__file__).resolve().parents[1]


def test_the_committed_page_is_at_fixpoint() -> None:
    """PIN: editing the page by hand, or changing the tree without
    regenerating, fails here with the regeneration command."""
    assert DOC.exists(), "docs/ATTACK_SURFACE.md is missing; regenerate with --write"
    expected = render(measure(REPO))
    assert DOC.read_text(encoding="utf-8") == expected, (
        "docs/ATTACK_SURFACE.md does not match the tree; regenerate with: "
        "python tools/measure_attack_surface.py --write"
    )


def test_every_entry_point_is_reached_by_a_c_test_or_fuzz_harness() -> None:
    """PIN: deleting tests/c/test_export_coverage.c reopens the 13 gaps the
    2026-10-08 diagnostics measured, and this names them."""
    missing = gaps(measure(REPO))
    assert missing == [], (
        "exported entry points reached by neither a C test nor a fuzz " f"harness: {missing}"
    )


def test_the_declared_abi_is_the_built_export_set() -> None:
    """RANGE: the instrument's ABI source (AMA_API declarations under
    include/) matches the shared object when one is built; without a build
    the declaration count alone is pinned, so the gate runs on a pristine
    checkout too."""
    declared = declared_abi(REPO)
    assert len(declared) == len(set(declared))
    lib = REPO / "build" / "lib" / "libama_cryptography.so"
    if not lib.exists():
        assert len(declared) >= 190
        return
    import re
    import subprocess

    out = subprocess.run(
        ["nm", "-D", "--defined-only", str(lib)],
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    exported = sorted({m.group(1) for m in re.finditer(r"\sT\s+(ama_\w+)", out)})
    assert exported == declared


def _plant(tmp_path: Path, with_test: bool) -> Path:
    (tmp_path / "include").mkdir(parents=True)
    (tmp_path / "include" / "x.h").write_text(
        "AMA_API int ama_planted_entry(void);\nAMA_API int ama_planted(void);\n",
        encoding="utf-8",
    )
    (tmp_path / "tests" / "c").mkdir(parents=True)
    if with_test:
        (tmp_path / "tests" / "c" / "test_planted.c").write_text(
            "int main(void) { return ama_planted_entry(); }\n", encoding="utf-8"
        )
    return tmp_path


def test_the_instrument_sees_a_gap_and_its_closure(tmp_path: Path) -> None:
    """PIN for the instrument: an unreferenced declaration is a gap, a C-test
    reference closes it, and the match is word-bounded — ``ama_planted`` is
    not credited with ``ama_planted_entry``'s reference."""
    missing = gaps(measure(_plant(tmp_path, with_test=False)))
    assert missing == ["ama_planted", "ama_planted_entry"]

    missing = gaps(measure(_plant(tmp_path / "covered", with_test=True)))
    assert missing == ["ama_planted"]


def _plant_source(tmp_path: Path, body: str) -> Path:
    """A tree with one declared entry point and one C test holding ``body``."""
    (tmp_path / "include").mkdir(parents=True)
    (tmp_path / "include" / "x.h").write_text(
        "AMA_API int ama_planted_entry(void);\n", encoding="utf-8"
    )
    (tmp_path / "tests" / "c").mkdir(parents=True)
    (tmp_path / "tests" / "c" / "test_planted.c").write_text(body, encoding="utf-8")
    return tmp_path


#: C sources that mention the entry point and do not reference it.  Each is
#: a shape measured in this tree on 2026-12-05, when all of them counted.
_NOT_A_REFERENCE = {
    "a sentence in a block comment": (
        "/* ama_planted_entry() now carries this answer on its own row. */\n"
        "int main(void) { return 0; }\n"
    ),
    "a line comment": "int main(void) { return 0; } // see ama_planted_entry\n",
    "a build command naming its file": (
        "/*\n *   clang fuzz_x.c ../src/c/ama_planted_entry.c -o fuzz_x\n */\n"
        "int main(void) { return 0; }\n"
    ),
    "a string literal": (
        '#include <stdio.h>\nint main(void) { puts("via ama_planted_entry"); return 0; }\n'
    ),
    "a comment that a string would have closed": (
        "/* it's ama_planted_entry, isn't it */\nint main(void) { return 0; }\n"
    ),
}

#: C sources that do reference it, in the places a careless scan loses one.
_A_REFERENCE = {
    "a call": "int main(void) { return ama_planted_entry(); }\n",
    "a call after a string that holds a comment opener": (
        "#include <stdio.h>\n"
        'int main(void) { puts("http://x /* y"); return ama_planted_entry(); }\n'
    ),
    "a call between two comments on one line": (
        "int main(void) { /* a */ return ama_planted_entry(); /* b */ }\n"
    ),
    "a call between a character literal holding a quote and a string": (
        "#include <stdio.h>\n"
        'int main(void) { char q = \'"\'; int r = ama_planted_entry(); puts("x"); return r + q; }\n'
    ),
    "a function pointer": ("int main(void) { int (*f)(void) = ama_planted_entry; return f(); }\n"),
}


@pytest.mark.parametrize("shape", sorted(_NOT_A_REFERENCE))
def test_a_mention_outside_code_is_not_a_reference(tmp_path: Path, shape: str) -> None:
    """PIN: with ``c_code`` returning its input unchanged, every row here
    reports the entry point as covered and fails."""
    root = _plant_source(tmp_path, _NOT_A_REFERENCE[shape])
    assert gaps(measure(root)) == ["ama_planted_entry"], shape


@pytest.mark.parametrize("shape", sorted(_A_REFERENCE))
def test_a_reference_in_code_is_found(tmp_path: Path, shape: str) -> None:
    """PIN for the other direction: a scan that blanks too much (a comment
    opener inside a string swallowing the rest of the file, a quote in a
    character literal opening a string) loses a real reference here."""
    root = _plant_source(tmp_path, _A_REFERENCE[shape])
    assert gaps(measure(root)) == [], shape


def test_a_comment_in_a_test_header_is_not_a_reference(tmp_path: Path) -> None:
    """PIN: the shape that exposed the old rule.  A comment in a header under
    ``tests/c`` named an entry point and the page's count for it rose by one;
    headers are blanked like any other C source."""
    root = _plant_source(tmp_path, "int main(void) { return 0; }\n")
    (root / "tests" / "c" / "helper.h").write_text(
        "/* measured after ama_planted_entry() returned */\n#define HELPER 1\n",
        encoding="utf-8",
    )
    assert gaps(measure(root)) == ["ama_planted_entry"]


def test_blanking_keeps_the_tokens_apart() -> None:
    """PIN: a comment between two identifiers must not join them into a
    third, and a literal stays a literal.  Fails with any one of the four
    alternatives removed from the scan, and with a comment blanked to
    nothing instead of a space."""
    assert c_code("ama_a/* x */b") == "ama_a b"
    assert c_code("f(\"ama_x\", 'c');") == "f(\"\", '');"
    assert c_code("a // ama_x\nb") == "a  \nb"


def test_the_python_layer_is_searched_whole(tmp_path: Path) -> None:
    """PIN for a stated limit: the Python column counts a mention in a
    string or a docstring, because the ctypes layer binds by name.  If this
    changes, the page's paragraph about it has to change with it."""
    root = _plant_source(tmp_path, "int main(void) { return 0; }\n")
    (root / "ama_cryptography").mkdir()
    (root / "ama_cryptography" / "binding.py").write_text(
        'NAME = "ama_planted_entry"\n', encoding="utf-8"
    )
    inventory = measure(root)
    assert inventory["ama_planted_entry"]["python"] == ["ama_cryptography/binding.py"]
    assert "Python sources are searched whole" in render(inventory)


def test_the_documented_check_flag_resolves() -> None:
    """PIN (INVARIANT-53): the module's usage text names ``--check``, and
    until 2026-12-05 argparse refused it.  Both spellings of the default
    mode run, and agree."""
    usage = sys.modules[main.__module__].__doc__ or ""

    assert "--check" in usage
    assert main(["--check"]) == 0
    assert main([]) == 0
    with pytest.raises(SystemExit):
        main(["--check", "--write"])
