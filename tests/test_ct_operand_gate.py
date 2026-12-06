# Copyright (C) 2025-2026 Steel Security Advisors LLC
# SPDX-License-Identifier: Apache-2.0
"""Both directions for ``tools/check_ct_operand.py`` and its Valgrind tool.

The gate decides leakage class (c) of INVARIANT-12 — a secret-derived operand
reaching an instruction whose latency may depend on it — and it can be wrong
in four distinct places, each pinned here:

1. **The vendor lists.**  ``tools/ct_operand/allowlists.json`` must stay the
   transcription it claims to be: its sources named, its sizes those of the
   cross-checked extractions, and none of the variable-latency classes the
   documentation says the vendors exclude smuggled back in.
2. **Mnemonic normalisation.**  objdump spells some listed instructions
   differently from the vendor (string moves, REP, the SSE ``movsd`` that is
   NOT the listed string ``MOVSD``); a wrong rule passes or fails the wrong
   instruction.
3. **The verdict.**  A division, floating-point or square-root class on a
   tainted operand fails; so does an unlisted mnemonic (``--inventory`` only
   reports it); a branch-only site passes only when a bit-exact Memcheck run
   of the same driver reports nothing; an unresolvable site, an empty run or
   an unadjudicated branch is inconclusive, never a pass.
4. **The instrument itself.**  The Valgrind tool is built and run on a small
   program that feeds a secret to a divide, a double multiply, a square root
   and a multiply, and the same operations a public value: the report must
   carry exactly the right class on exactly the secret sites.
"""

from __future__ import annotations

import ast
import dataclasses
import importlib.util
import json
import os
import platform
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from collections.abc import Sequence
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
TOOL_PATH = REPO_ROOT / "tools" / "check_ct_operand.py"
ALLOWLISTS = REPO_ROOT / "tools" / "ct_operand" / "allowlists.json"
DUDECT = REPO_ROOT / ".github" / "workflows" / "dudect.yml"
RELEASE = REPO_ROOT / ".github" / "workflows" / "release.yml"
WHEEL_IMAGE_BUILD = REPO_ROOT / ".github" / "scripts" / "build-in-wheel-image.sh"


@pytest.fixture(scope="module")
def gate() -> ModuleType:
    spec = importlib.util.spec_from_file_location("check_ct_operand", TOOL_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["check_ct_operand"] = module
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def ghash() -> ModuleType:
    path = REPO_ROOT / "tools" / "check_ghash_constant_time.py"
    spec = importlib.util.spec_from_file_location("check_ghash_constant_time", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# ---------------------------------------------------------------------------
# 1. The vendor lists
# ---------------------------------------------------------------------------


class TestAllowlists:
    data = json.loads(ALLOWLISTS.read_text(encoding="utf-8"))

    def test_each_list_names_its_source_and_how_it_was_read(self) -> None:
        for isa in ("x86_64", "aarch64"):
            source = self.data[isa]["source"]
            for key in ("publisher", "title", "url", "retrieved", "extraction"):
                assert source.get(key), f"{isa}: source.{key} missing"

    def test_the_lists_are_the_size_of_the_cross_checked_extractions(self) -> None:
        # 594: Intel Table 1, two independent reads agreeing exactly.
        # 651: Arm DIT (non-SME), first read, its four disputed entries
        # confirmed by a third read.
        assert len(self.data["x86_64"]["mnemonics"]) == 594
        assert len(self.data["aarch64"]["mnemonics"]) == 651
        for isa in ("x86_64", "aarch64"):
            names = self.data[isa]["mnemonics"]
            assert len(names) == len(set(names)), f"{isa}: duplicate entries"

    @pytest.mark.parametrize(
        ("isa", "absent"),
        [
            (
                "x86_64",
                [
                    "DIV",
                    "IDIV",
                    "DIVSD",
                    "DIVPS",
                    "VDIVPD",
                    "SQRTSD",
                    "SQRTPS",
                    "VSQRTPD",
                    "MULSD",
                    "ADDSD",
                    "CVTSI2SD",
                    "CVTTSD2SI",
                ],
            ),
            (
                "aarch64",
                ["SDIV", "UDIV", "FDIV", "FSQRT", "FMUL", "FADD", "FMADD", "SCVTF", "FCVTZS"],
            ),
        ],
    )
    def test_no_variable_latency_class_is_listed(self, isa: str, absent: list[str]) -> None:
        """The documentation says the vendors list no divide, no FP arithmetic
        and no square root; if an edit ever adds one, that sentence is false."""
        listed = set(self.data[isa]["mnemonics"])
        assert not listed & set(absent), sorted(listed & set(absent))

    def test_multiply_is_admitted_and_the_documentation_says_so(self) -> None:
        assert {"MUL", "IMUL", "MULX", "PMULUDQ"} <= set(self.data["x86_64"]["mnemonics"])
        assert {"MADD", "UMULH", "SMULH", "UMADDL"} <= set(self.data["aarch64"]["mnemonics"])
        assert "multiply" in self.data["variable_latency_classes"]

    def test_the_listed_movsd_is_the_string_move(self) -> None:
        assert "A5" in self.data["x86_64"]["opcode_notes"]["MOVSD"]
        assert "MOVSD" in self.data["x86_64"]["mnemonics"]

    def test_rep_entries_carry_the_count_footnote(self) -> None:
        for name in ("REP_MOVSB", "REP_STOSB"):
            assert name in self.data["x86_64"]["mnemonics"]
            assert "CX" in self.data["x86_64"]["footnotes"][name]


# ---------------------------------------------------------------------------
# 2. Mnemonic normalisation
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("rep movs QWORD PTR es:[rdi],QWORD PTR ds:[rsi]", "REP_MOVSQ"),
        ("rep stos BYTE PTR es:[rdi],al", "REP_STOSB"),
        ("movs BYTE PTR es:[rdi],BYTE PTR ds:[rsi]", "MOVSB"),
        ("movs DWORD PTR es:[rdi],DWORD PTR ds:[rsi]", "MOVSD"),
        ("movsd  xmm0,QWORD PTR [rsp+0x8]", "MOVSD(SSE)"),
        ("lock add DWORD PTR [rip+0x10],0x1", "ADD"),
        ("notrack jmp rax", "JMP"),
        ("div    rcx", "DIV"),
        ("vpmuludq ymm0,ymm1,ymm2", "VPMULUDQ"),
        # objdump's selector-immediate aliases of PCLMULQDQ are one instruction.
        ("pclmullqlqdq xmm1,xmm2", "PCLMULQDQ"),
        ("pclmulhqhqdq xmm1,xmm2", "PCLMULQDQ"),
        ("pclmullqhqdq xmm1,xmm2", "PCLMULQDQ"),
        ("vpclmulhqlqdq ymm0,ymm1,ymm2", "VPCLMULQDQ"),
    ],
)
def test_x86_canonical(gate: ModuleType, text: str, expected: str) -> None:
    assert gate.x86_canonical(text) == expected


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("orr\tx0, xzr, x1", "ORR"),
        ("b.eq\t1234 <f+0x10>", "B"),
        ("cmphi\tp0.s, p1/z, z0.s, z1.s", "CMP"),
        ("udiv\tw0, w1, w2", "UDIV"),
    ],
)
def test_aarch64_canonical(gate: ModuleType, text: str, expected: str) -> None:
    assert gate.aarch64_canonical(text) == expected


@pytest.mark.skipif(
    platform.machine().lower() not in ("x86_64", "amd64") or not shutil.which("as"),
    reason="the spelling probes assemble x86-64 with GNU as",
)
def test_condition_code_synonyms_are_learned_from_the_assembler(
    gate: ModuleType, tmp_path: Path
) -> None:
    allowed, _ = gate.load_allowlist("x86_64")
    spellings = gate.derive_x86_spellings(allowed, tmp_path)
    # objdump prints the Z/E and NB/AE synonyms one way; whichever it is, it
    # must map back to a listed name, and MOV-with-imm64 prints as movabs.
    assert spellings.get("MOVABS") == "MOV"
    assert "CMOVZ" in spellings.values() and "SETNB" in spellings.values()
    assert all(listed in allowed for listed in spellings.values())


#: The shape GNU objdump prints for a MinGW (COFF) probe object: .text is
#: padded to its alignment, so `nop`s follow the last probe's instruction.
#: Pairing probes with lines by position read 39 lines for 33 probes on every
#: Windows pytest lane (2026-11-07); this fixture is that shape, so the rule is
#: held on every host, not only on one with an assembler.
_COFF_PROBE_DUMP = """
probe.o:     file format pe-x86-64

Disassembly of section .text:

0000000000000000 <ctprobe_0>:
   0:\tcmove  rax,rbx

0000000000000004 <ctprobe_1>:
   4:\tsete   al
   7:\tnop
   8:\tnop
   9:\tnop
"""


class TestProbeTexts:
    def test_section_padding_after_the_last_probe_is_ignored(self, gate: ModuleType) -> None:
        assert gate.probe_texts(_COFF_PROBE_DUMP, 2) == ["cmove  rax,rbx", "sete   al"]

    def test_a_missing_probe_is_refused(self, gate: ModuleType) -> None:
        with pytest.raises(RuntimeError, match=r"probe\(s\) \[2\]"):
            gate.probe_texts(_COFF_PROBE_DUMP, 3)

    def test_a_probe_that_is_not_one_instruction_is_refused(self, gate: ModuleType) -> None:
        dump = _COFF_PROBE_DUMP.replace(
            "   0:\tcmove  rax,rbx\n", "   0:\tcmove  rax,rbx\n   3:\tnop\n"
        )
        with pytest.raises(RuntimeError, match="exactly one instruction"):
            gate.probe_texts(dump, 2)

    def test_lines_under_another_symbol_are_not_read_as_a_probe(self, gate: ModuleType) -> None:
        # Between two probes, where it would otherwise count as a second
        # instruction of probe 0 and fail the one-instruction rule.
        dump = _COFF_PROBE_DUMP.replace(
            "\n0000000000000004 <ctprobe_1>:",
            "\n0000000000000003 <other>:\n   3:\tud2\n\n0000000000000004 <ctprobe_1>:",
        )
        assert gate.probe_texts(dump, 2) == ["cmove  rax,rbx", "sete   al"]


@pytest.mark.skipif(not hasattr(os, "getuid"), reason="POSIX ownership and modes")
class TestToolCache:
    """The staged tool is executed, so its cache must be private to the caller."""

    def test_the_default_is_per_user_not_the_shared_temporary_directory(
        self, gate: ModuleType, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "xdg"))
        assert gate.default_cache() == tmp_path / "xdg" / "ama-ctoperand"
        monkeypatch.delenv("XDG_CACHE_HOME")
        assert gate.default_cache() == Path.home() / ".cache" / "ama-ctoperand"
        assert Path(tempfile.gettempdir()) not in gate.default_cache().parents

    def test_a_new_cache_is_created_private(self, gate: ModuleType, tmp_path: Path) -> None:
        cache = tmp_path / "new" / "cache"
        gate._require_private_dir(cache)
        assert stat.S_IMODE(cache.stat().st_mode) & 0o077 == 0

    @pytest.mark.parametrize("where", ["cache", "stage"])
    def test_a_group_or_world_writable_directory_is_refused(
        self, gate: ModuleType, tmp_path: Path, where: str
    ) -> None:
        cache = tmp_path / "cache"
        stage = cache / "vglib-amd64-linux"
        stage.mkdir(parents=True, mode=0o700)
        cache.chmod(0o700)
        (cache if where == "cache" else stage).chmod(0o777)
        # Refused before Valgrind is looked up or anything staged is trusted.
        with pytest.raises(ValueError, match="writable by group or others"):
            gate.build_tool("x86_64", cache)

    def test_a_symlinked_stage_is_refused(self, gate: ModuleType, tmp_path: Path) -> None:
        cache = tmp_path / "cache"
        cache.mkdir(mode=0o700)
        elsewhere = tmp_path / "planted"
        elsewhere.mkdir(mode=0o700)
        (cache / "vglib-amd64-linux").symlink_to(elsewhere)
        with pytest.raises(ValueError, match="not a plain directory"):
            gate.build_tool("x86_64", cache)

    def test_another_users_directory_is_refused(
        self, gate: ModuleType, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        cache = tmp_path / "cache"
        cache.mkdir(mode=0o700)
        owner = cache.stat().st_uid
        monkeypatch.setattr(gate.os, "getuid", lambda: owner + 1)
        with pytest.raises(ValueError, match="owned by uid"):
            gate.build_tool("x86_64", cache)


_STATIC_PROBE = """
        .intel_syntax noprefix
        .text
        .globl static_probe
static_probe:
        endbr64
        vpxor   ymm0, ymm1, ymm2
        vpshufb ymm3, ymm4, ymm5
        test    rdi, rdi
        jne     1f
        nop
        xchg    ax, ax
        vmovaps ymm0, YMMWORD PTR [rsp]
1:      ret
"""


_KECCAK_KERNEL = """
        .globl ama_keccak_f1600_x4_avx512
ama_keccak_f1600_x4_avx512:
        endbr64
        vmovdqa64 ymm16, YMMWORD PTR [rdi]
        vpternlogq ymm0, ymm1, ymm2, 0xd2
        vprolq  ymm0, ymm0, 1
        ret
"""

_KECCAK_STUB = """
        .globl ama_keccak_f1600_x4_avx512
ama_keccak_f1600_x4_avx512:
        endbr64
        sub     rsp, 8
        xor     eax, eax
        call    abort
"""

_VAES_KERNEL = """
        .globl ama_aes256_gcm_encrypt_vaes_avx2
ama_aes256_gcm_encrypt_vaes_avx2:
        vaesenc ymm0, ymm0, ymm1
        vaesenclast ymm0, ymm0, ymm2
        ret
        .globl ama_aes256_gcm_decrypt_vaes_avx2
ama_aes256_gcm_decrypt_vaes_avx2:
        vaesenc ymm0, ymm0, ymm1
        ret
"""


#: `--static` judges ELF members: `object_isa` asks readelf, and the lane that
#: runs it is a Linux one.  GNU as writes PE-COFF on Windows and the macOS
#: assembler writes Mach-O, so on those hosts the tool answers INCONCLUSIVE
#: before it reaches the per-member rule -- its contract, which
#: `test_a_member_that_is_not_elf_is_inconclusive` holds on every host, and
#: not what the cases under this mark measure.  (They ran unguarded on the
#: first push, and failed on both Windows lanes for exactly that reason.)
_ELF_ASSEMBLER = pytest.mark.skipif(
    not sys.platform.startswith("linux"),
    reason="--static reads ELF members; this host's assembler writes another object format",
)


@pytest.mark.skipif(
    platform.machine().lower() not in ("x86_64", "amd64") or not shutil.which("as"),
    reason="assembles an x86-64 probe with GNU as",
)
class TestStaticListing:
    """The AVX-512/VAES lane: no taint, every instruction held to the list."""

    def test_only_the_unlisted_data_instruction_is_reported(
        self, gate: ModuleType, tmp_path: Path
    ) -> None:
        src = tmp_path / "probe.s"
        obj = tmp_path / "probe.o"
        src.write_text(_STATIC_PROBE, encoding="utf-8")
        subprocess.run(["as", "-o", str(obj), str(src)], check=True)
        allowed, _ = gate.load_allowlist("x86_64")
        spell_dir = tmp_path / "spellings"
        spell_dir.mkdir()
        counts, bad = gate.static_listing(
            [obj], allowed, gate.derive_x86_spellings(allowed, spell_dir)
        )
        # The listed SIMD logic, the control transfers and the padding pass;
        # the FP-domain move clang emitted for a stack copy of round keys
        # (src/c/avx2/ama_aes_gcm_vaes_avx2.c) does not.
        assert [name for _, name, _ in bad] == ["VMOVAPS"], bad
        assert {"VPXOR", "VPSHUFB", "JNE", "RET", "NOP", "ENDBR64"} <= set(counts)

    def test_a_missing_member_is_inconclusive(self, gate: ModuleType, tmp_path: Path) -> None:
        archive = tmp_path / "lib.a"
        obj = tmp_path / "probe.o"
        src = tmp_path / "probe.s"
        src.write_text(_STATIC_PROBE, encoding="utf-8")
        subprocess.run(["as", "-o", str(obj), str(src)], check=True)
        subprocess.run(["ar", "rcs", str(archive), str(obj)], check=True)
        status = gate.main(
            ["--static", "--lib", str(archive), "--member", "ama_sha3_x4_avx512.c.o"]
        )
        assert status == 2

    @staticmethod
    def _archive(tmp_path: Path, members: dict[str, str]) -> Path:
        archive = tmp_path / "lib.a"
        for name, body in members.items():
            src = tmp_path / (name + ".s")
            src.write_text(".intel_syntax noprefix\n.text\n" + body, encoding="utf-8")
            subprocess.run(["as", "-o", str(tmp_path / name), str(src)], check=True)
        subprocess.run(["ar", "rcs", str(archive), *members], cwd=tmp_path, check=True)
        return archive

    def test_a_member_that_is_not_elf_is_inconclusive(
        self, gate: ModuleType, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        """A member that is not an ELF object is neither passed nor judged.

        What a Windows or macOS host hands the tool, made here from text so
        that every host runs it: the answer is INCONCLUSIVE and says why, and
        the per-member rule is never reached.  `ar rc`, with no symbol index,
        because there are no symbols to index.
        """
        archive = tmp_path / "lib.a"
        (tmp_path / "ama_sha3_x4_avx512.c.o").write_text("not an object\n", encoding="utf-8")
        subprocess.run(
            ["ar", "rc", str(archive), "ama_sha3_x4_avx512.c.o"], cwd=tmp_path, check=True
        )
        status = gate.main(
            ["--static", "--lib", str(archive), "--member", "ama_sha3_x4_avx512.c.o"]
        )
        captured = capsys.readouterr()
        assert status == 2, captured
        assert "not ELF objects of one listed ISA" in captured.err
        assert "holds" not in captured.out

    @_ELF_ASSEMBLER
    @pytest.mark.parametrize(
        ("keccak", "expected", "said"),
        [
            # The kernel: its entry point, written with VPTERNLOGQ.
            (_KECCAK_KERNEL, 0, "holds ama_keccak_f1600_x4_avx512"),
            # What the source compiles to without -mavx512f -mavx512vl: the
            # same symbol over a call to abort, every instruction listed.
            (_KECCAK_STUB, 2, "this is the stub"),
            # The symbol under another name, and nothing at all.
            (_KECCAK_KERNEL.replace("ama_keccak_f1600_x4_avx512", "other"), 2, "not defined"),
            ("", 2, "not defined"),
        ],
        ids=["kernel", "stub", "renamed", "empty"],
    )
    def test_a_member_must_hold_the_kernel_it_is_listed_for(
        self,
        gate: ModuleType,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
        keccak: str,
        expected: int,
        said: str,
    ) -> None:
        """A listing judges what is there.  Beside a VAES member that holds
        its kernel, a Keccak member that is empty, or the abort stub, used to
        pass on the combined instruction count."""
        archive = self._archive(
            tmp_path,
            {"ama_sha3_x4_avx512.c.o": keccak, "ama_aes_gcm_vaes_avx2.c.o": _VAES_KERNEL},
        )
        status = gate.main(
            [
                "--static",
                "--lib",
                str(archive),
                "--member",
                "ama_sha3_x4_avx512.c.o",
                "--member",
                "ama_aes_gcm_vaes_avx2.c.o",
            ]
        )
        captured = capsys.readouterr()
        assert status == expected, captured
        assert said in captured.out + captured.err
        assert "holds ama_aes256_gcm_encrypt_vaes_avx2" in captured.out

    @_ELF_ASSEMBLER
    def test_a_member_with_no_row_is_inconclusive(
        self, gate: ModuleType, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        archive = self._archive(tmp_path, {"unregistered.c.o": _KECCAK_KERNEL})
        assert gate.main(["--static", "--lib", str(archive), "--member", "unregistered.c.o"]) == 2
        assert "STATIC_MEMBERS has no row" in capsys.readouterr().err


class TestStaticMembers:
    """The per-member rule itself, and the table against the tree."""

    def test_a_host_without_readelf_has_no_isa_to_report(
        self, gate: ModuleType, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """No `readelf` (stock macOS) is "not an ELF object", not a traceback."""
        real = subprocess.run

        def run(argv: list[str], *args: Any, **kwargs: Any) -> Any:
            if argv[0] == "readelf":
                raise FileNotFoundError(2, "No such file or directory", "readelf")
            return real(argv, *args, **kwargs)

        monkeypatch.setattr(gate.subprocess, "run", run)
        assert gate.object_isa(tmp_path / "absent.o") is None

    def test_the_refusals(self, gate: ModuleType) -> None:
        refusal = gate.static_refusal
        kernel = {"ama_keccak_f1600_sve2": 3}
        sve = ["ld1d    z0.d, p0/z, [x0]", "eor3    z0.d, z0.d, z1.d, z2.d", "ret"]
        assert refusal("ama_sha3_sve2.c.o", kernel, sve) is None
        # Defined, and not one SVE instruction in it.
        assert "this is the stub" in refusal("ama_sha3_sve2.c.o", kernel, ["mov x0, x1", "ret"])
        # A label with no code under it is not a definition.
        assert "not defined" in refusal("ama_sha3_sve2.c.o", {"ama_keccak_f1600_sve2": 0}, sve)
        assert "not defined" in refusal("ama_sha3_sve2.c.o", {"other": 3}, sve)
        # A placeholder holds nothing; one that gained code is no placeholder.
        assert refusal("ama_argon2_sve2.c.o", {}, []) is None
        gained = refusal("ama_argon2_sve2.c.o", {"ama_argon2_g_sve2": 3}, sve)
        assert "placeholder" in gained and "ama_argon2_g_sve2" in gained
        assert "no row" in refusal("ama_new_sve2.c.o", kernel, sve)

    def test_every_row_names_the_functions_its_source_defines(self, gate: ModuleType) -> None:
        """A row is a statement about a source file, so it is held to it: the
        kernels are exactly the functions the file defines with external
        linkage, and a placeholder row is a file that defines none."""
        definition = re.compile(r"^(?!static\b)[A-Za-z_][\w \t\*]*?\b(ama_\w+)\s*\(", re.M)
        sources = {path.name: path for path in (REPO_ROOT / "src" / "c").rglob("*.c")}
        for member, row in gate.STATIC_MEMBERS.items():
            source = sources[member.removesuffix(".o")]
            defined = set(definition.findall(source.read_text(encoding="utf-8")))
            assert set(row.kernels) == defined, (member, sorted(defined))
            assert bool(row.witness) == bool(row.kernels), member
        placeholders = {m for m, row in gate.STATIC_MEMBERS.items() if not row.kernels}
        assert placeholders == {
            "ama_sphincs_sve2.c.o",
            "ama_aes_gcm_sve2.c.o",
            "ama_ed25519_sve2.c.o",
            "ama_chacha20poly1305_sve2.c.o",
            "ama_argon2_sve2.c.o",
        }

    @pytest.mark.parametrize("name", ["secret-operand-check", "secret-operand-check-arm64"])
    def test_every_member_the_workflow_lists_has_a_row(self, gate: ModuleType, name: str) -> None:
        runs = "\n".join(step.get("run", "") for step in _job(name)["steps"])
        listed = set(re.findall(r"--member (\S+)", runs))
        assert listed, name
        assert listed <= set(gate.STATIC_MEMBERS), sorted(listed - set(gate.STATIC_MEMBERS))


# ---------------------------------------------------------------------------
# 3. IR classes and the verdict
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("Iop_DivModU128to64", "DIV"),
        ("Iop_DivU64", "DIV"),
        ("Iop_Div64Fx2", "DIV"),
        ("Iop_SqrtF64", "SQRT"),
        ("Iop_RSqrtEst32Fx4", "SQRT"),
        ("Iop_MulF64", "FP"),
        ("Iop_Add32Fx4", "FP"),
        ("Iop_I64StoF64", "FP"),
        ("Iop_F32toI32Sx4_RZ", "FP"),
        ("Iop_RoundF64toIntE", "FP"),
        # Width-less conversions out of FP: not spelled this way by any VEX
        # release through 3.26, but the table follows the installed header.
        ("Iop_FtoI32Sx4_RZ", "FP"),
        ("Iop_FtoI32Ux4_RZ", "FP"),
        ("Iop_QFtoI32Sx4_RZ", "FP"),
        ("Iop_ReinterpF64asI64", None),
        ("Iop_CmpORD32U", None),
        ("Iop_MullU64", None),
        ("Iop_Add64", None),
        ("Iop_Perm8x16", None),
    ],
)
def test_op_class(gate: ModuleType, name: str, expected: str | None) -> None:
    assert gate.op_class(name) == expected


@pytest.mark.requires_memcheck
def test_the_generated_class_table_is_nonempty_for_the_installed_vex(gate: ModuleType) -> None:
    header = Path("/usr/include/valgrind/libvex_ir.h")
    if not header.is_file():
        pytest.skip("Valgrind tool headers are not installed")
    text, counts = gate.generate_opclass_header(header)
    assert all(counts[c] > 0 for c in gate.BLOCKING_CLASSES), counts
    assert "case Iop_DivModU128to64:" in text and "case Iop_MullU64:" not in text


def _report(sites: list[str]) -> str:
    body = "\n".join(sites)
    count = sum(1 for line in sites if line.startswith("site "))
    return (
        "ctoperand 3\ntainted_bytes 32\ntaint_requests 1\ndeclassified_bytes 0\n"
        f"consumptions 10\nsuperblocks 5\nsites {count}\n{body}\nend\n"
    )


def _classify(gate: ModuleType, text: str, table: dict[int, str]) -> Any:
    report = gate.parse_report(text)
    for site in report.sites:
        site.file_offset = site.ip  # identity mapping for the synthetic object
    return gate.classify(
        report, "x86_64", {"MOV", "DIV", "IMUL"}, {}, set(), disassembly={"obj": table}
    )


@pytest.mark.parametrize(
    ("bits", "expected"),
    [
        (["BRANCH"], True),
        (["BRANCH", "OTHER"], False),
        (["OTHER"], False),
        ([], False),
        (["BRANCH", "DIV"], True),
    ],
)
def test_only_a_pure_branch_is_labelled_class_a(
    gate: ModuleType, bits: list[str], expected: bool
) -> None:
    """An unlisted instruction whose result also reaches a register or memory
    keeps an operand-latency question; only a pure branch defers to Memcheck."""
    value = sum(gate.CLASS_BITS[b] for b in bits)
    assert gate.is_branch_only(value) is expected


class TestVerdict:
    def test_a_report_must_be_complete(self, gate: ModuleType) -> None:
        with pytest.raises(ValueError):
            gate.parse_report("ctoperand 3\ntainted_bytes 1\n")
        with pytest.raises(ValueError):
            gate.parse_report("ctoperand 1\nend\n")
        with pytest.raises(ValueError):
            gate.parse_report(_report([]).replace("sites 0", "sites 3"))

    def test_a_division_class_blocks(
        self, gate: ModuleType, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(gate, "load_segments", lambda obj: [(0, 0, 1 << 20)])
        verdict = _classify(
            gate,
            _report(["site 0x10 4 0x10 0x1 obj", "  at f"]),
            {0x10: "f+0x0\tdiv    rcx"},
        )
        assert [name for _, name, _ in verdict.class_violations] == ["DIV"]

    def test_an_unlisted_mnemonic_is_inventoried_not_blocking(
        self, gate: ModuleType, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(gate, "load_segments", lambda obj: [(0, 0, 1 << 20)])
        verdict = _classify(
            gate,
            _report(["site 0x20 1 0x20 0x0 obj", "  at f"]),
            {0x20: "f+0x0\tcwde"},
        )
        assert not verdict.class_violations
        assert [name for _, name, _ in verdict.unlisted] == ["CWDE"]

    def test_a_listed_multiply_is_neither(
        self, gate: ModuleType, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(gate, "load_segments", lambda obj: [(0, 0, 1 << 20)])
        verdict = _classify(
            gate,
            _report(["site 0x30 1 0x30 0x0 obj", "  at f"]),
            {0x30: "f+0x0\timul   rax,rbx"},
        )
        assert not verdict.class_violations and not verdict.unlisted

    def test_a_site_that_cannot_be_disassembled_is_unresolved(
        self, gate: ModuleType, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(gate, "load_segments", lambda obj: [(0, 0, 1 << 20)])
        verdict = _classify(gate, _report(["site 0x40 1 0x40 0x0 obj", "  at f"]), {})
        assert len(verdict.unresolved) == 1

    def test_the_outcome_rule(self, gate: ModuleType, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(gate, "load_segments", lambda obj: [(0, 0, 1 << 20)])
        bits = gate.CLASS_BITS

        def verdict(mnemonic: str, classes: int) -> Any:
            return _classify(
                gate,
                _report([f"site 0x50 1 0x50 {classes:#x} obj", "  at f"]),
                {0x50: f"f+0x0\t{mnemonic}"},
            )

        listed = verdict("imul   rax,rbx", bits["OTHER"])
        unlisted = verdict("cwde", bits["OTHER"])
        branch = verdict("je     10 <f>", bits["BRANCH"])
        division = verdict("div    rcx", bits["DIV"] | bits["OTHER"])
        assert gate.outcome(listed, None, False)[0] == 0
        assert gate.outcome(division, None, True)[0] == 1
        # An unlisted mnemonic blocks; --inventory reports it and passes.
        assert gate.outcome(unlisted, None, False)[0] == 1
        assert gate.outcome(unlisted, None, True)[0] == 0
        # A branch-only site is decided by Memcheck, never by its label.
        assert gate.outcome(branch, None, False)[0] == 2
        assert gate.outcome(branch, 0, False)[0] == 0
        assert gate.outcome(branch, 3, False)[0] == 1
        assert gate.outcome(branch, 3, True)[0] == 1
        # A Memcheck run that was made and reported fails the run whether or
        # not the operand tool labelled a site for it: for an operand-only
        # target that run is the only branch and address check there is.
        assert gate.outcome(listed, 0, False)[0] == 0
        assert gate.outcome(listed, 2, False)[0] == 1
        assert gate.outcome(listed, 2, True)[0] == 1

    def test_the_adjudication_keeps_the_taint_lanes_count(
        self, gate: ModuleType, ghash: ModuleType, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        """A secret used as an indirect call target is worded "Use of
        uninitialised value", not "Conditional jump or move".  The
        adjudication used to recount only the second shape and read a log
        holding the first as 0 reports."""
        log = (
            "==7== Use of uninitialised value of size 8\n"
            "==7==    at 0x127900: ama_argon2id_core (in driver)\n"
        )
        monkeypatch.setattr(ghash, "_run_taint", lambda driver, workdir: (1, log))
        assert gate.adjudicate(ghash, tmp_path / "driver", tmp_path) == (1, log)
        monkeypatch.setattr(ghash, "_run_taint", lambda driver, workdir: None)
        assert gate.adjudicate(ghash, tmp_path / "driver", tmp_path) is None

    def test_memcheck_is_asked_exactly_when_a_site_is_branch_only(self, gate: ModuleType) -> None:
        """A branch-only label is a question; no label, no run.

        An unconditional run for the operand-only target was tried and
        withdrawn the same day: on the shipped shared object, where
        AMA_CT_DECLASSIFY is a no-op, Memcheck reports Argon2id's reference
        index as RFC 9106 defines it (4 reports), and this gate runs there.
        """
        assert not gate.memcheck_is_due(0)
        assert gate.memcheck_is_due(1)

    def test_a_missing_library_is_inconclusive(self, gate: ModuleType, tmp_path: Path) -> None:
        assert gate.main(["--lib", str(tmp_path / "absent.a"), "--target", "x25519"]) == 2

    def test_deny_may_only_narrow_the_list(self, gate: ModuleType, tmp_path: Path) -> None:
        lib = tmp_path / "lib.a"
        lib.write_bytes(b"")
        assert gate.main(["--lib", str(lib), "--target", "x25519", "--deny", "NOTAMNEMONIC"]) == 2


_A64_STATIC_PROBE = """
        .arch armv9-a+sve2
        .text
        .globl admitted
        .type admitted, %function
admitted:
        bti     c
        add     x0, x1, x2
        ld1h    z0.h, p0/z, [x1]
        add     z0.h, z0.h, z1.h
        ptrue   p0.h
        pfalse  p1.b
        cnth    x3
        rdvl    x4, #1
        adrp    x5, admitted
        movz    w9, #0x2001
        movz    w3, #0x1
        movk    w9, #0x380, lsl #16
        movn    x10, #0x0
        movk    x10, #0x380, lsl #48
        cbz     x0, 1f
        subs    x0, x0, #1
        b.ne    1f
1:      ret
        .size admitted, .-admitted

        .globl refused
        .type refused, %function
refused:
        movk    w9, #0x1
        udiv    w0, w1, w2
        whilelt p0.h, x1, x2
        cntp    x0, p0, p0.h
        fmov    w0, s0
        movz    w9, #0x1
        add     w9, w9, w1
        movk    w9, #0x2, lsl #16
        movz    w11, #0x1
        bl      admitted
        movk    w11, #0x2, lsl #16
        movz    w12, #0x1
2:      movk    w12, #0x2, lsl #16
        subs    x0, x0, #1
        b.ne    2b
        movz    w13, #0x1
        orr     x14, xzr, x13
        movk    x13, #0x2, lsl #16
        ret
        .size refused, .-refused
"""


def _aarch64_cc() -> str | None:
    """A compiler that targets AArch64 ELF: the native one or the cross one."""
    if sys.platform.startswith("linux") and platform.machine().lower() in ("aarch64", "arm64"):
        return shutil.which("cc") or shutil.which("gcc")
    return shutil.which("aarch64-linux-gnu-gcc")


@pytest.mark.requires_aarch64_toolchain
class TestStaticListingAArch64:
    """The SVE2 lane: Valgrind cannot execute SVE, so the kernels are held to
    Arm's DIT list by reading them.

    The rule is the x86-64 one with two additions an AArch64 listing needs,
    and each is held here from both sides.  Instructions that read no register
    (an immediate, a page address, a constant predicate, the vector length)
    have no row on the list and are admitted by name.  MOVK reads the register
    it completes, and is admitted only where that register still holds the
    immediate a MOVZ or MOVN wrote: refused with no such instruction before
    it, after one whose register has since been named, across a call, at a
    branch target, and after its register was read under its other width.
    """

    def _listing(self, gate: ModuleType, tmp_path: Path) -> tuple[dict[str, int], list[str]]:
        compiler = _aarch64_cc()
        objdump = gate.objdump_for("aarch64")
        if compiler is None or objdump is None:
            pytest.skip("no AArch64 compiler and disassembler on this host")
        src = tmp_path / "probe.s"
        obj = tmp_path / "probe.o"
        src.write_text(_A64_STATIC_PROBE, encoding="utf-8")
        subprocess.run([compiler, "-c", "-o", str(obj), str(src)], check=True)
        assert gate.object_isa(obj) == "aarch64"
        allowed, _ = gate.load_allowlist("aarch64")
        counts, bad = gate.static_listing([obj], allowed, {}, "aarch64", objdump)
        return counts, [text.split()[0] + " " + text.split()[1] for _, _, text in bad]

    def test_what_is_admitted_and_what_is_refused(self, gate: ModuleType, tmp_path: Path) -> None:
        counts, bad = self._listing(gate, tmp_path)
        # Nothing in `admitted`; in `refused`, the five instructions that take
        # register data and are not listed, and every MOVK whose register is
        # not known to hold an immediate, in source order.
        assert bad == [
            "movk w9,",
            "udiv w0,",
            "whilelt p0.h,",
            "cntp x0,",
            "fmov w0,",
            "movk w9,",
            "movk w11,",
            "movk w12,",
            "movk x13,",
        ], bad
        assert {"HINT", "PTRUE", "PFALSE", "CNTH", "RDVL", "ADRP", "MOVZ", "MOVN"} <= set(counts)
        assert counts["MOVK"] == 7

    def test_the_archive_is_listed_against_its_own_architecture(
        self,
        gate: ModuleType,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """--static reads the ISA from the members, not from the host: the
        same command lists an AArch64 archive on an x86-64 host that has the
        cross binutils, and refuses rather than guess where it cannot."""
        compiler = _aarch64_cc()
        if compiler is None or gate.objdump_for("aarch64") is None:
            pytest.skip("no AArch64 compiler and disassembler on this host")
        src = tmp_path / "probe.s"
        obj = tmp_path / "probe.o"
        archive = tmp_path / "lib.a"
        src.write_text(_A64_STATIC_PROBE, encoding="utf-8")
        subprocess.run([compiler, "-c", "-o", str(obj), str(src)], check=True)
        subprocess.run(["ar", "rcs", str(archive), str(obj)], check=True)
        monkeypatch.setitem(
            gate.STATIC_MEMBERS,
            "probe.o",
            gate.StaticMember(("admitted", "refused"), gate._SVE_Z_REGISTER),
        )
        assert gate.main(["--static", "--lib", str(archive), "--member", "probe.o"]) == 1
        out = capsys.readouterr().out
        assert "(aarch64)" in out and "9 instruction(s) are neither" in out
        junk = tmp_path / "junk.o"
        junk.write_bytes(b"not an object")
        subprocess.run(["ar", "rcs", str(tmp_path / "junk.a"), str(junk)], check=True)
        assert gate.main(["--static", "--lib", str(tmp_path / "junk.a"), "--member", "junk.o"]) == 2

    def test_a_placeholder_member_passes_empty_and_not_once_it_holds_code(
        self, gate: ModuleType, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        """Five SVE2 files hold no kernel yet.  Beside a member that holds
        its kernel, the empty object such a file compiles to is admitted AS a
        placeholder; the same member holding code is not, so a kernel that
        arrives there cannot be listed without being named."""
        compiler = _aarch64_cc()
        if compiler is None or gate.objdump_for("aarch64") is None:
            pytest.skip("no AArch64 compiler and disassembler on this host")
        kernel = (
            ".arch armv9-a+sve2\n.text\n.globl ama_keccak_f1600_sve2\n"
            ".type ama_keccak_f1600_sve2, %function\nama_keccak_f1600_sve2:\n"
            "        ld1d    z0.d, p0/z, [x0]\n        eor     z0.d, z0.d, z1.d\n        ret\n"
        )
        gained = kernel.replace("ama_keccak_f1600_sve2", "ama_argon2_g_sve2")

        def run(placeholder: str) -> int:
            members = {"ama_sha3_sve2.c.o": kernel, "ama_argon2_sve2.c.o": placeholder}
            for name, body in members.items():
                src = tmp_path / (name + ".s")
                src.write_text(body, encoding="utf-8")
                subprocess.run([compiler, "-c", "-o", str(tmp_path / name), str(src)], check=True)
            archive = tmp_path / "lib.a"
            archive.unlink(missing_ok=True)
            subprocess.run(["ar", "rcs", str(archive), *members], cwd=tmp_path, check=True)
            argv = ["--static", "--lib", str(archive)]
            for name in members:
                argv += ["--member", name]
            return int(gate.main(argv))

        assert run("        .text\n") == 0
        assert "ama_argon2_sve2.c.o: placeholder, no instruction" in capsys.readouterr().out
        assert run(gained) == 2
        assert "recorded as a placeholder" in capsys.readouterr().err


# ---------------------------------------------------------------------------
# 4. The instrument itself
# ---------------------------------------------------------------------------

_PROBE = r"""
#include <stdint.h>
#include <valgrind/memcheck.h>
__attribute__((noinline)) uint64_t f_div(uint64_t a, uint64_t b) { return a / b; }
__attribute__((noinline)) double f_fp(int64_t a, double s) { return (double)a * s; }
__attribute__((noinline)) double f_sqrt(double a) { return __builtin_sqrt(a); }
__attribute__((noinline)) uint64_t f_mul(uint64_t a, uint64_t b) { return a * b; }
__attribute__((noinline)) uint64_t g_div(uint64_t a, uint64_t b) { return a / b; }
__attribute__((noinline)) int h_branch(uint64_t a, uint64_t b) {
    int r;
    __asm__ volatile("cmp %1, %2\n\tje 1f\n\tjbe 1f\n\tmov $0, %0\n\tjmp 2f\n"
                     "1: mov $1, %0\n2:\n" : "=r"(r) : "r"(a), "r"(b) : "cc");
    return r;
}
/* rax holds the secret, then `or $-1` makes it a constant: the divide that
 * follows has public operands only (gcc 14 builds UINT64_MAX this way before
 * dividing by a public modulus in src/c/ama_argon2.c). */
__attribute__((noinline)) uint64_t k_ones_div(uint64_t a, uint64_t d) {
    uint64_t q;
    __asm__ volatile("mov %1, %%rax\n\tor $-1, %%rax\n\txor %%edx, %%edx\n\tdiv %2\n\tmov %%rax, %0"
                     : "=r"(q) : "r"(a), "r"(d) : "rax", "rdx", "cc");
    return q;
}
int main(void) {
    volatile uint64_t seed = 12345, seven = 7;
    volatile double scale = 1.5;
    uint64_t secret = seed, declassified = seed;
    VALGRIND_MAKE_MEM_UNDEFINED(&secret, sizeof secret);
    VALGRIND_MAKE_MEM_UNDEFINED(&declassified, sizeof declassified);
    VALGRIND_MAKE_MEM_DEFINED(&declassified, sizeof declassified);
    volatile uint64_t r1 = f_div(secret, seven);
    volatile double r2 = f_fp((int64_t)secret, scale);
    volatile double r3 = f_sqrt(r2);
    volatile uint64_t r4 = f_mul(secret, seven);
    volatile uint64_t r5 = g_div(declassified, seven);
    volatile int r6 = h_branch(secret, seven);
    volatile uint64_t r7 = k_ones_div(secret, seven);
    (void)r1; (void)r2; (void)r3; (void)r4; (void)r5; (void)r6; (void)r7;
    return 0;
}
"""


_ENCODINGS = {"sse": ["-mno-avx"], "vex": ["-mavx"]}


@pytest.mark.requires_memcheck
@pytest.mark.requires_host_isa("x86-64")
@pytest.mark.skipif(
    platform.machine().lower() not in ("x86_64", "amd64"),
    reason="the probe is written for the x86-64 lifting",
)
def test_a_reported_site_is_explained_by_its_own_ir(gate: ModuleType, tmp_path: Path) -> None:
    """`--ct-dump-ir-at` prints the statements under the reported instruction's
    IMark, and only that instruction's: what a reviewer needs when a site's
    mnemonic takes no data operand (the first AArch64 run reported an `mrs` of
    DCZID_EL0, which VEX lifts to a constant PUT).  The site's own IMark opens
    the dump and the dump stops at the next one."""
    if (
        not shutil.which("valgrind")
        or not Path("/usr/include/valgrind/pub_tool_tooliface.h").is_file()
    ):
        pytest.skip("valgrind or its tool headers are not installed")
    stage = gate.build_tool("x86_64", tmp_path / "cache")
    src = tmp_path / "probe.c"
    exe = tmp_path / "probe"
    src.write_text(_PROBE, encoding="utf-8")
    subprocess.run(["gcc", "-O2", "-g", "-mno-avx", str(src), "-o", str(exe), "-lm"], check=True)
    text = gate.run_tool(stage, exe, {"PATH": "/usr/bin:/bin"}, tmp_path)
    assert text is not None
    report = gate.parse_report(text)
    allowed, _ = gate.load_allowlist("x86_64")
    gate.classify(report, "x86_64", allowed, gate.derive_x86_spellings(allowed, tmp_path), set())
    site = next(
        s
        for s in report.sites
        if s.symbol.startswith("f_div+") and "DIV" in gate.class_names(s.classes)
    )
    lines = gate.explain_sites(stage, exe, {"PATH": "/usr/bin:/bin"}, tmp_path, [site.ip])
    assert lines, "the explainer printed nothing for a reported site"
    assert lines[0] == f"ctoperand-ir-begin 0x{site.ip:x}"
    marks = [line for line in lines if "IMark(" in line]
    assert int(marks[0].split("IMark(")[1].split(",")[0], 16) == site.ip
    assert len(marks) == 2, "the dump runs past the next instruction's IMark"
    # ... and nothing of the next instruction is printed after its IMark.
    assert "IMark(" in lines[-2], "the dump continued past the next instruction's IMark"
    assert any("DivMod" in line or "Div" in line for line in lines), lines
    assert lines[-1] == "ctoperand-ir-end"


@pytest.mark.requires_memcheck
@pytest.mark.requires_host_isa("x86-64")
@pytest.mark.skipif(
    platform.machine().lower() not in ("x86_64", "amd64"),
    reason="the probe's expectations are written for the x86-64 lifting",
)
@pytest.mark.parametrize("encoding", sorted(_ENCODINGS))
def test_the_tool_reports_each_class_on_the_secret_sites_only(
    gate: ModuleType, tmp_path: Path, encoding: str
) -> None:
    if (
        not shutil.which("valgrind")
        or not Path("/usr/include/valgrind/pub_tool_tooliface.h").is_file()
    ):
        pytest.skip("valgrind or its tool headers are not installed")
    stage = gate.build_tool("x86_64", tmp_path / "cache")
    src = tmp_path / "probe.c"
    exe = tmp_path / "probe"
    src.write_text(_PROBE, encoding="utf-8")
    # Both encodings on every host, each selected explicitly: CI's Ubuntu 26.04
    # gcc emits the VEX forms (vmulsd, vsqrtsd ...) with no flag at all, so an
    # empty flag list would make both cases VEX and leave SSE lifting untested.
    subprocess.run(
        ["gcc", "-O2", "-g", *_ENCODINGS[encoding], str(src), "-o", str(exe), "-lm"], check=True
    )
    text = gate.run_tool(stage, exe, {"PATH": "/usr/bin:/bin"}, tmp_path)
    assert text is not None
    report = gate.parse_report(text)
    allowed, _ = gate.load_allowlist("x86_64")
    verdict = gate.classify(
        report, "x86_64", allowed, gate.derive_x86_spellings(allowed, tmp_path), set()
    )

    def classes_in(function: str) -> set[str]:
        found: set[str] = set()
        for site in report.sites:
            if site.symbol.startswith(function + "+"):
                found.update(gate.class_names(site.classes))
        return found

    assert report.header["tainted_bytes"] == 16
    assert "DIV" in classes_in("f_div")
    assert "FP" in classes_in("f_fp")
    assert "SQRT" in classes_in("f_sqrt")
    # Admitted by the vendor list: consumed, but in no blocking class.
    assert any(s.symbol.startswith("f_mul+") for s in report.sites)
    assert not classes_in("f_mul") & {"DIV", "FP", "SQRT"}
    # A declassified value is public again: its divide is not recorded at all.
    assert not any(s.symbol.startswith("g_div+") for s in report.sites)
    # A conditional jump on the secret is BRANCH and nothing else; the `cmp`
    # feeding it writes the flags, which is a non-branch use (OTHER).
    jumps = [
        s
        for s in report.sites
        if s.symbol.startswith("h_branch+") and s.classes & gate.CLASS_BITS["BRANCH"]
    ]
    assert len(jumps) == 2 and all(gate.is_branch_only(s.classes) for s in jumps), [
        (s.symbol, gate.class_names(s.classes)) for s in jumps
    ]
    compare = [
        s
        for s in report.sites
        if s.symbol.startswith("h_branch+") and not s.classes & gate.CLASS_BITS["BRANCH"]
    ]
    assert compare and all(s.classes & gate.CLASS_BITS["OTHER"] for s in compare)
    # The verdict, by function and class rather than by mnemonic: which
    # encoding carries the operation (SSE `mulsd` or VEX `vmulsd`) is the
    # compiler's choice -- CI's Ubuntu 26.04 toolchain emits the VEX forms --
    # and the gate's blocking rule is the IR class, so that is what is held.
    blocking: dict[str, set[str]] = {}
    for site, _, _ in verdict.class_violations:
        function = site.symbol.split("+", 1)[0]
        blocking.setdefault(function, set()).update(
            c for c in gate.class_names(site.classes) if c in gate.BLOCKING_CLASSES
        )
    assert "DIV" in blocking.get("f_div", set()), blocking
    assert "FP" in blocking.get("f_fp", set()), blocking
    assert "SQRT" in blocking.get("f_sqrt", set()), blocking
    # k_ones_div divides only after `or $-1` replaced the secret in rax.
    assert not {"f_mul", "g_div", "h_branch", "k_ones_div"} & set(blocking), blocking
    # Each case ran the encoding it is named for -- held against the NAME, not
    # the flags, so a wrong flag fails here: every blocking FP or SQRT
    # instruction is VEX (V-prefixed) in "vex" and none is in "sse".
    fp_mnemonics = {
        mnemonic
        for site, mnemonic, _ in verdict.class_violations
        if site.symbol.split("+", 1)[0] in ("f_fp", "f_sqrt")
    }
    assert fp_mnemonics, verdict.class_violations
    vex = {m for m in fp_mnemonics if m.startswith("V")}
    assert vex == (fp_mnemonics if encoding == "vex" else set()), fp_mnemonics


_PACKED_PROBE = r"""
#include <stdint.h>
#include <valgrind/memcheck.h>
#if defined(__AVX__)
#define V "v"
#else
#define V ""
#endif
/* One instruction per function, named in the source: which conversion the
 * compiler would have chosen is not what is being measured. */
#define PACKED(name, insn)                                                          \
    __attribute__((noinline)) void name(const void *in, void *out) {               \
        __asm__ volatile(V "movdqu (%0), %%xmm0\n\t" V insn " %%xmm0, %%xmm1\n\t"  \
                         V "movdqu %%xmm1, (%1)"                                   \
                         : : "r"(in), "r"(out) : "xmm0", "xmm1", "memory");        \
    }
PACKED(p_cvttps2dq, "cvttps2dq")
PACKED(p_cvtps2dq, "cvtps2dq")
PACKED(p_cvtdq2ps, "cvtdq2ps")
PACKED(p_cvttpd2dq, "cvttpd2dq")
PACKED(p_cvtpd2dq, "cvtpd2dq")
PACKED(p_cvtdq2pd, "cvtdq2pd")
PACKED(p_cvtps2pd, "cvtps2pd")
PACKED(p_cvtpd2ps, "cvtpd2ps")
PACKED(q_public, "cvttps2dq")
int main(void) {
    static float fsec[4] = { 1.5f, 2.5f, -3.5f, 4.0f }, fpub[4] = { 1.0f, 2.0f, 3.0f, 4.0f };
    static double dsec[2] = { 1.5, -2.5 };
    static int32_t isec[4] = { 1, -2, 3, 4 };
    static uint8_t out[9][16];
    VALGRIND_MAKE_MEM_UNDEFINED(fsec, sizeof fsec);
    VALGRIND_MAKE_MEM_UNDEFINED(dsec, sizeof dsec);
    VALGRIND_MAKE_MEM_UNDEFINED(isec, sizeof isec);
    p_cvttps2dq(fsec, out[0]);
    p_cvtps2dq(fsec, out[1]);
    p_cvtdq2ps(isec, out[2]);
    p_cvttpd2dq(dsec, out[3]);
    p_cvtpd2dq(dsec, out[4]);
    p_cvtdq2pd(isec, out[5]);
    p_cvtps2pd(fsec, out[6]);
    p_cvtpd2ps(dsec, out[7]);
    q_public(fpub, out[8]);
    return 0;
}
"""

_PACKED_CONVERSIONS = (
    "cvttps2dq",
    "cvtps2dq",
    "cvtdq2ps",
    "cvttpd2dq",
    "cvtpd2dq",
    "cvtdq2pd",
    "cvtps2pd",
    "cvtpd2ps",
)


@pytest.mark.requires_memcheck
@pytest.mark.requires_host_isa("x86-64")
@pytest.mark.skipif(
    platform.machine().lower() not in ("x86_64", "amd64"),
    reason="the probe's expectations are written for the x86-64 lifting",
)
@pytest.mark.parametrize("encoding", sorted(_ENCODINGS))
def test_a_packed_conversion_of_a_secret_is_a_blocking_fp_site(
    gate: ModuleType, tmp_path: Path, encoding: str
) -> None:
    """Every packed float/integer conversion on a secret is reported FP, and
    blocks; the same instruction on a public value is not recorded.

    ``test_op_class`` holds the NAME rule to the packed spellings.  This is
    the instrument end of the same question: the instruction is executed, VEX
    lifts it to whichever operations the installed release uses (3.22:
    ``F32toI32Sx4`` and ``I32StoF32x4`` for the single-precision pairs, the
    scalar ``F64toI32S``, ``I32StoF64``, ``F32toF64`` and ``F64toF32`` lane by
    lane for the rest), and the site must come out FP whatever they are.
    ``_PROBE`` cannot stand in for it: its one conversion, ``cvtsi2sd``, sits
    in a function that multiplies as well, so that function is FP with or
    without the conversion's class.  Mutation, 2026-11-10: with ``op_class``
    made to return ``None`` for the conversion operations, this test fails in
    both encodings and ``test_the_tool_reports_each_class_on_the_secret_sites
    _only`` still passes.
    """
    if (
        not shutil.which("valgrind")
        or not Path("/usr/include/valgrind/pub_tool_tooliface.h").is_file()
    ):
        pytest.skip("valgrind or its tool headers are not installed")
    stage = gate.build_tool("x86_64", tmp_path / "cache")
    src = tmp_path / "packed.c"
    exe = tmp_path / "packed"
    src.write_text(_PACKED_PROBE, encoding="utf-8")
    subprocess.run(
        ["gcc", "-O2", "-g", *_ENCODINGS[encoding], str(src), "-o", str(exe)], check=True
    )
    text = gate.run_tool(stage, exe, {"PATH": "/usr/bin:/bin"}, tmp_path)
    assert text is not None
    report = gate.parse_report(text)
    allowed, _ = gate.load_allowlist("x86_64")
    verdict = gate.classify(
        report, "x86_64", allowed, gate.derive_x86_spellings(allowed, tmp_path), set()
    )
    assert report.header["tainted_bytes"] == 48
    blocking: dict[str, set[tuple[str, str]]] = {}
    for site, mnemonic, _ in verdict.class_violations:
        blocking.setdefault(site.symbol.split("+", 1)[0], set()).update(
            (mnemonic, c) for c in gate.class_names(site.classes) if c in gate.BLOCKING_CLASSES
        )
    # The conversion itself is what blocks, in the encoding the case names,
    # and for the class FP alone; the loads and stores around it do not.
    prefix = "V" if encoding == "vex" else ""
    assert blocking == {
        f"p_{name}": {(prefix + name.upper(), "FP")} for name in _PACKED_CONVERSIONS
    }, blocking
    assert not any(s.symbol.startswith("q_public+") for s in report.sites)


@pytest.mark.requires_memcheck
@pytest.mark.requires_host_isa("x86-64")
@pytest.mark.skipif(
    platform.machine().lower() not in ("x86_64", "amd64"),
    reason="the probe's expectations are written for the x86-64 lifting",
)
def test_a_secret_branch_fails_through_the_memcheck_adjudication(
    gate: ModuleType, ghash: ModuleType, tmp_path: Path
) -> None:
    """The probe's h_branch jumps on the secret.  The operand tool labels the
    two jumps branch-only; the gate must not pass them on that label: the
    bit-exact Memcheck run of the same program reports the jump, and the
    outcome is a failure."""
    if not shutil.which("valgrind") or not Path("/usr/include/valgrind/memcheck.h").is_file():
        pytest.skip("valgrind or its headers are not installed")
    stage = gate.build_tool("x86_64", tmp_path / "cache")
    src = tmp_path / "probe.c"
    exe = tmp_path / "probe"
    src.write_text(_PROBE, encoding="utf-8")
    subprocess.run(["gcc", "-O2", "-g", str(src), "-o", str(exe), "-lm"], check=True)
    text = gate.run_tool(stage, exe, {"PATH": "/usr/bin:/bin"}, tmp_path)
    assert text is not None
    allowed, _ = gate.load_allowlist("x86_64")
    verdict = gate.classify(
        gate.parse_report(text),
        "x86_64",
        allowed,
        gate.derive_x86_spellings(allowed, tmp_path),
        {"DIV", "IMUL"} & allowed,
    )
    branch_only = [v for v in verdict.unlisted if gate.is_branch_only(v[0].classes)]
    # h_branch's two jumps -- and gcc's errno check in the inlined sqrt of
    # f_sqrt (UCOMISD; JA), which branches on the same secret.
    assert "h_branch" in {v[0].symbol.split("+", 1)[0] for v in branch_only}, branch_only
    memcheck = ghash._run_taint(exe, tmp_path)
    assert memcheck is not None and memcheck[0] > 0, memcheck
    # The probe also divides by the secret, which fails first; drop those
    # sites so what is held is the branch rule on the probe's real sites.
    branches_alone = dataclasses.replace(verdict, class_violations=[])
    status, reason = gate.outcome(branches_alone, memcheck[0], inventory=False)
    assert status == 1 and "Memcheck" in reason, reason
    assert gate.outcome(branches_alone, None, inventory=False)[0] == 2


_INDIRECT_PROBE = r"""
#include <stdint.h>
#include <valgrind/memcheck.h>
static __attribute__((noinline)) uint64_t t_zero(uint64_t x) { return x + 1u; }
static __attribute__((noinline)) uint64_t t_one(uint64_t x) { return x ^ 5u; }
/* No conditional anywhere: the secret bit is turned into one of two function
 * addresses arithmetically, and the only thing it decides is where `call`
 * goes. */
__attribute__((noinline)) uint64_t h_indirect(uint64_t secret, uint64_t x) {
    uintptr_t a = (uintptr_t)t_zero, b = (uintptr_t)t_one;
    uintptr_t mask = (uintptr_t)0 - (uintptr_t)(secret & 1u);
    uint64_t (*volatile target)(uint64_t) = (uint64_t (*)(uint64_t))(a ^ ((a ^ b) & mask));
    return target(x);
}
int main(void) {
    volatile uint64_t seed = 12345;
    uint64_t secret = seed;
    VALGRIND_MAKE_MEM_UNDEFINED(&secret, sizeof secret);
    volatile uint64_t r = h_indirect(secret, 7);
    (void)r;
    return 0;
}
"""


@pytest.mark.requires_memcheck
@pytest.mark.requires_host_isa("x86-64")
@pytest.mark.skipif(
    platform.machine().lower() not in ("x86_64", "amd64"),
    reason="the probe's expectations are written for the x86-64 lifting",
)
def test_a_secret_indirect_call_fails_through_the_memcheck_adjudication(
    gate: ModuleType, ghash: ModuleType, tmp_path: Path
) -> None:
    """The probe calls through a pointer selected by the secret and branches
    on nothing.  The operand tool labels the call branch-only; Memcheck
    reports it as a use of an uninitialised value and makes no "Conditional
    jump" report at all, which is the shape the adjudication once counted
    alone.  The gate's own count must see it, and the outcome is a failure."""
    if not shutil.which("valgrind") or not Path("/usr/include/valgrind/memcheck.h").is_file():
        pytest.skip("valgrind or its headers are not installed")
    stage = gate.build_tool("x86_64", tmp_path / "cache")
    src = tmp_path / "indirect.c"
    exe = tmp_path / "indirect"
    src.write_text(_INDIRECT_PROBE, encoding="utf-8")
    subprocess.run(["gcc", "-O2", "-g", str(src), "-o", str(exe)], check=True)
    text = gate.run_tool(stage, exe, {"PATH": "/usr/bin:/bin"}, tmp_path)
    assert text is not None
    allowed, _ = gate.load_allowlist("x86_64")
    verdict = gate.classify(
        gate.parse_report(text),
        "x86_64",
        allowed,
        gate.derive_x86_spellings(allowed, tmp_path),
        set(),
    )
    assert not verdict.class_violations, verdict.class_violations
    branch_only = [v for v in verdict.unlisted if gate.is_branch_only(v[0].classes)]
    # One site, the transfer itself: `call rax`, or `jmp rax` where the
    # compiler made it a tail call.
    assert [v[0].symbol.split("+", 1)[0] for v in branch_only] == ["h_indirect"], branch_only
    assert branch_only[0][1] in ("CALL", "JMP"), branch_only
    assert gate.memcheck_is_due(len(branch_only))
    memcheck = gate.adjudicate(ghash, exe, tmp_path)
    assert memcheck is not None
    assert "Conditional jump or move" not in memcheck[1], memcheck[1]
    assert "Use of uninitialised value" in memcheck[1], memcheck[1]
    assert memcheck[0] > 0, memcheck
    status, reason = gate.outcome(verdict, memcheck[0], inventory=False)
    assert status == 1 and "Memcheck" in reason, reason


# ---------------------------------------------------------------------------
# Wiring
# ---------------------------------------------------------------------------


def _job(name: str = "secret-operand-check") -> dict[str, Any]:
    workflow = yaml.safe_load(DUDECT.read_text(encoding="utf-8"))
    job: dict[str, Any] = workflow["jobs"][name]
    return job


def _archive_loops(job: dict[str, Any]) -> list[set[str]]:
    """The target set of every `for target in ...` loop over the test archive."""
    loops = []
    for step in job["steps"]:
        run = step.get("run", "")
        if "libama_cryptography_test.a" not in run or "check_ct_operand" not in run:
            continue
        match = re.search(r"for target in (.*?); do", run.replace("\\\n", " "), re.S)
        if match:
            loops.append(set(match.group(1).split()))
    return loops


def test_the_dudect_workflow_runs_every_taint_driver_through_the_gate(
    gate: ModuleType, ghash: ModuleType
) -> None:
    """Every taint driver and every operand-only driver, under gcc AND clang.

    Four archive loops: the gcc build, the clang build -- clang's
    execution-domain pass picks encodings gcc does not, and the macOS wheels
    are clang-built, so a target measured only under gcc is half measured --
    the adversarial clang build, where every select is a branch, and the
    archive the Linux wheels' compiler makes in its image."""
    every = set(ghash._TAINT_DRIVERS) | set(gate._OPERAND_ONLY_DRIVERS)
    loops = _archive_loops(_job())
    assert (
        len(loops) == 4
    ), f"expected gcc, clang, adversarial and wheel-compiler loops, found {len(loops)}"
    for looped in loops:
        missing = sorted(every - looped)
        assert not missing, f"drivers an x86-64 archive loop never runs: {missing}"
    text = "\n".join(step.get("run", "") for step in _job()["steps"])
    assert "--cc clang" in text
    assert "--dispatch-only aes-gcm-aesni" in text, "the AES-NI GCM tier is never pinned"


def test_the_aarch64_job_runs_every_driver_against_the_dit_list(
    gate: ModuleType, ghash: ModuleType
) -> None:
    """The AArch64 lane, natively on ubuntu-24.04-arm.  ed25519-sign-sse2fold
    is the one driver it does not run: it forces the x86 SSE2 niels-select
    fold, which an AArch64 build does not contain, so there it would measure
    ed25519-sign a second time.

    Four archive loops, as on x86-64: the default compiler's build, clang's,
    the adversarial clang build, and the archive the AArch64 wheels' compiler
    makes in its image.  Until 2026-12-05 there was one, and clang's branches
    on ML-DSA's Decompose and on the base64 encoder's range masks were in no
    library this job executed."""
    job = _job("secret-operand-check-arm64")
    assert job["runs-on"] == "ubuntu-24.04-arm"
    loops = _archive_loops(job)
    assert (
        len(loops) == 4
    ), f"expected gcc, clang, adversarial and wheel-compiler loops, found {len(loops)}"
    assert loops[0] == loops[1] == loops[2] == loops[3]
    missing = sorted(
        (set(ghash._TAINT_DRIVERS) | set(gate._OPERAND_ONLY_DRIVERS))
        - {"ed25519-sign-sse2fold"}
        - loops[0]
    )
    assert not missing, f"drivers the AArch64 lane never runs: {missing}"


def test_the_avx512_and_vaes_kernels_get_the_static_listing() -> None:
    runs = "\n".join(step.get("run", "") for step in _job()["steps"])
    assert "--static" in runs and "-DAMA_ENABLE_AVX512=ON" in runs
    for member in ("ama_sha3_x4_avx512.c.o", "ama_aes_gcm_vaes_avx2.c.o"):
        assert f"--member {member}" in runs, member
    assert "for cc in gcc clang" in runs


def test_the_sve2_kernels_get_the_static_listing() -> None:
    """Valgrind executes no SVE, so the AArch64 job reads the SVE2 objects
    instead: every file of ``src/c/sve2`` is a member of the listing, under
    both compilers, from an archive built with the kernels in it and without
    LTO (an LTO object holds no machine code to read)."""
    runs = "\n".join(step.get("run", "") for step in _job("secret-operand-check-arm64")["steps"])
    listing = next(
        block for block in runs.split("set -euo pipefail") if "-DAMA_ENABLE_SVE2=ON" in block
    )
    assert "--static" in listing and "-DAMA_ENABLE_LTO=OFF" in listing
    assert "for cc in gcc clang" in listing
    sources = sorted(path.name for path in (REPO_ROOT / "src" / "c" / "sve2").glob("*.c"))
    assert len(sources) == 8, sources
    assert sorted(re.findall(r"--member (\S+)\.o\b", listing)) == sources
    cmake = (REPO_ROOT / "CMakeLists.txt").read_text(encoding="utf-8")
    flags = cmake.split("set_source_files_properties(${AMA_SVE2_SOURCES} PROPERTIES", 1)[1]
    assert "-fno-tree-vectorize -fno-tree-slp-vectorize" in flags.split(")", 1)[0]


_ADVERSARIAL_FLAGS = {
    "x86_64|amd64|AMD64": (
        "-fno-vectorize",
        "-fno-slp-vectorize",
        "-x86-cmov-converter-force-all",
    ),
    "aarch64|arm64|ARM64": (
        "-aarch64-select-opt=true",
        "-mispredict-default-rate=0",
        "-select-opti-loop-cycle-gain-threshold=0",
        "-select-opti-loop-gradient-gain-threshold=0",
        "-select-opti-loop-relative-gain-threshold=1000000",
    ),
}


def _adversarial_block() -> str:
    cmake = (REPO_ROOT / "CMakeLists.txt").read_text(encoding="utf-8")
    parts = cmake.split("    if(AMA_CT_ADVERSARIAL_CODEGEN)\n")
    assert len(parts) == 2, "the adversarial-codegen block is gone, or there are two"
    return parts[1].split("\n    endif()\n", 1)[0]


def test_the_adversarial_build_is_what_its_name_says() -> None:
    """AMA_CT_ADVERSARIAL_CODEGEN, the build in which a select is a branch.

    A mask written as arithmetic is a select to the compiler, and the
    default builds measure one cost-model decision about each.  This option
    removes the decision: on x86-64, no vectoriser and every CMOV converted
    to a branch; on AArch64, the select optimisation told a branch is never
    mispredicted and needs no minimum gain.  The first x86-64 run failed 11
    of the gate's 25 targets on the tree as it stood (2026-12-05), and the
    AArch64 flags turned ML-DSA key generation's conditional add of q into
    ``tbnz w, #31``.

    Held here: the option is OFF unless asked for, refuses any compiler but
    clang and any architecture but these two, and passes its flags as
    compile options.  The last matters: clang lets a later -O3 re-enable the
    vectoriser, and CMAKE_C_FLAGS precede the release flags on the command
    line (measured: with the two -fno- flags ahead of -O3 the S-box scan was
    vector code again and the build measured nothing)."""
    cmake = (REPO_ROOT / "CMakeLists.txt").read_text(encoding="utf-8")
    declared = re.search(r"option\(AMA_CT_ADVERSARIAL_CODEGEN\s+\"[^\"]+\"\s+(\w+)\)", cmake)
    assert declared is not None and declared.group(1) == "OFF"
    block = _adversarial_block()
    assert block.lstrip().startswith('if(NOT CMAKE_C_COMPILER_ID STREQUAL "Clang")')
    assert block.count("FATAL_ERROR") == 2, "non-clang and other-architecture must both refuse"
    assert "CMAKE_C_FLAGS" not in block
    for processors, flags in _ADVERSARIAL_FLAGS.items():
        arm = block.split(f'(CMAKE_SYSTEM_PROCESSOR MATCHES "{processors}")\n', 1)
        assert len(arm) == 2, processors
        options = arm[1].split("message(STATUS", 1)[0]
        assert options.lstrip().startswith("add_compile_options("), processors
        for flag in flags:
            assert flag in options, f"{flag} is not among the {processors} options"
    # The block follows the release flags, so the options land after -O3.
    assert cmake.index('set(CMAKE_C_FLAGS_RELEASE "${CMAKE_C_FLAGS_RELEASE} -O3') < cmake.index(
        "    if(AMA_CT_ADVERSARIAL_CODEGEN)\n"
    )


@pytest.mark.parametrize("name", ["secret-operand-check", "secret-operand-check-arm64"])
def test_both_gate_jobs_build_and_measure_the_adversarial_library(name: str) -> None:
    """Each architecture's job configures the adversarial library with clang
    and without LTO (an LTO archive holds no machine code for the tool to
    read), builds the testing-mode archive from it, and runs the gate on
    that archive with ``--cc clang``."""
    steps = _job(name)["steps"]
    builds = [s for s in steps if "-DAMA_CT_ADVERSARIAL_CODEGEN=ON" in s.get("run", "")]
    assert len(builds) == 1, [s["name"] for s in builds]
    build = builds[0]["run"].replace("\\\n", " ")
    for needed in (
        "cmake -B build-adversarial",
        "-DCMAKE_C_COMPILER=clang",
        "-DCMAKE_BUILD_TYPE=Release",
        "-DAMA_BUILD_TESTS=ON",
        "-DAMA_ENABLE_LTO=OFF",
        "--target ama_cryptography_test",
    ):
        assert needed in build, needed
    gates = [
        s
        for s in steps
        if "build-adversarial/lib/libama_cryptography_test.a" in s.get("run", "")
        and "check_ct_operand.py" in s.get("run", "")
    ]
    assert len(gates) == 1
    assert steps.index(gates[0]) == steps.index(builds[0]) + 1
    assert "--cc clang" in gates[0]["run"]
    assert "--inventory" not in gates[0]["run"], "the adversarial run must block, not report"
    assert not gates[0].get("continue-on-error") and not builds[0].get("continue-on-error")


def _clang_and_generator() -> tuple[str, str, str]:
    cmake, clang = shutil.which("cmake"), shutil.which("clang")
    generator = "Ninja" if shutil.which("ninja") else "Unix Makefiles"
    if cmake is None or clang is None or (generator != "Ninja" and not shutil.which("make")):
        pytest.skip("cmake, clang and ninja or make are required to configure the tree")
    return cmake, clang, generator


def _configure_with(
    common: list[str], build: Path, compiler: str
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [*common, "-B", str(build), f"-DCMAKE_C_COMPILER={compiler}"],
        capture_output=True,
        text=True,
        timeout=600,
    )


def _compiler_identification(done: subprocess.CompletedProcess[str]) -> str:
    """What CMake took the compiler for: Clang, AppleClang, GNU."""
    found = re.search(r"The C compiler identification is (\S+)", done.stdout)
    assert found, done.stdout[-3000:] + done.stderr[-3000:]
    return found.group(1)


def _assert_refused_as(done: subprocess.CompletedProcess[str], identification: str) -> None:
    """Refused at configure time, with the reason and the compiler it is."""
    assert done.returncode != 0, f"{identification} was accepted for the adversarial build"
    said = " ".join(done.stderr.split())
    assert "AMA_CT_ADVERSARIAL_CODEGEN needs clang" in said, said[-2000:]
    assert f"identifies as {identification}" in said, said[-2000:]


@pytest.mark.skipif(
    platform.machine().lower() not in {"x86_64", "amd64", "aarch64", "arm64"},
    reason="the adversarial build is defined for x86-64 and AArch64",
)
def test_the_adversarial_flags_reach_the_compiler_after_the_optimisation_level(
    tmp_path: Path,
) -> None:
    """Configured, not read: every flag is on the command line of every
    library source, and after the last -O option on it.  And a compiler that is not
    clang is refused with the reason, at configure time.

    Which of the two ``clang`` on the path gets is CMake's to say, not this
    test's: on macOS it is Apple's, CMake identifies it as AppleClang, and the
    option refuses it as it refuses gcc (CMakeLists.txt says why).  Until
    2026-12-05 this assumed upstream clang and failed on the first macOS job
    that ran it.
    """
    cmake, clang, generator = _clang_and_generator()
    build = tmp_path / "adversarial"
    common = [
        cmake,
        "-S",
        str(REPO_ROOT),
        "-G",
        generator,
        "-DCMAKE_BUILD_TYPE=Release",
        "-DAMA_USE_NATIVE_PQC=ON",
        "-DAMA_BUILD_TESTS=ON",
        "-DAMA_ENABLE_LTO=OFF",
        "-DAMA_CT_ADVERSARIAL_CODEGEN=ON",
        "-DCMAKE_EXPORT_COMPILE_COMMANDS=ON",
    ]
    done = _configure_with(common, build, clang)
    identification = _compiler_identification(done)
    if identification == "Clang":
        assert done.returncode == 0, done.stdout[-3000:] + done.stderr[-3000:]
        commands = json.loads((build / "compile_commands.json").read_text(encoding="utf-8"))
        rows = [c["command"] for c in commands if "/src/c/" in c["file"].replace("\\", "/")]
        assert len(rows) > 50, f"only {len(rows)} compile commands for the library's sources"
        machine = platform.machine().lower()
        flags = next(f for p, f in _ADVERSARIAL_FLAGS.items() if machine in p.lower().split("|"))
        for command in rows:
            words = command.split()
            last_level = max(
                i for i, w in enumerate(words) if re.fullmatch(r"-O[0-3sgz]|-Ofast", w)
            )
            for flag in flags:
                assert flag in words, f"{flag} is not on the command line"
                assert words.index(flag) > last_level, f"{flag} precedes {words[last_level]}"
    else:
        _assert_refused_as(done, identification)

    gcc = shutil.which("gcc")
    if gcc is None:
        pytest.skip("gcc is required to show the option refuses it")
    refused = _configure_with(common, tmp_path / "refused", gcc)
    identification = _compiler_identification(refused)
    assert identification != "Clang", f"`gcc` on this host is upstream clang ({gcc})"
    _assert_refused_as(refused, identification)


def test_the_gate_also_measures_the_shipped_shared_object() -> None:
    runs = [step.get("run", "") for step in _job()["steps"]]
    assert any("libama_cryptography.so" in r and "check_ct_operand" in r for r in runs)


# ---------------------------------------------------------------------------
# The wheel's compiler
# ---------------------------------------------------------------------------
#
# Every lane above measures what the runner's compilers emit.  The Linux
# wheels are built by neither: release.yml builds them with cibuildwheel in
# manylinux_2_28, whose compiler is the image's own GCC 14.  On 2026-12-05
# libraries that compiler made failed the gate where the runner's passed, on
# MOVHPS: on two limbs of X25519's inversion chain, and on the Keccak state
# in SHA3-512's absorb, which no driver had given a second block of secret
# (CMakeLists.txt has the measurements).  The tests below hold four things:
# that the cure is on the compiler's command line, that both gate jobs build
# the shared library and the testing archive in the image the pinned
# cibuildwheel uses and measure them on every target the runner's get, that
# the build refuses to measure any other compiler, and that a driver hashes
# a multi-block secret through every public hash.

_WHEEL_IMAGES = {
    "secret-operand-check": "manylinux_2_28_x86_64",
    "secret-operand-check-arm64": "manylinux_2_28_aarch64",
}
_WHEEL_BUILDS = {
    "shared": "bash .github/scripts/build-in-wheel-image.sh shared build-wheelcc",
    "archive": "bash .github/scripts/build-in-wheel-image.sh archive build-wheelcc-archive",
}
_WHEEL_SHARED = "--lib build-wheelcc/lib/libama_cryptography.so"
_WHEEL_ARCHIVE = "--lib build-wheelcc-archive/lib/libama_cryptography_test.a"
_RUNNER_ARCHIVE = "--lib build/lib/libama_cryptography_test.a"
_VECTORISER_OFF = ("-fno-tree-vectorize", "-fno-tree-slp-vectorize")
_VECTORISER_OFF_SOURCES = ("src/c/ama_x25519.c", "src/c/ama_sha3.c")

#: Targets a shared object cannot take, measured 2026-12-05 on the wheel
#: compiler's.  The first three do not link: their drivers call a symbol the
#: library does not export (test_a_driver_a_shared_object_cannot_link_is_named
#: holds that half to the export list).  The other nine run and are reported
#: by design: each meets a branch on a value the library publishes, which
#: AMA_CT_DECLASSIFY marks only in AMA_TESTING_MODE.
_UNEXPORTED = frozenset({"ghash", "aead-verify", "ml-kem-keygen"})
_NEEDS_TESTING_MODE = _UNEXPORTED | {
    "ecdsa",
    "nistp-ecdsa",
    "base64",
    "secp256k1-seckey",
    "slhdsa-sign",
    "ml-dsa-sign",
    "frost-sign",
    "aead-bulk",
    "api-surface",
}


def _loop_targets(run: str) -> list[str]:
    match = re.search(r"for target in (.*?); do", run.replace("\\\n", " "), re.S)
    assert match is not None, run
    return match.group(1).split()


def _asked(run: str, tool: str) -> list[tuple[str, ...]]:
    """What a step asks of a library, in order: the flags of each invocation
    of `tool`, whatever the library and however the step collects failures."""
    lines = [line for line in run.splitlines() if not line.lstrip().startswith("#")]
    flat = re.sub(r"\s+", " ", "\n".join(lines).replace("\\\n", " "))
    calls = flat.split(f"python tools/{tool}")[1:]
    assert calls, tool
    return [
        tuple(
            sorted(
                re.findall(
                    r"--(?:dispatch-only \S+|assume-adx|taint\b|target \S+|cc \S+|inventory)",
                    call,
                )
            )
        )
        for call in calls
    ]


def _one_step(steps: list[dict[str, Any]], tool: str, lib: str) -> dict[str, Any]:
    found = [s for s in steps if tool in s.get("run", "") and lib in s.get("run", "")]
    assert len(found) == 1, (tool, lib, [s.get("name") for s in found])
    return found[0]


@pytest.mark.parametrize("name", sorted(_WHEEL_IMAGES))
def test_the_gate_measures_the_libraries_the_wheel_compiler_makes(name: str) -> None:
    """Two steps build inside the wheel image, pinned by digest and run with
    the image's own entry point and environment: the shared library the
    wheel ships, and the AMA_TESTING_MODE archive the other twelve targets
    need.  The gate then runs on each for every target the runner-built
    library of its kind gets, and blocks."""
    steps = _job(name)["steps"]
    builds = [s for s in steps if str(s.get("uses", "")).startswith("docker://")]
    assert len(builds) == 2, [s.get("name") for s in builds]
    assert [b["with"] for b in builds] == [{"args": a} for a in _WHEEL_BUILDS.values()]
    for build in builds:
        assert re.fullmatch(
            rf"docker://quay\.io/pypa/{_WHEEL_IMAGES[name]}:\d{{4}}\.\d{{2}}\.\d{{2}}-\d+"
            r"@sha256:[0-9a-f]{64}",
            build["uses"],
        ), build["uses"]
        # The toolset is on PATH because the image's environment puts it
        # there: an overridden entry point or environment is another
        # compiler's lane.
        assert "env" not in build and not build.get("continue-on-error")
    assert builds[0]["uses"] == builds[1]["uses"], "the two libraries are one compiler's"

    shared = _one_step(steps[steps.index(builds[0]) + 1 :], "check_ct_operand.py", _WHEEL_SHARED)
    run = shared["run"]
    assert "--optimized-witness build-wheelcc/CMakeCache.txt" in run
    assert "--inventory" not in run and not shared.get("continue-on-error")
    assert '|| failed="$failed $target"' in run and "exit 1" in run
    shipped = _one_step(
        _job()["steps"], "check_ct_operand.py", "--lib build-shared/lib/libama_cryptography.so"
    )
    x86_64 = name == "secret-operand-check"
    # The SSE2 fold is x86-64's; AArch64 has no runner-built shared lane.
    assert _loop_targets(run) == [
        t for t in _loop_targets(shipped["run"]) if x86_64 or t != "ed25519-sign-sse2fold"
    ]
    assert len(_loop_targets(run)) == (13 if x86_64 else 12)

    # The archive: every target, and every extra run, that this job gives the
    # archive its own default compiler made.
    archive = _one_step(steps[steps.index(builds[1]) + 1 :], "check_ct_operand.py", _WHEEL_ARCHIVE)
    reference = next(
        s
        for s in steps
        if "check_ct_operand.py" in s.get("run", "")
        and _RUNNER_ARCHIVE in s.get("run", "")
        and "--cc clang" not in s.get("run", "")
    )
    assert _asked(archive["run"], "check_ct_operand.py") == _asked(
        reference["run"], "check_ct_operand.py"
    )
    assert _loop_targets(archive["run"]) == _loop_targets(reference["run"])
    every = 25 if x86_64 else 24
    assert len(_loop_targets(archive["run"])) == every
    # A target that can run on the object the wheel ships is measured there:
    # the shared list is the archive's, less what needs the testing archive.
    assert set(_loop_targets(run)) == set(_loop_targets(archive["run"])) - _NEEDS_TESTING_MODE
    assert "--inventory" not in archive["run"] and not archive.get("continue-on-error")
    assert "exit 1" in archive["run"]


def test_the_taint_lane_asks_its_question_of_the_wheel_compilers_libraries() -> None:
    """On x86-64 both wheel-compiler libraries also get the taint lane's
    check (no branch and no address on a secret): the shared object for the
    targets the runner-built shared object gets in ghash-scalar-invariance,
    the archive for every target and extra run the runner's archive gets
    there."""
    workflow = yaml.safe_load(DUDECT.read_text(encoding="utf-8"))
    steps = workflow["jobs"]["secret-operand-check"]["steps"]
    reference_steps = workflow["jobs"]["ghash-scalar-invariance"]["steps"]
    tool = "check_ghash_constant_time.py"

    shared = _one_step(steps, tool, _WHEEL_SHARED)["run"]
    assert "--taint" in shared and "exit 1" in shared
    reference = next(
        s["run"]
        for s in reference_steps
        if "--lib build-shared/lib/libama_cryptography.so" in s.get("run", "")
        and "--taint" in s.get("run", "")
    )
    assert _loop_targets(shared) == _loop_targets(reference)
    # hkdf is the driver that hashes a multi-block secret through every
    # public hash: the shipped object is where its answer matters most.
    assert "hkdf" in _loop_targets(shared)

    archive = _one_step(steps, tool, _WHEEL_ARCHIVE)["run"]
    assert "exit 1" in archive and '|| failed="$failed' in archive
    reference = next(
        s["run"]
        for s in reference_steps
        if _RUNNER_ARCHIVE in s.get("run", "")
        and "--taint" in s.get("run", "")
        and "for target in" in s.get("run", "")
        and "api-surface" in s.get("run", "")
    )
    assert _loop_targets(archive) == _loop_targets(reference)
    # As for the operand gate: whatever can run on the shipped object does.
    assert set(_loop_targets(shared)) == set(_loop_targets(archive)) - _NEEDS_TESTING_MODE

    assert _asked(archive, tool) == _asked(reference, tool)
    # The loop, the AES-NI kernel alone, and the MULX+ADX kernels.
    assert len(_asked(archive, tool)) == 3


def test_a_driver_a_shared_object_cannot_link_is_named(gate: ModuleType, ghash: ModuleType) -> None:
    """The three targets left off the shared-object lists for want of a
    symbol are exactly the drivers that call one outside the exported ABI.
    A driver that starts to call a test-only hook has to be named here (its
    shared-object run stops linking), and one that stops calling its hook is
    measured on the shipped object from then on.

    `ed25519-sign-sse2fold` is why this is held: its override is public, it
    passed on the shared objects of both compilers, and until 2026-12-05 it
    was on none of the shared-object lists."""
    path = REPO_ROOT / "tools" / "check_export_allowlist.py"
    spec = importlib.util.spec_from_file_location("check_export_allowlist", path)
    assert spec is not None and spec.loader is not None
    exports = importlib.util.module_from_spec(spec)
    sys.modules["check_export_allowlist"] = exports
    spec.loader.exec_module(exports)
    abi = exports.declared_abi(REPO_ROOT)

    drivers = {**ghash._TAINT_DRIVERS, **gate._OPERAND_ONLY_DRIVERS}
    assert _NEEDS_TESTING_MODE <= set(drivers)
    unexported = {
        target
        for target, source in drivers.items()
        if set(re.findall(r"\b(ama_[a-z0-9_]+)\s*\(", source)) - abi
    }
    assert unexported == _UNEXPORTED
    assert "ama_ed25519_set_avx2_fold_override" in abi


def test_the_wheel_image_follows_the_cibuildwheel_pin() -> None:
    """The image is the one the pinned cibuildwheel resolves `manylinux_2_28`
    to, and nothing in this repository can read that file: the lane records
    the cibuildwheel commit it was read at.  When release.yml's pin moves,
    this fails until the lane is moved with it -- read
    cibuildwheel/resources/pinned_docker_images.cfg at the new commit, put
    its two manylinux_2_28 digests in dudect.yml, and name the commit there."""
    release = RELEASE.read_text(encoding="utf-8")
    pins = set(re.findall(r"uses:\s*pypa/cibuildwheel@([0-9a-f]{40})", release))
    assert len(pins) == 1, f"release.yml pins cibuildwheel at {sorted(pins)}"
    (pin,) = pins
    lane = DUDECT.read_text(encoding="utf-8")
    assert lane.count(pin) == len(_WHEEL_IMAGES), (
        f"dudect.yml's wheel-image steps were read from another cibuildwheel commit than "
        f"release.yml's {pin}"
    )
    # The lane's two images are manylinux_2_28 because the wheels' are.
    for arch in ("X86_64", "AARCH64"):
        assert re.search(
            rf'CIBW_MANYLINUX_{arch}_IMAGE:\s*"manylinux_2_28"\s*$', release, re.M
        ), arch
    assert not re.search(r"manylinux_2_28 has GCC 12", release)


def test_x25519_and_sha3_are_compiled_with_the_vectoriser_off(tmp_path: Path) -> None:
    """Configured, not read: both flags are on the command line of
    src/c/ama_x25519.c and src/c/ama_sha3.c in every library target, after
    the last -O option (clang lets a later -O3 turn its vectorisers back on).
    Without them the wheel compiler's libraries fail the gate, which is what
    the wheel-image steps measure; this is the half that can fail on any
    host."""
    cmake = shutil.which("cmake")
    compiler = shutil.which("gcc") or shutil.which("clang")
    generator = "Ninja" if shutil.which("ninja") else "Unix Makefiles"
    if cmake is None or compiler is None or (generator != "Ninja" and not shutil.which("make")):
        pytest.skip("cmake, gcc or clang, and ninja or make are required to configure the tree")
    build = tmp_path / "build"
    done = subprocess.run(
        [
            cmake,
            "-S",
            str(REPO_ROOT),
            "-B",
            str(build),
            "-G",
            generator,
            f"-DCMAKE_C_COMPILER={compiler}",
            "-DCMAKE_BUILD_TYPE=Release",
            "-DAMA_USE_NATIVE_PQC=ON",
            "-DAMA_BUILD_TESTS=ON",
            "-DAMA_BUILD_EXAMPLES=OFF",
            "-DCMAKE_EXPORT_COMPILE_COMMANDS=ON",
        ],
        capture_output=True,
        text=True,
        timeout=600,
    )
    assert done.returncode == 0, done.stdout[-3000:] + done.stderr[-3000:]
    commands = json.loads((build / "compile_commands.json").read_text(encoding="utf-8"))
    for source in _VECTORISER_OFF_SOURCES:
        # The library targets: a source property belongs to the directory
        # that sets it, and executables under tests/c that compile one of
        # these files themselves are neither shipped nor measured.
        rows = [
            c["command"]
            for c in commands
            if c["file"].replace("\\", "/").endswith("/" + source)
            and "CMakeFiles/ama_cryptography_" in c["command"].replace("\\", "/")
        ]
        # The shared, the static and the testing library each compile it.
        assert len(rows) == 3, f"{len(rows)} library compile command(s) for {source}"
        for command in rows:
            words = command.split()
            last_level = max(
                i for i, w in enumerate(words) if re.fullmatch(r"-O[0-3sgz]|-Ofast", w)
            )
            for flag in _VECTORISER_OFF:
                assert flag in words, f"{flag} is not on the command line: {command}"
                assert words.index(flag) > last_level, f"{flag} precedes {words[last_level]}"


def test_a_driver_hashes_a_multi_block_secret_through_every_public_hash(
    ghash: ModuleType,
) -> None:
    """The wheel compiler's MOVHPS in SHA3-512's absorb met a secret only
    from the second block of a secret message on, and no driver gave that
    entry point one: every hash was reached as the KDFs and the signature
    schemes call it.  The `hkdf` taint driver now gives a 400-byte secret,
    as the message, to every public hash and XOF the header declares: more
    than two blocks of the widest rate, so every absorb loop meets a secret
    state.  The names are read from the header, so a hash added there is a
    failure here until a driver hashes a secret with it."""
    header = (REPO_ROOT / "include" / "ama_cryptography.h").read_text(encoding="utf-8")
    declared = re.findall(r"^AMA_API\b[^;(]*?\b(ama_[a-z0-9_]+)\s*\(", header, re.M | re.S)
    hashes = [
        n for n in declared if re.search(r"(?:^ama|_)(?:sha\d+|sha3|shake\d+|hash\d*)(?:_|$)", n)
    ]
    # The pattern is not vacuous: one of each family, and the incremental API.
    for known in ("ama_sha256", "ama_sha3_512", "ama_shake128_inc_absorb", "ama_sha512"):
        assert known in hashes, known
    driver = ghash._TAINT_DRIVERS["hkdf"]
    elsewhere = ghash._TAINT_DRIVERS["api-surface"]
    size = re.search(r"static uint8_t msg\[(\d+)\];", driver)
    assert size is not None and "TAINT(msg, sizeof msg);" in driver
    assert int(size.group(1)) > 2 * 168, "two blocks of the widest rate (SHAKE128), and more"
    for name in hashes:
        if re.search(r"hmac|hkdf|pbkdf2", name):
            # Keyed constructions: the secret is the key or the keying
            # material, in this driver or in api-surface.
            assert f"{name}(" in driver or f"{name}(" in elsewhere, name
        elif name == "ama_sha256":
            assert "ama_sha256(dg, msg, sizeof msg);" in driver
        elif re.search(r"_(?:update|absorb)$", name):
            # Split inside a block of every rate, so the buffered path runs.
            assert f"{name}(&ctx, msg, 77)" in driver, name
            assert f"{name}(&ctx, msg + 77, sizeof msg - 77)" in driver, name
        elif re.search(r"_(?:init|final|finalize|squeeze)$", name):
            assert f"{name}(&ctx" in driver, name
        else:
            assert f"{name}(msg, sizeof msg, " in driver, name


_WHEEL_BUILD_LINUX_ONLY = pytest.mark.skipif(
    not sys.platform.startswith("linux") or shutil.which("bash") is None,
    reason="build-in-wheel-image.sh runs inside a Linux image only (it calls nproc)",
)
_WHEEL_LIBRARIES = {
    "shared": "libama_cryptography.so",
    "archive": "libama_cryptography_test.a",
}


def _wheel_build(
    tmp_path: Path, *, toolset: bool, gcc_in_toolset: bool, builds: bool, args: list[str]
) -> subprocess.CompletedProcess[str]:
    """Run the build script with a stand-in gcc and cmake.

    The stand-in cmake records every invocation, and on `--build` leaves the
    library its --target implies when `builds` is set."""
    root = tmp_path / "toolset"
    inside, outside = root / "usr" / "bin", tmp_path / "system"
    for directory in (inside, outside):
        directory.mkdir(parents=True, exist_ok=True)
    gcc = (inside if gcc_in_toolset else outside) / "gcc"
    gcc.write_text("#!/bin/sh\necho 'gcc (stand-in) 14.2.1'\n", encoding="utf-8")
    cmake = outside / "cmake"
    leave = (
        'case "$*" in\n'
        '  *"--target ama_cryptography_shared"*) : > "$2/lib/libama_cryptography.so" ;;\n'
        '  *"--target ama_cryptography_test"*) : > "$2/lib/libama_cryptography_test.a" ;;\n'
        "esac\n"
    )
    cmake.write_text(
        "#!/bin/sh\n"
        f'echo "$@" >> "{tmp_path / "cmake.log"}"\n'
        'if [ "$1" = "--version" ]; then echo "cmake version 0.0"; exit 0; fi\n'
        'if [ "$1" = "--build" ]; then\n'
        '  mkdir -p "$2/lib"\n' + (leave if builds else "") + "fi\n",
        encoding="utf-8",
    )
    for tool in (gcc, cmake):
        tool.chmod(tool.stat().st_mode | stat.S_IXUSR)
    env = {
        "PATH": os.pathsep.join([str(inside), str(outside), "/usr/bin", "/bin"]),
        "HOME": str(tmp_path),
    }
    if toolset:
        env["DEVTOOLSET_ROOTPATH"] = str(root)
    return subprocess.run(
        ["bash", str(WHEEL_IMAGE_BUILD), *args],
        capture_output=True,
        text=True,
        env=env,
        cwd=tmp_path,
        timeout=120,
    )


@_WHEEL_BUILD_LINUX_ONLY
def test_the_wheel_image_build_refuses_a_compiler_outside_the_images_toolset(
    tmp_path: Path,
) -> None:
    """AlmaLinux 8 has a system GCC 8.5 at /usr/bin/gcc.  A step that lost
    the image's environment would build with it, and the gate would measure
    the wrong compiler without complaint; so nothing is configured unless
    gcc resolves inside the toolset the image names."""
    log = tmp_path / "cmake.log"

    for kind in _WHEEL_LIBRARIES:
        no_env = _wheel_build(
            tmp_path, toolset=False, gcc_in_toolset=True, builds=True, args=[kind, "out"]
        )
        assert no_env.returncode == 1, kind
        assert "DEVTOOLSET_ROOTPATH names no directory" in no_env.stderr
        assert not log.exists(), "cmake ran without the image's environment"

        system = _wheel_build(
            tmp_path / f"system-gcc-{kind}",
            toolset=True,
            gcc_in_toolset=False,
            builds=True,
            args=[kind, "out"],
        )
        assert system.returncode == 1 and "refusing to measure another compiler" in system.stderr
        assert not (tmp_path / f"system-gcc-{kind}" / "cmake.log").exists()

    for bad in ([], ["out"], ["shared"], ["shared", ""], ["both", "out"], ["shared", "a", "b"]):
        usage = _wheel_build(
            tmp_path / "usage", toolset=True, gcc_in_toolset=True, builds=True, args=bad
        )
        assert usage.returncode == 2 and "usage:" in usage.stderr, bad
        assert not (tmp_path / "usage" / "cmake.log").exists(), bad


@_WHEEL_BUILD_LINUX_ONLY
def test_the_wheel_image_build_makes_the_wheels_library_and_the_testing_archive(
    tmp_path: Path,
) -> None:
    """With the toolset's gcc named to CMake, Release and native PQC:
    `shared` is the wheel's configuration, LTO left at its default (the
    wheel ships it on), and builds the shared target; `archive` is every
    archive lane's (tests on, LTO off) made position-independent, and builds
    the AMA_TESTING_MODE target.  A build that leaves no library is a
    failure, not an empty lane."""
    wanted = {
        "shared": (
            ["-DAMA_BUILD_TESTS=OFF", "-DAMA_BUILD_EXAMPLES=OFF"],
            ["AMA_ENABLE_LTO", "AMA_TESTING_MODE", "POSITION_INDEPENDENT"],
            "ama_cryptography_shared",
        ),
        "archive": (
            [
                "-DAMA_BUILD_TESTS=ON",
                "-DAMA_ENABLE_LTO=OFF",
                "-DCMAKE_POSITION_INDEPENDENT_CODE=ON",
            ],
            ["AMA_BUILD_EXAMPLES"],
            "ama_cryptography_test",
        ),
    }
    for kind, (present, absent, target) in wanted.items():
        where = tmp_path / kind
        good = _wheel_build(
            where, toolset=True, gcc_in_toolset=True, builds=True, args=[kind, "out"]
        )
        assert good.returncode == 0, good.stderr
        toolset_gcc = where / "toolset" / "usr" / "bin" / "gcc"
        assert f"({toolset_gcc})" in good.stdout
        configure, build = [
            line
            for line in (where / "cmake.log").read_text(encoding="utf-8").splitlines()
            if not line.startswith("--version")
        ]
        for needed in (
            "-S . -B out",
            f"-DCMAKE_C_COMPILER={toolset_gcc}",
            "-DCMAKE_BUILD_TYPE=Release",
            "-DAMA_USE_NATIVE_PQC=ON",
            *present,
        ):
            assert needed in configure, (kind, needed)
        for unwanted in absent:
            assert unwanted not in configure, (kind, unwanted)
        assert build.startswith("--build out ") and build.endswith(f"--target {target}"), build

        empty = _wheel_build(
            tmp_path / f"{kind}-empty",
            toolset=True,
            gcc_in_toolset=True,
            builds=False,
            args=[kind, "out"],
        )
        assert empty.returncode == 1, kind
        assert f"the build left no out/lib/{_WHEEL_LIBRARIES[kind]}" in empty.stderr


@pytest.mark.parametrize("name", ["secret-operand-check", "secret-operand-check-arm64"])
def test_the_job_is_fail_closed_and_aggregated(name: str) -> None:
    workflow = yaml.safe_load(DUDECT.read_text(encoding="utf-8"))
    job = workflow["jobs"][name]
    assert "continue-on-error" not in job
    assert all("continue-on-error" not in step for step in job["steps"])
    assert all("--inventory" not in step.get("run", "") for step in job["steps"])
    assert name in workflow["jobs"]["dudect-gate"]["needs"]
    gate_script = "\n".join(s.get("run", "") for s in workflow["jobs"]["dudect-gate"]["steps"])
    assert f"check {name} " in gate_script


def test_the_bulk_aead_workload_reaches_the_kernels_it_names(
    gate: ModuleType, ghash: ModuleType
) -> None:
    """chacha20_xor enters the x8 kernel only for 512 bytes or more, and the
    aead-bulk drivers once ran 256: the ChaCha20 kernels the target names
    never executed (Copilot review, 2026-11-08).  Both drivers carry a message
    above that size, and every lane refuses a run that did not reach the
    kernel its target and pin name: one table, in
    ``check_ghash_constant_time``, read by the count and taint lanes there
    and by the operand gate here (``tests/test_ghash_constant_time_gate.py``
    holds the two lanes; this holds the third to the same table)."""
    for driver in (ghash._TAINT_DRIVERS["aead-bulk"], ghash._DRIVERS["aead-bulk"]):
        sizes = [int(n) for n in re.findall(r"\bpt\[(\d+)\]", driver)]
        assert sizes and min(sizes) > 512, sizes
    assert ghash.required_kernels("aead-bulk", None, "x86_64") == ("ama_chacha20_block_x8_avx2",)
    # The NEON x8 entry point only calls the x4 kernel twice; the x4 kernel
    # is where the secret is consumed.
    assert ghash.required_kernels("aead-bulk", None, "aarch64") == ("ama_chacha20_block_x4_neon",)
    # Pinned, the kernel is the pinned tier's; every other slot is scalar.
    assert ghash.required_kernels("aead-bulk", "aes-gcm-aesni", "x86_64") == (
        "ama_aes256_gcm_encrypt_avx2",
        "ama_aes256_gcm_decrypt_avx2",
    )
    source = TOOL_PATH.read_text(encoding="utf-8")
    assert "ghash.required_kernels(args.target, args.dispatch_only, isa)" in source
    assert not hasattr(gate, "_REQUIRED_KERNELS"), "a second table would drift from the first"


def test_the_hkdf_drivers_key_every_hmac_with_a_long_secret(ghash: ModuleType) -> None:
    """In HKDF the IKM is HMAC's message; the keys are the salt and the
    digest-sized PRK, so a long IKM never reached HMAC's key-hash path.  Each
    HMAC is called directly with the 300-byte buffer as its key, in the taint
    and the count driver alike (block sizes 64, 128 and 136 bytes)."""
    for driver in (ghash._TAINT_DRIVERS["hkdf"], ghash._DRIVERS["hkdf"]):
        assert "static uint8_t big[300];" in driver
        for hmac in ("ama_hmac_sha256", "ama_hmac_sha3_256", "ama_hmac_sha384", "ama_hmac_sha512"):
            assert f"{hmac}(big, sizeof big," in driver, hmac


def test_assume_adx_is_trusted_only_when_the_library_confirms_it(
    ghash: ModuleType, monkeypatch: pytest.MonkeyPatch
) -> None:
    """`--assume-adx` sets AMA_TESTING_ASSUME_ADX=1 and the run is trusted only
    on the library's own confirmation line: a refusal, or no line at all (a
    non-testing archive, a target that never read CPUID), is a reason."""
    monkeypatch.setattr(ghash, "_ASSUME_ADX", True)
    monkeypatch.setattr(ghash, "_DISPATCH_ONLY", None)
    assert ghash._driver_env()["AMA_TESTING_ASSUME_ADX"] == "1"
    honoured = "==1== [AMA Dispatch] AMA_TESTING_ASSUME_ADX=1 honored: ADX assumed present"
    refused = "==1== [AMA Dispatch] AMA_TESTING_ASSUME_ADX=1 refused: CPUID reports no BMI2"
    assert ghash._dispatch_pin_was_honoured([honoured]) is None
    assert ghash._dispatch_pin_was_honoured([refused]) == refused
    assert ghash._dispatch_pin_was_honoured([]) is not None
    assert ghash._dispatch_pin_was_honoured(["[AMA Dispatch] AVX2=1"]) is not None
    monkeypatch.setattr(ghash, "_ASSUME_ADX", False)
    assert "AMA_TESTING_ASSUME_ADX" not in ghash._driver_env()
    assert ghash._dispatch_pin_was_honoured([]) is None


def test_the_mulx_adx_kernels_are_measured_by_every_x86_lane() -> None:
    """Valgrind's CPUID hides ADX, so without --assume-adx no lane selected the
    X25519 MULX ladder or the P-curve MULX multiply production runs on every
    ADX-capable CPU.  On it the gate found gcc's vectorised fe64_cswap
    (MOVHLPS x4, 510 times per scalar multiplication) that no other run saw.
    Operand gate under gcc and clang, taint, and both count steps."""
    runs = {s["name"]: s.get("run", "") for s in _job()["steps"]}
    gcc = runs["Every secret operand reaches only a vendor-listed instruction (gcc)"]
    clang = runs["Every secret operand reaches only a vendor-listed instruction (clang)"]
    for text in (gcc, clang):
        assert re.search(
            r"for target in x25519 nistp-ecdsa; do\s+python tools/check_ct_operand"
            r"\.py[^\n]*--assume-adx",
            text,
        ), text
    workflow = yaml.safe_load(DUDECT.read_text(encoding="utf-8"))
    steps = [s for job in workflow["jobs"].values() for s in job.get("steps", [])]
    taint = next(
        s["run"] for s in steps if s.get("name", "").startswith("Secret-taint - no control")
    )
    loop = taint.split("for target in x25519 nistp-ecdsa; do", 1)
    assert len(loop) == 2, "the taint step has no MULX+ADX loop"
    body = loop[1].split("\ndone", 1)[0]
    assert "--taint" in body and "--assume-adx" in body, body
    for target in ("x25519", "nistp-ecdsa"):
        assert any(
            f"--target {target} --assume-adx" in s.get("run", "")
            and "check_ghash_constant_time.py" in s.get("run", "")
            for s in steps
        ), f"no count step measures {target} on the MULX+ADX kernel"


def test_aarch64_portable_sources_are_built_without_simd_registers() -> None:
    """The AArch64 cure is a build property, so it is pinned where it lives.

    gcc 13 moved the portable C's secret words through SIMD registers with
    FMOV, which Arm's DIT list does not name (514 sites, first AArch64 run).
    CMakeLists.txt compiles every library source except the NEON and SVE2
    kernels with -mgeneral-regs-only on AArch64 GCC/Clang, fails configure
    if the compiler refuses it, and builds the NEON kernels without the
    auto-vectoriser.  The behavioural pin is the blocking AArch64 lane; this
    holds the mechanism in place between its runs."""
    cmake = (REPO_ROOT / "CMakeLists.txt").read_text(encoding="utf-8")
    block = cmake.split('if(CMAKE_SYSTEM_PROCESSOR MATCHES "aarch64|arm64|ARM64" AND\n', 1)
    assert len(block) == 2, "the AArch64 general-registers block is gone"
    body = block[1].split("\nendif()\n\nfind_package(Threads REQUIRED)", 1)[0]
    assert "set(_ama_general_regs_sources ${AMA_SOURCES})" in body
    assert "list(REMOVE_ITEM _ama_general_regs_sources ${AMA_NEON_SOURCES})" in body
    assert "APPEND PROPERTY COMPILE_OPTIONS -mgeneral-regs-only" in body
    assert "FATAL_ERROR" in body
    assert "-fno-tree-vectorize -fno-tree-slp-vectorize" in body
    assert cmake.index("set(AMA_SOURCES") < cmake.index("_ama_general_regs_sources")


@pytest.mark.parametrize("name", ["secret-operand-check", "secret-operand-check-arm64"])
def test_every_target_runs_and_any_failure_fails_the_step(name: str) -> None:
    """A step runs every target and then fails if any failed.

    Under `set -e` the first failing target ended the step, so one CI run
    reported one finding: the gcc 15.2 run on dba6bf4 stopped at x25519 and
    said nothing about the 23 targets after it.  Each gate call now records
    its target in `failed` and the step exits 1 at the end when that is
    non-empty; an inconclusive run (exit 2) counts as a failure too, since
    `||` fires on any non-zero status."""
    for step in _job(name)["steps"]:
        run = step.get("run", "")
        if "check_ct_operand.py" not in run:
            continue
        calls = run.replace("\\\n", " ").count("python tools/check_ct_operand.py")
        assert run.count('|| failed="$failed') == calls, step["name"]
        assert 'failed=""' in run.split("check_ct_operand.py")[0], step["name"]
        verdict = run.rstrip().splitlines()[-4:]
        assert verdict[0].strip() == 'if [ -n "$failed" ]; then', step["name"]
        assert verdict[2].strip() == "exit 1" and verdict[3].strip() == "fi", step["name"]


def test_the_instrument_tests_run_where_valgrind_is_provisioned() -> None:
    """The tests that build and run the tool skip without valgrind's tool
    headers, and no ordinary pytest lane installs them.  Two jobs do, one per
    architecture, and each runs ``-m requires_memcheck`` on this module with
    AMA_CI_REQUIRE_MEMCHECK set, which turns a skip into a failure
    (INVARIANT-47): ci.yml's security-checks on x86-64, and dudect.yml's
    secret-operand-check-arm64 on AArch64, where the store-conditional probe
    is the only place that path of the tool is executed at all.  A tool test
    must carry the marker, or it pins nothing in CI; and one written for a
    single architecture must name it with ``requires_host_isa``, or the other
    architecture's job fails on its skip.  One written for both, as the
    guarded-write probe is, names neither and must run in both."""
    ci = yaml.safe_load(
        (REPO_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    )
    lanes = (ci["jobs"]["security-checks"]["steps"], _job("secret-operand-check-arm64")["steps"])
    for steps in lanes:
        step = next(s for s in steps if "-m requires_memcheck" in str(s.get("run", "")))
        assert "tests/test_ct_operand_gate.py" in step["run"]
        assert str((step.get("env") or {}).get("AMA_CI_REQUIRE_MEMCHECK")) == "1"
    arm = [str(s.get("run", "")) for s in lanes[1]]
    tests_at = next(i for i, run in enumerate(arm) if "-m requires_memcheck" in run)
    gate_at = next(i for i, run in enumerate(arm) if "check_ct_operand.py" in run)
    assert tests_at < gate_at, "the instrument is used before its own tests have run"
    tree = ast.parse(Path(__file__).read_text(encoding="utf-8"))
    decorators = {
        node.name: [ast.unparse(d) for d in node.decorator_list]
        for node in tree.body
        if isinstance(node, ast.FunctionDef)
    }
    marked = {
        name for name, found in decorators.items() if any("requires_memcheck" in d for d in found)
    }
    assert {
        "test_the_tool_reports_each_class_on_the_secret_sites_only",
        "test_the_generated_class_table_is_nonempty_for_the_installed_vex",
        "test_a_packed_conversion_of_a_secret_is_a_blocking_fp_site",
        "test_a_failed_exchange_keeps_the_taint_of_the_word_it_left",
        "test_a_failed_store_conditional_keeps_the_taint_of_the_word_it_left",
        "test_the_tool_is_shown_no_instruction_that_did_not_run",
        "test_the_tool_does_not_run_without_somewhere_to_report",
    } <= marked, marked
    for name in sorted(marked):
        found = decorators[name]
        guard = next((d for d in found if "skipif" in d and "platform.machine" in d), None)
        named = [d for d in found if "requires_host_isa" in d]
        if guard is None:
            assert not named, f"{name} names an instruction set it does not skip on"
            continue
        isa = "aarch64" if "aarch64" in guard else "x86-64"
        assert named == [f"pytest.mark.requires_host_isa('{isa}')"], (name, named)


def test_the_gate_scripts_are_in_both_path_filters() -> None:
    text = DUDECT.read_text(encoding="utf-8")
    for path in ("tools/check_ct_operand.py", "tools/ct_operand/**"):
        assert f"- '{path}'" in text, f"push filter omits {path}"
        assert f"            {path}\n" in text, f"WATCHED_PATHS omits {path}"


_GUARDED_PROBE = r"""
#include <stdint.h>
#include <valgrind/memcheck.h>
/* One register holds the secret.  Between two conditional branches to one
 * label, an instruction writes a public value to that register and reads
 * nothing.  Three plain instructions stand at the label, so the block VEX
 * reads there ends by running out and not at the return. */
__attribute__((noinline)) uint64_t guarded(uint64_t s, uint64_t p, uint64_t q) {
    uint64_t r;
#if defined(__x86_64__)
    __asm__ volatile("mov %1, %%rcx\n\t"
                     "test %2, %2\n\t"
                     "jz 1f\n\t"
                     "mov $16, %%ecx\n\t"
                     "test %3, %3\n\t"
                     "jz 1f\n\t"
                     "nop\n"
                     "1:\n\t"
                     "mov %%rcx, %0\n\t"
                     "nop\n\tnop\n\tnop"
                     : "=&r"(r) : "r"(s), "r"(p), "r"(q) : "rcx", "cc");
#else
    __asm__ volatile("mov x5, %1\n\t"
                     "cbz %2, 1f\n\t"
                     "mrs x5, dczid_el0\n\t"
                     "cbz %3, 1f\n\t"
                     "nop\n"
                     "1:\n\t"
                     "mov %0, x5\n\t"
                     "nop\n\tnop\n\tnop"
                     : "=&r"(r) : "r"(s), "r"(p), "r"(q) : "x5");
#endif
    return r;
}
/* Entered through a pointer.  A call to a known address is a transfer VEX
 * follows, and a block that has followed one is not extended a second
 * time: called by name, the first branch ended a block that had already
 * been extended, and nothing after it was lifted under a guard. */
static uint64_t (*volatile entry)(uint64_t, uint64_t, uint64_t) = guarded;
int main(void) {
    volatile uint64_t seed = 12345, one = 1;
    uint64_t secret = seed;
    VALGRIND_MAKE_MEM_UNDEFINED(&secret, sizeof secret);
    volatile uint64_t r = entry(secret, one, one);
    (void)r;
    return 0;
}
"""

#: The instruction each front end's probe writes the public value with, as
#: objdump prints it.
_GUARDED_WRITE = {
    "x86_64": ("mov", "$0x10,%ecx"),
    "aarch64": ("mrs", "dczid_el0"),
}


def _tool_present() -> bool:
    return bool(shutil.which("valgrind")) and (
        Path("/usr/include/valgrind/pub_tool_tooliface.h").is_file()
    )


def _run_probe(
    gate: ModuleType, isa: str, stage: Path, exe: Path, workdir: Path, extra: Sequence[str] = ()
) -> Any:
    """The report of ``exe`` under the tool staged at ``stage``, with every
    site resolved to its symbol and static address."""
    workdir.mkdir(exist_ok=True)
    text = gate.run_tool(stage, exe, {"PATH": "/usr/bin:/bin"}, workdir, extra)
    assert text is not None
    report = gate.parse_report(text)
    allowed, _ = gate.load_allowlist(isa)
    spellings = gate.derive_x86_spellings(allowed, workdir) if isa == "x86_64" else {}
    gate.classify(report, isa, allowed, spellings, set())
    return report


def _mutant_tool(gate: ModuleType, isa: str, cache: Path, old: str, new: str) -> Path:
    """The tool built from its source with one replacement: the form a probe
    must be able to tell from the real one, or the probe pins nothing."""
    source = gate.TOOL_SOURCE.read_text(encoding="utf-8")
    assert source.count(old) == 1, f"mutation anchor drifted: {old!r}"
    cache.mkdir()
    mutated = cache / "ctoperand.c"
    mutated.write_text(source.replace(old, new), encoding="utf-8")
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(gate, "TOOL_SOURCE", mutated)
        stage: Path = gate.build_tool(isa, cache / "stage")
    return stage


def _divides(gate: ModuleType, report: Any) -> set[str]:
    """The functions in which a secret reached a division, by source name: a
    compiler's clone of one (``name.constprop.0``) is that function."""
    return {
        site.symbol.split("+", 1)[0].split(".", 1)[0]
        for site in report.sites
        if site.classes & gate.CLASS_BITS["DIV"]
    }


@pytest.mark.requires_memcheck
def test_the_tool_is_shown_no_instruction_that_did_not_run(
    gate: ModuleType, tmp_path: Path
) -> None:
    """When two conditional branches go to one destination, VEX's branch
    chasing joins them into one exit and lifts what lies between them under
    the first branch's guard: a register write there becomes ``PUT(r) =
    ITE(guard, new, GET(r))``, evaluated whether or not the instruction runs
    (``VEX/priv/guest_generic_bb_to_IR.c``, the ``&&`` idiom).  The tool's
    shadow of an ITE is the OR of its operands, so the write was charged for
    the register it left unchanged: CI reported glibc memset's ``mrs x5,
    dczid_el0`` -- a constant -- because x5 still held a secret (fbefa4c).

    The tool turns chasing off (``ct_post_clo_init``), and this holds that on
    the probe, which is that shape: the IR it is shown for the write holds no
    ITE, the write is not charged, and ``--vex-guest-chase=yes`` on its
    command line changes neither.  PIN: built without the line that turns it
    off, the tool is shown the ITE and charges the write.  If that mutant
    were not shown one, this VEX would not lift the probe and the probe
    would hold nothing; the test fails there and does not skip.

    Corrected 2026-12-06 (AGENTS.md section 6.6).  Until then the tool kept
    chasing and carried a rule for this one shape (``guarded_write_use``),
    and this test held the rule.  The rule answered the report that prompted
    it and not the cause: on x86-64 the P-256 driver was still reported 49
    sites it has not got (3,451 with chasing, 3,402 without), and every
    driver's report without chasing is a subset of its report with it
    (``docs/constant-time-testing.md``, "What the translator may not add").
    The same test was corrected three times on 2026-11-10: as first written
    it could not fail (it matched sites by a symbol only :func:`classify`
    assigns, which it never called, and dumped the IR at the address objdump
    prints where a site carries the address the instruction was loaded at);
    its first real run found no guarded write, because a single branch
    around an instruction is not what VEX guards and a block that followed a
    call by name had already been extended; and its claim that only the
    arm64 front end produces a guarded write was never measured -- Valgrind
    3.22 on x86-64 lifts the probe's ``mov $16, %ecx`` the same way.
    """
    isa = {"x86_64": "x86_64", "amd64": "x86_64", "aarch64": "aarch64", "arm64": "aarch64"}.get(
        platform.machine().lower()
    )
    if isa is None:
        pytest.skip("the probe is written for x86-64 and AArch64")
    if not _tool_present():
        pytest.skip("valgrind or its tool headers are not installed")
    stage = gate.build_tool(isa, tmp_path / "cache")
    src = tmp_path / "probe.c"
    exe = tmp_path / "probe"
    src.write_text(_GUARDED_PROBE, encoding="utf-8")
    subprocess.run(["gcc", "-O2", "-g", str(src), "-o", str(exe)], check=True)
    dump = subprocess.run(
        ["objdump", "-d", "--no-show-raw-insn", str(exe)],
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    write = [
        int(line.split(":")[0], 16)
        for line in dump.splitlines()
        if ":" in line and all(part in line for part in _GUARDED_WRITE[isa])
    ]
    assert len(write) == 1, write
    env = {"PATH": "/usr/bin:/bin"}

    def _seen(tool: Path, name: str, extra: Sequence[str] = ()) -> tuple[set[int], bool]:
        """The static addresses ``tool`` charged in the probe function, and
        whether the IR it was shown for the write holds an ITE."""
        report = _run_probe(gate, isa, tool, exe, tmp_path / name, extra)
        own = [s for s in report.sites if s.symbol.startswith("guarded+")]
        assert own, "the secret was consumed nowhere in the probe function"
        loaded_at = write[0] + (own[0].ip - own[0].svma)
        text = gate.run_tool(
            tool, exe, env, tmp_path / name, [*extra, f"--ct-dump-ir-at={loaded_at:#x}"]
        )
        assert text is not None
        ir = (tmp_path / name / "ctoperand.log").read_text(encoding="utf-8")
        assert "ctoperand-ir-begin" in ir, "the tool printed no IR for the write"
        return {s.svma for s in own}, "ITE(" in ir

    charged, lifted = _seen(stage, "run")
    assert not lifted, "the tool was shown the write lifted under an earlier branch's guard"
    assert write[0] not in charged, "the write of a constant was charged"
    assert _seen(stage, "asked", ["--vex-guest-chase=yes"]) == (charged, False)

    mutant = _mutant_tool(
        gate, isa, tmp_path / "mutant", "    VG_(clo_vex_control).guest_chase = False;\n", ""
    )
    blamed, lifted = _seen(mutant, "mutant-run")
    assert lifted, "this VEX does not lift the probe's write even when chasing: it holds nothing"
    assert write[0] in blamed, "a tool that chases does not charge the write either"
    assert blamed > charged


@pytest.mark.requires_memcheck
def test_the_tool_does_not_run_without_somewhere_to_report(
    gate: ModuleType, tmp_path: Path
) -> None:
    """``VG_(fmsg_bad_option)`` stops Valgrind only while it is still reading
    the command line; from a tool's ``post_clo_init`` it prints and returns
    (``coregrind/m_libcprint.c``).  Until 2026-12-06 the tool's check for
    ``--ct-out`` was that call alone, and a run without the option went on,
    wrote no report and exited with the client's status, 0.  PIN: without
    the ``VG_(exit)(1)`` after it this run exits 0."""
    isa = {"x86_64": "x86_64", "amd64": "x86_64", "aarch64": "aarch64", "arm64": "aarch64"}.get(
        platform.machine().lower()
    )
    if isa is None or not _tool_present():
        pytest.skip("valgrind or its tool headers are not installed")
    stage = gate.build_tool(isa, tmp_path / "cache")
    proc = subprocess.run(
        ["valgrind", "--tool=ctoperand", "-q", "/bin/true"],
        capture_output=True,
        text=True,
        check=False,
        env={"PATH": "/usr/bin:/bin", "VALGRIND_LIB": str(stage)},
    )
    assert "ctoperand requires --ct-out=<file>" in proc.stderr
    assert proc.returncode == 1, proc.stderr


_EXCHANGE_MAIN = r"""
__attribute__((noinline)) uint64_t d_failed(const uint64_t *w, uint64_t n) { return n / *w; }
__attribute__((noinline)) uint64_t d_stored(const uint64_t *w, uint64_t n) { return n / *w; }
__attribute__((noinline)) uint64_t d_public(const uint64_t *w, uint64_t n) { return n / *w; }
int main(void) {
    volatile uint64_t seed = 12345, big = 1000003;
    static uint64_t failed_word, stored_word, public_word;
    uint64_t secret = seed | 1;
    failed_word = seed | 1;
    stored_word = 7;
    public_word = 7;
    VALGRIND_MAKE_MEM_UNDEFINED(&failed_word, sizeof failed_word);
    VALGRIND_MAKE_MEM_UNDEFINED(&secret, sizeof secret);
    /* A public store that does not happen: the word still holds its secret. */
    if (store_fails(&failed_word, 9) != 0)
        return 3;
    /* A secret stored: the word now holds it. */
    if (store_succeeds(&stored_word, 7, secret) != 0)
        return 4;
    /* A public store to a public word: nothing secret anywhere. */
    if (store_succeeds(&public_word, 7, 9) != 0)
        return 5;
    volatile uint64_t r1 = d_failed(&failed_word, big);
    volatile uint64_t r2 = d_stored(&stored_word, big);
    volatile uint64_t r3 = d_public(&public_word, big);
    (void)r1; (void)r2; (void)r3;
    return failed_word == 9 ? 6 : 0;
}
"""

_CAS_PROBE = r"""
#include <stdint.h>
#include <valgrind/memcheck.h>
/* lock cmpxchg stores `desired` only if the word equals `expected`. */
__attribute__((noinline)) static int exchange(uint64_t *word, uint64_t expected, uint64_t desired) {
    uint64_t old = expected;
    unsigned char stored;
    __asm__ volatile("lock cmpxchg %3, (%2)\n\tsete %1"
                     : "+a"(old), "=q"(stored) : "r"(word), "r"(desired) : "cc", "memory");
    return stored;
}
/* Expects 1, which the word is not: 0 when the store did not happen. */
static int store_fails(uint64_t *word, uint64_t desired) { return exchange(word, 1, desired); }
static int store_succeeds(uint64_t *word, uint64_t expected, uint64_t desired) {
    return !exchange(word, expected, desired);
}
""" + _EXCHANGE_MAIN

_LLSC_PROBE = r"""
#include <stdint.h>
#include <valgrind/memcheck.h>
/* A store-conditional with no exclusive access open: it fails and writes
 * nothing.  0 when the store did not happen. */
__attribute__((noinline)) static int store_fails(uint64_t *word, uint64_t desired) {
    uint32_t status;
    __asm__ volatile("clrex\n\tstxr %w0, %2, [%1]"
                     : "=&r"(status) : "r"(word), "r"(desired) : "memory");
    return status == 0;
}
/* Load-exclusive, store-conditional, until the store happens. */
__attribute__((noinline)) static int store_succeeds(uint64_t *word, uint64_t expected,
                                                    uint64_t desired) {
    uint64_t old;
    uint32_t status;
    __asm__ volatile("1:\tldxr %1, [%2]\n\tstxr %w0, %3, [%2]\n\tcbnz %w0, 1b"
                     : "=&r"(status), "=&r"(old) : "r"(word), "r"(desired) : "memory");
    return old != expected;
}
""" + _EXCHANGE_MAIN


@pytest.mark.requires_memcheck
@pytest.mark.requires_host_isa("x86-64")
@pytest.mark.skipif(
    platform.machine().lower() not in ("x86_64", "amd64"),
    reason="the probe is a lock cmpxchg",
)
def test_a_failed_exchange_keeps_the_taint_of_the_word_it_left(
    gate: ModuleType, tmp_path: Path
) -> None:
    """A compare-and-swap that does not store leaves the word, and so must
    leave its taint.

    The tool's shadow store for ``Ist_CAS`` is unconditional, and safe only
    because it writes the union of what was loaded and what was offered: it
    can add taint and never clear it.  The probe holds that property rather
    than taking it from the source.  A secret word survives a public exchange
    that fails and is still a secret when it divides (``d_failed``); a secret
    offered and stored makes its word one (``d_stored``); a public exchange on
    a public word makes nothing (``d_public``).  The mutant stores the taint
    of the operands alone, which is what an ordinary store does, and must
    lose ``d_failed``: if it does not, the probe cannot tell the two and holds
    nothing.
    """
    if not _tool_present():
        pytest.skip("valgrind or its tool headers are not installed")
    src = tmp_path / "exchange.c"
    exe = tmp_path / "exchange"
    src.write_text(_CAS_PROBE, encoding="utf-8")
    subprocess.run(["gcc", "-O2", "-g", str(src), "-o", str(exe)], check=True)
    stage = gate.build_tool("x86_64", tmp_path / "cache")
    report = _run_probe(gate, "x86_64", stage, exe, tmp_path / "run")
    assert report.header["tainted_bytes"] == 16
    assert _divides(gate, report) == {"d_failed", "d_stored"}
    mutant = _mutant_tool(
        gate,
        "x86_64",
        tmp_path / "mutant",
        "call_st(&e, c->addr, total, or1(&e, ls, in_t), NULL);",
        "call_st(&e, c->addr, total, in_t, NULL);",
    )
    assert _divides(gate, _run_probe(gate, "x86_64", mutant, exe, tmp_path / "mutant-run")) == {
        "d_stored"
    }


@pytest.mark.requires_memcheck
@pytest.mark.requires_host_isa("aarch64")
@pytest.mark.skipif(
    platform.machine().lower() not in ("aarch64", "arm64"),
    reason="the probe is a load-exclusive / store-conditional pair",
)
def test_a_failed_store_conditional_keeps_the_taint_of_the_word_it_left(
    gate: ModuleType, tmp_path: Path
) -> None:
    """A store-conditional that fails writes nothing, so its shadow store must
    not happen either.

    The shadow store for ``Ist_LLSC`` is guarded by the statement's own
    result, 1 only if the store happened.  Unguarded, a public store attempt
    on a word that still holds a secret clears the word's taint, and the
    secret's next use is not seen.  ``clrex`` then ``stxr`` fails on every
    core: the probe returns non-zero, and the run fails, if it ever does not.
    The mutant is the tool with the guard removed, and it must lose
    ``d_failed``.  That is also what makes the test fail, instead of pass for
    nothing, on a host where Valgrind lifts exclusives to its fallback and
    there is no ``Ist_LLSC`` to guard: there the mutant and the tool agree.
    """
    if not _tool_present():
        pytest.skip("valgrind or its tool headers are not installed")
    src = tmp_path / "exclusive.c"
    exe = tmp_path / "exclusive"
    src.write_text(_LLSC_PROBE, encoding="utf-8")
    subprocess.run(["gcc", "-O2", "-g", str(src), "-o", str(exe)], check=True)
    stage = gate.build_tool("aarch64", tmp_path / "cache")
    report = _run_probe(gate, "aarch64", stage, exe, tmp_path / "run")
    assert report.header["tainted_bytes"] == 16
    assert _divides(gate, report) == {"d_failed", "d_stored"}
    mutant = _mutant_tool(
        gate,
        "aarch64",
        tmp_path / "mutant",
        "IRExpr_RdTmp(st->Ist.LLSC.result));",
        "NULL);",
    )
    assert _divides(gate, _run_probe(gate, "aarch64", mutant, exe, tmp_path / "mutant-run")) == {
        "d_stored"
    }


# ---------------------------------------------------------------------------
# The tool's own run is bounded where Valgrind's back end needs it to be
# ---------------------------------------------------------------------------


class TestTheToolRunIsBoundedOnAArch64:
    """``run_tool`` carries the superblock bound the Memcheck run carries.

    Valgrind's AArch64 back end can address 82 vector spill slots a
    superblock, and Memcheck needed more than that for one block of clang's
    ML-DSA inverse transform (dudect.yml ``secret-operand-check-arm64``, job
    145903748599 on ``f2275a3``).  This tool had not stopped there: it needed
    52 of them at Valgrind's default length.  It is bounded by the same
    figure, defined once, and these hold that; ``tests/
    test_ghash_constant_time_gate.py`` holds the figure and the Memcheck run.

    PINs of the command line, by section 6.4: each fails when the bound is
    dropped from ``run_tool`` or given a second definition here.  That
    Valgrind translates the library under it is what the AArch64 lane
    measures; no test on an x86-64 host can.
    """

    _REPORT = "ctoperand 3\nsites 0\nend\n"

    def _argv_of_one_run(
        self, gate: ModuleType, monkeypatch: pytest.MonkeyPatch, tmp_path: Path, isa: str
    ) -> list[str]:
        seen: list[list[str]] = []

        def _run(argv: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
            seen.append(list(argv))
            (tmp_path / "ctoperand.report").write_text(self._REPORT, encoding="utf-8")
            return subprocess.CompletedProcess(argv, 0, "", "")

        monkeypatch.setattr(gate, "host_isa", lambda: isa)
        monkeypatch.setattr(gate.subprocess, "run", _run)
        text = gate.run_tool(tmp_path / "stage", tmp_path / "driver", {}, tmp_path)
        assert text == self._REPORT
        assert len(seen) == 1
        return seen[0]

    def test_the_aarch64_run_carries_the_one_bound(
        self,
        gate: ModuleType,
        ghash: ModuleType,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
    ) -> None:
        argv = self._argv_of_one_run(gate, monkeypatch, tmp_path, "aarch64")
        (bound,) = ghash.valgrind_translation_args("aarch64")
        assert bound.startswith("--vex-guest-max-insns=")
        assert [a for a in argv if a.startswith("--vex-guest-max-insns")] == [bound]
        # One definition: the figure is read where the Memcheck run reads it,
        # so a copy of today's value written into run_tool does not follow it.
        defined_in = gate._sibling("check_ghash_constant_time")
        monkeypatch.setattr(defined_in, "_VALGRIND_AARCH64_GUEST_MAX_INSNS", 7)
        moved = self._argv_of_one_run(gate, monkeypatch, tmp_path, "aarch64")
        assert [a for a in moved if a.startswith("--vex-guest-max-insns")] == [
            "--vex-guest-max-insns=7"
        ]
        # Before the client program: after it, an option is the driver's argv.
        assert argv.index(bound) < argv.index(str(tmp_path / "driver"))
        assert argv[-1] == str(tmp_path / "driver")

    def test_the_x86_64_command_line_is_the_one_its_figures_were_measured_under(
        self, gate: ModuleType, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        argv = self._argv_of_one_run(gate, monkeypatch, tmp_path, "x86_64")
        assert argv == [
            "valgrind",
            "--tool=ctoperand",
            "-q",
            "--vex-iropt-level=0",
            "--num-callers=12",
            f"--log-file={tmp_path / 'ctoperand.log'}",
            f"--ct-out={tmp_path / 'ctoperand.report'}",
            str(tmp_path / "driver"),
        ]

    def test_the_two_command_lines_differ_by_the_bound_alone(
        self, gate: ModuleType, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        arm = self._argv_of_one_run(gate, monkeypatch, tmp_path, "aarch64")
        x86 = self._argv_of_one_run(gate, monkeypatch, tmp_path, "x86_64")
        assert [a for a in arm if not a.startswith("--vex-guest-max-insns=")] == x86

    @pytest.mark.parametrize(
        ("log", "named"),
        [
            (
                "vex: priv/host_arm64_defs.c:2829 (genSpill_ARM64): "
                "Assertion `offsetB < 4096' failed.\n",
                True,
            ),
            ("==1== Process terminating with default action of signal 11 (SIGSEGV)\n", False),
        ],
    )
    def test_a_back_end_abort_is_named_and_another_failure_is_not(
        self,
        gate: ModuleType,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
        log: str,
        named: bool,
    ) -> None:
        def _run(argv: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
            (tmp_path / "ctoperand.log").write_text(log, encoding="utf-8")
            return subprocess.CompletedProcess(argv, 1, "", "")

        monkeypatch.setattr(gate.subprocess, "run", _run)
        assert gate.run_tool(tmp_path / "stage", tmp_path / "driver", {}, tmp_path) is None
        said = capsys.readouterr().err
        assert "ctoperand run exited 1" in said
        assert ("Valgrind stopping, not the driver" in said) is named

    def test_a_run_that_wrote_no_report_is_not_answered_from_the_last_one(
        self,
        gate: ModuleType,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        """The explanation run reuses the verdict run's directory, and Valgrind
        exits with the client's status: a tool that could not open its report
        leaves 0 and the earlier file.  PIN: without the two unlinks in
        ``run_tool`` this returns the stale report and prints the stale log."""
        (tmp_path / "ctoperand.report").write_text(self._REPORT, encoding="utf-8")
        (tmp_path / "ctoperand.log").write_text("the last run's log\n", encoding="utf-8")

        def _run(argv: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
            return subprocess.CompletedProcess(argv, 0, "", "")

        monkeypatch.setattr(gate.subprocess, "run", _run)
        assert gate.run_tool(tmp_path / "stage", tmp_path / "driver", {}, tmp_path) is None
        said = capsys.readouterr().err
        assert "ctoperand run exited 0" in said
        assert "the last run's log" not in said
