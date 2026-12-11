#!/usr/bin/env python3
"""Offline tests for the ELF/pclntab parser and the five core patch sites.

Run:  python3 -m unittest discover -s tests -v
They are skipped automatically when no structurally clean 1.5.19+ x86-64 agy
binary is present at /usr/bin/agy.agy-unlock-backup or /usr/bin/agy.
"""

from __future__ import annotations

import contextlib
import io
import json
import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import agy_context_unlock as unlock  # noqa: E402

def _pick_clean_target() -> Path | None:
    """First structurally clean 1.5.19+ local agy binary, scanned once."""
    for candidate in (Path("/usr/bin/agy.agy-unlock-backup"), Path("/usr/bin/agy")):
        if not candidate.is_file():
            continue
        try:
            u = unlock.Unlocker(candidate)
            if all(u.inspect_patch(p)[0] == "clean" for p in unlock.PATCHES):
                return candidate
        except (OSError, unlock.BinaryError):
            continue
    return None


CLEAN_BIN = _pick_clean_target()


@unittest.skipUnless(CLEAN_BIN is not None, "no clean 1.5.19+ agy build present")
class TestTargetBinary(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.elf = unlock.ELFFile(CLEAN_BIN.read_bytes())
        cls.syms = unlock.GoSymbols(cls.elf)

    def test_elf_shape(self):
        self.assertEqual(self.elf.e_type, 3)  # ET_DYN
        self.assertEqual(self.elf.machine, 0x3E)  # x86-64
        text = self.elf.section(".text")
        self.assertIsNotNone(text)
        self.assertEqual(text.addr, text.offset)
        # Go entry stubs sit 0x80 bytes into .text.
        self.assertEqual(self.syms.text_base, text.addr + 0x80)

    def test_pclntab(self):
        self.assertEqual(self.syms.min_lc, 1)
        self.assertGreater(self.syms.nfunc, 100_000)
        self.assertEqual(len({f.va for f in self.syms.funcs.values()}), len(self.syms.funcs))

    def test_patch_bytes_are_exact_and_unique(self):
        u = unlock.Unlocker(CLEAN_BIN)
        before = bytes(u.data)
        expected = set()
        for p in unlock.PATCHES:
            state, off, va, new = u.inspect_patch(p)
            self.assertEqual(state, "clean", p.key)
            fn = u.symbols.find(p.symbol)
            self.assertTrue(fn.va <= va < fn.end, p.key)
            self.assertNotEqual(before[off:off + len(new)], new, p.key)
            for i, byte in enumerate(new):
                if before[off + i] != byte:
                    expected.add(off + i)
        for p in unlock.PATCHES:
            self.assertEqual(u.apply(p).status, "applied", p.key)
        self.assertTrue(u.is_patched())
        after = bytes(u.data)
        diff = {i for i in range(len(before)) if before[i] != after[i]}
        self.assertEqual(diff, expected)
        self.assertGreaterEqual(len(diff), 39)
        self.assertLessEqual(len(diff), 64)

    def test_cli_locate_json(self):
        r = subprocess.run(
            [sys.executable, str(ROOT / "agy_context_unlock.py"), "locate", "--binary", str(CLEAN_BIN), "--json"],
            capture_output=True, text=True,
        )
        self.assertEqual(r.returncode, 0, r.stderr)
        payload = json.loads(r.stdout)
        self.assertEqual(payload["go"]["text_base"], self.syms.text_base)
        self.assertEqual(set(payload["symbols"]), {p.key for p in unlock.PATCHES})
        self.assertTrue(all(payload["patches"][p.key]["status"] == "clean" for p in unlock.PATCHES))

    def test_locate_json_reports_missing_symbol(self):
        orig_find = unlock.GoSymbols.find
        missing = "model.SelectorModel.offersContextWindow"

        def fake_find(syms, suffix):
            if suffix == missing:
                raise unlock.BinaryError(f"symbol not found: {suffix}")
            return orig_find(syms, suffix)

        buf = io.StringIO()
        with mock.patch.object(unlock.GoSymbols, "find", fake_find), contextlib.redirect_stdout(buf):
            rc = unlock.main(["locate", "--binary", str(CLEAN_BIN), "--json"])
        self.assertEqual(rc, 1)
        payload = json.loads(buf.getvalue())
        self.assertIsNone(payload["symbols"]["ui-selector"])
        self.assertEqual(payload["patches"]["ui-selector"]["status"], "error")
        self.assertIn(missing, payload["patches"]["ui-selector"]["error"])
        self.assertEqual(payload["patches"]["store-gate"]["status"], "clean")


@unittest.skipUnless(CLEAN_BIN is not None, "no clean 1.5.19+ agy build present")
class TestFallbackTargetPreserved(unittest.TestCase):
    """The settings-window fallback must land exactly where upstream jumped."""

    def test_emitted_jump_reaches_upstream_fallback(self):
        patch = next(p for p in unlock.PATCHES if p.key == "settings-window")
        u = unlock.Unlocker(CLEAN_BIN)
        state, off, _va, new = u.inspect_patch(patch)
        self.assertEqual(state, "clean", f"{CLEAN_BIN}: {state}")
        fn = u.symbols.find(patch.symbol)
        start, _end = u.func_bytes(fn)
        blob = bytes(u.data[start:start + (fn.end - fn.va)])
        site = off - start
        pattern = unlock.SETTINGS_WINDOW_PATTERN
        self.assertEqual(unlock.match_pattern(blob[site:site + len(pattern)], pattern), [0])
        original = u._parse_test_then_jcc(blob, site + len(pattern))
        self.assertIsNotNone(original, f"{CLEAN_BIN}: upstream test/je not parseable")
        _orig_end, orig_target = original
        je_start = unlock.SETTINGS_WINDOW_MOV_LEN + 5 + 3  # mov + call + test
        emitted = u._parse_jcc(new, je_start)
        self.assertIsNotNone(emitted, f"{CLEAN_BIN}: emitted je not parseable")
        _je_len, target_in_new = emitted
        self.assertEqual(site + target_in_new, orig_target)
        self.assertLess(site + len(new), orig_target)


class TestParserUnits(unittest.TestCase):
    def test_elf_rejects_non_elf_input(self):
        with self.assertRaises(Exception):
            unlock.ELFFile(b"not an elf")

    def test_exit_stub_tolerates_nop_padding(self):
        # 1.5.19 inserts a nop between `mov disp(%rsp),%rcx` and the `jmp`.
        plain = bytes.fromhex("48 8b 8c 24 88 00 00 00 eb 7c")
        padded = bytes.fromhex("48 8b 8c 24 88 00 00 00 90 eb 7c")
        self.assertEqual(unlock.Unlocker._validate_exit_stub(plain, 0, "t"), len(plain))
        self.assertEqual(unlock.Unlocker._validate_exit_stub(padded, 0, "t"), len(padded))

    def test_parse_jcc_accepts_rel8_and_rel32(self):
        short = bytes.fromhex("48 85 f6 74 1b")           # test %rsi,%rsi; je +0x1b
        near = bytes.fromhex("48 85 f6 0f 84 b7 00 00 00")  # test %rsi,%rsi; je +0xb7
        self.assertEqual(unlock.Unlocker._parse_test_then_jcc(short, 0), (5, 0 + 5 + 0x1B))
        self.assertEqual(unlock.Unlocker._parse_test_then_jcc(near, 0), (9, 0 + 9 + 0xB7))
        self.assertIsNone(unlock.Unlocker._parse_test_then_jcc(b"\x48\x85\xf6\x90", 0))

    def test_encode_jcc_near_picks_shortest_encoding(self):
        cases = {
            129: bytes.fromhex("74 7f"),                    # disp8 = 127 (largest)
            -126: bytes.fromhex("74 80"),                   # disp8 = -128 (smallest)
            130: bytes.fromhex("0f 84 7c 00 00 00"),        # needs rel32
            -127: bytes.fromhex("0f 84 7b ff ff ff"),
            188: bytes.fromhex("0f 84 b6 00 00 00"),        # the 1.5.28 distance
        }
        for rel, want in cases.items():
            with self.subTest(rel=rel):
                self.assertEqual(unlock.Unlocker._encode_jcc_near(rel), want)


if __name__ == "__main__":
    unittest.main()
