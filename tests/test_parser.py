#!/usr/bin/env python3
"""Offline tests for the ELF/pclntab parser and the five core patch sites.

Run:  python3 -m unittest discover -s tests -v
They are skipped automatically when /usr/bin/agy is absent or is not one of the
locally verified x86-64 builds (see ``unlock.KNOWN_BUILDS``).
"""

from __future__ import annotations

import hashlib
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import agy_context_unlock as unlock  # noqa: E402

def _pick_clean_target() -> tuple[Path, str]:
    """First *unpatched* binary we ship an anchor table for.

    ``/usr/bin/agy`` is patched on most installed systems (its SHA no longer
    matches KNOWN_BUILDS), so fall back to the rotated ``.agy-unlock-backup*``
    copies before giving up.
    """
    candidates = [Path("/usr/bin/agy")]
    candidates += sorted(Path("/usr/bin").glob("agy.agy-unlock-backup*"))
    for candidate in candidates:
        if not candidate.is_file():
            continue
        try:
            sha = hashlib.sha256(candidate.read_bytes()).hexdigest()
        except OSError:
            continue
        if unlock.identify_build(sha):
            return candidate, sha
    return Path("/usr/bin/agy"), ""


BIN, SHA256 = _pick_clean_target()
BUILD = unlock.identify_build(SHA256) if SHA256 else None
IS_TARGET = BUILD is not None


@unittest.skipUnless(IS_TARGET, "no locally verified, unpatched agy build present")
class TestTargetBinary(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.elf = unlock.ELFFile(BIN.read_bytes())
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

    def test_anchor_symbols(self):
        anchors = unlock.ANCHORS_BY_BUILD[SHA256[:16]]
        self.assertTrue(anchors, "anchor table must not be empty")
        for name, va in anchors.items():
            with self.subTest(name=name):
                self.assertEqual(self.syms.find(name).va, va)

    def test_patch_bytes_are_exact_and_unique(self):
        u = unlock.Unlocker(BIN)
        before = bytes(u.data)
        required = [x for x in unlock.PATCHES if not x.optional]
        for p in required:
            state, off, va, new = u.inspect_patch(p)
            self.assertEqual(state, "clean", p.key)
            fn = u._patch_fn(p)
            self.assertTrue(fn.va <= va < fn.end, p.key)
            self.assertNotEqual(before[off:off + len(new)], new, p.key)
        for p in required:
            self.assertEqual(u.apply(p).status, "applied", p.key)
        self.assertTrue(u.is_patched())

    def test_patch_changes_only_expected_bytes(self):
        u = unlock.Unlocker(BIN)
        before = bytes(u.data)
        required = [x for x in unlock.PATCHES if not x.optional]
        expected = set()
        for p in required:
            _state, off, _va, new = u.inspect_patch(p)
            for i, byte in enumerate(new):
                if before[off + i] != byte:
                    expected.add(off + i)
        for p in required:
            u.apply(p)
        after = bytes(u.data)
        diff = {i for i in range(len(before)) if before[i] != after[i]}
        self.assertEqual(diff, expected)
        # Sanity bound: the five patches rewrite 39-64 bytes depending on how
        # many immediate bytes happen to differ (42 on 1.5.7-1.5.18, 49 on 1.5.19).
        self.assertGreaterEqual(len(diff), 39)
        self.assertLessEqual(len(diff), 64)

    def test_cli_locate_json(self):
        r = subprocess.run(
            [sys.executable, str(ROOT / "agy_context_unlock.py"), "locate", "--binary", str(BIN), "--json"],
            capture_output=True, text=True,
        )
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn(f"{self.syms.text_base:#x}", r.stdout)
        self.assertIn("pclntab", r.stdout)

    def test_verify_clean_binary_fails(self):
        r = subprocess.run(
            [sys.executable, str(ROOT / "agy_context_unlock.py"), "verify", "--binary", str(BIN)],
            capture_output=True, text=True,
        )
        self.assertEqual(r.returncode, 1)
        self.assertIn("clean", r.stdout)


def _clean_known_builds() -> list:
    """Clean binaries on this machine whose SHA is in KNOWN_BUILDS."""
    found = []
    for candidate in [Path("/usr/bin/agy")] + sorted(Path("/usr/bin").glob("agy.agy-unlock-backup*")):
        if not candidate.is_file():
            continue
        try:
            sha = hashlib.sha256(candidate.read_bytes()).hexdigest()
        except OSError:
            continue
        if unlock.identify_build(sha):
            found.append(candidate)
    return found


@unittest.skipUnless(_clean_known_builds(), "no clean known agy build present")
class TestFallbackTargetPreserved(unittest.TestCase):
    """The settings-window fallback must land exactly where upstream jumped.

    Guards against offset arithmetic regressions (blob offset vs virtual
    address) that would send the branch to a random address.
    """

    def test_emitted_jump_reaches_upstream_fallback(self):
        patch = next(p for p in unlock.PATCHES if p.key == "settings-window")
        checked = 0
        for path in _clean_known_builds():
            u = unlock.Unlocker(path)
            state, off, _va, new = u.inspect_patch(patch)
            self.assertEqual(state, "clean", f"{path}: {state}")
            fn = u._patch_fn(patch)
            start, _end = u.func_bytes(fn)
            blob = bytes(u.data[start:start + (fn.end - fn.va)])
            site = off - start
            layout = next(
                (lay for lay in unlock.SETTINGS_WINDOW_LAYOUTS
                 if unlock.match_pattern(blob[site:site + len(lay.pattern)], lay.pattern) == [0]),
                None,
            )
            self.assertIsNotNone(layout, f"{path}: no layout matched at +{site:#x}")
            if not layout.fallback:
                continue
            original = u._parse_test_then_jcc(blob, site + len(layout.pattern))
            self.assertIsNotNone(original, f"{path}: upstream test/je not parseable")
            _orig_end, orig_target = original
            je_start = layout.mov_len + 5 + 3  # mov + call + test
            emitted = u._parse_jcc(new, je_start)
            self.assertIsNotNone(emitted, f"{path}: emitted je not parseable")
            _je_len, target_in_new = emitted
            self.assertEqual(site + target_in_new, orig_target,
                             f"{path}: emitted je must reach the upstream fallback")
            self.assertLess(site + len(new), orig_target, f"{path}: replacement overlaps fallback")
            checked += 1
        self.assertGreater(checked, 0, "no fallback-layout build exercised")


class TestParserUnits(unittest.TestCase):
    def test_varint_rejects_truncated(self):
        with self.assertRaises(Exception):
            unlock.ELFFile(b"not an elf")

    def test_go_magic_constants(self):
        self.assertIn(0xFFFFFFF1, unlock.GO_MAGICS)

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

    def test_settings_window_layouts_are_disjoint(self):
        """Every known fallback-branch shape must match exactly one layout."""
        samples = {
            "1.5.1-1.5.5": bytes.fromhex("48 8b 8c 24 08 01 00 00 48 8b 89 b8 00 00 00"),
            "1.5.7-1.5.13": bytes.fromhex("48 8b 8c 24 08 01 00 00 48 8b 49 58"),
            "1.5.14-1.5.18": bytes.fromhex("48 8b 54 24 70 48 8b 52 58"),
            "1.5.19+": bytes.fromhex("48 8b 54 24 78 48 8b 72 58"),
        }
        for expected, sample in samples.items():
            hits = [lay.label for lay in unlock.SETTINGS_WINDOW_LAYOUTS
                    if unlock.match_pattern(sample, lay.pattern)]
            self.assertEqual(hits, [expected], sample.hex())


if __name__ == "__main__":
    unittest.main()
