#!/usr/bin/env python3
"""Regression tests for the round-2 safety fixes (no network)."""

from __future__ import annotations

import hashlib
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import agy_context_unlock as unlock  # noqa: E402
import verify_live as verify  # noqa: E402

if __package__:
    from .test_parser import CLEAN_BIN
else:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from test_parser import CLEAN_BIN  # noqa: E402

CLEAN_ANY_BIN = CLEAN_BIN


def _flip_model_gate(target: Path) -> None:
    u = unlock.Unlocker(target)
    gate = next(p for p in unlock.PATCHES if p.key == "model-gate")
    _state, off, _va, new = u.inspect_patch(gate)
    raw = bytearray(target.read_bytes())
    assert raw[off + 2] == 0x75 and new[2] == 0xEB
    raw[off + 2] = new[2]
    target.write_bytes(raw)


class TestCompactionSummary(unittest.TestCase):
    def test_compaction_early_threshold(self):
        for label, tokens, max_ctx, want_early in (
            ("late", 300_000, 900_000, False),
            ("early", 200_000, 256_000, True),
        ):
            with self.subTest(label=label):
                rows = [
                    {"model": "m", "entries": [{"tokens": tokens, "reason": 0, "max_context": max_ctx}]},
                    {"model": "m", "entries": [{"tokens": 10_000, "reason": 2, "max_context": max_ctx}]},
                ]
                s = verify.summarize(rows)
                if not want_early:
                    self.assertEqual(s["max_tokens"], tokens)
                self.assertEqual(s["compactions"], [(1, tokens)])
                self.assertIs(any(t <= 256_000 for _, t in s["compactions"]), want_early)

    def test_multiple_compactions_use_immediately_preceding_row(self):
        rows = [
            {"model": "m", "entries": [{"tokens": 360_000, "reason": 0, "max_context": 256_000}]},
            {"model": "m", "entries": [{"tokens": 15_000, "reason": 2, "max_context": 256_000}]},
            {"model": "m", "entries": [{"tokens": 220_000, "reason": 0, "max_context": 256_000}]},
            {"model": "m", "entries": [{"tokens": 14_000, "reason": 2, "max_context": 256_000}]},
        ]
        s = verify.summarize(rows)
        self.assertEqual(s["compactions"], [(1, 360_000), (3, 220_000)])


class TestVerifierSafety(unittest.TestCase):
    def test_explicit_workdir_is_not_deleted(self):
        with tempfile.TemporaryDirectory() as td:
            marker = Path(td) / "keep.txt"
            marker.write_text("keep")
            r = subprocess.run(
                [sys.executable, str(ROOT / "verify_live.py"),
                 "--binary", "/bin/false", "--mode", "stream",
                 "--turns", "1", "--turn-bytes", "1000",
                 "--workdir", td, "--allow-failure"],
                capture_output=True, text=True, timeout=60,
            )
            self.assertTrue(marker.exists(), "explicit --workdir must not be deleted")
            self.assertTrue(any(Path(td).glob("run-*")))
            # /bin/false has no conversation, so the tool exits non-zero after inspecting.
            self.assertIn(r.returncode, (3, 4))

    def test_invalid_window_rejected(self):
        r = subprocess.run(
            [sys.executable, str(ROOT / "verify_live.py"),
             "--binary", "/bin/false", "--window", "0", "--mode", "stream"],
            capture_output=True, text=True, timeout=30,
        )
        self.assertEqual(r.returncode, 2)


@unittest.skipUnless(CLEAN_ANY_BIN is not None, "no clean 1.5.19+ agy build present")
class TestPatcherSafety(unittest.TestCase):
    def test_out_equals_source_requires_in_place(self):
        with tempfile.TemporaryDirectory() as td:
            src = Path(td) / "agy"
            shutil.copy2(CLEAN_ANY_BIN, src)
            before = hashlib.sha256(src.read_bytes()).hexdigest()
            r = subprocess.run(
                [sys.executable, str(ROOT / "agy_context_unlock.py"), "patch",
                 "--binary", str(src), "--out", str(src)],
                capture_output=True, text=True, timeout=120,
            )
            self.assertEqual(r.returncode, 2)
            self.assertIn("resolves to the source", r.stderr)
            self.assertEqual(hashlib.sha256(src.read_bytes()).hexdigest(), before)

    def test_atomic_write_preserves_mode(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "f"
            p.write_text("old")
            os.chmod(p, 0o600)
            unlock._atomic_write(p, b"new", 0o600)
            self.assertEqual(stat.S_IMODE(p.stat().st_mode), 0o600)
            self.assertEqual(p.read_bytes(), b"new")

    def test_backup_replaces_stale_content_atomically(self):
        with tempfile.TemporaryDirectory() as td:
            src = Path(td) / "agy"
            src.write_bytes(b"new-binary")
            os.chmod(src, 0o750)
            backup = Path(td) / "agy.agy-unlock-backup"
            backup.write_bytes(b"old-binary")
            new_sha = hashlib.sha256(b"new-binary").hexdigest()
            with mock.patch.object(unlock, "_atomic_write", wraps=unlock._atomic_write) as aw:
                out = unlock._ensure_backup(src, new_sha)
                self.assertEqual(aw.call_count, 1)
                unlock._ensure_backup(src, new_sha)
                self.assertEqual(aw.call_count, 1)
            self.assertEqual(out, backup)
            self.assertEqual(backup.read_bytes(), b"new-binary")
            self.assertEqual(stat.S_IMODE(backup.stat().st_mode), 0o750)
            self.assertEqual(list(Path(td).glob("agy.agy-unlock-backup.*")), [])


@unittest.skipUnless(CLEAN_ANY_BIN is not None, "no clean agy build present")
class TestOutputVerdicts(unittest.TestCase):
    """Every command must end with a one-line verdict the user can act on."""

    def _run(self, *args):
        return subprocess.run(
            [sys.executable, str(ROOT / "agy_context_unlock.py"), *args],
            capture_output=True, text=True, timeout=180,
        )

    @staticmethod
    def _last(stream: str) -> str:
        return stream.strip().splitlines()[-1] if stream.strip() else ""

    def _copy(self, td: str) -> Path:
        dst = Path(td) / "agy"
        shutil.copy2(CLEAN_ANY_BIN, dst)
        return dst

    def test_verify_clean_ends_with_not_patched(self):
        r = self._run("verify", "--binary", str(CLEAN_ANY_BIN))
        self.assertEqual(r.returncode, 1)
        self.assertIn("clean", r.stdout)
        self.assertEqual(self._last(r.stdout), "[=] not patched: 0/5 present (run patch)")

    def test_dry_run_ends_with_verdict(self):
        r = self._run("patch", "--binary", str(CLEAN_ANY_BIN), "--dry-run")
        self.assertEqual(r.returncode, 0)
        last = self._last(r.stdout)
        self.assertTrue(last.startswith("[+] dry run ok "), last)
        self.assertIn("no file written", last)

    def test_patch_noop_and_verify_verdicts(self):
        with tempfile.TemporaryDirectory() as td:
            target = self._copy(td)
            r1 = self._run("patch", "--binary", str(target), "--in-place")
            self.assertEqual(r1.returncode, 0, r1.stderr)
            first = self._last(r1.stdout)
            self.assertTrue(first.startswith(f"[+] patched {target} "), first)
            self.assertRegex(first, r"\(5 applied, \d+ bytes\)$")

            r2 = self._run("verify", "--binary", str(target))
            self.assertEqual(r2.returncode, 0)
            self.assertEqual(self._last(r2.stdout), "[+] verified: 5/5 patched")

            r3 = self._run("patch", "--binary", str(target), "--in-place")
            self.assertEqual(r3.returncode, 0)
            self.assertEqual(self._last(r3.stdout), f"[=] unchanged {target} (5 already present, nothing written)")

    def test_partial_state_reports_partial(self):
        with tempfile.TemporaryDirectory() as td:
            target = self._copy(td)
            _flip_model_gate(target)
            r2 = self._run("verify", "--binary", str(target))
            self.assertEqual(r2.returncode, 1)
            self.assertEqual(self._last(r2.stdout), "[!] partial: 1/5 patched (restore, then re-patch)")

    def test_failure_ends_with_zero_write_guarantee(self):
        with tempfile.TemporaryDirectory() as td:
            target = self._copy(td)
            # Corrupt the settings-window signature so the patch aborts in memory.
            u = unlock.Unlocker(target)
            patch = next(p for p in unlock.PATCHES if p.key == "settings-window")
            _state, off, _va, _new = u.inspect_patch(patch)
            raw = bytearray(target.read_bytes())
            raw[off] ^= 0xFF
            target.write_bytes(raw)
            before = hashlib.sha256(target.read_bytes()).hexdigest()

            r = self._run("patch", "--binary", str(target), "--in-place")
            self.assertEqual(r.returncode, 3)
            self.assertEqual(self._last(r.stderr), f"[-] patch failed {target}; binary not modified")
            self.assertIn("expected bytes not found", r.stderr)
            self.assertNotIn("settings-window: settings-window:", r.stderr)
            self.assertEqual(hashlib.sha256(target.read_bytes()).hexdigest(), before)


@unittest.skipUnless(CLEAN_ANY_BIN is not None, "no local agy binary present")
class TestAcpOverrideAndIncrementalBackup(unittest.TestCase):
    def test_acp_override_idempotent_and_order_independent(self):
        assert CLEAN_ANY_BIN is not None
        u1 = unlock.Unlocker(CLEAN_ANY_BIN)
        # Apply acp-override BEFORE model-gate
        by_key = {p.key: p for p in unlock.PATCHES}
        for key in ("acp-override", "model-gate", "ui-selector", "store-gate", "settings-window"):
            r = u1.apply(by_key[key])
            self.assertIn(r.status, ("applied", "already"))
        self.assertTrue(u1.is_patched())

        # Apply in reverse order (model-gate BEFORE acp-override) -> exact same bytes
        u2 = unlock.Unlocker(CLEAN_ANY_BIN)
        for key in ("ui-selector", "store-gate", "settings-window", "model-gate", "acp-override"):
            u2.apply(by_key[key])
        self.assertEqual(bytes(u1.data), bytes(u2.data))

        # Re-applying all patches must be a no-op
        for p in unlock.PATCHES:
            self.assertEqual(u2.apply(p).status, "already")

    def test_existing_backup_survives_partial_patch(self):
        assert CLEAN_ANY_BIN is not None
        with tempfile.TemporaryDirectory() as td:
            work_bin = Path(td) / "agy"
            shutil.copy2(CLEAN_ANY_BIN, work_bin)
            _flip_model_gate(work_bin)
            backup = Path(td) / "agy.agy-unlock-backup"
            backup.write_bytes(b"existing-backup")

            r = subprocess.run(
                [sys.executable, str(ROOT / "agy_context_unlock.py"), "patch",
                 "--binary", str(work_bin), "--in-place"],
                capture_output=True, text=True, timeout=120,
            )
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn("keeping existing backup:", r.stdout)
            self.assertNotIn("keeping existing clean backup", r.stdout)
            self.assertEqual(backup.read_bytes(), b"existing-backup")
            self.assertEqual(list(Path(td).glob("agy.agy-unlock-backup.*")), [])


if __name__ == "__main__":
    unittest.main()
