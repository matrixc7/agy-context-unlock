#!/usr/bin/env python3
"""agy-context-unlock: context-window override compatibility patches for agy.

Verified mechanism (antigravity-cli 1.6.0+, Linux x86-64)
----------------------------------------------------------
antigravity-cli 1.6.0 moved the local auto-compaction threshold override to a
native environment variable, ``AGY_CLI_AUTO_COMPACT_OVERRIDE``:

* Unset: the client still auto-compacts at the server-provided default (512K
  tokens observed for Google OAuth models; the physical catalog window is 1M).
* Set: accepts a token count (``900000``), a ``K``/``M`` shorthand (``900K``,
  ``0.5M``) or a percentage (``80%``), applies to every model, and is resolved
  per turn in ``agy acp`` as well.  ``/context`` and ``/model`` display the
  active override.
* The 1.5.x ``settings.json`` ``contextWindow`` field, the ``/model`` Context
  selector and the one-model whitelist gate in ``AutoCompactWindow`` were
  removed upstream.  The 1.5.x patch line is archived under Git tag ``v1.5.30``.

What the two remaining binary patches do
----------------------------------------
1. ``model-gate`` (``backend.(*ServerBackend).buildCascadeConfigInternal``, 1 byte):
   Changes the ``proto.Equal`` conditional jump (``jne`` -> ``jmp``) so any
   non-zero resolved context window is unconditionally written into
   ``CheckpointConfig.MaxTokenLimit`` (offset ``+0xc``, protobuf field 5).
   Native OAuth models already pass this gate when the env override is set;
   enterprise-gateway/custom models (non-empty ``SelectedModelOverride``) need
   the patch.
2. ``acp-override`` (``backend.(*ServerBackend).buildCascadeConfigInternal``, 19-22 bytes):
   In headless ACP mode (``agy acp``, e.g. Kettu), when
   ``ServerBackend.ContextWindow()`` is empty, this patch falls back to
   ``store.AutoCompactOverrideSpec()``
   (``strings.TrimSpace(os.Getenv("AGY_CLI_AUTO_COMPACT_OVERRIDE"))``) before
   calling ``backend.ContextWindow.MaxTokenLimit()`` (accepting ``"900K"``,
   ``"900000"``, ``"0.5M"`` and percentages).  Interactive behavior is unchanged
   whenever ``ServerBackend.ContextWindow()`` is non-empty, and when the env var
   is unset it falls back cleanly to the original empty/default path.

``main`` targets the 1.6.0+ layout; the legacy 1.5.x layout (which still
contains ``store.(*Store).ContextWindowChoice``) is rejected with a clear error.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import stat
import struct
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Dict, List, Optional, Tuple

PROJECT_VERSION = "2.7.0"

SHF_EXECINSTR = 0x4
PF_X = 0x1


class BinaryError(RuntimeError):
    pass


def patch_error_text(p: Patch, exc: Exception) -> str:
    """Drop the leading ``<key>: `` that BinaryError messages already carry."""
    msg = str(exc)
    prefix = p.key + ": "
    return msg[len(prefix):] if msg.startswith(prefix) else msg


def short_symbol(name: str) -> str:
    """``google3/.../store/store.(*Store).AutoCompactWindow`` -> ``store.(*Store).AutoCompactWindow``."""
    return name.rsplit("/", 1)[-1]


# ---------------------------------------------------------------------------
# ELF
# ---------------------------------------------------------------------------


@dataclass
class Section:
    name: str
    sh_type: int
    flags: int
    addr: int
    offset: int
    size: int


@dataclass
class Segment:
    p_type: int
    flags: int
    offset: int
    vaddr: int
    filesz: int


class ELFFile:
    """Minimal little-endian ELF64 reader (enough for Go binaries)."""

    def __init__(self, data: bytes):
        if data[:4] != b"\x7fELF":
            raise BinaryError("not an ELF file")
        self.data = data
        self.is64 = data[4] == 2
        self.little = data[5] == 1
        if not (self.is64 and self.little):
            raise BinaryError("only ELF64 little-endian is supported")
        self.e_type = struct.unpack_from("<H", data, 16)[0]
        self.machine = struct.unpack_from("<H", data, 18)[0]
        if self.machine != 0x3E:
            raise BinaryError(f"unsupported ELF machine {self.machine:#x} (want x86-64)")
        self.entry = struct.unpack_from("<Q", data, 24)[0]
        self.phoff = struct.unpack_from("<Q", data, 32)[0]
        self.shoff = struct.unpack_from("<Q", data, 40)[0]
        self.phentsize, self.phnum = struct.unpack_from("<HH", data, 54)
        self.shentsize, self.shnum, self.shstrndx = struct.unpack_from("<HHH", data, 58)
        self.sections: List[Section] = []
        self.segments: List[Segment] = []
        self._read_sections()
        self._read_segments()

    def _read_sections(self) -> None:
        if not self.shoff:
            return
        raw = []
        for i in range(self.shnum):
            base = self.shoff + i * self.shentsize
            nameoff, sh_type = struct.unpack_from("<II", self.data, base)
            flags, addr, offset, size = struct.unpack_from("<QQQQ", self.data, base + 8)
            raw.append((nameoff, sh_type, flags, addr, offset, size))
        strtab_off = raw[self.shstrndx][4] if self.shstrndx < len(raw) else 0
        for nameoff, sh_type, flags, addr, offset, size in raw:
            end = self.data.find(b"\0", strtab_off + nameoff) if strtab_off else -1
            name = self.data[strtab_off + nameoff:end].decode("utf-8", "replace") if end > 0 else ""
            self.sections.append(Section(name, sh_type, flags, addr, offset, size))

    def _read_segments(self) -> None:
        for i in range(self.phnum):
            base = self.phoff + i * self.phentsize
            p_type, p_flags, p_offset, p_vaddr, _p_paddr, p_filesz, _p_memsz, _align = struct.unpack_from(
                "<IIQQQQQQ", self.data, base
            )
            self.segments.append(Segment(p_type, p_flags, p_offset, p_vaddr, p_filesz))

    def section(self, name: str) -> Optional[Section]:
        for s in self.sections:
            if s.name == name:
                return s
        return None

    def va_to_off(self, va: int, executable: bool = False) -> Optional[int]:
        for s in self.sections:
            if s.sh_type != 8 and (not executable or (s.flags & SHF_EXECINSTR)) and s.addr and s.addr <= va < s.addr + s.size:
                return s.offset + (va - s.addr)
        for seg in self.segments:
            if seg.p_type == 1 and (not executable or (seg.flags & PF_X)) and seg.vaddr <= va < seg.vaddr + seg.filesz:
                return seg.offset + (va - seg.vaddr)
        return None

    def off_to_va(self, off: int) -> Optional[int]:
        for s in self.sections:
            if s.sh_type != 8 and s.offset <= off < s.offset + s.size:
                return s.addr + (off - s.offset)
        for seg in self.segments:
            if seg.p_type == 1 and seg.offset <= off < seg.offset + seg.filesz:
                return seg.vaddr + (off - seg.offset)
        return None

    def relocations(self) -> Dict[int, int]:
        """Map r_offset -> addend for R_X86_64_RELATIVE entries."""
        out: Dict[int, int] = {}
        for s in self.sections:
            if s.sh_type != 4 or s.size < 24:  # SHT_RELA
                continue
            for i in range(0, s.size - 23, 24):
                r_offset, r_info, r_addend = struct.unpack_from("<QQq", self.data, s.offset + i)
                if (r_info & 0xFFFFFFFF) == 8:  # R_X86_64_RELATIVE
                    out[r_offset] = r_addend
        return out


# ---------------------------------------------------------------------------
# Go pclntab (Go 1.18+ 0xFFFFFFF1 header layout)
# ---------------------------------------------------------------------------


@dataclass
class GoFunc:
    name: str
    entryoff: int
    va: int
    end: int


class GoSymbols:
    def __init__(self, elf: ELFFile):
        self.elf = elf
        self.data = elf.data
        self.relocs = elf.relocations()
        self.pclntab_off, self.min_lc, self.nfunc = self._find_pclntab()
        base = self.pclntab_off
        self.funcname_off = base + struct.unpack_from("<Q", self.data, base + 32)[0]
        self.pcln_off = base + struct.unpack_from("<Q", self.data, base + 64)[0]
        self.pclntab_va = elf.off_to_va(self.pclntab_off)
        if self.pclntab_va is None:
            raise BinaryError("cannot map pclntab file offset to a VA")
        self.text_base = self._find_text_base()
        self.funcs = self._build()

    # -- discovery ---------------------------------------------------------
    def _moduledata_texts(self, pclntab_va: int):
        for slot, addend in self.relocs.items():
            if addend == pclntab_va:
                minpc = self.relocs.get(slot + 0xA0)
                text = self.relocs.get(slot + 0xB0)
                if minpc and text and minpc == text:
                    yield text

    def _find_pclntab(self) -> Tuple[int, int, int]:
        data = self.data
        candidates = []
        # Header offsets (+8 nfunc, +32 funcnameOffset, +64 pclnOffset) follow Go 1.18+ (0xFFFFFFF1).
        needle = struct.pack("<I", 0xFFFFFFF1) + b"\x00\x00"
        pos = 0
        while True:
            i = data.find(needle, pos)
            if i < 0:
                break
            pos = i + 1
            if i + 72 > len(data):
                continue
            min_lc, ptr_size = data[i + 6], data[i + 7]
            if min_lc not in (1, 2, 4) or ptr_size != 8:
                continue
            nfunc = struct.unpack_from("<Q", data, i + 8)[0]
            if not (1000 < nfunc < 5_000_000):
                continue
            fn_off = struct.unpack_from("<Q", data, i + 32)[0]
            pcln_off = struct.unpack_from("<Q", data, i + 64)[0]
            if not (72 <= fn_off < 1 << 40 and 72 <= pcln_off < 1 << 40):
                continue
            fn = i + fn_off
            head = data[fn:fn + 128].split(b"\0", 1)[0]
            if len(head) < 4 or not all(0x20 <= c < 0x7F for c in head):
                continue
            if i + pcln_off + (nfunc + 1) * 8 > len(data):
                continue
            va = self.elf.off_to_va(i)
            has_moduledata = va is not None and any(self._moduledata_texts(va))
            candidates.append((has_moduledata, nfunc, i, min_lc))
        if not candidates:
            raise BinaryError("Go pclntab not found")
        # Prefer the candidate referenced by a valid moduledata structure, then largest nfunc.
        candidates.sort(key=lambda x: (x[0], x[1]), reverse=True)
        _, nfunc, off, min_lc = candidates[0]
        return off, min_lc, nfunc

    def _find_text_base(self) -> int:
        # 1) preferred: moduledata found through the RELATIVE relocation that
        #    points at pclntab.  moduledata layout: +0 pclntab, +0xa0 minpc, +0xb0 text.
        for text in self._moduledata_texts(self.pclntab_va):
            if self._plausible_base(text):
                return text
        # 2) header textStart (non-PIE builds)
        header_text = struct.unpack_from("<Q", self.data, self.pclntab_off + 24)[0]
        if header_text and self._plausible_base(header_text):
            return header_text
        # 3) .text start and .text+0x80
        text_sec = self.elf.section(".text")
        if text_sec:
            for delta in (0x80, 0x0):
                cand = text_sec.addr + delta
                if self._plausible_base(cand):
                    return cand
        raise BinaryError("cannot determine Go text base")

    def _plausible_base(self, base: int) -> bool:
        if self.elf.va_to_off(base, executable=True) is None:
            return False
        ok = 0
        total = 0
        for i in (1, 2, 10, 100, 1000):
            if i + 1 > self.nfunc:
                continue
            eo, _ = struct.unpack_from("<II", self.data, self.pcln_off + i * 8)
            off = self.elf.va_to_off(base + eo, executable=True)
            if off is None or off >= len(self.data):
                continue
            total += 1
            if self.data[off] not in (0x00, 0xCC):
                ok += 1
        return total > 0 and ok >= max(1, total - 1)

    def _funcname(self, nameoff: int) -> str:
        start = self.funcname_off + nameoff
        end = self.data.find(b"\0", start, start + 512)
        if end < 0:
            return ""
        return self.data[start:end].decode("utf-8", "replace")

    def _build(self) -> Dict[str, GoFunc]:
        funcs: Dict[str, GoFunc] = {}
        entries: List[Tuple[int, int, str]] = []
        for i in range(self.nfunc):
            eo, fo = struct.unpack_from("<II", self.data, self.pcln_off + i * 8)
            rec = self.pcln_off + fo
            if rec + 8 > len(self.data):
                continue
            nameoff = struct.unpack_from("<i", self.data, rec + 4)[0]
            name = self._funcname(nameoff)
            if not name:
                continue
            entries.append((eo, fo, name))
        entries.sort()
        for idx, (eo, _fo, name) in enumerate(entries):
            end = entries[idx + 1][0] if idx + 1 < len(entries) else eo + 0x1000
            va = self.text_base + eo
            prev = funcs.get(name)
            if prev is None or va < prev.va:
                funcs[name] = GoFunc(name, eo, va, self.text_base + end)
        return funcs

    # -- lookup ------------------------------------------------------------
    def find(self, suffix: str) -> GoFunc:
        exact = self.funcs.get(suffix)
        if exact is not None:
            return exact
        matches = [f for n, f in self.funcs.items() if n.endswith("." + suffix) or n.endswith("/" + suffix)]
        if not matches:
            raise BinaryError(f"symbol not found: {suffix}")
        uniq = {(f.entryoff, f.va) for f in matches}
        if len(uniq) > 1:
            names = sorted({f.name for f in matches})[:5]
            raise BinaryError(f"ambiguous symbol {suffix}: {names}")
        return matches[0]


# ---------------------------------------------------------------------------
# Patch definitions
# ---------------------------------------------------------------------------


InspectResult = Tuple[str, int, int, bytes]
PatchInspector = Callable[["Unlocker", "Patch", GoFunc, int, bytes], InspectResult]


@dataclass(frozen=True)
class Patch:
    key: str
    symbol: str
    description: str
    inspect: PatchInspector


@dataclass
class PatchResult:
    patch: Patch
    status: str  # applied | already
    va: Optional[int] = None
    file_offset: Optional[int] = None
    detail: str = ""
    changed_bytes: int = 0


class Unlocker:
    def __init__(self, path: Path):
        self.path = path
        self.data = bytearray(path.read_bytes())
        self.sha256 = hashlib.sha256(self.data).hexdigest()
        self.elf = ELFFile(bytes(self.data))
        self.symbols = GoSymbols(self.elf)
        try:
            self.symbols.find("store.(*Store).ContextWindowChoice")
        except BinaryError:
            pass
        else:
            raise BinaryError(
                "legacy 1.5.x layout (ContextWindowChoice present); "
                "main targets antigravity-cli 1.6.0+; use tag v1.5.30 for 1.5.x"
            )
        self.text_sec = self.elf.section(".text")
        if self.text_sec is None:
            raise BinaryError(".text section not found")

    @staticmethod
    def _validate_exit_stub(blob: bytes, idx: int, label: str) -> int:
        """Validate `mov disp(%rsp), %rcx; jmp ret` at blob[idx:] and return its byte length."""
        if idx + 7 > len(blob):
            raise BinaryError(f"{label}: truncated exit stub")
        if blob[idx:idx + 4] == b"\x48\x8b\x8c\x24":  # mov disp32(%rsp), %rcx
            mov_len = 8
        elif blob[idx:idx + 4] == b"\x48\x8b\x4c\x24":  # mov disp8(%rsp), %rcx
            mov_len = 5
        else:
            raise BinaryError(f"{label}: unexpected mov instruction in exit stub ({blob[idx:idx + 4].hex()})")
        jmp_off = idx + mov_len
        while jmp_off < len(blob) and blob[jmp_off] == 0x90:  # tolerate nop padding
            jmp_off += 1
        if jmp_off + 2 > len(blob):
            raise BinaryError(f"{label}: truncated jmp in exit stub")
        if blob[jmp_off] == 0xEB:  # jmp rel8
            jmp_len = 2
        elif blob[jmp_off] == 0xE9 and jmp_off + 5 <= len(blob):  # jmp rel32
            jmp_len = 5
        else:
            raise BinaryError(f"{label}: unexpected jmp opcode in exit stub ({blob[jmp_off]:#x})")
        return (jmp_off - idx) + jmp_len

    def _find_unique_call(self, fn: GoFunc, blob: bytes, target_sym: str, label: str) -> int:
        """Return the unique byte offset within ``blob`` of a `call rel32` to ``target_sym``."""
        target = self.symbols.find(target_sym)
        hits = []
        pos = 0
        while True:
            i = blob.find(b"\xe8", pos)
            if i < 0 or i + 5 > len(blob):
                break
            pos = i + 1
            rel = struct.unpack_from("<i", blob, i + 1)[0]
            if fn.va + i + 5 + rel == target.va:
                hits.append(i)
        if len(hits) != 1:
            raise BinaryError(f"{label}: expected 1 call to {target_sym} in {short_symbol(fn.name)}, found {len(hits)}")
        return hits[0]

    def _inspect_model_gate(self, _p: Patch, fn: GoFunc, start: int, blob: bytes) -> InspectResult:
        """Locate `call proto.Equal; test %al,%al; (jne|jmp) <exit_stub>` symbolically."""
        peq_idx = self._find_unique_call(fn, blob, "proto.Equal", "model-gate")
        site_idx = peq_idx + 5
        if site_idx + 4 > len(blob) or blob[site_idx:site_idx + 2] != b"\x84\xc0":
            raise BinaryError(f"model-gate: expected `test %al,%al` after call proto.Equal in {short_symbol(fn.name)}")
        op = blob[site_idx + 2]
        if op not in (0x75, 0xEB):
            raise BinaryError(f"model-gate: expected jne/jmp after `test %al,%al` (got {op:#x})")
        j_disp = blob[site_idx + 3]
        stub_len = self._validate_exit_stub(blob, site_idx + 4, "model-gate")
        if j_disp != stub_len:
            raise BinaryError(f"model-gate: jump displacement {j_disp:#x} != exit stub length {stub_len:#x}")
        state = "patched" if op == 0xEB else "clean"
        return state, start + site_idx, fn.va + site_idx, bytes([0x84, 0xC0, 0xEB, j_disp])

    def _build_acp_core(self, site_va: int, exit_stub_va: int) -> bytes:
        acos_fn = self.symbols.find("store.AutoCompactOverrideSpec")
        mtl_fn = self.symbols.find("backend.ContextWindow.MaxTokenLimit")
        rel_acos = acos_fn.va - (site_va + 10)  # +5B test/jne + 5B call
        rel_mtl = mtl_fn.va - (site_va + 15)    # +10B + 5B call
        rel8_exit = exit_stub_va - (site_va + 19)  # +15B + 2B test + 2B je
        if not (-1 << 31 <= rel_acos < 1 << 31):
            raise BinaryError(f"acp-override: AutoCompactOverrideSpec out of rel32 range ({rel_acos:#x})")
        if not (-1 << 31 <= rel_mtl < 1 << 31):
            raise BinaryError(f"acp-override: MaxTokenLimit out of rel32 range ({rel_mtl:#x})")
        if not (-128 <= rel8_exit <= 127):
            raise BinaryError(f"acp-override: exit stub out of rel8 range ({rel8_exit:#x})")
        return (
            bytes.fromhex("48 85 db 75 05")
            + b"\xe8" + struct.pack("<i", rel_acos)
            + b"\xe8" + struct.pack("<i", rel_mtl)
            + bytes.fromhex("85 c0 74") + struct.pack("<b", rel8_exit)
        )

    def _inspect_acp_override(self, p: Patch, fn: GoFunc, start: int, blob: bytes) -> InspectResult:
        cw_idx = self._find_unique_call(fn, blob, "backend.(*ServerBackend).ContextWindow", "acp-override")
        site_idx = cw_idx + 5
        site_va = fn.va + site_idx
        # Accepts clean and patched states; borrows the exit stub VA without requiring model-gate to be applied first.
        _mg_state, _mg_off, mg_va, _mg_new = self._inspect_model_gate(p, fn, start, blob)
        core = self._build_acp_core(site_va, mg_va + 4)

        if site_idx + 19 <= len(blob) and blob[site_idx:site_idx + 19] == core:
            pad = 0
            while pad <= 8 and site_idx + 19 + pad < len(blob) and blob[site_idx + 19 + pad] == 0x90:
                pad += 1
            if blob[site_idx + 19 + pad:site_idx + 19 + pad + 3] != b"\x89\x44\x24":
                raise BinaryError("acp-override: patched sequence not followed by mov %eax, disp(%rsp)")
            return "patched", start + site_idx, site_va, core + b"\x90" * pad

        mtl_fn = self.symbols.find("backend.ContextWindow.MaxTokenLimit")
        expected_call = b"\xe8" + struct.pack("<i", mtl_fn.va - (site_va + 5))
        if blob[site_idx:site_idx + 5] != expected_call:
            raise BinaryError(
                f"acp-override: expected call MaxTokenLimit after ContextWindow "
                f"(got {blob[site_idx:site_idx + 5].hex()}, want {expected_call.hex()})"
            )
        if blob[site_idx + 5:site_idx + 8] != b"\x85\xc0\x75":
            raise BinaryError("acp-override: expected `test %eax,%eax; jne` after MaxTokenLimit")
        skip_len = blob[site_idx + 8]
        stub_len = self._validate_exit_stub(blob, site_idx + 9, "acp-override")
        if skip_len != stub_len:
            raise BinaryError(f"acp-override: jne displacement {skip_len:#x} != exit stub length {stub_len:#x}")
        slot_len = 9 + skip_len
        if slot_len < len(core):
            raise BinaryError(f"acp-override: slot too small ({slot_len}B < {len(core)}B)")
        if blob[site_idx + slot_len:site_idx + slot_len + 3] != b"\x89\x44\x24":
            raise BinaryError("acp-override: slot not followed by mov %eax, disp(%rsp)")
        return "clean", start + site_idx, site_va, core + b"\x90" * (slot_len - len(core))

    # -- helpers -----------------------------------------------------------
    def func_bytes(self, fn: GoFunc) -> Tuple[int, int]:
        start = self.elf.va_to_off(fn.va)
        if start is None:
            raise BinaryError(f"cannot map {short_symbol(fn.name)} to a file offset")
        end = self.elf.va_to_off(fn.end)
        if end is None or end <= start:
            end = min(len(self.data), start + 0x4000)
        return start, end

    def inspect_patch(self, p: Patch) -> InspectResult:
        """Return (state, file_offset, va, resolved_new_bytes) with state in {'patched', 'clean'}."""
        fn = self.symbols.find(p.symbol)
        start, end = self.func_bytes(fn)
        return p.inspect(self, p, fn, start, bytes(self.data[start:end]))

    def is_patched(self) -> bool:
        for p in PATCHES:
            try:
                state, _off, _va, _new = self.inspect_patch(p)
            except BinaryError:
                return False
            if state != "patched":
                return False
        return True

    def apply(self, p: Patch) -> PatchResult:
        state, off, site_va, new_bytes = self.inspect_patch(p)
        if state == "patched":
            return PatchResult(p, "already", site_va, off, "already patched")
        changed = sum(1 for i, b in enumerate(new_bytes) if self.data[off + i] != b)
        self.data[off:off + len(new_bytes)] = new_bytes
        return PatchResult(p, "applied", site_va, off, p.description, changed)


PATCHES: List[Patch] = [
    Patch(
        key="model-gate",
        symbol="backend.(*ServerBackend).buildCascadeConfigInternal",
        description="Checkpoint gate: write resolved context window for gateway/custom models",
        inspect=Unlocker._inspect_model_gate,
    ),
    Patch(
        key="acp-override",
        symbol="backend.(*ServerBackend).buildCascadeConfigInternal",
        description="ACP fallback: read AGY_CLI_AUTO_COMPACT_OVERRIDE when ServerBackend.ContextWindow() is empty",
        inspect=Unlocker._inspect_acp_override,
    ),
]


# ---------------------------------------------------------------------------
# commands
# ---------------------------------------------------------------------------


def _header(path: Path, u: Unlocker) -> None:
    print(f"[i] binary : {path}")
    print(f"[i] sha256 : {u.sha256}")
    print(f"[i] arch   : x86-64 ELF64 (e_type={u.elf.e_type})")
    print(f"[i] text   : va={u.elf.section('.text').addr:#x} "
          f"off={u.elf.section('.text').offset:#x} size={u.elf.section('.text').size:#x}")
    print(f"[i] go     : pclntab_off={u.symbols.pclntab_off:#x} minLC={u.symbols.min_lc} "
          f"nfunc={u.symbols.nfunc} text_base={u.symbols.text_base:#x}")
    print(f"[i] symbols: {len(u.symbols.funcs)}")


def cmd_locate(args: argparse.Namespace) -> int:
    path = Path(args.binary).expanduser().resolve()
    try:
        u = Unlocker(path)
    except BinaryError as exc:
        if args.json:
            print(json.dumps({"binary": str(path), "error": str(exc)}, indent=2))
            return 1
        raise
    symbols_out: Dict[str, Optional[int]] = {}
    patches_out: Dict[str, Dict[str, str]] = {}
    has_error = False
    if not args.json:
        _header(path, u)
        print("\n[patch targets]")
    for p in PATCHES:
        try:
            state_key, off, va, _new = u.inspect_patch(p)
            fn = u.symbols.find(p.symbol)
            symbols_out[p.key] = fn.va
            patches_out[p.key] = {"status": state_key}
            if not args.json:
                state = "already patched" if state_key == "patched" else "patchable"
                print(f"  {p.key:16s} {state:15s} {p.symbol} +0x{va - fn.va:x} (va {va:#x}, off {off:#x})")
        except BinaryError as exc:
            has_error = True
            symbols_out[p.key] = None
            patches_out[p.key] = {"status": "error", "error": str(exc)}
            if not args.json:
                print(f"  {p.key:16s} NOT FOUND      {exc}")
    if args.json:
        out = {
            "binary": str(path),
            "sha256": u.sha256,
            "go": {
                "pclntab_offset": u.symbols.pclntab_off,
                "min_lc": u.symbols.min_lc,
                "nfunc": u.symbols.nfunc,
                "text_base": u.symbols.text_base,
            },
            "symbols": symbols_out,
            "patches": patches_out,
        }
        print(json.dumps(out, indent=2))
        return 1 if has_error else 0
    return 0


def cmd_patch(args: argparse.Namespace) -> int:
    src = Path(args.binary).expanduser().resolve()
    if not src.exists():
        print(f"error: no such file: {src}", file=sys.stderr)
        return 2
    u = Unlocker(src)
    _header(src, u)

    results: List[PatchResult] = []
    print("\n[applying]")
    for p in PATCHES:
        try:
            r = u.apply(p)
        except BinaryError as exc:
            print(f"  [!] {p.key}: {patch_error_text(p, exc)}", file=sys.stderr)
            print(f"[-] patch failed {src}; binary not modified", file=sys.stderr)
            return 3
        results.append(r)
        print(f"  {'[*]' if r.status == 'applied' else '[=]'} {p.key:16s} {r.detail}")

    applied = [r for r in results if r.status == "applied"]
    had_patches = any(r.status == "already" for r in results)
    written_bytes = sum(r.changed_bytes for r in applied)

    if not applied:
        print(f"\n[=] unchanged {src} ({len(PATCHES)} already present, nothing written)")
        return 0
    if args.dry_run:
        print(f"\n[+] dry run ok {src} ({len(applied)} would be applied, {written_bytes} bytes); no file written")
        return 0

    if args.in_place:
        dst = src
    elif args.out:
        dst = Path(args.out).expanduser().resolve()
    else:
        dst = src.with_name(src.name + ".patched")
    overwrites_source = dst == src or (dst.exists() and src.exists() and os.path.samefile(dst, src))
    if overwrites_source and not args.in_place:
        print("error: output resolves to the source binary; pass --in-place to overwrite it", file=sys.stderr)
        return 2
    if overwrites_source:
        _ensure_backup(src, u.sha256, had_patches=had_patches)
    _atomic_write(dst, bytes(u.data), src.stat().st_mode)
    print(f"[i] sha256 : {u.sha256} -> {hashlib.sha256(u.data).hexdigest()}")
    print(f"[+] patched {dst} ({len(applied)} applied, {written_bytes} bytes)")
    return 0


def _ensure_backup(src: Path, source_sha: str, had_patches: bool = False) -> Path:
    """Maintain a single ``<binary>.agy-unlock-backup`` copy alongside ``src``."""
    backup = src.with_name(src.name + ".agy-unlock-backup")
    if backup.exists():
        if had_patches:
            print(f"[i] keeping existing backup: {backup}")
            return backup
        if hashlib.sha256(backup.read_bytes()).hexdigest() == source_sha:
            return backup
    _atomic_write(backup, src.read_bytes(), src.stat().st_mode)
    label = "backup (current partially patched binary)" if had_patches else "backup"
    print(f"[i] {label}: {backup}")
    return backup


def _atomic_write(path: Path, data: bytes, mode: int) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=path.name + ".", dir=str(path.parent))
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, stat.S_IMODE(mode))
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def cmd_verify(args: argparse.Namespace) -> int:
    path = Path(args.binary).expanduser().resolve()
    u = Unlocker(path)
    print(f"[i] {path}\n[i] sha256 {u.sha256}")
    print(f"[i] go text_base={u.symbols.text_base:#x} nfunc={u.symbols.nfunc}")
    total = len(PATCHES)
    patched = 0
    for p in PATCHES:
        try:
            state_key, _off, _va, _new = u.inspect_patch(p)
            applied = state_key == "patched"
            status = "PATCHED" if applied else "clean"
        except BinaryError:
            applied = False
            status = "UNKNOWN"
        print(f"  {p.key:16s} {status:8s} {p.symbol}")
        if applied:
            patched += 1
    if patched == total:
        print(f"[+] verified: {patched}/{total} patched")
        return 0
    if patched == 0:
        print(f"[=] not patched: 0/{total} present (run patch)")
    else:
        print(f"[!] partial: {patched}/{total} patched (restore, then re-patch)")
    return 1


def cmd_restore(args: argparse.Namespace) -> int:
    path = Path(args.binary).expanduser().resolve()
    backup = Path(args.backup).expanduser().resolve() if args.backup else path.with_name(path.name + ".agy-unlock-backup")
    if not backup.exists():
        print(f"error: backup not found: {backup}", file=sys.stderr)
        return 2
    _atomic_write(path, backup.read_bytes(), backup.stat().st_mode)
    print(f"[*] restored {path} from {backup}")
    return 0


# ---------------------------------------------------------------------------
# Pacman hook generator (Arch Linux / EndeavourOS)
# ---------------------------------------------------------------------------

PACMAN_HOOK_TEMPLATE = """[Trigger]
Operation = Install
Operation = Upgrade
Type = Package
Target = {package}

[Action]
Description = Patching /usr/bin/agy for context window override (gateway checkpoint gate & ACP fallback)...
When = PostTransaction
Exec = /usr/bin/python3 {script_path} patch --binary {binary_path} --in-place
"""


def cmd_pacman_hook(args: argparse.Namespace) -> int:
    script_path = Path(args.script_path).expanduser().resolve() if args.script_path else Path(__file__).resolve()
    binary_path = Path(args.binary).expanduser().resolve()
    content = PACMAN_HOOK_TEMPLATE.format(
        package=args.package,
        script_path=script_path,
        binary_path=binary_path,
    )
    if args.write:
        dst = Path(args.write).expanduser().resolve()
        _atomic_write(dst, content.encode("utf-8"), 0o644)
        print(f"[*] wrote pacman hook: {dst}")
    else:
        sys.stdout.write(content)
    return 0


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="agy-context-unlock",
        description="Context-window override compatibility patches for antigravity-cli (agy 1.6.0+ Linux x86-64).",
    )
    ap.add_argument("--version", action="version", version=f"%(prog)s {PROJECT_VERSION}")
    sub = ap.add_subparsers(dest="cmd", required=True)

    def common(p):
        p.add_argument("--binary", default="/usr/bin/agy", help="path to agy (default: /usr/bin/agy)")
        p.add_argument("--json", action="store_true", help="machine-readable output where supported")

    p = sub.add_parser("locate", help="parse the binary and print patch sites")
    common(p)
    p.set_defaults(func=cmd_locate)

    p = sub.add_parser("patch", help="write a patched copy (or patch in-place)")
    common(p)
    p.add_argument("--out", help="output path (default: BINARY.patched)")
    p.add_argument("--in-place", action="store_true", help="overwrite BINARY (maintains a .agy-unlock-backup)")
    p.add_argument("--dry-run", action="store_true")
    p.set_defaults(func=cmd_patch)

    p = sub.add_parser("verify", help="verify required patches in a binary")
    common(p)
    p.set_defaults(func=cmd_verify)

    p = sub.add_parser("restore", help="restore an in-place patched binary from its backup")
    common(p)
    p.add_argument("--backup")
    p.set_defaults(func=cmd_restore)

    p = sub.add_parser("pacman-hook", help="print or write an Arch/EndeavourOS Pacman PostTransaction hook")
    common(p)
    p.add_argument("--package", default="antigravity-cli", help="Pacman package name (default: antigravity-cli)")
    p.add_argument("--script-path", help="path to agy_context_unlock.py in the hook (default: this script's path)")
    p.add_argument("--write", help="write hook to file (e.g. /etc/pacman.d/hooks/99-agy-context-unlock.hook)")
    p.set_defaults(func=cmd_pacman_hook)
    return ap


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except BinaryError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    except FileNotFoundError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
