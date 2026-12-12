#!/usr/bin/env python3
"""Audit function discovery completeness: .text coverage, MSVC vtable slots, and code-gap seeds.

Standalone, game-agnostic tool (zero pcrecomp sys.path dependency).
Parses 32-bit PE headers directly and disassembles with Capstone to inspect any
Win32 x86 executable against its functions.json and recomp_dispatch.c without
mutating any game files.
"""
from __future__ import annotations

import argparse
import bisect
from dataclasses import dataclass
import json
from pathlib import Path
import re
import struct
import sys

try:
    from capstone import CS_ARCH_X86, CS_MODE_32, Cs
except ImportError as exc:  # pragma: no cover
    raise SystemExit("ERROR: capstone Python package is required (pip install capstone)") from exc

RE_DISPATCH = re.compile(r"\{\s*(0x[0-9A-Fa-f]+)u\s*,\s*(sub_[0-9A-Fa-f]+)\s*\}")
RE_LIFT_FN = re.compile(r"^void\s+sub_([0-9A-Fa-f]{8})\s*\(void\)\s*\{")
RE_LIFT_INSN_VA = re.compile(r"/\*\s*0x([0-9A-Fa-f]{8}):")

PLAUSIBLE_PROLOGUE_MNEMS = {
    "push", "sub", "mov", "lea", "xor", "cmp", "test", "jmp", "fld", "fild",
    "movss", "movsd", "movaps", "movups", "movd", "movq", "pxor", "ret",
}


@dataclass(frozen=True)
class PESection:
    name: str
    virtual_size: int
    virtual_address: int
    raw_size: int
    raw_offset: int
    characteristics: int


@dataclass(frozen=True)
class PE32Info:
    image_base: int
    entry_rva: int
    sections: list[PESection]


def parse_pe32(pe_bytes: bytes) -> PE32Info:
    if len(pe_bytes) < 0x40 or pe_bytes[:2] != b"MZ":
        raise ValueError("Not a valid MZ/PE binary")
    e_lfanew = struct.unpack_from("<I", pe_bytes, 0x3C)[0]
    if e_lfanew + 24 > len(pe_bytes) or pe_bytes[e_lfanew : e_lfanew + 4] != b"PE\x00\x00":
        raise ValueError("Missing PE\\0\\0 signature")
    coff_off = e_lfanew + 4
    machine, num_sections, _, _, _, opt_size, _ = struct.unpack_from("<HHIIIHH", pe_bytes, coff_off)
    if machine != 0x014C:
        raise ValueError(f"Expected 32-bit x86 PE (machine 0x014C), got 0x{machine:04X}")
    opt_off = coff_off + 20
    if opt_size < 0x24 or opt_off + opt_size > len(pe_bytes):
        raise ValueError("Truncated PE optional header")
    magic = struct.unpack_from("<H", pe_bytes, opt_off)[0]
    if magic != 0x010B:
        raise ValueError(f"Expected PE32 optional header magic 0x010B, got 0x{magic:04X}")
    entry_rva = struct.unpack_from("<I", pe_bytes, opt_off + 16)[0]
    image_base = struct.unpack_from("<I", pe_bytes, opt_off + 28)[0]

    sec_off = opt_off + opt_size
    sections: list[PESection] = []
    for i in range(num_sections):
        off = sec_off + i * 40
        if off + 40 > len(pe_bytes):
            break
        raw_name = pe_bytes[off : off + 8].split(b"\x00", 1)[0].decode("ascii", errors="replace")
        vsize, vaddr, rsize, roff, _, _, _, _, chars = struct.unpack_from("<IIIIIIHHI", pe_bytes, off + 8)
        sections.append(PESection(raw_name, vsize, vaddr, rsize, roff, chars))
    return PE32Info(image_base=image_base, entry_rva=entry_rva, sections=sections)


def load_dispatch_addrs(dispatch_c: Path) -> set[int]:
    return {int(m.group(1), 16) for m in RE_DISPATCH.finditer(dispatch_c.read_text(encoding="utf-8"))}


def parse_func_address(entry: dict) -> int:
    if not isinstance(entry, dict):
        raise ValueError(f"Expected function entry object, got {type(entry).__name__}")
    if "address_int" in entry:
        return int(entry["address_int"])
    addr = entry.get("address") if "address" in entry else entry.get("va")
    if addr is None:
        raise KeyError("Function entry must contain 'address', 'address_int', or 'va'")
    return int(addr, 16) if isinstance(addr, str) else int(addr)


def load_functions_catalog(functions_json: Path) -> list[dict]:
    raw = json.loads(functions_json.read_text(encoding="utf-8"))
    if isinstance(raw, list):
        return raw
    if isinstance(raw, dict) and isinstance(raw.get("functions"), list):
        return raw["functions"]
    raise ValueError(f"Invalid functions catalog schema in {functions_json}: expected list or dict with 'functions' list")


def scan_lifted_max_vas(gen_dir: Path, shard_glob: str = "recomp_*.c") -> dict[int, int]:
    fn_max_va: dict[int, int] = {}
    for shard in sorted(gen_dir.glob(shard_glob)):
        cur_start: int | None = None
        cur_max = 0
        for line in shard.read_text(encoding="utf-8", errors="replace").splitlines():
            m = RE_LIFT_FN.match(line)
            if m:
                if cur_start is not None and cur_max > fn_max_va.get(cur_start, 0):
                    fn_max_va[cur_start] = cur_max
                cur_start = int(m.group(1), 16)
                cur_max = cur_start
                continue
            if cur_start is not None:
                for mv in RE_LIFT_INSN_VA.finditer(line):
                    v = int(mv.group(1), 16)
                    if cur_start <= v < cur_start + 0x80000 and v > cur_max:
                        cur_max = v
        if cur_start is not None and cur_max > fn_max_va.get(cur_start, 0):
            fn_max_va[cur_start] = cur_max
    return fn_max_va


def audit_one(
    name: str,
    exe_path: Path,
    functions_json: Path,
    dispatch_c: Path,
    lifted_max_vas: dict[int, int] | None = None,
) -> dict:
    pe_bytes = exe_path.read_bytes()
    info = parse_pe32(pe_bytes)
    base = info.image_base

    exec_secs = [s for s in info.sections if (s.characteristics & 0x20000000) and s.raw_size > 0]
    if not exec_secs:
        raise RuntimeError(f"No executable section found in {exe_path}")
    text = exec_secs[0]
    text_va = base + text.virtual_address
    text_size = min(text.virtual_size or text.raw_size, text.raw_size)
    text_end = text_va + text_size
    text_raw = text.raw_offset

    def rd_text(va: int, n: int) -> bytes:
        if va < text_va or va + n > text_end:
            return b""
        off = text_raw + (va - text_va)
        return pe_bytes[off : off + n]

    funcs = load_functions_catalog(functions_json)
    dispatch_addrs = load_dispatch_addrs(dispatch_c)
    catalog_addrs = {parse_func_address(f) for f in funcs}

    covered = bytearray(text_size)
    starts = sorted(a for a in catalog_addrs if text_va <= a < text_end)
    next_start = {
        starts[i]: (starts[i + 1] if i + 1 < len(starts) else text_end)
        for i in range(len(starts))
    }
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    ends: dict[int, int] = {}
    for f in funcs:
        f_addr = parse_func_address(f)
        raw_sz = int(f.get("size", 0))
        if raw_sz <= 0 and lifted_max_vas is not None and text_va <= f_addr < text_end:
            cap_end = next_start.get(f_addr, text_end)
            max_v = min(lifted_max_vas.get(f_addr, f_addr), max(f_addr, cap_end - 1))
            last_len = 1
            insns = list(md.disasm(rd_text(max_v, 16), max_v, count=1))
            if insns:
                last_len = insns[0].size
            raw_sz = max(1, min(cap_end, max_v + last_len) - f_addr)
        lo = max(f_addr, text_va)
        hi = min(f_addr + raw_sz, text_end)
        if hi > lo:
            covered[lo - text_va : hi - text_va] = b"\x01" * (hi - lo)
            ends[f_addr] = hi

    covered_bytes = sum(covered)
    raw_text = pe_bytes[text_raw : text_raw + text_size]
    non_pad_uncovered = sum(
        1 for i, c in enumerate(covered) if not c and raw_text[i] not in (0xCC, 0x90, 0x00)
    )

    boundary_cache: dict[int, set[int]] = {}

    def is_valid_insn_boundary(va: int) -> bool:
        idx = bisect.bisect_right(starts, va) - 1
        if idx < 0:
            return True
        st = starts[idx]
        en = ends.get(st, st)
        if va >= en:
            return True
        if st not in boundary_cache:
            data = rd_text(st, min(en - st, 0x40000))
            boundary_cache[st] = {ins.address for ins in md.disasm(data, st)}
        return va in boundary_cache[st]

    def ends_previous(va: int) -> bool:
        prev = rd_text(va - 3, 3)
        if len(prev) < 3:
            return va == text_va
        return prev[2] in (0xCC, 0x90, 0xC3) or prev[0] == 0xC2

    # 1. MSVC vtable scan across non-code sections (runs of >= 2 consecutive valid .text pointers)
    vtable_targets: set[int] = set()
    vtable_count = 0
    for sec in info.sections:
        if sec.characteristics & 0x20000000:
            continue
        if sec.raw_size < 8:
            continue
        blob = pe_bytes[sec.raw_offset : sec.raw_offset + sec.raw_size]
        run: list[int] = []
        for off in range(0, len(blob) - 3, 4):
            ptr = struct.unpack_from("<I", blob, off)[0]
            if text_va <= ptr < text_end and (
                ptr in dispatch_addrs or (ends_previous(ptr) and is_valid_insn_boundary(ptr))
            ):
                run.append(ptr)
            else:
                if len(run) >= 2:
                    vtable_count += 1
                    vtable_targets.update(run)
                run = []
        if len(run) >= 2:
            vtable_count += 1
            vtable_targets.update(run)

    missing_vtable_targets = []
    for va in sorted(vtable_targets - dispatch_addrs):
        body = rd_text(va, 32)
        insns = list(md.disasm(body, va))
        if len(insns) >= 2 and insns[0].mnemonic in PLAUSIBLE_PROLOGUE_MNEMS:
            missing_vtable_targets.append({
                "va": f"0x{va:08X}",
                "first_insn": f"{insns[0].mnemonic} {insns[0].op_str}".strip(),
                "in_covered": bool(covered[va - text_va]),
            })

    # 2. Code-gap seeds scan: 16-byte aligned uncovered starts following int3/nop/ret
    gap_candidates = []
    va = (text_va + 15) & ~15
    while va + 16 <= text_end:
        if not covered[va - text_va] and va not in dispatch_addrs:
            prev_b = rd_text(va - 1, 1)
            body = rd_text(va, 64)
            if prev_b and prev_b[0] in (0xCC, 0x90, 0xC3) and body[:1] not in (b"\xCC", b"\x00", b"\x90"):
                insns = list(md.disasm(body, va))
                if len(insns) >= 4 and insns[0].mnemonic in PLAUSIBLE_PROLOGUE_MNEMS:
                    bad_op = any(
                        i.mnemonic in ("in", "out", "insb", "outsb", "hlt", "cli", "sti", "int", "arpl")
                        for i in insns[:4]
                    )
                    if not bad_op:
                        gap_candidates.append({
                            "va": f"0x{va:08X}",
                            "first_insns": [f"{i.mnemonic} {i.op_str}".strip() for i in insns[:3]],
                        })
        va += 16

    return {
        "target": name,
        "exe": str(exe_path),
        "image_base": f"0x{base:08X}",
        "text_section": text.name,
        "text_va": f"0x{text_va:08X}",
        "text_size_bytes": text_size,
        "catalog_functions": len(catalog_addrs),
        "dispatch_functions": len(dispatch_addrs),
        "covered_bytes": covered_bytes,
        "text_coverage_pct": round(100.0 * covered_bytes / text_size, 2) if text_size else 0.0,
        "non_pad_uncovered_bytes": non_pad_uncovered,
        "vtables_detected": vtable_count,
        "vtable_targets_total": len(vtable_targets),
        "vtable_targets_in_dispatch": len(vtable_targets & dispatch_addrs),
        "vtable_targets_missing_count": len(missing_vtable_targets),
        "vtable_targets_missing_sample": missing_vtable_targets[:20],
        "gap_seed_candidates_count": len(gap_candidates),
        "gap_seed_candidates_sample": gap_candidates[:20],
    }


def load_targets_from_args(args: argparse.Namespace) -> list[tuple[str, Path, Path, Path]]:
    targets: list[tuple[str, Path, Path, Path]] = []
    if args.config:
        cfg_path = args.config.resolve()
        base_dir = args.root.resolve() if args.root else cfg_path.parent
        raw = json.loads(cfg_path.read_text(encoding="utf-8"))
        entries = raw["targets"] if isinstance(raw, dict) else raw
        for item in entries:
            def _res(p: str) -> Path:
                pp = Path(p)
                return pp if pp.is_absolute() else (base_dir / pp)
            targets.append((
                item["name"],
                _res(item["exe"]),
                _res(item["functions_json"]),
                _res(item["dispatch_c"]),
            ))
    if args.exe or args.functions or args.dispatch:
        if not (args.exe and args.functions and args.dispatch):
            raise SystemExit("ERROR: --exe, --functions, and --dispatch must be provided together")
        name = args.name or args.exe.stem
        targets.append((name, args.exe, args.functions, args.dispatch))
    if not targets:
        raise SystemExit("ERROR: provide --config TARGETS.json or --exe/--functions/--dispatch")
    return targets


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--config", type=Path, help="JSON file listing targets [{name, exe, functions_json, dispatch_c}]")
    ap.add_argument("--root", type=Path, help="Base directory for relative paths in --config (default: config parent)")
    ap.add_argument("--name", help="Target label (single-target CLI mode)")
    ap.add_argument("--exe", type=Path, help="Path to read-only 32-bit PE executable")
    ap.add_argument("--functions", type=Path, help="Path to functions.json (list or {'functions': [...]} catalog)")
    ap.add_argument("--dispatch", type=Path, help="Path to recomp_dispatch.c")
    ap.add_argument("--gen-dir", type=Path, help="Optional lifted C shard dir to infer function spans when catalog omits 'size'")
    ap.add_argument("--shard-glob", default="recomp_*.c", help="Shard glob for --gen-dir (default: recomp_*.c)")
    ap.add_argument("--json-out", type=Path, help="Optional JSON report path")
    ap.add_argument(
        "--fail-on-missing-vtable",
        action="store_true",
        help="Exit non-zero if any plausible vtable target is missing from recomp_dispatch.c",
    )
    args = ap.parse_args()

    lifted_max_vas = scan_lifted_max_vas(args.gen_dir, args.shard_glob) if args.gen_dir else None
    targets = load_targets_from_args(args)
    reports = []
    missing_total = 0
    for name, exe, fjson, disp in targets:
        rep = audit_one(name, exe, fjson, disp, lifted_max_vas=lifted_max_vas)
        reports.append(rep)
        missing_total += rep["vtable_targets_missing_count"]
        print(
            f"ok    audit_discovery[{name}]: "
            f".text coverage={rep['text_coverage_pct']}% ({rep['covered_bytes']}/{rep['text_size_bytes']} B, "
            f"non-pad uncovered={rep['non_pad_uncovered_bytes']} B), "
            f"dispatch={rep['dispatch_functions']}, "
            f"vtable_slots={rep['vtable_targets_in_dispatch']}/{rep['vtable_targets_total']} "
            f"(missing={rep['vtable_targets_missing_count']}), "
            f"gap_seeds={rep['gap_seed_candidates_count']}"
        )

    if args.json_out:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(reports, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    if args.fail_on_missing_vtable and missing_total > 0:
        print(f"FAIL: {missing_total} plausible vtable target(s) missing from dispatch table", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
