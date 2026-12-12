#!/usr/bin/env python3
"""Audit unimplemented instructions and explicit lift traps across generated C shards.

Generic, game-agnostic audit tool modeled on Plastiquewind/x86-recomp-lifter.
Scans lifted C shards (default: recomp_0*.c), deduplicates sites by guest VA,
classifies every unimplemented instruction or explicit trap by ISA category,
and optionally fails CI if unsupported non-3DNow! sites or silent no-ops exist.
"""
from __future__ import annotations

import argparse
from collections import Counter
import json
from pathlib import Path
import re
import sys

THREEDNOW_MNEMS = {
    "femms", "pavgusb", "pf2id", "pf2iw", "pfacc", "pfadd", "pfcmpeq",
    "pfcmpge", "pfcmpgt", "pfmax", "pfmin", "pfmul", "pfnacc", "pfpnacc",
    "pfrcp", "pfrcpit1", "pfrcpit2", "pfrsqit1", "pfrsqrt", "pfsub", "pfsubr",
    "pi2fd", "pi2fw", "pmulhrw", "pswapd",
}

DATA_OR_PRIVILEGED_MNEMS = {
    "aaa", "aad", "aam", "aas", "daa", "das", "arpl", "bound",
    "insb", "insw", "insd", "outsb", "outsw", "outsd",
    "iret", "iretd", "into", "sti", "cli", "hlt", "ljmp", "lcall",
}

AVX_VEX_PREFIXES = (
    "vmov", "vp", "vxor", "vand", "vor", "vadd", "vsub", "vmul", "vdiv",
    "vsqrt", "vcvt", "vshuf", "vperm", "vbroadcast", "vinsert", "vextract",
    "vblend", "vcmp", "vcomi", "vucomi", "vfmadd", "vfmsub", "vfnmadd",
    "vfnmsub", "vzero", "vldmxcsr", "vstmxcsr", "vtest", "vmaskmov",
    "vrcp", "vrsqrt", "vround", "vmax", "vmin", "vunpck", "vpack", "vlddqu",
)

RE_FUNC = re.compile(r"^void\s+(sub_([0-9A-Fa-f]{8}))\s*\(void\)\s*\{")
RE_UNIMPL_COMMENT = re.compile(
    r"/\*\s*UNIMPLEMENTED:\s*([^*]+?)\s*\*/\s*/\*\s*(0x[0-9A-Fa-f]+):"
)
RE_UNIMPL_TRAP = re.compile(
    r'RECOMP_UNIMPL_TRAP\(\s*(0x[0-9A-Fa-f]+)u?\s*,\s*"([^"]*)"\s*\)'
)
RE_EXPLICIT_TRAP = re.compile(
    r"RECOMP_TRAP\(\s*([^,]+)\s*,\s*(0x[0-9A-Fa-f]+)u?\s*\)"
)


def classify_mnemonic(mnemonic: str) -> str:
    m = mnemonic.strip().split()[0].lower() if mnemonic.strip() else "unknown"
    if m in THREEDNOW_MNEMS:
        return "3dnow_cpuid_gated"
    if m in ("int3", "int1", "ud2"):
        return "trap_sentinel"
    if m.startswith(AVX_VEX_PREFIXES):
        return "avx_cpuid_gated"
    if m in DATA_OR_PRIVILEGED_MNEMS:
        return "privileged_or_data_artifact"
    return "unsupported_non_3dnow"


def audit_target(gen_dir: Path, shard_glob: str = "recomp_0*.c", label: str | None = None) -> dict:
    shards = sorted(gen_dir.glob(shard_glob))
    if not shards:
        raise FileNotFoundError(f"No shards matching '{shard_glob}' found under {gen_dir}")

    unique_sites: dict[int, dict] = {}
    raw_occurrences: Counter[tuple[int, str]] = Counter()
    explicit_traps: list[dict] = []
    funcs_total = 0
    funcs_affected: set[str] = set()
    trap_mode_sites = 0
    silent_noop_sites = 0

    for shard in shards:
        cur_fn = None
        for line in shard.read_text(encoding="utf-8", errors="replace").splitlines():
            mfn = RE_FUNC.match(line)
            if mfn:
                cur_fn = mfn.group(1)
                funcs_total += 1
                continue

            mt = RE_UNIMPL_TRAP.search(line)
            if mt:
                va = int(mt.group(1), 16)
                insn = mt.group(2).strip()
                trap_mode_sites += 1
                cat = classify_mnemonic(insn)
                raw_occurrences[(va, insn)] += 1
                unique_sites.setdefault(
                    va,
                    {
                        "va": f"0x{va:08X}",
                        "instruction": insn,
                        "mnemonic": insn.split()[0].lower() if insn else "unknown",
                        "category": cat,
                        "mode": "trap",
                        "functions": set(),
                    },
                )["functions"].add(cur_fn or "unknown")
                if cur_fn:
                    funcs_affected.add(cur_fn)
                continue

            mc = RE_UNIMPL_COMMENT.search(line)
            if mc:
                insn = mc.group(1).strip()
                va = int(mc.group(2), 16)
                silent_noop_sites += 1
                cat = classify_mnemonic(insn)
                raw_occurrences[(va, insn)] += 1
                unique_sites.setdefault(
                    va,
                    {
                        "va": f"0x{va:08X}",
                        "instruction": insn,
                        "mnemonic": insn.split()[0].lower() if insn else "unknown",
                        "category": cat,
                        "mode": "silent_noop",
                        "functions": set(),
                    },
                )["functions"].add(cur_fn or "unknown")
                if cur_fn:
                    funcs_affected.add(cur_fn)
                continue

            me = RE_EXPLICIT_TRAP.search(line)
            if me:
                explicit_traps.append(
                    {
                        "va": f"0x{int(me.group(2), 16):08X}",
                        "code": me.group(1).strip(),
                        "function": cur_fn or "unknown",
                    }
                )

    by_category: Counter[str] = Counter()
    by_mnemonic: Counter[str] = Counter()
    sites_list = []
    for va in sorted(unique_sites):
        entry = unique_sites[va]
        entry["functions"] = sorted(entry["functions"])
        by_category[entry["category"]] += 1
        by_mnemonic[entry["mnemonic"]] += 1
        sites_list.append(entry)

    target_name = label or (gen_dir.parent.name if gen_dir.parent.name else gen_dir.name)
    return {
        "schema_version": 2,
        "target": target_name,
        "gen_dir": str(gen_dir),
        "shards": len(shards),
        "functions_total": funcs_total,
        "functions_with_unimpl": len(funcs_affected),
        "affected_functions": sorted(funcs_affected),
        "raw_unimpl_occurrences": sum(raw_occurrences.values()),
        "unique_unimpl_vas": len(sites_list),
        "trap_mode_occurrences": trap_mode_sites,
        "silent_noop_occurrences": silent_noop_sites,
        "explicit_seh_traps": len(explicit_traps),
        "by_category": dict(by_category),
        "by_mnemonic": dict(by_mnemonic.most_common()),
        "all_sites": sites_list,
        "non_3dnow_sites": [s for s in sites_list if s["category"] != "3dnow_cpuid_gated"],
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("gen_dirs", nargs="+", type=Path, help="One or more lifted C shard directories")
    ap.add_argument("--glob", default="recomp_0*.c", help="Shard filename glob (default: recomp_0*.c)")
    ap.add_argument("--json-out", type=Path, help="Optional path to write JSON audit report")
    ap.add_argument(
        "--fail-on-non-3dnow",
        action="store_true",
        help="Exit non-zero if any non-3DNow! unimplemented instruction exists",
    )
    ap.add_argument(
        "--allow-avx-cpuid-gated",
        action="store_true",
        help="When used with --fail-on-non-3dnow, permit CPUID-gated VEX/AVX sites while still failing on other unsupported sites",
    )
    ap.add_argument(
        "--fail-on-silent-noop",
        action="store_true",
        help="Exit non-zero if any unimplemented site is emitted as silent comment instead of RECOMP_UNIMPL_TRAP",
    )
    args = ap.parse_args()

    reports = []
    bad_non3d = 0
    bad_silent = 0
    allowed_cats = {"3dnow_cpuid_gated"}
    if args.allow_avx_cpuid_gated:
        allowed_cats.add("avx_cpuid_gated")
    for gd in args.gen_dirs:
        rep = audit_target(gd, shard_glob=args.glob)
        reports.append(rep)
        non3d = len(rep["non_3dnow_sites"])
        disallowed = sum(1 for s in rep["non_3dnow_sites"] if s["category"] not in allowed_cats)
        bad_non3d += disallowed
        bad_silent += rep["silent_noop_occurrences"]
        print(
            f"ok    audit_traps[{rep['target']}]: "
            f"{rep['functions_total']} funcs ({rep['functions_with_unimpl']} with unimpl), "
            f"{rep['unique_unimpl_vas']} unique VAs ({rep['raw_unimpl_occurrences']} raw), "
            f"categories={rep['by_category']}, non_3dnow={non3d}, "
            f"silent_noop={rep['silent_noop_occurrences']}, seh_traps={rep['explicit_seh_traps']}"
        )

    if args.json_out:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(reports, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    if args.fail_on_non_3dnow and bad_non3d > 0:
        print(f"FAIL: found {bad_non3d} non-3DNow! unimplemented instruction site(s)", file=sys.stderr)
        return 1
    if args.fail_on_silent_noop and bad_silent > 0:
        print(f"FAIL: found {bad_silent} silent no-op unimplemented occurrence(s); re-lift with trap_unimpl=True", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
