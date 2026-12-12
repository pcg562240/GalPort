#!/usr/bin/env python3
"""Static call-boundary flag/register liveness & x87 localization candidate analyzer.

IMPORTANT: This tool performs fast C-text heuristic scanning over lifted shards.
Its findings are *unproven optimization candidates*, NOT formal control-flow proofs.
Any optimization (such as dead RECOMP_FLAGS_IN elision or RECOMP_X87_LOCAL) MUST be
gated by independent CFG verification, ABI checks, and bit-exact differential/E2E tests
(see PIT-062 / Case 009 where global RECOMP_X87_LOCAL broke non-leaf UI hit-testing).
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import re

RE_FUNC = re.compile(r"^void\s+(sub_([0-9A-Fa-f]{8}))\s*\(void\)\s*\{")
RE_CALL = re.compile(r"\bRECOMP_(?:I)?CALL(?:_TC)?\(")
RE_TAIL = re.compile(r"\bRECOMP_(?:ITAIL|RET_JUMP|TAIL_CALL)\(")
RE_FLAGS_IN = re.compile(r"\bRECOMP_FLAGS_IN\(\);")
RE_FLAGS_OUT = re.compile(r"\bRECOMP_FLAGS_OUT\(\);")
RE_FLAG_READ = re.compile(
    r"\b(?:CMP_|TEST_|recomp_cond|recomp_carry|recomp_eflags|ADD_OF|SUB_OF|_cf\b|_flag_k\b|_flag_a\b|_flag_b\b)"
)
RE_FLAG_FULL_OVERWRITE = re.compile(r"^\s*(_flag_a|_flag_k)\s*=(?!=)(.*)$")
RE_X87 = re.compile(r"\b(?:fp_push|fp_pop|_ST\(|_STI\(|_fp_top|g_st|g_stp)\b")
RE_X87_PUSH = re.compile(r"\bfp_push(?:_ring)?\(")
RE_X87_POP = re.compile(r"\bfp_pop(?:_ring)?\(")
RE_CONTROL_FLOW = re.compile(r"^\s*(?:L_[0-9A-Fa-f]+:|_ljump:|if\s*\(|else\b|goto\s+|switch\s*\(|case\s+|for\s*\(|while\s*\()")


def is_pure_flag_overwrite_candidate(stmt: str) -> bool:
    """Return True only if stmt overwrites _flag_a/_flag_k without reading prior flag locals on the RHS."""
    m = RE_FLAG_FULL_OVERWRITE.match(stmt)
    if not m:
        return False
    rhs = m.group(2)
    # If the RHS (or subsequent comma/semicolon expression on the same line) reads old flag state,
    # RECOMP_FLAGS_IN() was live on this path and MUST NOT be counted as a dead candidate.
    first_expr = rhs.split(";", 1)[0]
    if RE_FLAG_READ.search(first_expr):
        return False
    return True


def analyze_dir(gen_dir: Path, shard_glob: str = "recomp_0*.c") -> dict:
    shards = sorted(gen_dir.glob(shard_glob))
    if not shards:
        raise FileNotFoundError(f"No shards matching '{shard_glob}' found under {gen_dir}")
    total_funcs = 0
    leaf_funcs = 0
    total_calls = 0
    flags_in_total = 0
    flags_in_dead_candidates = 0
    flags_out_total = 0
    x87_funcs = 0
    x87_leaf_candidates = 0

    for shard in shards:
        lines = shard.read_text(encoding="utf-8", errors="replace").splitlines()
        n = len(lines)
        i = 0
        while i < n:
            m = RE_FUNC.match(lines[i])
            if not m:
                i += 1
                continue
            total_funcs += 1
            body_start = i + 1
            j = body_start
            while j < n and lines[j] != "}":
                j += 1
            body = lines[body_start:j]
            i = j + 1

            fn_calls = 0
            fn_has_branch = False
            fn_has_x87 = False
            fn_x87_pushes = 0
            fn_x87_pops = 0

            for idx, ln in enumerate(body):
                if RE_CALL.search(ln) or RE_TAIL.search(ln):
                    fn_calls += 1
                    total_calls += 1
                if RE_CONTROL_FLOW.match(ln):
                    fn_has_branch = True
                if RE_FLAGS_OUT.search(ln):
                    flags_out_total += 1
                if RE_FLAGS_IN.search(ln):
                    flags_in_total += 1
                    for k in range(idx + 1, min(idx + 12, len(body))):
                        nxt = body[k].strip()
                        if not nxt or nxt.startswith("/*"):
                            continue
                        if RE_CONTROL_FLOW.match(nxt) or RE_CALL.search(nxt) or RE_TAIL.search(nxt) or "return" in nxt:
                            break
                        if is_pure_flag_overwrite_candidate(nxt):
                            flags_in_dead_candidates += 1
                            break
                        if RE_FLAG_READ.search(nxt) or RE_FLAGS_OUT.search(nxt):
                            break
                if RE_X87.search(ln):
                    fn_has_x87 = True
                    fn_x87_pushes += len(RE_X87_PUSH.findall(ln))
                    fn_x87_pops += len(RE_X87_POP.findall(ln))

            if fn_calls == 0:
                leaf_funcs += 1
            if fn_has_x87:
                x87_funcs += 1
                # Straight-line leaf with balanced push/pop is a candidate; branched/non-leaf functions are excluded
                if fn_calls == 0 and not fn_has_branch and fn_x87_pushes == fn_x87_pops:
                    x87_leaf_candidates += 1

    non_candidate_x87 = x87_funcs - x87_leaf_candidates
    return {
        "schema_version": 2,
        "analysis_kind": "text_heuristic_candidates_only",
        "proven_safe": False,
        "requires_cfg_and_differential_verification": True,
        "target": gen_dir.parent.name if gen_dir.parent.name else gen_dir.name,
        "gen_dir": str(gen_dir),
        "total_functions": total_funcs,
        "leaf_functions": leaf_funcs,
        "leaf_pct": round(100.0 * leaf_funcs / total_funcs, 2) if total_funcs else 0.0,
        "total_call_sites": total_calls,
        "flags_in_total": flags_in_total,
        "flags_in_dead_candidates": flags_in_dead_candidates,
        "flags_in_dead_candidate_pct": round(100.0 * flags_in_dead_candidates / flags_in_total, 2)
        if flags_in_total
        else 0.0,
        "flags_out_total": flags_out_total,
        "x87_functions": x87_funcs,
        "x87_leaf_balanced_candidates": x87_leaf_candidates,
        "x87_non_leaf_or_branched_functions": non_candidate_x87,
        "global_recomp_x87_local_safe_candidate": (x87_funcs > 0 and non_candidate_x87 == 0),
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("gen_dirs", nargs="+", type=Path, help="Lifted C shard directories")
    ap.add_argument("--glob", default="recomp_0*.c", help="Shard filename glob")
    ap.add_argument("--json-out", type=Path, help="Optional output JSON report")
    args = ap.parse_args()

    reports = []
    for gd in args.gen_dirs:
        rep = analyze_dir(gd, shard_glob=args.glob)
        reports.append(rep)
        x87_note = "global_X87_LOCAL=UNSAFE(PIT-062)" if rep["x87_non_leaf_or_branched_functions"] > 0 else "global_X87_LOCAL=candidate"
        print(
            f"ok    analyze_liveness[{rep['target']}] (heuristic candidates, unproven): "
            f"leaf={rep['leaf_functions']}/{rep['total_functions']} ({rep['leaf_pct']}%), "
            f"dead_FLAGS_IN_candidates={rep['flags_in_dead_candidates']}/{rep['flags_in_total']} "
            f"({rep['flags_in_dead_candidate_pct']}%), "
            f"FLAGS_OUT={rep['flags_out_total']}, "
            f"x87_funcs={rep['x87_functions']} "
            f"(straight_leaf_candidates={rep['x87_leaf_balanced_candidates']}, {x87_note})"
        )

    if args.json_out:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(reports, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
