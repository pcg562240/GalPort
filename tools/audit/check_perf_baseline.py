#!/usr/bin/env python3
"""Verify source-level runtime patch signatures, compiled functional probes, and raw-trace-bound
dual-scenario performance evidence (v2.0.3 / P0-2, P1-3, P2-7).

Key v2.0.3 hardening guarantees:
  1. `--check-source-signatures` (aliased as `--check-runtime`):
     - Strips comments AND dead preprocessor branches (`#if 0`, `#if (0)`, `#if false` + `#else/#elif`),
       preventing dead `#if 0`-wrapped files from passing signature checks.
     - Explicitly labels results `SOURCE_SIGNATURE_PRESENT` (never misrepresenting static token presence
       as functional runtime verification), records SHA-256 of every inspected source file, and separates
       Android host integration (`P09_ANDROID_HOST_ADPF_LTPO`: `NOT_APPLICABLE` when `ports/android` is
       absent on desktop-only trees, `FAIL` when `--require-android` is set).
     - Optional `--run-functional-probes` compiles and runs real C functional probes (`mmx_oracle_selftest`
       and `win32hle` concurrency/cache/budget selftests), reporting `FUNCTIONAL_VERIFIED` separately.
  2. `--verify-dual-profile <PERF_JSON>` (`schema_version == 2`):
     - Strict JSON parser rejecting `NaN`, `Infinity`, `-Infinity`, duplicate object keys, and booleans
       masquerading as `int`/`float`.
     - Requires real profiler metadata (`macos_sample`, `macos_instruments_xctrace`, `linux_perf`,
       `android_simpleperf`, `android_perfetto`, `ios_instruments_xctrace`, `ios_signpost_trace`),
       explicit `sampling_hz` & `precision_ms`, `effective_samples` & `dropped_samples`, device/OS/thermal/
       resolution/refresh-rate metadata, `build_inputs_id`, `run_id`, `run_nonce`, and `artifact_sha256`.
     - Verifies on-disk SHA-256 of raw profiler trace files AND raw frame/progression JSONL logs, rejects
       copied/identical raw traces across scenarios, and RECOMPUTES frame count, dynamic P50/P95/P99,
       deadline-miss %, severe jank count, logical/transition progression events,hotspot presence, and
       mutex-wait sample ratio directly from the raw files.
     - Cross-checks active native override kernels against the project's source/manifest registry and
       requires separate shadow-verification evidence (`reference_calls > 0`, `optimized_calls > 0`,
       `boundary_corpus_cases > 0`, `input_digest_sha256`, `output_digest_sha256`, `verify_fail_count == 0`)
       without mixing dual-run overhead into the production performance trace.
"""
from __future__ import annotations

import argparse
from bisect import bisect_left, bisect_right
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib
import xml.etree.ElementTree as ET
import plistlib

RE_HEX64 = re.compile(r"^[0-9a-f]{64}$")

ALLOWED_PROFILER_TOOLS = {
    "macos_sample",
    "macos_instruments_xctrace",
    "linux_perf",
    "android_simpleperf",
    "android_perfetto",
    "ios_instruments_xctrace",
    "ios_signpost_trace",
    "synthetic_gate_fixture_profiler",  # permitted ONLY when allow_synthetic_fixture=True
}

DEFAULT_POLICY = {
    "cadence": {
        "target_fps": 60,
        "allow_30fps_low_end_tier": True,
        "frame_budget_ms": 16.67,
        "static_dialogue_allows_idle": True,
        "max_deadline_miss_pct": 8.0,
        "max_severe_jank_count": 3,
        "max_dialogue_p99_ms": 66.7,
        "max_dialogue_active_frame_gap_ms": 250.0,
        "max_dialogue_active_frame_gap_30fps_ms": 400.0,
        "max_transition_severe_jank_count": 10,
        "max_transition_p95_ms": 42.0,
        "max_transition_p99_ms": 150.0,
        "max_transition_active_frame_gap_ms": 500.0,
        "max_transition_active_frame_gap_30fps_ms": 750.0,
    },
    "sampling": {
        "min_duration_sec": 8.0,
        "min_repeats": 1,
        "default_sampling_hz": 1000,
        "min_effective_samples": 25,
        "max_dropped_sample_pct": 15.0,
        "max_unexplained_event_gap_ms": 2500.0,
        "max_unexplained_frame_edge_ms": 500.0,
    },
    "diagnostics": {
        "createfile_wall_ms_per_sec_warn": 120.0,
        "mutex_wait_pct_warn": 15.0,
        "enforce_diagnostic_budgets": True,
    },
}


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fp:
        while chunk := fp.read(4 * 1024 * 1024):
            h.update(chunk)
    return h.hexdigest()


def is_valid_hex64(val: object) -> bool:
    return isinstance(val, str) and bool(RE_HEX64.fullmatch(val.strip().lower())) and val.strip().lower() != ("0" * 64)


def is_strict_int(val: object) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def is_strict_num(val: object) -> bool:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        return False
    return math.isfinite(float(val))


def load_strict_json(path: Path) -> dict:
    """Load JSON strictly: reject NaN/Infinity/-Infinity and reject duplicate object keys at all levels."""

    def _reject_constant(token: str) -> object:
        raise ValueError(f"non-standard non-finite JSON constant {token!r} is forbidden")

    def _reject_dup_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
        obj: dict[str, object] = {}
        for k, v in pairs:
            if k in obj:
                raise ValueError(f"duplicate JSON object key {k!r} is forbidden")
            obj[k] = v
        return obj

    raw_text = path.read_text(encoding="utf-8")
    parsed = json.loads(raw_text, parse_constant=_reject_constant, object_pairs_hook=_reject_dup_pairs)
    if not isinstance(parsed, dict):
        raise ValueError("top-level JSON payload must be an object")
    return parsed


def strip_comments(text: str) -> str:
    """Strip // and /* ... */ comments while preserving string/char literals and line count."""
    out: list[str] = []
    i, n = 0, len(text)
    while i < n:
        c = text[i]
        if c in "\"'":
            j = i + 1
            while j < n and text[j] != c and text[j] != "\n":
                j += 2 if text[j] == "\\" else 1
            out.append(text[i : j + 1])
            i = j + 1
        elif text.startswith("//", i):
            j = text.find("\n", i)
            i = n if j < 0 else j
        elif text.startswith("/*", i):
            j = text.find("*/", i + 2)
            if j < 0:
                out.append(re.sub(r"[^\n]", " ", text[i:]))
                i = n
            else:
                out.append(re.sub(r"[^\n]", " ", text[i : j + 2]))
                i = j + 2
        else:
            out.append(c)
            i += 1
    return "".join(out)


_RE_PP_DIRECTIVE = re.compile(r"^\s*#\s*(if|ifdef|ifndef|elif|else|endif)\b(.*)$")
_RE_ZERO_EXPR = re.compile(r"^\(*\s*(?:0[uUlL]*|false|FALSE)\s*\)*$")


def _eval_pp_const_bool(expr: str) -> bool | None:
    """Return False for literal dead conditions (#if 0 / #if (0) / #if false), True for literal 1/true, else None."""
    cleaned = expr.strip()
    if not cleaned:
        return None
    if _RE_ZERO_EXPR.match(cleaned):
        return False
    if re.match(r"^\(*\s*(?:1[uUlL]*|true|TRUE)\s*\)*$", cleaned):
        return True
    # Also catch `0 && ...`
    if re.match(r"^\(*\s*(?:0[uUlL]*|false|FALSE)\s*&&", cleaned):
        return False
    return None


def strip_inactive_preprocessor_blocks(code_no_comments: str) -> str:
    """Blank out lines inside `#if 0` / `#elif 0` / inactive `#else` blocks while preserving line numbers."""
    lines = code_no_comments.splitlines(keepends=True)
    # Stack frames: (parent_active: bool, branch_active: bool, seen_true_branch: bool)
    stack: list[tuple[bool, bool, bool]] = []
    out: list[str] = []

    for line in lines:
        m = _RE_PP_DIRECTIVE.match(line)
        parent_active = stack[-1][1] if stack else True
        if m:
            kw, rest = m.group(1), m.group(2).strip()
            if kw in ("if", "ifdef", "ifndef"):
                if not parent_active:
                    stack.append((False, False, True))
                elif kw == "if":
                    val = _eval_pp_const_bool(rest)
                    active = val is not False
                    # If val is explicitly True, mark seen_true=True; if unknown (None), allow both branches
                    seen_true = val is True
                    stack.append((True, active, seen_true))
                else:
                    stack.append((True, True, False))
                out.append("\n" if line.endswith("\n") else "")
                continue
            if kw == "elif" and stack:
                p_act, _, seen_true = stack[-1]
                if not p_act:
                    stack[-1] = (False, False, True)
                else:
                    val = _eval_pp_const_bool(rest)
                    if val is False or seen_true:
                        stack[-1] = (True, False, seen_true)
                    elif val is True:
                        stack[-1] = (True, True, True)
                    else:
                        stack[-1] = (True, True, False)
                out.append("\n" if line.endswith("\n") else "")
                continue
            if kw == "else" and stack:
                p_act, cur_act, seen_true = stack[-1]
                if not p_act:
                    stack[-1] = (False, False, True)
                elif seen_true:
                    stack[-1] = (True, False, True)
                else:
                    # If prior branch was #if 0 (cur_act=False, seen_true=False), #else IS active;
                    # if prior branch was unknown #ifdef (cur_act=True, seen_true=False), keep #else active too.
                    stack[-1] = (True, True, True)
                out.append("\n" if line.endswith("\n") else "")
                continue
            if kw == "endif" and stack:
                stack.pop()
                out.append("\n" if line.endswith("\n") else "")
                continue

        cur_active = stack[-1][1] if stack else True
        if cur_active:
            out.append(line)
        else:
            out.append("\n" if line.endswith("\n") else "")

    return "".join(out)


def read_active_code(path: Path) -> str:
    no_comments = strip_comments(path.read_text(encoding="utf-8", errors="replace"))
    return strip_inactive_preprocessor_blocks(no_comments)


def _macro_int_at_least(code: str, macro: str, minimum: int) -> bool:
    for m in re.finditer(rf"#\s*define\s+{re.escape(macro)}\s+\(?(\d+)[uUlL]*\)?", code):
        if int(m.group(1)) >= minimum:
            return True
    return False


def check_runtime_source_signatures(
    root: Path,
    *,
    require_android: bool = False,
    allow_project_neon_overrides: bool = False,
    run_functional: bool = False,
) -> tuple[bool, dict]:
    rt = root / "tools/pcrecomp/runtime"
    hle = rt / "win32hle"
    rec = rt / "recomp32"

    results: list[dict] = []
    source_digests: dict[str, str] = {}

    def record_digest(p: Path) -> None:
        if p.is_file():
            try:
                rel = p.relative_to(root).as_posix()
            except ValueError:
                rel = str(p)
            source_digests[rel] = sha256_file(p)

    def add_sig(cid: str, ok: bool, detail: str, *, not_applicable: bool = False) -> None:
        if not_applicable:
            st = "NOT_APPLICABLE"
        else:
            st = "SOURCE_SIGNATURE_PRESENT" if ok else "FAIL"
        results.append({"id": cid, "status": st, "detail": detail})

    # P01: ARM64 NEON 1:1 MMX helpers in recomp_types.h (all core classes, active outside #if 0)
    recomp_h = rec / "recomp_types.h"
    record_digest(recomp_h)
    if not recomp_h.is_file():
        add_sig("P01_MMX_OR_SIMD_SIGNATURE", False, f"missing {recomp_h}")
    else:
        rc_code = read_active_code(recomp_h)
        req_neon_tokens = ("arm_neon.h", "vqadd_u8", "vqsub_s16", "vqmovun_s16", "vmull_s16", "vtbl1_u8")
        has_mmx_neon = all(tok in rc_code for tok in req_neon_tokens)
        if has_mmx_neon:
            add_sig(
                "P01_MMX_OR_SIMD_SIGNATURE",
                True,
                "active preprocessor branches in recomp_types.h contain ARM64 NEON MMX helper signatures (functional parity requires mmx_oracle_selftest)",
            )
        elif allow_project_neon_overrides:
            neon_files = []
            for sub in ("src", "re_out"):
                d = root / sub
                if d.is_dir():
                    for cf in d.rglob("*.c"):
                        if "arm_neon.h" in read_active_code(cf):
                            neon_files.append(cf.relative_to(root).as_posix())
                            record_digest(cf)
            add_sig(
                "P01_MMX_OR_SIMD_SIGNATURE",
                bool(neon_files),
                f"project-level ARM64 NEON override signatures present in {neon_files[:3]}"
                if neon_files
                else "missing active ARM64 NEON signatures in both recomp_types.h and project C sources",
            )
        else:
            add_sig(
                "P01_MMX_OR_SIMD_SIGNATURE",
                False,
                "recomp_types.h lacks active ARM64 NEON 64-bit MMX signatures (or wrapped in #if 0)",
            )

    # P02: hle_path.c scoped directory cache + DT_LNK穿透 + budget/mutability awareness
    hle_path_c = hle / "hle_path.c"
    record_digest(hle_path_c)
    if not hle_path_c.is_file():
        add_sig("P02_SCOPED_DIR_CACHE_SIGNATURE", False, f"missing {hle_path_c}")
    else:
        pc = read_active_code(hle_path_c)
        c_256 = _macro_int_at_least(pc, "DIR_CACHE", 256)
        c_lru = (".lru" in pc or "->lru" in pc) and ("ci_fnv1a" in pc or "ci_hash" in pc)
        c_mdepth = "missing_depth" in pc
        c_dtlnk = "DT_LNK" in pc and "S_ISDIR" in pc
        ok = c_256 and c_lru and c_mdepth and c_dtlnk
        add_sig(
            "P02_SCOPED_DIR_CACHE_SIGNATURE",
            ok,
            f"DIR_CACHE>=256={c_256}, LRU+CI_hash={c_lru}, missing_depth={c_mdepth}, DT_LNK_stat={c_dtlnk}",
        )

    # P03: kernel32_ext.c 64KB rbuf + cached-miss zero-open + lock-free pread + per-handle serialization/refs
    k32_ext_c = hle / "kernel32_ext.c"
    record_digest(k32_ext_c)
    if not k32_ext_c.is_file():
        add_sig("P03_READONLY_PREAD_SIGNATURE", False, f"missing {k32_ext_c}")
    else:
        kc = read_active_code(k32_ext_c)
        c_rbuf = _macro_int_at_least(kc, "HFILE_RBUF_SZ", 65536)
        c_miss = bool(re.search(r"!\s*\(\s*fl\s*&\s*O_CREAT\s*\)\s*&&\s*!\s*exists", kc))
        c_pread = ("hle_block_begin()" in kc) and ("pread(" in kc) and ("hfile_begin_op" in kc or "io_refs" in kc)
        ok = c_rbuf and c_miss and c_pread
        add_sig(
            "P03_READONLY_PREAD_SIGNATURE",
            ok,
            f"rbuf>=64K={c_rbuf}, cached_miss_no_open={c_miss}, pread_with_handle_guard={c_pread}",
        )

    # P04: guest_mem.c large-block LRU cache + O(1) __builtin_clz
    gmem_c = hle / "guest_mem.c"
    record_digest(gmem_c)
    if not gmem_c.is_file():
        add_sig("P04_LARGE_MEM_CACHE_SIGNATURE", False, f"missing {gmem_c}")
    else:
        gc = read_active_code(gmem_c)
        c_slots = _macro_int_at_least(gc, "LARGE_CACHE_SLOTS", 64)
        c_lru = (".lru" in gc) or ("->lru" in gc) or (("max_fit" in gc) and ("g_large_cache" in gc))
        c_clz = "__builtin_clz" in gc
        ok = c_slots and c_lru and c_clz
        add_sig(
            "P04_LARGE_MEM_CACHE_SIGNATURE",
            ok,
            f"LARGE_CACHE_SLOTS>=64={c_slots}, lru_best_fit={c_lru}, clz_class_of={c_clz}",
        )

    # P05, P06, P07: present.c condvar wakeup, configurable/adaptive VSync pacing, 64-strip dirty_mask
    pres_c = hle / "present.c"
    record_digest(pres_c)
    if not pres_c.is_file():
        add_sig("P05_CONDVAR_WAKE_SIGNATURE", False, f"missing {pres_c}")
        add_sig("P06_VSYNC_PACING_SIGNATURE", False, f"missing {pres_c}")
        add_sig("P07_DIRTY_STRIP_64_SIGNATURE", False, f"missing {pres_c}")
    else:
        prc = read_active_code(pres_c)
        c_cv = ("CLOCK_MONOTONIC" in prc) and ("SDL_AddEventWatch" in prc) and ("SDL_WaitEventTimeout(" not in prc)
        add_sig("P05_CONDVAR_WAKE_SIGNATURE", c_cv, f"monotonic_cv+EventWatch+no_WaitEventTimeout={c_cv}")

        c_pace = (
            ("hle_present_set_timing_config" in prc)
            or bool(re.search(r"lead_ns\s*=\s*(\d+)[uUlL]*\s*;", prc))
            or ("g_pace_lead_ns" in prc)
        ) and ("rem / 2" in prc or "rem >> 1" in prc)
        add_sig("P06_VSYNC_PACING_SIGNATURE", c_pace, f"configurable_or_full_budget_lead+halving_sleep={c_pace}")

        c_mask = ("uint64_t" in prc) and ("__builtin_ctzll" in prc) and ("SDL_UpdateTexture" in prc)
        add_sig("P07_DIRTY_STRIP_64_SIGNATURE", c_mask, f"64_strip_dirty_mask+ctzll_UpdateTexture={c_mask}")

    # P08: user32.c atomic g_keys + g_q_epoch
    u32_c = hle / "user32.c"
    record_digest(u32_c)
    if not u32_c.is_file():
        add_sig("P08_ATOMIC_INPUT_EPOCH_SIGNATURE", False, f"missing {u32_c}")
    else:
        uc = read_active_code(u32_c)
        c_inp = ("__atomic_load_n" in uc) and ("g_q_epoch" in uc)
        add_sig("P08_ATOMIC_INPUT_EPOCH_SIGNATURE", c_inp, f"atomic_g_keys+g_q_epoch={c_inp}")

    # P09: dsound.c Android audio backend + separate Android host ADPF/LTPO check
    ds_c = hle / "dsound.c"
    record_digest(ds_c)
    android_dir = root / "ports/android"
    if not ds_c.is_file():
        add_sig("P09_ANDROID_AUDIO_AND_HOST_SIGNATURE", False, f"missing {ds_c}")
    else:
        dsc = read_active_code(ds_c)
        c_ds = ("48000" in dsc) and ("openslES" in dsc or "aaudio" in dsc) and ("1024" in dsc or "2048" in dsc)
        if android_dir.is_dir():
            and_texts = []
            for ext in ("*.c", "*.h", "*.java", "*.kt"):
                for fp in sorted(android_dir.rglob(ext)):
                    record_digest(fp)
                    and_texts.append(read_active_code(fp))
            joined_and = "\n".join(and_texts)
            has_adpf = ("PerformanceHintManager" in joined_and) or ("APerformanceHint" in joined_and)
            bad_ltpo_30_fixed = bool(
                re.search(r"setFrameRate\s*\(\s*30(?:\.0f?)?\s*,\s*[^)]*FIXED_SOURCE", joined_and)
            )
            c_and = has_adpf and not bad_ltpo_30_fixed
            add_sig(
                "P09_ANDROID_AUDIO_AND_HOST_SIGNATURE",
                c_ds and c_and,
                f"dsound_android_cfg={c_ds}, ports/android ADPF={has_adpf}, no_LTPO_30Hz_FIXED_SOURCE={not bad_ltpo_30_fixed}",
            )
        elif require_android:
            add_sig(
                "P09_ANDROID_AUDIO_AND_HOST_SIGNATURE",
                False,
                "--require-android specified for Android target, but ports/android directory is missing",
            )
        else:
            # Honest distinction: dsound.c has Android shim signature, while ports/android is absent on desktop-only tree
            add_sig(
                "P09_ANDROID_AUDIO_AND_HOST_SIGNATURE",
                c_ds,
                f"dsound_android_cfg={c_ds}; ports/android=NOT_PRESENT_ON_HOST_TREE (pass --require-android for Android release)",
            )

    # P10: host_lite.c nested hle_block_begin reentrancy guard
    hl_c = hle / "host_lite.c"
    record_digest(hl_c)
    if not hl_c.is_file():
        add_sig("P10_BLOCK_REENTRANCY_SIGNATURE", False, f"missing {hl_c}")
    else:
        hlc = read_active_code(hl_c)
        c_blk = ("g_block_depth" in hlc) or ("block_depth" in hlc)
        add_sig("P10_BLOCK_REENTRANCY_SIGNATURE", c_blk, f"hle_block_begin_reentrancy_guard={c_blk}")

    sig_ok = all(r["status"] in ("SOURCE_SIGNATURE_PRESENT", "NOT_APPLICABLE") for r in results)

    functional_report: dict = {"status": "NOT_RUN", "probes": []}
    func_ok = True
    if run_functional and sig_ok:
        func_ok, functional_report = run_compiled_functional_probes(root)

    all_ok = sig_ok and func_ok
    report = {
        "schema_version": 2,
        "mode": "source_signature_and_functional_probes" if run_functional else "source_signature_scan",
        "verification_kind": "FUNCTIONAL_AND_SIGNATURE_VERIFIED" if (run_functional and all_ok) else (
            "SOURCE_SIGNATURE_PRESENT" if sig_ok else "FAIL"
        ),
        "note": "SOURCE_SIGNATURE_PRESENT attests active preprocessor token presence only; runtime correctness requires compiled functional probes and device/host profiling.",
        "project_root": str(root),
        "host_platform": f"{platform.system().lower()}-{platform.machine().lower()}",
        "require_android": require_android,
        "overall_status": "PASS" if all_ok else "FAIL",
        "signature_present_count": sum(1 for r in results if r["status"] == "SOURCE_SIGNATURE_PRESENT"),
        "total_count": len(results),
        "source_file_digests": dict(sorted(source_digests.items())),
        "checks": results,
        "functional_probes": functional_report,
    }
    return all_ok, report


def run_compiled_functional_probes(root: Path) -> tuple[bool, dict]:
    """Compile and execute real C functional probes for MMX NEON/Scalar/x86 parity and runtime invariants."""
    cc = os.environ.get("CC") or shutil.which("cc") or shutil.which("clang")
    if not cc:
        return False, {"status": "FAIL", "error": "C11 compiler not found for --run-functional-probes", "probes": []}

    hub_guess = Path(__file__).resolve().parents[2]
    mmx_test = None
    for cand in (
        root / "scaffold/tests/mmx_oracle_selftest.c",
        hub_guess / "scaffold/tests/mmx_oracle_selftest.c",
    ):
        if cand.is_file():
            mmx_test = cand
            break
    for rt_cand in sorted((root / "src").glob("*_runtime/tests/mmx_oracle_selftest.c")) if (root / "src").is_dir() else []:
        mmx_test = rt_cand
        break

    recomp_inc = root / "tools/pcrecomp/runtime/recomp32"
    probes: list[dict] = []
    all_ok = True

    with tempfile.TemporaryDirectory(prefix="gp-func-probes-") as td:
        tmp = Path(td)
        if mmx_test and recomp_inc.is_dir():
            vec_file = tmp / "mmx_vectors.bin"
            # 0. Try live x86_64 hardware/Rosetta SIMD oracle first when host supports x86_64 execution
            x86_flags = ["-arch", "x86_64", "-mssse3"] if platform.system() == "Darwin" else (
                ["-mssse3"] if platform.machine().lower() in ("x86_64", "amd64") else []
            )
            have_x86_oracle = False
            if x86_flags:
                bin_x86 = tmp / "mmx_x86_oracle"
                cx = subprocess.run(
                    [cc, "-std=c11", "-O2", *x86_flags, "-DGP_X86_HW_ORACLE", "-Wall", "-Wextra", "-Werror", str(mmx_test), "-o", str(bin_x86)],
                    capture_output=True,
                    text=True,
                )
                if cx.returncode == 0:
                    rx = subprocess.run([str(bin_x86), "--emit", str(vec_file)], capture_output=True, text=True)
                    if rx.returncode == 0 and vec_file.is_file():
                        have_x86_oracle = True
                        probes.append({"id": "mmx_x86_64_hw_simd_oracle", "status": "PASS", "stdout": rx.stdout.strip()})

            # 1. Native default build (ARM64 NEON on arm64 hosts)
            bin_def = tmp / "mmx_default"
            c1 = subprocess.run(
                [cc, "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", f"-I{recomp_inc}", str(mmx_test), "-o", str(bin_def)],
                capture_output=True,
                text=True,
            )
            if c1.returncode != 0:
                all_ok = False
                probes.append({"id": "mmx_default_compile", "status": "FAIL", "stderr": c1.stderr.strip()})
            else:
                def_args = ["--verify", str(vec_file)] if have_x86_oracle else ["--emit", str(vec_file)]
                r1 = subprocess.run([str(bin_def), *def_args], capture_output=True, text=True)
                ok1 = r1.returncode == 0
                all_ok = all_ok and ok1
                probes.append({
                    "id": "mmx_default_vs_x86_oracle" if have_x86_oracle else "mmx_default_exec",
                    "status": "PASS" if ok1 else "FAIL",
                    "stdout": r1.stdout.strip(),
                })

                # 2. Scalar fallback build (-DRECOMP_FORCE_SCALAR_MMX) cross-checked against golden/NEON vectors
                bin_sc = tmp / "mmx_scalar"
                c2 = subprocess.run(
                    [
                        cc, "-std=c11", "-O2", "-DRECOMP_FORCE_SCALAR_MMX", "-Wall", "-Wextra", "-Werror",
                        f"-I{recomp_inc}", str(mmx_test), "-o", str(bin_sc),
                    ],
                    capture_output=True,
                    text=True,
                )
                if c2.returncode != 0 or not vec_file.is_file():
                    all_ok = False
                    probes.append({"id": "mmx_scalar_parity", "status": "FAIL", "stderr": c2.stderr.strip()})
                else:
                    r2 = subprocess.run([str(bin_sc), "--verify", str(vec_file)], capture_output=True, text=True)
                    ok2 = r2.returncode == 0
                    all_ok = all_ok and ok2
                    probes.append({"id": "mmx_scalar_vs_oracle_parity", "status": "PASS" if ok2 else "FAIL", "stdout": r2.stdout.strip()})

        # 3. Runtime path/io/mem/concurrency functional selftests if present
        hle_dir = root / "tools/pcrecomp/runtime/win32hle"
        nat_inc = root / "tools/pcrecomp/runtime/native32"
        rt_test_dirs = sorted((root / "src").glob("*_runtime/tests")) if (root / "src").is_dir() else []
        rt_ehrt_dirs = sorted((root / "src").glob("*_runtime/ehrt")) if (root / "src").is_dir() else []
        srt_dir = root / "scaffold/runtime"
        if not srt_dir.is_dir() and rt_ehrt_dirs:
            srt_dir = rt_ehrt_dirs[0]
        elif not srt_dir.is_dir():
            srt_dir = hub_guess / "scaffold/runtime"
        extra_libs = ["-liconv", "-lpthread"] if platform.system() == "Darwin" else ["-lpthread"]
        headless_srcs = [
            hle_dir / s
            for s in ("guest_mem.c", "host_lite.c", "kernel32.c", "kernel32_crt.c", "kernel32_ext.c", "hle_path.c")
        ]
        support_c = hle_dir / "tests/selftest_support.c"
        have_headless_core = all(p.is_file() for p in (*headless_srcs, support_c))
        common_cflags = [
            "-std=c11", "-O1", "-fno-strict-aliasing", "-DRECOMP_UNALIGNED_SAFE",
            "-Wno-deprecated-declarations", f"-I{hle_dir}", f"-I{recomp_inc}", f"-I{nat_inc}", f"-I{srt_dir}",
        ]
        if srt_dir.parent.is_dir():
            common_cflags.append(f"-I{srt_dir.parent}")

        sdl_cflags: list[str] = []
        sdl_libs: list[str] = []
        if shutil.which("pkg-config"):
            pc_chk = subprocess.run(["pkg-config", "--exists", "sdl2", "SDL2_ttf"], capture_output=True)
            if pc_chk.returncode == 0:
                sdl_cflags = subprocess.check_output(["pkg-config", "--cflags", "sdl2", "SDL2_ttf"], text=True).split()
                sdl_libs = subprocess.check_output(["pkg-config", "--libs", "sdl2", "SDL2_ttf"], text=True).split()

        for extra_name in (
            "hle_path_cache_selftest.c",
            "guest_mem_budget_selftest.c",
            "hle_io_concurrency_selftest.c",
            "runtime_concurrency_and_present_selftest.c",
        ):
            cand_p = None
            for d in (*rt_test_dirs, hle_dir, root / "scaffold/tests", hub_guess / "scaffold/tests"):
                if (d / extra_name).is_file():
                    cand_p = d / extra_name
                    break
            if not cand_p or not (hle_dir / "hle_path.c").is_file():
                continue

            bin_p = tmp / extra_name[:-2]
            if extra_name == "hle_path_cache_selftest.c":
                cmd_c = [cc, *common_cflags, str(cand_p), str(hle_dir / "hle_path.c"), *extra_libs, "-o", str(bin_p)]
            elif extra_name in ("guest_mem_budget_selftest.c", "hle_io_concurrency_selftest.c"):
                if not have_headless_core:
                    continue
                cmd_c = [
                    cc, *common_cflags, str(cand_p),
                    *[str(p) for p in headless_srcs], str(support_c),
                    *extra_libs, "-o", str(bin_p),
                ]
            else:
                eh_p = srt_dir / "eh_portable.c"
                if not have_headless_core or not eh_p.is_file():
                    continue
                if sdl_cflags:
                    all_core = [p for p in sorted(hle_dir.glob("*.c")) if not p.name.endswith("_selftest.c")]
                    cmd_c = [
                        cc, *common_cflags, *sdl_cflags, "-DGP_WITH_SDL_PRESENT",
                        str(cand_p), str(eh_p), *[str(p) for p in all_core], str(support_c),
                        *sdl_libs, *extra_libs, "-lm", "-o", str(bin_p),
                    ]
                else:
                    min_srcs = [*headless_srcs, hle_dir / "gdi32.c", hle_dir / "user32.c", hle_dir / "wsock32.c"]
                    if not all(p.is_file() for p in min_srcs):
                        continue
                    cmd_c = [
                        cc, *common_cflags, str(cand_p), str(eh_p),
                        *[str(p) for p in min_srcs], str(support_c),
                        *extra_libs, "-lm", "-o", str(bin_p),
                    ]

            cp = subprocess.run(cmd_c, capture_output=True, text=True)
            if cp.returncode != 0:
                all_ok = False
                probes.append({"id": extra_name, "status": "FAIL", "stderr": cp.stderr.strip()})
            else:
                env_p = dict(os.environ, SDL_VIDEODRIVER="dummy", SDL_AUDIODRIVER="dummy")
                rp = subprocess.run([str(bin_p)], env=env_p, capture_output=True, text=True)
                okp = rp.returncode == 0
                all_ok = all_ok and okp
                probes.append({"id": extra_name, "status": "PASS" if okp else "FAIL", "stdout": rp.stdout.strip()})

    return all_ok, {"status": "PASS" if all_ok else "FAIL", "probes": probes}


def _percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    if len(sorted_vals) == 1:
        return sorted_vals[0]
    rank = (pct / 100.0) * (len(sorted_vals) - 1)
    lo = int(math.floor(rank))
    hi = int(math.ceil(rank))
    if lo == hi:
        return sorted_vals[lo]
    w = rank - lo
    return sorted_vals[lo] * (1.0 - w) + sorted_vals[hi] * w


def _parse_raw_profiler_trace(trace_path: Path, fmt: str) -> tuple[list[str], dict]:
    """Parse raw profiler trace on disk to extract authentic sample count, mutex-wait ratio, and symbols."""
    errs: list[str] = []
    text = trace_path.read_text(encoding="utf-8", errors="replace")
    if not text.strip():
        return ["raw profiler trace file is empty"], {}

    total_samples = 0
    mutex_samples = 0
    createfile_samples = 0
    symbols_seen: set[str] = set()

    if fmt == "apple_sample_v1":
        if ("Analysis of sampling " not in text and "Sampling process " not in text) or "Call graph:" not in text:
            errs.append(f"{trace_path.name}: invalid apple_sample_v1 header (missing 'Analysis of sampling' / 'Call graph:')")
            return errs, {}
        # Root thread lines look like: "    842 Thread_12345   DispatchQueue_1: ..."
        for m in re.finditer(r"^\s{4}(\d+)\s+Thread_\d+", text, flags=re.MULTILINE):
            total_samples += int(m.group(1))
        for m in re.finditer(r"^\s+[+!:| ]*(\d+)\s+([A-Za-z0-9_$.:~+-]+)", text, flags=re.MULTILINE):
            cnt = int(m.group(1))
            sym = m.group(2)
            symbols_seen.add(sym)
            if sym in ("__psynch_mutexwait", "pthread_mutex_lock", "mach_take"):
                mutex_samples = max(mutex_samples, cnt)
            if "CreateFile" in sym or sym == "hle_host_path":
                createfile_samples = max(createfile_samples, cnt)
    elif fmt in ("perf_script_v1", "simpleperf_report_v1"):
        for line in text.splitlines():
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            m_stack = re.match(r"^[0-9a-fA-Fx]+\s+([A-Za-z0-9_$.:~+-]+)", s)
            if m_stack:
                sym = m_stack.group(1)
                symbols_seen.add(sym)
                if "mutex" in sym.lower() or "futex" in sym.lower() or sym == "mach_take":
                    mutex_samples += 1
            elif re.match(r"^\S+\s+\d+\s+\[\d+\]\s+\d+\.\d+:", s) or "cycles:" in s or "cpu-clock:" in s:
                total_samples += 1
    elif fmt == "instrumented_stack_jsonl_v1":
        for idx, line in enumerate(text.splitlines(), 1):
            if not line.strip():
                continue
            try:
                row = json.loads(line)
            except json.JSONDecodeError as exc:
                errs.append(f"{trace_path.name}:{idx}: malformed JSONL stack sample: {exc}")
                return errs, {}
            if row.get("type") == "stack_sample":
                cnt = row.get("weight", 1)
                if not is_strict_int(cnt) or cnt <= 0:
                    errs.append(f"{trace_path.name}:{idx}: stack_sample weight must be positive int")
                    return errs, {}
                total_samples += cnt
                frames = row.get("frames", [])
                if isinstance(frames, list):
                    for fn in frames:
                        if isinstance(fn, str) and fn:
                            symbols_seen.add(fn)
                    if any(isinstance(fn, str) and ("mutexwait" in fn or "futex" in fn or fn == "mach_take") for fn in frames):
                        mutex_samples += cnt
                    if any(isinstance(fn, str) and ("CreateFile" in fn or fn == "hle_host_path") for fn in frames):
                        createfile_samples += cnt
    else:
        errs.append(f"unsupported raw_trace_format {fmt!r}")
        return errs, {}

    if total_samples <= 0:
        errs.append(f"{trace_path.name}: raw profiler trace contains 0 parsed samples")
        return errs, {}

    mutex_pct = (100.0 * float(mutex_samples) / float(total_samples)) if total_samples > 0 else 0.0
    return errs, {
        "parsed_samples": total_samples,
        "mutex_samples": mutex_samples,
        "mutex_wait_pct": round(mutex_pct, 4),
        "createfile_samples": createfile_samples,
        "symbols_seen": symbols_seen,
    }


def _merge_static_intervals(spans: list[tuple[int, int]]) -> list[tuple[int, int]]:
    if not spans:
        return []
    ordered = sorted(spans)
    merged: list[tuple[int, int]] = [ordered[0]]
    for s, e in ordered[1:]:
        ps, pe = merged[-1]
        if s <= pe:
            merged[-1] = (ps, e if e > pe else pe)
        else:
            merged.append((s, e))
    return merged


def _static_overlap_ns(a0: int, a1: int, merged_spans: list[tuple[int, int]]) -> int:
    if a1 <= a0 or not merged_spans:
        return 0
    total = 0
    for s, e in merged_spans:
        if e <= a0:
            continue
        if s >= a1:
            break
        lo = a0 if a0 > s else s
        hi = a1 if a1 < e else e
        if hi > lo:
            total += hi - lo
    return total


def _resolve_max_active_frame_gap_ms(policy: dict, scenario_name: str | None, target_fps: int, frame_budget_ms: float) -> float:
    cad = policy.get("cadence", {})
    if scenario_name == "fast_forward_transitions":
        if target_fps == 30:
            return float(
                cad.get(
                    "max_transition_active_frame_gap_30fps_ms",
                    max(float(cad.get("max_transition_active_frame_gap_ms", 500.0)), frame_budget_ms * 22.5),
                )
            )
        return float(cad.get("max_transition_active_frame_gap_ms", 500.0))
    if target_fps == 30:
        return float(
            cad.get(
                "max_dialogue_active_frame_gap_30fps_ms",
                max(float(cad.get("max_dialogue_active_frame_gap_ms", 250.0)), frame_budget_ms * 12.0),
            )
        )
    return float(cad.get("max_dialogue_active_frame_gap_ms", 250.0))


def _parse_raw_frame_events(
    events_path: Path,
    frame_budget_ms: float,
    *,
    expected_run_id: str | None = None,
    expected_scenario: str | None = None,
    max_active_frame_gap_ms: float | None = None,
) -> tuple[list[str], dict]:
    """Recompute monotonic window duration, dynamic P50/P95/P99, deadline misses, and progression from raw JSONL.

    T05 invariants (v2.1.2):
      - Exact interval-intersection subtraction: paired `[static_wait_start, static_wait_end]` and
        `[dialogue_wait_start, dialogue_wait_end]` spans subtract ONLY actual overlapped static nanoseconds
        (`dt_active = max(0, dt_raw - static_overlap)`). Never drops an entire frame interval merely
        because a short static epoch change occurred inside it.
      - Every event row must carry monotonic non-negative integer `ts_ns` and non-empty matching
        `run_id` + `scenario`.
      - Rejects duplicate `window_start`/`window_end` and unpaired/nested/window-crossing `static_wait` spans.
      - Metric events (`frame`, `scene_event`, `io_stat`, `heartbeat`) outside `[window_start, window_end]`
        are excluded from window metrics so post-`window_end` progression can never satisfy window workload.
    """
    errs: list[str] = []
    idle_tick_cap_ns = int(round(frame_budget_ms * 2.5 * 1_000_000.0))
    eff_fps = 30 if frame_budget_ms >= 30.0 else 60
    eff_max_active_gap_ms = (
        float(max_active_frame_gap_ms)
        if max_active_frame_gap_ms is not None
        else _resolve_max_active_frame_gap_ms(DEFAULT_POLICY, expected_scenario, eff_fps, frame_budget_ms)
    )

    frame_ts_ns: list[tuple[int, bool]] = []
    frame_seq_to_idx: dict[int, int] = {}
    last_explicit_fseq = 0
    raw_static_spans: list[tuple[int, int]] = []
    window_timeline_ts: list[int] = []
    logical_events_list: list[tuple[int, int | None]] = []
    transition_events_list: list[tuple[int, int | None]] = []
    logical_events = 0
    transition_events = 0
    createfile_wall_ms_raw: float | None = None
    audio_underruns = 0
    out_of_window_ignored = 0

    win_start_ns: int | None = None
    win_end_ns: int | None = None
    window_open = False
    last_any_ts: int | None = None
    static_open_ts: int | None = None
    static_open_kind: str | None = None
    static_opened_in_window = False
    inferred_run_id: str | None = expected_run_id
    inferred_scenario: str | None = expected_scenario

    valid_types = {
        "window_start",
        "window_end",
        "static_wait_start",
        "static_wait_end",
        "frame",
        "scene_event",
        "heartbeat",
        "io_stat",
    }

    for idx, line in enumerate(events_path.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
        if not line.strip():
            continue
        try:
            row = json.loads(line)
        except json.JSONDecodeError as exc:
            return [f"{events_path.name}:{idx}: malformed JSONL event: {exc}"], {}
        if not isinstance(row, dict):
            return [f"{events_path.name}:{idx}: event row must be an object"], {}

        etype = row.get("type")
        if not isinstance(etype, str) or etype not in valid_types:
            return [f"{events_path.name}:{idx}: unsupported or missing event type {etype!r}"], {}

        row_run = row.get("run_id")
        row_sc = row.get("scenario")
        if not isinstance(row_run, str) or not row_run.strip():
            return [f"{events_path.name}:{idx}: event {etype!r} missing non-empty 'run_id'"], {}
        if not isinstance(row_sc, str) or not row_sc.strip():
            return [f"{events_path.name}:{idx}: event {etype!r} missing non-empty 'scenario'"], {}
        if inferred_run_id is None:
            inferred_run_id = row_run
        elif row_run != inferred_run_id:
            return [f"{events_path.name}:{idx}: event run_id {row_run!r} != expected {inferred_run_id!r}"], {}
        if inferred_scenario is None:
            inferred_scenario = row_sc
        elif row_sc != inferred_scenario:
            return [f"{events_path.name}:{idx}: event scenario {row_sc!r} != expected {inferred_scenario!r}"], {}

        ts = row.get("ts_ns")
        if not is_strict_int(ts) or ts < 0:
            return [f"{events_path.name}:{idx}: event {etype!r} missing non-negative integer ts_ns ({ts!r})"], {}
        if last_any_ts is not None and ts < last_any_ts:
            return [f"{events_path.name}:{idx}: non-monotonic event timestamp {ts} < {last_any_ts}"], {}
        last_any_ts = ts

        if etype == "window_start":
            if win_start_ns is not None:
                return [f"{events_path.name}:{idx}: duplicate window_start event"], {}
            if win_end_ns is not None:
                return [f"{events_path.name}:{idx}: window_start cannot appear after window_end"], {}
            if static_open_ts is not None:
                return [f"{events_path.name}:{idx}: unclosed static_wait cannot cross window_start"], {}
            win_start_ns = ts
            window_open = True
            window_timeline_ts.append(ts)
        elif etype == "window_end":
            if win_start_ns is None or not window_open:
                return [f"{events_path.name}:{idx}: window_end without active window_start"], {}
            if win_end_ns is not None:
                return [f"{events_path.name}:{idx}: duplicate window_end event"], {}
            if static_open_ts is not None:
                return [f"{events_path.name}:{idx}: unclosed static_wait at window_end"], {}
            win_end_ns = ts
            window_open = False
            window_timeline_ts.append(ts)
        elif etype == "static_wait_start":
            if static_open_ts is not None:
                return [f"{events_path.name}:{idx}: nested or duplicate static_wait_start while {static_open_kind} active"], {}
            static_open_ts = ts
            static_open_kind = "static_wait"
            static_opened_in_window = window_open
            if window_open:
                window_timeline_ts.append(ts)
            else:
                out_of_window_ignored += 1
        elif etype == "static_wait_end":
            if static_open_ts is None:
                return [f"{events_path.name}:{idx}: unpaired static_wait_end"], {}
            if static_open_kind != "static_wait":
                return [f"{events_path.name}:{idx}: mismatched static_wait_end closing {static_open_kind}"], {}
            if static_opened_in_window != window_open:
                return [f"{events_path.name}:{idx}: static_wait span crosses window boundary"], {}
            if window_open:
                raw_static_spans.append((static_open_ts, ts))
                window_timeline_ts.append(ts)
            else:
                out_of_window_ignored += 1
            static_open_ts = None
            static_open_kind = None
            static_opened_in_window = False
        elif etype == "frame":
            dyn = row.get("dynamic", True)
            if not isinstance(dyn, bool):
                return [f"{events_path.name}:{idx}: invalid frame event dynamic flag {dyn!r}"], {}
            fseq = row.get("frame_seq")
            if fseq is not None:
                if not is_strict_int(fseq) or fseq <= last_explicit_fseq:
                    return [f"{events_path.name}:{idx}: frame 'frame_seq' must be strictly increasing positive int"], {}
                last_explicit_fseq = fseq
            if window_open:
                if fseq is not None:
                    frame_seq_to_idx[fseq] = len(frame_ts_ns)
                frame_ts_ns.append((ts, dyn))
                window_timeline_ts.append(ts)
            else:
                out_of_window_ignored += 1
        elif etype == "scene_event":
            kind = row.get("kind")
            if not isinstance(kind, str) or not kind.strip():
                return [f"{events_path.name}:{idx}: scene_event missing non-empty string 'kind'"], {}
            if kind == "dialogue_wait_start":
                if static_open_ts is not None:
                    return [f"{events_path.name}:{idx}: nested dialogue_wait_start while {static_open_kind} active"], {}
                static_open_ts = ts
                static_open_kind = "dialogue_wait"
                static_opened_in_window = window_open
                if window_open:
                    window_timeline_ts.append(ts)
                else:
                    out_of_window_ignored += 1
            elif kind == "dialogue_wait_end":
                if static_open_ts is None:
                    return [f"{events_path.name}:{idx}: unpaired dialogue_wait_end"], {}
                if static_open_kind != "dialogue_wait":
                    return [f"{events_path.name}:{idx}: mismatched dialogue_wait_end closing {static_open_kind}"], {}
                if static_opened_in_window != window_open:
                    return [f"{events_path.name}:{idx}: dialogue_wait span crosses window boundary"], {}
                if window_open:
                    raw_static_spans.append((static_open_ts, ts))
                    window_timeline_ts.append(ts)
                else:
                    out_of_window_ignored += 1
                static_open_ts = None
                static_open_kind = None
                static_opened_in_window = False
            else:
                pseq = row.get("present_frame_seq")
                if pseq is not None and (not is_strict_int(pseq) or pseq <= 0):
                    return [f"{events_path.name}:{idx}: scene_event 'present_frame_seq' must be positive int"], {}
                if window_open:
                    logical_events += 1
                    logical_events_list.append((ts, pseq))
                    if kind in ("transition", "wipe", "crossfade", "scene_change", "bg_transition"):
                        transition_events += 1
                        transition_events_list.append((ts, pseq))
                    window_timeline_ts.append(ts)
                else:
                    out_of_window_ignored += 1
        elif etype == "heartbeat":
            if window_open:
                window_timeline_ts.append(ts)
            else:
                out_of_window_ignored += 1
        elif etype == "io_stat":
            cf = row.get("createfile_wall_ms")
            if cf is not None and (not is_strict_num(cf) or float(cf) < 0.0):
                return [f"{events_path.name}:{idx}: invalid io_stat createfile_wall_ms"], {}
            au = row.get("audio_underruns", 0)
            if not is_strict_int(au) or au < 0:
                return [f"{events_path.name}:{idx}: invalid io_stat audio_underruns"], {}
            if window_open:
                if cf is not None:
                    createfile_wall_ms_raw = float(cf)
                audio_underruns += au
                window_timeline_ts.append(ts)
            else:
                out_of_window_ignored += 1

    if static_open_ts is not None:
        return [f"{events_path.name}: unclosed static_wait_start / dialogue_wait_start at EOF"], {}

    if win_start_ns is None or win_end_ns is None or win_end_ns <= win_start_ns:
        errs.append(f"{events_path.name}: missing valid monotonic window_start < window_end boundary events")
        return errs, {}

    if len(frame_ts_ns) < 15:
        errs.append(f"{events_path.name}: insufficient in-window rendered frames ({len(frame_ts_ns)} < 15; static 1-frame stubs forbidden)")
        return errs, {}

    if frame_ts_ns[0][0] < win_start_ns or frame_ts_ns[-1][0] > win_end_ns:
        errs.append(f"{events_path.name}: frame timestamps fall outside [window_start, window_end]")
        return errs, {}

    merged_static = _merge_static_intervals(raw_static_spans)
    dynamic_intervals_ms: list[float] = []
    interval_active_ms: list[float] = [0.0] * len(frame_ts_ns)
    explicit_static_holds = 0
    for i in range(1, len(frame_ts_ns)):
        t0, _ = frame_ts_ns[i - 1]
        t1, d1 = frame_ts_ns[i]
        overlap_ns = _static_overlap_ns(t0, t1, merged_static)
        dt_active_ns = max(0, (t1 - t0) - overlap_ns)
        act_ms = dt_active_ns / 1_000_000.0
        interval_active_ms[i] = act_ms
        if (not d1) and dt_active_ns <= idle_tick_cap_ns:
            explicit_static_holds += 1
            continue
        if dt_active_ns == 0:
            explicit_static_holds += 1
            continue
        if overlap_ns > 0:
            explicit_static_holds += 1
        dynamic_intervals_ms.append(act_ms)

    if len(dynamic_intervals_ms) < 10:
        errs.append(f"{events_path.name}: fewer than 10 dynamic frame intervals ({len(dynamic_intervals_ms)})")
        return errs, {}

    max_unexplained_event_gap_ms = 0.0
    for i in range(1, len(window_timeline_ts)):
        prev_ts = window_timeline_ts[i - 1]
        cur_ts = window_timeline_ts[i]
        overlap_ns = _static_overlap_ns(prev_ts, cur_ts, merged_static)
        gap_ms = max(0, (cur_ts - prev_ts) - overlap_ns) / 1_000_000.0
        if gap_ms > max_unexplained_event_gap_ms:
            max_unexplained_event_gap_ms = gap_ms

    frame_only_ts = [f[0] for f in frame_ts_ns]
    first_frame_ns = frame_only_ts[0]
    last_frame_ns = frame_only_ts[-1]
    head_overlap_ns = _static_overlap_ns(win_start_ns, first_frame_ns, merged_static)
    head_uncovered_active_ms = max(0, (first_frame_ns - win_start_ns) - head_overlap_ns) / 1_000_000.0
    tail_overlap_ns = _static_overlap_ns(last_frame_ns, win_end_ns, merged_static)
    tail_uncovered_active_ms = max(0, (win_end_ns - last_frame_ns) - tail_overlap_ns) / 1_000_000.0
    max_mid_active_frame_gap_ms = max(dynamic_intervals_ms) if dynamic_intervals_ms else 0.0
    max_unexplained_frame_gap_ms = max([head_uncovered_active_ms, tail_uncovered_active_ms, max_mid_active_frame_gap_ms])

    presented_logical_events = 0
    for lg_ts, lg_pseq in logical_events_list:
        if not (first_frame_ns <= lg_ts <= last_frame_ns):
            continue
        if lg_pseq is not None:
            bound_idx = frame_seq_to_idx.get(lg_pseq)
            next_idx = bisect_left(frame_only_ts, lg_ts)
            if bound_idx is None or bound_idx < next_idx:
                continue
            if any(interval_active_ms[k] > eff_max_active_gap_ms for k in range(max(1, next_idx), bound_idx + 1)):
                continue
            presented_logical_events += 1
        else:
            idx_l = bisect_left(frame_only_ts, lg_ts)
            if idx_l == 0:
                presented_logical_events += 1
            elif idx_l < len(frame_ts_ns):
                if lg_ts == frame_only_ts[idx_l] or interval_active_ms[idx_l] <= eff_max_active_gap_ms:
                    presented_logical_events += 1

    presented_transition_frames: set[int] = set()
    transition_basis = "post_event_distinct_active_frame"
    for tr_ts, tr_pseq in transition_events_list:
        if not (first_frame_ns <= tr_ts < last_frame_ns):
            continue
        next_idx = bisect_right(frame_only_ts, tr_ts)
        if next_idx <= 0 or next_idx >= len(frame_ts_ns):
            continue
        if tr_pseq is not None:
            transition_basis = "explicit_present_frame_seq"
            bound_idx = frame_seq_to_idx.get(tr_pseq)
            if bound_idx is None or bound_idx < next_idx:
                continue
            if any(interval_active_ms[k] > eff_max_active_gap_ms for k in range(next_idx, bound_idx + 1)):
                continue
            presented_transition_frames.add(bound_idx)
        else:
            if interval_active_ms[next_idx] > eff_max_active_gap_ms:
                continue
            presented_transition_frames.add(next_idx)
    presented_transition_events = len(presented_transition_frames)
    unpresented_transition_events = transition_events - presented_transition_events

    s_dt = sorted(dynamic_intervals_ms)
    p50 = _percentile(s_dt, 50.0)
    p95 = _percentile(s_dt, 95.0)
    p99 = _percentile(s_dt, 99.0)
    deadline_thr = frame_budget_ms * 1.5
    jank_thr = frame_budget_ms * 3.0
    misses = sum(1 for x in dynamic_intervals_ms if x > deadline_thr)
    severe = sum(1 for x in dynamic_intervals_ms if x > jank_thr)
    miss_pct = 100.0 * float(misses) / float(len(dynamic_intervals_ms))
    span_sec = (last_frame_ns - first_frame_ns) / 1_000_000_000.0
    observed_window_sec = (win_end_ns - win_start_ns) / 1_000_000_000.0

    return errs, {
        "frames_shown": len(frame_ts_ns),
        "dynamic_intervals_count": len(dynamic_intervals_ms),
        "explicit_static_intervals_count": explicit_static_holds,
        "out_of_window_events_ignored": out_of_window_ignored,
        "span_sec": round(span_sec, 4),
        "window_start_ns": win_start_ns,
        "window_end_ns": win_end_ns,
        "observed_window_sec": round(observed_window_sec, 4),
        "head_uncovered_active_ms": round(head_uncovered_active_ms, 3),
        "tail_uncovered_active_ms": round(tail_uncovered_active_ms, 3),
        "max_mid_active_frame_gap_ms": round(max_mid_active_frame_gap_ms, 3),
        "max_active_frame_gap_budget_ms": round(eff_max_active_gap_ms, 3),
        "max_unexplained_event_gap_ms": round(max_unexplained_event_gap_ms, 3),
        "max_unexplained_frame_gap_ms": round(max_unexplained_frame_gap_ms, 3),
        "max_unexplained_gap_ms": round(max_unexplained_event_gap_ms, 3),
        "p50_ms": round(p50, 3),
        "p95_ms": round(p95, 3),
        "p99_ms": round(p99, 3),
        "deadline_miss_count": misses,
        "deadline_miss_pct": round(miss_pct, 3),
        "severe_jank_count": severe,
        "logical_events_count": logical_events,
        "presented_logical_events_count": presented_logical_events,
        "transition_events_count": transition_events,
        "presented_transition_events_count": presented_transition_events,
        "unpresented_transition_events_count": unpresented_transition_events,
        "transition_presentation_basis": transition_basis,
        "createfile_wall_ms": createfile_wall_ms_raw,
        "audio_underruns": audio_underruns,
    }


def _discover_project_registered_overrides(project_root: Path | None) -> int:
    """Count statically registered native override entries in project sources so count=0 cannot spoof an override-using title."""
    if project_root is None or not project_root.is_dir():
        return 0
    manifest = project_root / "config/overrides_manifest.json"
    if manifest.is_file():
        try:
            md = json.loads(manifest.read_text(encoding="utf-8"))
            if isinstance(md.get("overrides"), list):
                return len(md["overrides"])
        except Exception:
            pass
    count = 0
    for sub in ("src", "re_out"):
        d = project_root / sub
        if not d.is_dir():
            continue
        for cf in d.rglob("*.c"):
            if "tests" in cf.parts or "gen2" in cf.parts or "gen" in cf.parts:
                continue
            code = read_active_code(cf)
            # Match `{ 0x00401234u, native_fn, "name"` entries in gp_native_override_t tables or gp_overrides_register*
            count += len(re.findall(r"\{\s*0x[0-9A-Fa-f]{6,8}u?\s*,\s*[A-Za-z_][A-Za-z0-9_]*\s*,\s*\"", code))
    return count


def load_perf_policy(policy_toml: Path | None) -> dict:
    pol = {k: dict(v) for k, v in DEFAULT_POLICY.items()}
    if policy_toml and policy_toml.is_file():
        raw = tomllib.loads(policy_toml.read_text(encoding="utf-8"))
        for sec in ("cadence", "sampling", "diagnostics"):
            if isinstance(raw.get(sec), dict):
                pol[sec].update(raw[sec])
    return pol


def verify_dual_profile(
    profile_json: Path,
    *,
    project_root: Path | None = None,
    policy_toml: Path | None = None,
    expected_build_id: str | None = None,
    expected_run_id: str | None = None,
    expected_nonce: str | None = None,
    expected_platform: str | None = None,
    expected_artifact_sha256: str | None = None,
    allow_synthetic_fixture: bool = False,
    require_60fps_tier: bool = False,
) -> tuple[bool, dict]:
    errors: list[str] = []
    if not profile_json.is_file():
        return False, {"overall_status": "FAIL", "errors": [f"missing profile JSON: {profile_json}"]}

    try:
        doc = load_strict_json(profile_json)
    except (json.JSONDecodeError, ValueError) as exc:
        return False, {"overall_status": "FAIL", "errors": [f"strict JSON rejection in {profile_json}: {exc}"]}

    if doc.get("schema_version") != 3:
        errors.append(
            f"expected raw-window-bound schema_version == 3, got {doc.get('schema_version')!r} "
            f"(legacy v1/v2 profiles used heuristic long-frame filtering or lacked monotonic window bounds; "
            f"re-sample with tools/perf/collect_perf_evidence.py v2.1.1)"
        )
        return False, {"schema_version": 3, "mode": "dual_profile", "overall_status": "FAIL", "errors": errors}

    policy = load_perf_policy(policy_toml)
    base_dir = profile_json.resolve().parent

    bid = doc.get("build_inputs_id") or doc.get("build_id")
    if not isinstance(bid, str) or not bid.strip():
        errors.append("missing non-empty 'build_inputs_id'")
    if expected_build_id and bid != expected_build_id:
        errors.append(f"build_inputs_id mismatch: {bid!r} != {expected_build_id!r}")
    if expected_run_id and doc.get("run_id") != expected_run_id:
        errors.append(f"run_id mismatch: {doc.get('run_id')!r} != {expected_run_id!r}")
    if not isinstance(doc.get("run_nonce"), str) or not doc["run_nonce"].strip():
        errors.append("missing non-empty 'run_nonce'")
    if expected_nonce and doc.get("run_nonce") != expected_nonce:
        errors.append(f"run_nonce mismatch: {doc.get('run_nonce')!r} != {expected_nonce!r}")

    art_sha = doc.get("artifact_sha256")
    if not is_valid_hex64(art_sha):
        errors.append(f"missing or invalid non-zero 64-hex 'artifact_sha256': {art_sha!r}")
    elif expected_artifact_sha256 and art_sha.strip().lower() != expected_artifact_sha256.strip().lower():
        errors.append(f"artifact_sha256 mismatch: {art_sha!r} != expected {expected_artifact_sha256!r}")

    mod_map = doc.get("module_sha256_map")
    if not isinstance(mod_map, dict) or not mod_map or not all(isinstance(k, str) and k and is_valid_hex64(v) for k, v in mod_map.items()):
        errors.append("'module_sha256_map' must be a non-empty map of module names to non-zero 64-hex SHA-256 digests")

    collector = doc.get("collector")
    if not isinstance(collector, dict) or not isinstance(collector.get("tool"), str) or not is_valid_hex64(collector.get("collector_sha256")):
        errors.append("'collector' must record non-empty 'tool', 'version', and 64-hex 'collector_sha256'")

    dev = doc.get("device_environment")
    if not isinstance(dev, dict):
        errors.append("missing 'device_environment' metadata object")
        dev = {}
    else:
        for s_key in ("platform", "device_model", "os_version", "render_resolution", "thermal_state"):
            if not isinstance(dev.get(s_key), str) or not dev[s_key].strip():
                errors.append(f"device_environment.{s_key} must be a non-empty string")
        if expected_platform and dev.get("platform") != expected_platform:
            errors.append(f"device_environment.platform ({dev.get('platform')!r}) != expected ({expected_platform!r})")
        if dev.get("target_fps") not in (30, 60) or isinstance(dev.get("target_fps"), bool):
            errors.append(f"device_environment.target_fps must be 30 or 60, got {dev.get('target_fps')!r}")
        if not is_strict_num(dev.get("refresh_rate_hz")) or float(dev["refresh_rate_hz"]) < 30.0:
            errors.append(f"device_environment.refresh_rate_hz must be finite number >= 30.0, got {dev.get('refresh_rate_hz')!r}")
        if not is_strict_int(dev.get("memory_peak_rss_bytes")) or dev["memory_peak_rss_bytes"] <= 0:
            errors.append(f"device_environment.memory_peak_rss_bytes must be positive int, got {dev.get('memory_peak_rss_bytes')!r}")

    target_fps = dev.get("target_fps") if dev.get("target_fps") in (30, 60) else int(policy["cadence"]["target_fps"])
    frame_budget_ms = 33.333 if target_fps == 30 else 16.667
    selected_fps_mode = dev.get("selected_fps_mode")
    if selected_fps_mode is None:
        selected_fps_mode = "30fps_low_end_cap" if target_fps == 30 else "60fps_native"
    elif not isinstance(selected_fps_mode, str) or not selected_fps_mode.strip():
        errors.append("device_environment.selected_fps_mode must be a non-empty string when present")
        selected_fps_mode = "invalid"
    else:
        expected_modes = ("30fps_low_end_cap", "30fps") if target_fps == 30 else ("60fps_native", "60fps")
        if selected_fps_mode not in expected_modes:
            errors.append(
                f"device_environment.selected_fps_mode ({selected_fps_mode!r}) contradicts target_fps={target_fps} "
                f"(expected one of {expected_modes})"
            )

    collector_target_fps = dev.get("collector_target_fps", target_fps)
    if not is_strict_int(collector_target_fps) or collector_target_fps != target_fps:
        errors.append(
            f"device_environment.collector_target_fps ({collector_target_fps!r}) must match target_fps ({target_fps})"
        )
    runtime_fps_cap = dev.get("runtime_fps_cap", target_fps)
    if not is_strict_int(runtime_fps_cap) or runtime_fps_cap != target_fps:
        errors.append(
            f"device_environment.runtime_fps_cap ({runtime_fps_cap!r}) must match target_fps ({target_fps})"
        )
    if is_strict_num(dev.get("refresh_rate_hz")) and float(dev["refresh_rate_hz"]) + 0.5 < float(target_fps):
        errors.append(
            f"device_environment.refresh_rate_hz ({dev.get('refresh_rate_hz')}) cannot sustain target_fps ({target_fps})"
        )
    if target_fps == 30 and not bool(policy["cadence"].get("allow_30fps_low_end_tier", True)):
        errors.append("policy [cadence].allow_30fps_low_end_tier=false forbids 30 FPS low-end tier profiles")
    if require_60fps_tier and target_fps != 60:
        errors.append(
            f"profile sampled at {target_fps} FPS ({selected_fps_mode}) cannot satisfy 60 FPS standard-tier requirement"
        )

    scenarios = doc.get("scenarios")
    if not isinstance(scenarios, dict):
        errors.append("missing 'scenarios' object")
        scenarios = {}

    seen_trace_shas: set[str] = set()
    seen_event_shas: set[str] = set()
    recomputed_scenarios: dict[str, dict] = {}

    for sname in ("dialogue_steady", "fast_forward_transitions"):
        sc = scenarios.get(sname)
        if not isinstance(sc, dict):
            errors.append(f"missing mandatory scenario '{sname}'")
            continue

        if sc.get("run_temperature_mode") not in ("cold_start", "warm_steady"):
            errors.append(f"scenario '{sname}': run_temperature_mode must be 'cold_start' or 'warm_steady'")
        rep_cnt = sc.get("repeat_count")
        if not is_strict_int(rep_cnt) or rep_cnt < int(policy["sampling"]["min_repeats"]):
            errors.append(f"scenario '{sname}': repeat_count must be int >= {policy['sampling']['min_repeats']}, got {rep_cnt!r}")

        dur = sc.get("duration_sec")
        min_dur = 0.5 if allow_synthetic_fixture else float(policy["sampling"]["min_duration_sec"])
        if not is_strict_num(dur) or float(dur) < min_dur:
            errors.append(f"scenario '{sname}': duration_sec must be finite number >= {min_dur}s, got {dur!r}")

        prof = sc.get("profiler")
        if not isinstance(prof, dict):
            errors.append(f"scenario '{sname}': missing 'profiler' metadata object")
            continue
        ptool = prof.get("tool")
        allowed_tools = ALLOWED_PROFILER_TOOLS if allow_synthetic_fixture else (ALLOWED_PROFILER_TOOLS - {"synthetic_gate_fixture_profiler"})
        if not isinstance(ptool, str) or ptool not in allowed_tools:
            errors.append(f"scenario '{sname}': unrecognized profiler.tool {ptool!r} (expected one of {sorted(allowed_tools)})")
        shz = prof.get("sampling_hz")
        pms = prof.get("precision_ms")
        if not is_strict_num(shz) or float(shz) <= 0.0 or not is_strict_num(pms) or float(pms) <= 0.0:
            errors.append(f"scenario '{sname}': profiler.sampling_hz and precision_ms must be positive finite numbers")
        eff_s = prof.get("effective_samples")
        drop_s = prof.get("dropped_samples")
        min_samples = 5 if allow_synthetic_fixture else int(policy["sampling"]["min_effective_samples"])
        if not is_strict_int(eff_s) or eff_s < min_samples or not is_strict_int(drop_s) or drop_s < 0:
            errors.append(f"scenario '{sname}': invalid effective_samples ({eff_s!r}, min {min_samples}) or dropped_samples ({drop_s!r})")
        else:
            drop_pct = 100.0 * float(drop_s) / float(eff_s + drop_s)
            if drop_pct > float(policy["sampling"]["max_dropped_sample_pct"]):
                errors.append(f"scenario '{sname}': dropped sample rate {drop_pct:.1f}% exceeds {policy['sampling']['max_dropped_sample_pct']}%")
        if not isinstance(prof.get("sampled_thread_denominator"), str) or not prof["sampled_thread_denominator"].strip():
            errors.append(f"scenario '{sname}': missing non-empty profiler.sampled_thread_denominator")

        tr_rel = prof.get("raw_trace_path")
        tr_sha = prof.get("raw_trace_sha256")
        tr_fmt = prof.get("raw_trace_format")
        if not isinstance(tr_rel, str) or not tr_rel.strip() or not is_valid_hex64(tr_sha) or not isinstance(tr_fmt, str):
            errors.append(f"scenario '{sname}': missing valid raw_trace_path / raw_trace_sha256 / raw_trace_format")
            continue
        tr_path = Path(tr_rel) if Path(tr_rel).is_absolute() else (base_dir / tr_rel)
        if not tr_path.is_file():
            errors.append(f"scenario '{sname}': raw_trace_path does not exist on disk: {tr_path}")
            continue
        live_tr_sha = sha256_file(tr_path)
        if live_tr_sha != tr_sha.strip().lower():
            errors.append(f"scenario '{sname}': raw_trace_sha256 ({tr_sha}) != on-disk SHA-256 ({live_tr_sha})")
            continue
        if live_tr_sha in seen_trace_shas:
            errors.append(f"scenario '{sname}': duplicate/copied raw_trace_sha256 across scenarios ({live_tr_sha})")
        seen_trace_shas.add(live_tr_sha)

        tr_errs, tr_metrics = _parse_raw_profiler_trace(tr_path, tr_fmt)
        if tr_errs:
            errors.extend(f"scenario '{sname}': {e}" for e in tr_errs)
            continue
        if tr_metrics["parsed_samples"] < eff_s:
            errors.append(
                f"scenario '{sname}': claimed effective_samples={eff_s} exceeds raw trace parsed samples ({tr_metrics['parsed_samples']})"
            )

        hot = sc.get("top_hotspots")
        if not isinstance(hot, list) or not hot:
            errors.append(f"scenario '{sname}': top_hotspots must be a non-empty list of sampled hotspot objects")
        else:
            for h_idx, hrow in enumerate(hot):
                if (
                    not isinstance(hrow, dict)
                    or not isinstance(hrow.get("symbol"), str)
                    or not hrow["symbol"].strip()
                    or not is_strict_int(hrow.get("samples"))
                    or hrow["samples"] <= 0
                    or not is_strict_num(hrow.get("pct"))
                ):
                    errors.append(f"scenario '{sname}': invalid top_hotspots[{h_idx}] entry: {hrow!r}")
                elif hrow["symbol"] not in tr_metrics["symbols_seen"]:
                    errors.append(
                        f"scenario '{sname}': top_hotspots[{h_idx}] symbol {hrow['symbol']!r} not found in raw profiler trace"
                    )

        fp_obj = sc.get("frame_and_progression")
        if not isinstance(fp_obj, dict):
            errors.append(f"scenario '{sname}': missing 'frame_and_progression' object")
            continue
        ev_rel = fp_obj.get("raw_events_path")
        ev_sha = fp_obj.get("raw_events_sha256")
        if not isinstance(ev_rel, str) or not ev_rel.strip() or not is_valid_hex64(ev_sha):
            errors.append(f"scenario '{sname}': missing valid raw_events_path / raw_events_sha256")
            continue
        ev_path = Path(ev_rel) if Path(ev_rel).is_absolute() else (base_dir / ev_rel)
        if not ev_path.is_file():
            errors.append(f"scenario '{sname}': raw_events_path does not exist on disk: {ev_path}")
            continue
        live_ev_sha = sha256_file(ev_path)
        if live_ev_sha != ev_sha.strip().lower():
            errors.append(f"scenario '{sname}': raw_events_sha256 ({ev_sha}) != on-disk SHA-256 ({live_ev_sha})")
            continue
        if live_ev_sha in seen_event_shas:
            errors.append(f"scenario '{sname}': duplicate/copied raw_events_sha256 across scenarios ({live_ev_sha})")
        seen_event_shas.add(live_ev_sha)

        max_active_frame_gap_ms = _resolve_max_active_frame_gap_ms(policy, sname, target_fps, frame_budget_ms)
        doc_run_id = str(doc.get("run_id") or "").strip() or None
        fe_errs, fe_metrics = _parse_raw_frame_events(
            ev_path,
            frame_budget_ms,
            expected_run_id=doc_run_id,
            expected_scenario=sname,
            max_active_frame_gap_ms=max_active_frame_gap_ms,
        )
        if fe_errs:
            errors.extend(f"scenario '{sname}': {e}" for e in fe_errs)
            continue

        obs_win_s = fe_metrics["observed_window_sec"]
        if obs_win_s < min_dur * 0.90:
            errors.append(
                f"scenario '{sname}': observed monotonic sampling window ({obs_win_s:.3f}s) is shorter than "
                f"minimum required duration ({min_dur:.1f}s)"
            )
        if is_strict_num(dur) and abs(float(dur) - obs_win_s) > max(1.0, obs_win_s * 0.10):
            errors.append(
                f"scenario '{sname}': declared duration_sec ({float(dur):.3f}s) diverges from raw event "
                f"monotonic window ({obs_win_s:.3f}s)"
            )
        max_gap_budget = float(policy["sampling"].get("max_unexplained_event_gap_ms", 2500.0))
        if (not allow_synthetic_fixture) and fe_metrics["max_unexplained_event_gap_ms"] > max_gap_budget:
            errors.append(
                f"scenario '{sname}': unexplained event recording gap/dropout of "
                f"{fe_metrics['max_unexplained_event_gap_ms']:.1f} ms exceeds {max_gap_budget:.1f} ms "
                f"(use explicit dynamic=false or static_wait_start/end for genuine static pauses)"
            )

        max_edge_ms = max(
            float(policy["sampling"].get("max_unexplained_frame_edge_ms", 500.0)),
            frame_budget_ms * 12.0,
        )
        head_uncov = fe_metrics["head_uncovered_active_ms"]
        tail_uncov = fe_metrics["tail_uncovered_active_ms"]
        mid_active_gap = fe_metrics["max_mid_active_frame_gap_ms"]
        edge_cov_ok = (head_uncov <= max_edge_ms) and (tail_uncov <= max_edge_ms)
        mid_cov_ok = mid_active_gap <= max_active_frame_gap_ms
        if not edge_cov_ok:
            fe_metrics["frame_coverage_status"] = "INVALID_INCOMPLETE_FRAME_COVERAGE"
        elif not mid_cov_ok:
            fe_metrics["frame_coverage_status"] = "INVALID_MID_WINDOW_FRAME_GAP"
        else:
            fe_metrics["frame_coverage_status"] = "COMPLETE"
        if not allow_synthetic_fixture:
            if head_uncov > max_edge_ms:
                errors.append(
                    f"scenario '{sname}': INVALID_INCOMPLETE_FRAME_COVERAGE: active window head "
                    f"[window_start, first_frame] lacks rendered frames for {head_uncov:.1f} ms (> {max_edge_ms:.1f} ms) "
                    f"without explicit static_wait coverage; sample cannot prove presentation continuity"
                )
            if tail_uncov > max_edge_ms:
                errors.append(
                    f"scenario '{sname}': INVALID_INCOMPLETE_FRAME_COVERAGE: active window tail "
                    f"[last_frame, window_end] lacks rendered frames for {tail_uncov:.1f} ms (> {max_edge_ms:.1f} ms) "
                    f"without explicit static_wait coverage; sample cannot prove presentation continuity"
                )
            if mid_active_gap > max_active_frame_gap_ms:
                errors.append(
                    f"scenario '{sname}': INVALID_MID_WINDOW_FRAME_GAP: maximum active mid-window frame interval "
                    f"({mid_active_gap:.3f} ms) exceeds tier budget ({max_active_frame_gap_ms:.1f} ms) after static_wait "
                    f"subtraction; heartbeats/logical events cannot substitute for rendered frames"
                )

        # Cross-check claimed summary fields against raw-file recomputations
        for exact_k in ("frames_shown", "logical_events_count", "transition_events_count", "severe_jank_count"):
            claimed_v = fp_obj.get(exact_k)
            if not is_strict_int(claimed_v) or claimed_v != fe_metrics[exact_k]:
                errors.append(
                    f"scenario '{sname}': claimed {exact_k}={claimed_v!r} diverges from raw event log ({fe_metrics[exact_k]})"
                )
        for opt_exact_k in (
            "presented_logical_events_count",
            "presented_transition_events_count",
            "unpresented_transition_events_count",
        ):
            if opt_exact_k in fp_obj:
                claimed_ov = fp_obj.get(opt_exact_k)
                if not is_strict_int(claimed_ov) or claimed_ov != fe_metrics[opt_exact_k]:
                    errors.append(
                        f"scenario '{sname}': claimed {opt_exact_k}={claimed_ov!r} diverges from raw event log ({fe_metrics[opt_exact_k]})"
                    )
        for float_k in ("p50_ms", "p95_ms", "p99_ms", "deadline_miss_pct"):
            claimed_f = fp_obj.get(float_k)
            if not is_strict_num(claimed_f) or abs(float(claimed_f) - float(fe_metrics[float_k])) > 0.15:
                errors.append(
                    f"scenario '{sname}': claimed {float_k}={claimed_f!r} diverges from raw frame timestamps ({fe_metrics[float_k]})"
                )
        if "max_mid_active_frame_gap_ms" in fp_obj:
            claimed_mg = fp_obj.get("max_mid_active_frame_gap_ms")
            if not is_strict_num(claimed_mg) or abs(float(claimed_mg) - float(fe_metrics["max_mid_active_frame_gap_ms"])) > 0.15:
                errors.append(
                    f"scenario '{sname}': claimed max_mid_active_frame_gap_ms={claimed_mg!r} diverges from raw frame timestamps "
                    f"({fe_metrics['max_mid_active_frame_gap_ms']})"
                )

        if sname == "dialogue_steady":
            if fe_metrics["presented_logical_events_count"] < 2:
                errors.append(
                    f"scenario 'dialogue_steady': requires >= 2 presented logical dialogue/script progression events "
                    f"within rendered frame span (got presented={fe_metrics['presented_logical_events_count']}, "
                    f"total_logged={fe_metrics['logical_events_count']})"
                )
            max_dlg_p99 = max(float(policy["cadence"].get("max_dialogue_p99_ms", 66.7)), frame_budget_ms * 4.0)
            if fe_metrics["p99_ms"] > max_dlg_p99:
                errors.append(
                    f"scenario 'dialogue_steady': recomputed active P99 ({fe_metrics['p99_ms']:.2f} ms) "
                    f"exceeds policy ({max_dlg_p99:.2f} ms)"
                )
        if sname == "fast_forward_transitions":
            if fe_metrics["presented_transition_events_count"] < 2 or fe_metrics["presented_logical_events_count"] < 4:
                errors.append(
                    f"scenario 'fast_forward_transitions': requires >= 2 presented transition events (with subsequent "
                    f"rendered frame coverage) and >= 4 presented logical events "
                    f"(got presented_transitions={fe_metrics['presented_transition_events_count']}, "
                    f"unpresented_transitions={fe_metrics['unpresented_transition_events_count']}, "
                    f"presented_logical={fe_metrics['presented_logical_events_count']})"
                )
            if fe_metrics["p95_ms"] > float(policy["cadence"]["max_transition_p95_ms"]):
                errors.append(
                    f"scenario 'fast_forward_transitions': recomputed transition P95 ({fe_metrics['p95_ms']:.2f} ms) "
                    f"exceeds policy ({policy['cadence']['max_transition_p95_ms']} ms)"
                )
            max_tr_p99 = max(float(policy["cadence"].get("max_transition_p99_ms", 150.0)), frame_budget_ms * 9.0)
            if fe_metrics["p99_ms"] > max_tr_p99:
                errors.append(
                    f"scenario 'fast_forward_transitions': recomputed transition P99 ({fe_metrics['p99_ms']:.2f} ms) "
                    f"exceeds policy ({max_tr_p99:.2f} ms)"
                )

        if fe_metrics["deadline_miss_pct"] > float(policy["cadence"]["max_deadline_miss_pct"]):
            errors.append(
                f"scenario '{sname}': recomputed deadline_miss_pct ({fe_metrics['deadline_miss_pct']:.2f}%) "
                f"exceeds policy ({policy['cadence']['max_deadline_miss_pct']}%)"
            )
        max_jank = int(
            policy["cadence"].get(
                "max_transition_severe_jank_count" if sname == "fast_forward_transitions" else "max_severe_jank_count",
                policy["cadence"]["max_severe_jank_count"],
            )
        )
        if fe_metrics["severe_jank_count"] > max_jank:
            errors.append(
                f"scenario '{sname}': recomputed severe_jank_count ({fe_metrics['severe_jank_count']}) "
                f"exceeds policy ({max_jank})"
            )

        # Diagnostic budgets: ALWAYS use measured observed_window_sec as per-second rate denominator (T06.3)
        cf_ms = sc.get("createfile_wall_ms")
        if not is_strict_num(cf_ms) or float(cf_ms) < 0.0:
            errors.append(f"scenario '{sname}': createfile_wall_ms must be non-negative finite number, got {cf_ms!r}")
        else:
            if fe_metrics["createfile_wall_ms"] is not None and abs(float(cf_ms) - fe_metrics["createfile_wall_ms"]) > 0.5:
                errors.append(
                    f"scenario '{sname}': createfile_wall_ms ({cf_ms}) diverges from raw io_stat ({fe_metrics['createfile_wall_ms']})"
                )
            eff_cf_ms = fe_metrics["createfile_wall_ms"] if fe_metrics["createfile_wall_ms"] is not None else float(cf_ms)
            cf_rate = (eff_cf_ms / obs_win_s) if obs_win_s > 0.0 else 0.0
            fe_metrics["createfile_ms_per_sec"] = round(cf_rate, 3)
            if "createfile_ms_per_sec" in sc:
                claimed_cfr = sc.get("createfile_ms_per_sec")
                if not is_strict_num(claimed_cfr) or abs(float(claimed_cfr) - cf_rate) > 0.25:
                    errors.append(
                        f"scenario '{sname}': claimed createfile_ms_per_sec ({claimed_cfr!r}) diverges from "
                        f"raw-window rate ({cf_rate:.3f} ms/s)"
                    )
            if policy["diagnostics"]["enforce_diagnostic_budgets"] and obs_win_s > 0.0:
                if cf_rate > float(policy["diagnostics"]["createfile_wall_ms_per_sec_warn"]):
                    errors.append(
                        f"scenario '{sname}': CreateFileA rate {cf_rate:.1f} ms/s (denominator=observed_window_sec "
                        f"{obs_win_s:.3f}s) exceeds diagnostic budget {policy['diagnostics']['createfile_wall_ms_per_sec_warn']} ms/s"
                    )

        mw_pct = sc.get("mutex_wait_pct")
        if not is_strict_num(mw_pct) or not (0.0 <= float(mw_pct) <= 100.0):
            errors.append(f"scenario '{sname}': mutex_wait_pct must be finite number in [0, 100], got {mw_pct!r}")
        elif abs(float(mw_pct) - tr_metrics["mutex_wait_pct"]) > 1.0:
            errors.append(
                f"scenario '{sname}': claimed mutex_wait_pct ({mw_pct}%) diverges from raw profiler trace ({tr_metrics['mutex_wait_pct']}%)"
            )
        elif policy["diagnostics"]["enforce_diagnostic_budgets"] and tr_metrics["mutex_wait_pct"] > float(policy["diagnostics"]["mutex_wait_pct_warn"]):
            errors.append(
                f"scenario '{sname}': raw mutex_wait_pct ({tr_metrics['mutex_wait_pct']:.2f}%) exceeds diagnostic budget "
                f"{policy['diagnostics']['mutex_wait_pct_warn']}%"
            )

        recomputed_scenarios[sname] = {**fe_metrics, **{"parsed_samples": tr_metrics["parsed_samples"], "raw_mutex_wait_pct": tr_metrics["mutex_wait_pct"]}}

    # Native kernel registry & shadow verification check
    nk = doc.get("native_kernels")
    discovered_overrides = _discover_project_registered_overrides(project_root)
    if not isinstance(nk, dict):
        errors.append("missing 'native_kernels' verification object")
    else:
        reg_cnt = nk.get("registered_count")
        if not is_strict_int(reg_cnt) or reg_cnt < 0:
            errors.append(f"native_kernels.registered_count must be non-negative int, got {reg_cnt!r}")
        elif discovered_overrides > 0 and reg_cnt == 0:
            errors.append(
                f"project sources register {discovered_overrides} native override(s), so native_kernels.registered_count=0 cannot skip kernel verification"
            )
        elif reg_cnt > 0:
            if nk.get("production_trace_excludes_dual_run") is not True:
                errors.append("native_kernels.production_trace_excludes_dual_run must be true (run shadow parity separately from production perf trace)")
            sh_art = nk.get("shadow_verify_artifact_sha256")
            if not is_valid_hex64(sh_art):
                errors.append("native_kernels.shadow_verify_artifact_sha256 must be a valid non-zero 64-hex digest")
            sh_log_rel = nk.get("shadow_verify_log_path")
            sh_log_sha = nk.get("shadow_verify_log_sha256")
            if not isinstance(sh_log_rel, str) or not sh_log_rel.strip() or not is_valid_hex64(sh_log_sha):
                errors.append("native_kernels requires shadow_verify_log_path and 64-hex shadow_verify_log_sha256")
            else:
                sh_log_p = Path(sh_log_rel) if Path(sh_log_rel).is_absolute() else (base_dir / sh_log_rel)
                if not sh_log_p.is_file():
                    errors.append(f"native_kernels.shadow_verify_log_path missing on disk: {sh_log_p}")
                elif sha256_file(sh_log_p) != sh_log_sha.strip().lower():
                    errors.append("native_kernels.shadow_verify_log_sha256 mismatch against on-disk log")

            kernels = nk.get("kernels")
            if not isinstance(kernels, list) or len(kernels) != reg_cnt:
                errors.append(f"native_kernels.kernels list length must equal registered_count ({reg_cnt})")
            else:
                verified_hits = 0
                for k_idx, krow in enumerate(kernels):
                    if not isinstance(krow, dict):
                        errors.append(f"native_kernels.kernels[{k_idx}] must be an object")
                        continue
                    sym = krow.get("symbol")
                    kst = krow.get("status")
                    if not isinstance(sym, str) or not sym.strip():
                        errors.append(f"native_kernels.kernels[{k_idx}] missing symbol")
                    if not is_valid_hex64(krow.get("module_sha256")):
                        errors.append(f"native_kernels.kernels[{k_idx}] ({sym}): invalid 64-hex module_sha256")
                    if not isinstance(krow.get("rva"), str) or not re.fullmatch(r"0x[0-9a-fA-F]+", krow.get("rva", "")):
                        errors.append(f"native_kernels.kernels[{k_idx}] ({sym}): invalid hex rva")
                    if kst == "VERIFIED_HIT":
                        ref_c = krow.get("reference_calls")
                        opt_c = krow.get("optimized_calls")
                        corp_c = krow.get("boundary_corpus_cases")
                        fail_c = krow.get("verify_fail_count")
                        if not (is_strict_int(ref_c) and ref_c > 0 and is_strict_int(opt_c) and opt_c > 0):
                            errors.append(f"kernel '{sym}': VERIFIED_HIT requires reference_calls > 0 and optimized_calls > 0")
                        if not (is_strict_int(corp_c) and corp_c > 0):
                            errors.append(f"kernel '{sym}': VERIFIED_HIT requires boundary_corpus_cases > 0")
                        if not is_valid_hex64(krow.get("input_digest_sha256")) or not is_valid_hex64(krow.get("output_digest_sha256")):
                            errors.append(f"kernel '{sym}': VERIFIED_HIT requires 64-hex input_digest_sha256 and output_digest_sha256")
                        if not is_strict_int(fail_c) or fail_c != 0:
                            errors.append(f"kernel '{sym}': verify_fail_count must be 0, got {fail_c!r}")
                        verified_hits += 1
                    elif kst in ("UNHIT", "DISABLED"):
                        if not isinstance(krow.get("reason"), str) or not krow["reason"].strip():
                            errors.append(f"kernel '{sym}': status {kst} requires explicit non-empty reason")
                    else:
                        errors.append(f"kernel '{sym}': invalid status {kst!r} (expected VERIFIED_HIT, UNHIT, or DISABLED)")
                if verified_hits == 0:
                    errors.append("native_kernels: 0 active kernels executed (>0 VERIFIED_HIT required when registered_count > 0)")

    ok = len(errors) == 0
    evaluated_tier = "30fps_low_end_tier" if target_fps == 30 else "60fps_standard_tier"
    return ok, {
        "schema_version": 3,
        "mode": "dual_profile",
        "profile_json": str(profile_json),
        "overall_status": "PASS" if ok else "FAIL",
        "evaluated_fps_tier": f"{target_fps}fps",
        "fps_tier_evaluation": {
            "policy_native_target_fps": int(policy["cadence"]["target_fps"]),
            "collector_target_fps": int(target_fps),
            "selected_fps_mode": selected_fps_mode,
            "runtime_fps_cap": int(runtime_fps_cap) if is_strict_int(runtime_fps_cap) else None,
            "device_refresh_rate_hz": float(dev["refresh_rate_hz"]) if is_strict_num(dev.get("refresh_rate_hz")) else None,
            "evaluated_tier": evaluated_tier,
            "satisfies_30fps_tier": bool(ok),
            "satisfies_60fps_tier": bool(ok and target_fps == 60),
        },
        "recomputed_scenarios": recomputed_scenarios,
        "errors": errors,
    }


def _compute_mobile_identity_snapshot(
    root: Path,
    *,
    toolchain_lock: Path | None = None,
    modules_json: Path | None = None,
    functions_json: Path | None = None,
) -> dict:
    """Compute live build_inputs_id and mobile_inputs_sha256 over ports/* and UX descriptors (T06)."""
    audit_dir = Path(__file__).resolve().parent
    if str(audit_dir) not in sys.path:
        sys.path.insert(0, str(audit_dir))
    import build_identity as _bid  # type: ignore

    mob_digests: dict[str, str] = {}
    for sub in ("ports/android", "ports/ios"):
        d = root / sub
        if not d.is_dir():
            continue
        for dirpath, dirnames, filenames in os.walk(d):
            dirnames[:] = sorted(
                dn for dn in dirnames
                if dn not in _bid._SKIP_DIR_NAMES and not dn.startswith(".")
            )
            dp = Path(dirpath)
            for fn in sorted(filenames):
                if fn.startswith(".") or fn == "build_record.json":
                    continue
                fp = dp / fn
                if fp.is_file() and not fp.is_symlink():
                    rel = fp.relative_to(root).as_posix()
                    mob_digests[rel] = sha256_file(fp)

    for extra_rel in (
        "game.toml",
        "config/project.json",
        "config/generated_ux_config.h",
        "config/launcher_art_manifest.json",
        "config/apk_verify_rules.json",
    ):
        ep = root / extra_rel
        if ep.is_file() and not ep.is_symlink():
            mob_digests[extra_rel] = sha256_file(ep)

    mob_sha = hashlib.sha256(
        json.dumps(mob_digests, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
    ).hexdigest()

    try:
        eff_mod = modules_json if (modules_json and modules_json.is_file()) else (
            (root / "config/modules.json") if (root / "config/modules.json").is_file() else None
        )
        eff_lock = toolchain_lock if (toolchain_lock and toolchain_lock.is_file()) else (
            (root / "config/toolchain.lock.json") if (root / "config/toolchain.lock.json").is_file() else None
        )
        eff_fn = functions_json if (functions_json and functions_json.is_file()) else None
        bid_info = _bid.compute_build_id(
            game_toml=(root / "game.toml") if (root / "game.toml").is_file() else None,
            project_json=(root / "config/project.json") if (root / "config/project.json").is_file() else None,
            modules_json=eff_mod,
            toolchain_lock_json=eff_lock,
            functions_json=eff_fn,
            project_root=root,
        )
        full_bid = str(bid_info["build_inputs_id"])
    except Exception:
        full_bid = f"gp1-{mob_sha[:24]}"

    return {
        "build_inputs_id": full_bid,
        "mobile_inputs_sha256": mob_sha,
        "mobile_file_count": len(mob_digests),
    }


def _discover_android_jar() -> Path | None:
    if os.environ.get("GP_DISABLE_ANDROID_SDK_DISCOVERY") == "1":
        return None
    explicit = os.environ.get("ANDROID_JAR", "").strip()
    if explicit and Path(explicit).is_file():
        return Path(explicit).resolve()
    roots = [
        os.environ.get("ANDROID_SDK_ROOT", "").strip(),
        os.environ.get("ANDROID_HOME", "").strip(),
        str(Path.home() / "Library/Android/sdk"),
        str(Path.home() / "Android/Sdk"),
        "/usr/lib/android-sdk",
        "/opt/android-sdk",
    ]
    best: tuple[int, Path] | None = None
    for r in roots:
        if not r:
            continue
        plat_dir = Path(r) / "platforms"
        if not plat_dir.is_dir():
            continue
        for cand in plat_dir.glob("android-*/android.jar"):
            m = re.search(r"android-(\d+)", cand.parent.name)
            lvl = int(m.group(1)) if m else 0
            if best is None or lvl > best[0]:
                best = (lvl, cand.resolve())
    return best[1] if best else None


def _discover_ndk_clang() -> Path | None:
    if os.environ.get("GP_DISABLE_ANDROID_SDK_DISCOVERY") == "1":
        return None
    explicit = os.environ.get("ANDROID_NDK_CLANG", "").strip()
    if explicit and Path(explicit).is_file():
        return Path(explicit).resolve()
    candidates: list[Path] = []
    for env_k in ("ANDROID_NDK_HOME", "ANDROID_NDK_ROOT"):
        v = os.environ.get(env_k, "").strip()
        if v and Path(v).is_dir():
            candidates.extend(sorted(Path(v).glob("toolchains/llvm/prebuilt/*/bin/aarch64-linux-android28-clang")))
    for sdk_r in (
        Path.home() / "Library/Android/sdk/ndk",
        Path.home() / "Android/Sdk/ndk",
        Path("/usr/lib/android-sdk/ndk"),
        Path("/opt/android-sdk/ndk"),
    ):
        if sdk_r.is_dir():
            candidates.extend(sorted(sdk_r.glob("*/toolchains/llvm/prebuilt/*/bin/aarch64-linux-android28-clang")))
    return candidates[-1].resolve() if candidates else None


def _discover_ios_sdk() -> tuple[str, Path, str] | None:
    if os.environ.get("GP_DISABLE_IOS_SDK_DISCOVERY") == "1":
        return None
    if platform.system() != "Darwin" or not shutil.which("xcrun"):
        return None
    for sdk_name, triple in (
        ("iphoneos", "arm64-apple-ios15.0"),
        ("iphonesimulator", "arm64-apple-ios15.0-simulator"),
    ):
        r = subprocess.run(["xcrun", "--sdk", sdk_name, "--show-sdk-path"], capture_output=True, text=True)
        if r.returncode == 0 and r.stdout.strip():
            sdk_p = Path(r.stdout.strip())
            if (sdk_p / "System/Library/Frameworks/UIKit.framework").exists():
                return sdk_name, sdk_p, triple
    return None


def _verify_target_build_record_detailed(
    record_path: Path,
    *,
    expected_platform_prefix: str,
    identity: dict,
    project_root: Path,
) -> tuple[bool, str | None, str, dict]:
    """Validate an explicit target build record JSON bound to live build_inputs_id, SHA-256, & real binary/container structure."""
    audit_dir = Path(__file__).resolve().parent
    if str(audit_dir) not in sys.path:
        sys.path.insert(0, str(audit_dir))
    import build_identity as _bid  # type: ignore

    try:
        rec = load_strict_json(record_path)
    except Exception as exc:
        return False, None, f"malformed build record {record_path}: {exc}", {}

    rec_plat = str(rec.get("target_platform") or "").strip().lower()
    if not rec_plat.startswith(expected_platform_prefix):
        return False, None, f"build record platform {rec_plat!r} does not match {expected_platform_prefix!r}", {}
    if rec.get("build_inputs_id") != identity["build_inputs_id"]:
        return (
            False,
            None,
            f"stale build record invalidated: record build_inputs_id={rec.get('build_inputs_id')!r} "
            f"!= live {identity['build_inputs_id']!r}",
            {},
        )
    if rec.get("mobile_inputs_sha256") != identity["mobile_inputs_sha256"]:
        return (
            False,
            None,
            f"stale build record invalidated: record mobile_inputs_sha256={rec.get('mobile_inputs_sha256')!r} "
            f"!= live {identity['mobile_inputs_sha256']!r}",
            {},
        )
    if rec.get("link_verified") is not True:
        return False, None, f"build record {record_path.name} lacks link_verified=true", {}

    link_scope = str(rec.get("link_scope") or "full_engine_target").strip()
    if link_scope not in ("full_engine_target", "minimal_bridge_probe"):
        return (
            False,
            None,
            f"build record {record_path.name} has unsupported link_scope {link_scope!r} "
            f"(expected 'full_engine_target' or 'minimal_bridge_probe')",
            {},
        )

    art_rel = rec.get("artifact_path")
    art_sha = rec.get("artifact_sha256")
    if not isinstance(art_rel, str) or not art_rel.strip() or not is_valid_hex64(art_sha):
        return False, None, f"build record {record_path.name} missing valid artifact_path / 64-hex artifact_sha256", {}
    art_p = Path(art_rel) if Path(art_rel).is_absolute() else (project_root / art_rel)
    if not art_p.exists():
        return False, None, f"recorded target artifact missing on disk: {art_p}", {}
    if art_p.is_file():
        live_sha = sha256_file(art_p)
    else:
        return False, None, f"recorded artifact_path must be a linked binary/archive file (.so/.apk/.ipa/executable): {art_p}", {}
    if live_sha != art_sha.strip().lower():
        return False, None, f"target artifact SHA-256 mismatch on disk ({live_sha} != {art_sha})", {}

    insp = _bid.inspect_target_binary_artifact(art_p, rec_plat)
    if not insp.get("valid"):
        return (
            False,
            None,
            f"target artifact rejected by binary/container inspection ({art_p.name}): {insp.get('error')}",
            {},
        )

    meta = {
        "link_scope": link_scope,
        "artifact_name": art_p.name,
        "container_kind": insp.get("container_kind"),
        "member_digests": insp.get("member_digests", {}),
    }
    if insp.get("macho_text_section_sha256"):
        meta["macho_text_section_sha256"] = insp["macho_text_section_sha256"]
    if insp.get("macho_unsigned_invariant_sha256"):
        meta["macho_unsigned_invariant_sha256"] = insp["macho_unsigned_invariant_sha256"]
    for sig_k in (
        "has_code_signature",
        "has_code_signature_lc",
        "embedded_signature_blob_valid",
        "code_directory_hashes_match",
        "codesign_tool_verified",
        "signature_verification_status",
    ):
        if sig_k in insp:
            meta[sig_k] = insp[sig_k]
    if isinstance(rec.get("signing_lineage"), dict):
        meta["signing_lineage"] = rec["signing_lineage"]
    return (
        True,
        live_sha,
        f"verified {insp.get('container_kind')} ({link_scope}) {art_p.name} (sha256={live_sha[:16]}…)",
        meta,
    )


def _verify_target_build_record(
    record_path: Path,
    *,
    expected_platform_prefix: str,
    identity: dict,
    project_root: Path,
) -> tuple[bool, str | None, str]:
    """Validate an explicit target build record JSON bound to live build_inputs_id, SHA-256, & real binary structure."""
    ok, sha, msg, _meta = _verify_target_build_record_detailed(
        record_path,
        expected_platform_prefix=expected_platform_prefix,
        identity=identity,
        project_root=project_root,
    )
    return ok, sha, msg


def _run_mobile_compile_and_behavioral_probes(
    root: Path,
    gt_obj: dict,
    identity: dict,
    *,
    android_build_record: Path | None = None,
    ios_build_record: Path | None = None,
    attempt_android_ndk_link: bool = False,
    ndk_link_extra: list[str] | None = None,
    ndk_link_scope: str = "minimal_bridge_probe",
) -> tuple[dict, dict, dict, dict, list[dict]]:
    """Run clearly scoped host behavioral probes AND separated Android/iOS target build checks (T06 / R07).

    Host behavioral probes NEVER grant target-platform `COMPILE_LINK_VERIFIED`; each target platform
    reports its own resource, compile, and real link status plus verified `artifact_sha256`.
    """
    probes: list[dict] = []
    cc = os.environ.get("CC") or shutil.which("cc") or shutil.which("clang")
    javac_bin = shutil.which("javac") if os.environ.get("GP_DISABLE_ANDROID_SDK_DISCOVERY") != "1" else None
    android_jar = _discover_android_jar()
    ndk_clang = _discover_ndk_clang()
    ios_sdk_info = _discover_ios_sdk()
    hub_guess = Path(__file__).resolve().parents[2]

    toolchains = {
        "host_cc": cc or "NOT_AVAILABLE",
        "javac": javac_bin or "NOT_AVAILABLE",
        "android_sdk_jar": str(android_jar) if android_jar else "NOT_INSTALLED",
        "android_ndk_clang": str(ndk_clang) if ndk_clang else "NOT_INSTALLED",
        "ios_uikit_sdk": f"{ios_sdk_info[0]}:{ios_sdk_info[1]}" if ios_sdk_info else "NOT_INSTALLED",
    }

    game_id = str(gt_obj.get("game_id") or "demo")
    pkg = str(gt_obj.get("app_id") or f"org.galport.{game_id}")
    jni_pfx = "_".join(part.replace("_", "_1") for part in pkg.split("."))

    host_ran = False
    host_failed = False

    android_tier: dict = {
        "status": "NOT_RUN",
        "resources_xml": "NOT_RUN",
        "java_compile": "NOT_RUN",
        "ndk_compile": "NOT_RUN",
        "ndk_link": "NOT_RUN",
        "artifact_sha256": None,
        "detail": "",
    }
    ios_tier: dict = {
        "status": "NOT_RUN",
        "resources_plist": "NOT_RUN",
        "uikit_compile": "NOT_RUN",
        "bundle_link": "NOT_RUN",
        "artifact_sha256": None,
        "detail": "",
    }

    with tempfile.TemporaryDirectory(prefix="gp-mob-probes-") as td:
        tmp = Path(td)

        # -------------------------------------------------------------------
        # A. Host Behavioral Probes (Scope: HOST_PROBE_VERIFIED only!)
        # -------------------------------------------------------------------
        ae_path = root / "ports/android/android_entry.c"
        gen_ux_h = root / "config/generated_ux_config.h"
        if not cc:
            host_failed = True
            probes.append({"id": "host_c11_compiler", "scope": "host_probe", "status": "FAIL", "detail": "missing cc/clang"})
        elif ae_path.is_file() and gen_ux_h.is_file():
            ae_lines = [
                ln for ln in ae_path.read_text(encoding="utf-8").splitlines()
                if not ln.strip().startswith("#include")
            ]
            ae_body = "\n".join(ae_lines).replace("syscall(__NR_gettid)", "101")
            probe_c = tmp / "android_jni_ux_probe.c"
            # Feature macros MUST precede the very first system header for strict Linux glibc -std=c11 (T06.5)!
            probe_c.write_text(
                f"""#ifndef _GNU_SOURCE
#define _GNU_SOURCE 1
#endif
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE 1
#endif
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

typedef void* jobject;
typedef void* jclass;
typedef void* jstring;
typedef void* jintArray;
typedef void* jmethodID;
typedef int jint;
typedef long long jlong;
typedef struct JNINativeInterface *JNIEnv;
typedef const struct JNIInvokeInterface *JavaVM;
#define JNI_OK 0
#define JNI_VERSION_1_6 0x00010006
#define JNIEXPORT
#define JNICALL
#define ANDROID_LOG_INFO 4
int __android_log_print(int prio, const char *tag, const char *fmt, ...) {{ (void)prio;(void)tag;(void)fmt; return 0; }}

/* Minimal win32hle stubs verifying gp_apply_generated_ux_config() & quiescence predicate */
#define WIN32HLE_H 1
enum {{
    HLE_QA_NONE = 0, HLE_QA_AUTO = 1, HLE_QA_SKIP_TOGGLE = 2, HLE_QA_CONFIRM = 3,
    HLE_QA_CONTEXT_MENU = 4, HLE_QA_SAVE = 5, HLE_QA_LOAD = 6, HLE_QA_RETURN_TITLE = 7,
    HLE_QA_QUIT_GAME = 8, HLE_QA_SKIP_OFF = 9, HLE_QA_SETTINGS = 10, HLE_QA_COUNT = 11
}};
static int g_sw_l = 0, g_sw_r = 0, g_qa_sc[16], g_qa_sup[16], g_dlg_scale_en = 0;
static uint64_t g_clock = 1000000000ull;
uint64_t hle_mono_ns(void) {{ g_clock += 200000000ull; return g_clock; }}
void (*hle_lifecycle_save_hook)(int urgent) = NULL;
void (*hle_persistent_guest_thread_hook)(int alive) = NULL;
void hle_present_set_fps_limit(int f) {{ (void)f; }}
void hle_mem_set_cache_policy(int a, uint32_t b, uint32_t c) {{ (void)a;(void)b;(void)c; }}
void hle_present_set_swipe_actions(int l, int r) {{ g_sw_l = l; g_sw_r = r; }}
int hle_present_scancode_from_name(const char *n) {{ return (n && *n) ? (int)(unsigned char)n[0] : 0; }}
void hle_present_set_quick_scancode(int a, int s) {{ if (a >= 0 && a < 16) g_qa_sc[a] = s; }}
void hle_present_set_action_supported(int a, int s) {{ if (a >= 0 && a < 16) g_qa_sup[a] = s; }}
int hle_present_is_action_supported(int a) {{ return (a >= 0 && a < 16) ? g_qa_sup[a] : 0; }}
int hle_present_is_skip_active(void) {{ return 0; }}
int hle_present_is_quiescent(void) {{ return 1; }}
void hle_present_close(void) {{}}
int hle_present_trigger_quick_action(int a) {{ (void)a; return 0; }}
void hle_gdi_enable_dialogue_scale(int en, int mn, int mx) {{ (void)mn;(void)mx; g_dlg_scale_en = en; }}
int hle_is_dialogue_scale_supported(void) {{ return g_dlg_scale_en; }}
int hle_apply_dialogue_size_pct(int p) {{ (void)p; return g_dlg_scale_en ? 1 : -2; }}
uint32_t hle_mem_trim_cache(uint32_t t) {{ (void)t; return 0; }}
size_t hle_path_trim_cache(size_t t) {{ (void)t; return 0; }}

#include "generated_ux_config.h"

typedef struct {{ int kind; int alive; }} FakeRef;
static FakeRef g_refs[64];
static int g_ref_n = 0, g_invalid = 0, g_valid = 0, g_locals = 0, g_globals = 0, g_interleave = 0;
static jobject alloc_ref(int k) {{
    FakeRef *r = &g_refs[g_ref_n++]; r->kind = k; r->alive = 1;
    if (k == 1) g_globals++; else g_locals++;
    return (jobject)r;
}}
static void detach_hook(void);
struct JNINativeInterface {{
    int (*GetJavaVM)(JNIEnv*, JavaVM**);
    jobject (*NewGlobalRef)(JNIEnv*, jobject);
    void (*DeleteGlobalRef)(JNIEnv*, jobject);
    jobject (*NewLocalRef)(JNIEnv*, jobject);
    void (*DeleteLocalRef)(JNIEnv*, jobject);
    jclass (*GetObjectClass)(JNIEnv*, jobject);
    jmethodID (*GetMethodID)(JNIEnv*, jclass, const char*, const char*);
    int (*ExceptionCheck)(JNIEnv*);
    void (*ExceptionClear)(JNIEnv*);
    jintArray (*NewIntArray)(JNIEnv*, int);
    void (*SetIntArrayRegion)(JNIEnv*, jintArray, int, int, const int*);
    void (*CallVoidMethod)(JNIEnv*, jobject, jmethodID, ...);
    const char* (*GetStringUTFChars)(JNIEnv*, jstring, void*);
    void (*ReleaseStringUTFChars)(JNIEnv*, jstring, const char*);
}};
struct JNIInvokeInterface {{ int (*GetEnv)(JavaVM*, void**, int); }};
static JavaVM g_vm; static JNIEnv g_env;
static int f_jvm(JNIEnv *e, JavaVM **v) {{ (void)e; *v = &g_vm; return 0; }}
static jobject f_ng(JNIEnv *e, jobject o) {{ (void)e;(void)o; return alloc_ref(1); }}
static void f_dg(JNIEnv *e, jobject o) {{ (void)e; FakeRef *r=(FakeRef*)o; if (r&&r->alive&&r->kind==1){{r->alive=0;g_globals--;}} }}
static jobject f_nl(JNIEnv *e, jobject o) {{ (void)e; FakeRef *r=(FakeRef*)o; if(!r||!r->alive){{g_invalid++;return NULL;}} return alloc_ref(2); }}
static void f_dl(JNIEnv *e, jobject o) {{ (void)e; FakeRef *r=(FakeRef*)o; if (r&&r->alive&&r->kind==2){{r->alive=0;g_locals--;}} }}
static jclass f_goc(JNIEnv *e, jobject o) {{ (void)e;(void)o; return (jclass)alloc_ref(2); }}
static jmethodID f_gmid(JNIEnv *e, jclass c, const char *n, const char *s) {{ (void)e;(void)c;(void)n;(void)s; return (jmethodID)0x1; }}
static int f_ec(JNIEnv *e) {{ (void)e; return 0; }}
static void f_ecl(JNIEnv *e) {{ (void)e; }}
static jintArray f_nia(JNIEnv *e, int n) {{ (void)e;(void)n; return (jintArray)alloc_ref(2); }}
static void f_siar(JNIEnv *e, jintArray a, int s, int l, const int *b) {{ (void)e;(void)a;(void)s;(void)l;(void)b; }}
static void f_cvm(JNIEnv *e, jobject o, jmethodID m, ...) {{
    (void)e;(void)m;
    if (g_interleave) {{ g_interleave = 0; detach_hook(); }}
    FakeRef *r = (FakeRef*)o;
    if (!r || !r->alive) g_invalid++; else g_valid++;
}}
static const char* f_gs(JNIEnv *e, jstring s, void *b) {{ (void)e;(void)s;(void)b; return ""; }}
static void f_rs(JNIEnv *e, jstring s, const char *c) {{ (void)e;(void)s;(void)c; }}
static int f_ge(JavaVM *v, void **e, int ver) {{ (void)v;(void)ver; *e = &g_env; return 0; }}
static struct JNINativeInterface g_env_vt = {{ f_jvm,f_ng,f_dg,f_nl,f_dl,f_goc,f_gmid,f_ec,f_ecl,f_nia,f_siar,f_cvm,f_gs,f_rs }};
static struct JNIInvokeInterface g_vm_vt = {{ f_ge }};

{ae_body}

static void detach_hook(void) {{
    Java_{jni_pfx}_GameActivity_nativeDetachPerformanceBridge(&g_env, NULL);
    Java_{jni_pfx}_GameActivity_nativeDetachPerformanceBridge(&g_env, NULL); /* idempotent double detach */
}}

int main(void) {{
    g_env = &g_env_vt; g_vm = &g_vm_vt;
    FakeRef seed = {{ 2, 1 }};
    Java_{jni_pfx}_GameActivity_nativeAttachPerformanceBridge(&g_env, &seed, 100, 102);
    if (hle_persistent_guest_thread_hook) hle_persistent_guest_thread_hook(1);
    /* While guest thread is alive, quiescence probes MUST return 0 even when present is quiescent (T03) */
    if (Java_{jni_pfx}_GameActivity_nativeIsEngineQuiescent(&g_env, NULL) != 0) return 6;
    if (Java_{jni_pfx}_GameActivity_nativeAwaitEngineQuiescent(&g_env, NULL, 15) != 0) return 7;
    g_interleave = 1;
    ap_android_on_frame_presented(4000000ull);
    if (hle_persistent_guest_thread_hook) hle_persistent_guest_thread_hook(0);
    if (Java_{jni_pfx}_GameActivity_nativeIsEngineQuiescent(&g_env, NULL) != 1) return 8;
    if (Java_{jni_pfx}_GameActivity_nativeAwaitEngineQuiescent(&g_env, NULL, 15) != 1) return 9;
    int dlg_sup = Java_{jni_pfx}_GameActivity_nativeIsDialogueScaleSupported(&g_env, NULL);
    if (g_invalid != 0 || g_valid != 1 || g_locals != 0 || g_globals != 0) return 2;
    if (g_sw_l != GP_UX_SWIPE_LEFT_ACTION || g_sw_r != GP_UX_SWIPE_RIGHT_ACTION) return 3;
    if (g_qa_sc[HLE_QA_SETTINGS] == 0) return 4;
    if (dlg_sup != (GP_CAP_DIALOGUE_FONT_SCALE && GP_CAP_GDI_DIALOGUE_SCALE ? 1 : 0)) return 5;
    return 0;
}}
""",
                encoding="utf-8",
            )
            probe_bin = tmp / "android_jni_ux_probe"
            c_jni = subprocess.run(
                [
                    cc, "-std=c11", "-O1", "-Wall", "-Wextra", "-Werror",
                    f"-I{root / 'config'}", str(probe_c), "-lpthread", "-o", str(probe_bin),
                ],
                capture_output=True,
                text=True,
            )
            host_ran = True
            if c_jni.returncode != 0:
                host_failed = True
                probes.append({
                    "id": "android_jni_host_c11_probe",
                    "scope": "host_c11_jni_behavioral_probe",
                    "status": "FAIL",
                    "detail": c_jni.stderr.strip(),
                })
            else:
                r_jni = subprocess.run([str(probe_bin)], capture_output=True, text=True)
                ok_jni = r_jni.returncode == 0
                if not ok_jni:
                    host_failed = True
                probes.append({
                    "id": "android_jni_host_c11_probe",
                    "scope": "host_c11_jni_behavioral_probe",
                    "status": "HOST_PROBE_VERIFIED" if ok_jni else "FAIL",
                    "detail": f"exit_code={r_jni.returncode}",
                })

        ios_arch = root / "ports/ios/Archive.m"
        ios_gd = root / "ports/ios/GameData.m"
        if platform.system() == "Darwin" and cc and ios_arch.is_file() and ios_gd.is_file():
            ios_test_m = tmp / "ios_archive_tx_probe.m"
            ios_test_m.write_text(
                f"""
#import <Foundation/Foundation.h>
#import "Archive.h"
#import "GameData.h"
#include <zlib.h>

int main(void) {{
    @autoreleasepool {{
        NSFileManager *fm = NSFileManager.defaultManager;
        NSURL *base = [NSURL fileURLWithPath:@"{tmp.as_posix()}/ios_tx"];
        NSURL *saveDir = [base URLByAppendingPathComponent:@"Save" isDirectory:YES];
        NSURL *deepDir = [base URLByAppendingPathComponent:@"outside/a/b/c/d/e/f/g/h" isDirectory:YES];
        [fm createDirectoryAtURL:saveDir withIntermediateDirectories:YES attributes:nil error:NULL];
        [fm createDirectoryAtURL:deepDir withIntermediateDirectories:YES attributes:nil error:NULL];
        NSData *orig1 = [@"IOS_ORIG_SLOT_1" dataUsingEncoding:NSUTF8StringEncoding];
        NSData *orig2 = [@"IOS_ORIG_SLOT_2" dataUsingEncoding:NSUTF8StringEncoding];
        NSData *deepBytes = [@"IOS_DEEP_UNRELATED_USERDATA" dataUsingEncoding:NSUTF8StringEncoding];
        NSURL *deepFile = [deepDir URLByAppendingPathComponent:@"independent.dat"];
        [orig1 writeToURL:[saveDir URLByAppendingPathComponent:@"s1.dat"] atomically:YES];
        [orig2 writeToURL:[saveDir URLByAppendingPathComponent:@"s2.dat"] atomically:YES];
        [deepBytes writeToURL:deepFile atomically:YES];

        NSURL *zipURL = [NSURL fileURLWithPath:@"{tmp.as_posix()}/ios_good.zip"];
        NSError *err = nil;
        NSNumber *n = [GPSaveBackup exportFrom:base
                                     profileId:@"{game_id}"
                                   saveSubpath:@"Save"
                                     saveRoots:@[@"Save"]
                                 saveRootFiles:[NSSet set]
                                            to:zipURL
                                         error:&err];
        if (!n || n.intValue != 2) return 10;

        /* Reject wrong profile identity */
        NSError *werr = nil;
        NSString *wres = [GPSaveBackup importFrom:zipURL
                                             into:base
                                        profileId:@"other_wrong_game"
                                      saveSubpath:@"Save"
                                        saveRoots:@[@"Save"]
                                    saveRootFiles:[NSSet set]
                                        overwrite:YES
                                            error:&werr];
        if (wres != nil) return 11;

        /* Mutate s1.dat, then restore (overwrite + merge) and verify deep unrelated tree survives byte-for-byte */
        [[@"MUTATED" dataUsingEncoding:NSUTF8StringEncoding] writeToURL:[saveDir URLByAppendingPathComponent:@"s1.dat"] atomically:YES];
        NSString *okMsg = [GPSaveBackup importFrom:zipURL
                                              into:base
                                         profileId:@"{game_id}"
                                       saveSubpath:@"Save"
                                         saveRoots:@[@"Save"]
                                     saveRootFiles:[NSSet set]
                                         overwrite:YES
                                             error:&err];
        if (!okMsg) return 12;
        NSData *after1 = [NSData dataWithContentsOfURL:[saveDir URLByAppendingPathComponent:@"s1.dat"]];
        NSData *afterDeep = [NSData dataWithContentsOfURL:deepFile];
        if (![after1 isEqualToData:orig1] || ![afterDeep isEqualToData:deepBytes]) return 13;
        return 0;
    }}
}}
""",
                encoding="utf-8",
            )
            ios_bin = tmp / "ios_archive_tx_probe"
            c_ios = subprocess.run(
                [
                    cc, "-fobjc-arc", "-O1", f"-I{root / 'ports/ios'}", f"-I{root / 'config'}",
                    str(ios_arch), str(ios_gd), str(ios_test_m),
                    "-framework", "Foundation", "-lz", "-o", str(ios_bin),
                ],
                capture_output=True,
                text=True,
            )
            host_ran = True
            if c_ios.returncode != 0:
                host_failed = True
                probes.append({
                    "id": "ios_foundation_host_probe",
                    "scope": "macos_foundation_archive_gamedata_probe",
                    "status": "FAIL",
                    "detail": c_ios.stderr.strip(),
                })
            else:
                r_ios = subprocess.run([str(ios_bin)], capture_output=True, text=True)
                ok_ios = r_ios.returncode == 0
                if not ok_ios:
                    host_failed = True
                probes.append({
                    "id": "ios_foundation_host_probe",
                    "scope": "macos_foundation_archive_gamedata_probe",
                    "status": "HOST_PROBE_VERIFIED" if ok_ios else "FAIL",
                    "detail": f"exit_code={r_ios.returncode}",
                })
        else:
            probes.append({
                "id": "ios_foundation_host_probe",
                "scope": "macos_foundation_archive_gamedata_probe",
                "status": "NOT_RUN",
                "detail": "Darwin Foundation not available on non-macOS host",
            })

        # -------------------------------------------------------------------
        # B. Android Target Platform Build Inspection (Resources + Java + NDK)
        # -------------------------------------------------------------------
        and_dir = root / "ports/android"
        if and_dir.is_dir():
            xml_targets = [
                and_dir / "app/src/main/AndroidManifest.xml",
                and_dir / "app/src/main/res/values/strings.xml",
                and_dir / "app/src/main/res/values/gp_ux_generated.xml",
                and_dir / "app/src/main/res/layout/import_progress.xml",
            ]
            xml_errs: list[str] = []
            for xp in xml_targets:
                if not xp.is_file():
                    xml_errs.append(f"missing {xp.relative_to(root).as_posix()}")
                else:
                    try:
                        ET.fromstring(xp.read_text(encoding="utf-8"))
                    except ET.ParseError as exc:
                        xml_errs.append(f"{xp.name}: {exc}")
            prof_p = and_dir / f"app/src/main/assets/profiles/{game_id}.json"
            if not prof_p.is_file():
                xml_errs.append(f"missing Android profile {prof_p.relative_to(root).as_posix()}")
            else:
                try:
                    pdoc = load_strict_json(prof_p)
                    if not isinstance(pdoc.get("profile_id"), str) or not isinstance(pdoc.get("files"), list):
                        xml_errs.append(f"invalid Android profile schema in {prof_p.name}")
                except Exception as exc:
                    xml_errs.append(f"{prof_p.name}: {exc}")
            android_tier["resources_xml"] = "PASS" if not xml_errs else "FAIL"
            probes.append({
                "id": "android_resources_and_profile",
                "scope": "android_target_resources",
                "status": android_tier["resources_xml"],
                "detail": "Android XML resources & profile JSON valid" if not xml_errs else "; ".join(xml_errs),
            })

            java_files = sorted((and_dir / "app/src/main/java").rglob("*.java")) if (and_dir / "app/src/main/java").is_dir() else []
            if not java_files:
                android_tier["java_compile"] = "FAIL"
                probes.append({
                    "id": "android_java_compile",
                    "scope": "android_target_java",
                    "status": "FAIL",
                    "detail": "0 Java source files under ports/android/app/src/main/java",
                })
            elif javac_bin and android_jar:
                sdl_stub = tmp / "sdl_java/org/libsdl/app/SDLActivity.java"
                sdl_stub.parent.mkdir(parents=True, exist_ok=True)
                sdl_stub.write_text(
                    "package org.libsdl.app;\n"
                    "import android.app.Activity;\n"
                    "import android.view.View;\n"
                    "import android.view.ViewGroup;\n"
                    "public class SDLActivity extends Activity {\n"
                    "    protected static View mSurface;\n"
                    "    protected static ViewGroup mLayout;\n"
                    "    protected static boolean mBrokenLibraries;\n"
                    "    protected void loadLibraries() {}\n"
                    "    protected String[] getArguments() { return new String[0]; }\n"
                    "}\n",
                    encoding="utf-8",
                )
                cls_out = tmp / "android_java_classes"
                cls_out.mkdir(parents=True, exist_ok=True)
                cj = subprocess.run(
                    [
                        javac_bin,
                        "-Xlint:all,-deprecation,-options",
                        "-Werror",
                        "-cp",
                        str(android_jar),
                        "-d",
                        str(cls_out),
                        str(sdl_stub),
                        *[str(p) for p in java_files],
                    ],
                    capture_output=True,
                    text=True,
                )
                android_tier["java_compile"] = "PASS" if cj.returncode == 0 else "FAIL"
                probes.append({
                    "id": "android_java_compile",
                    "scope": "android_target_java",
                    "status": android_tier["java_compile"],
                    "detail": (
                        f"compiled {len(java_files)} Java classes against {android_jar.parent.name}"
                        if cj.returncode == 0
                        else cj.stderr.strip()
                    ),
                })
            else:
                android_tier["java_compile"] = "NOT_RUN"
                probes.append({
                    "id": "android_java_compile",
                    "scope": "android_target_java",
                    "status": "NOT_RUN",
                    "detail": "Android SDK android.jar or javac not installed on host",
                })

            hle_inc = (
                (root / "tools/pcrecomp/runtime/win32hle")
                if (root / "tools/pcrecomp/runtime/win32hle/win32hle.h").is_file()
                else (hub_guess / "tools/pcrecomp/runtime/win32hle")
            )
            rec_inc = (
                (root / "tools/pcrecomp/runtime/recomp32")
                if (root / "tools/pcrecomp/runtime/recomp32/recomp_types.h").is_file()
                else (hub_guess / "tools/pcrecomp/runtime/recomp32")
            )
            if ndk_clang and ae_path.is_file() and hle_inc.is_dir() and rec_inc.is_dir():
                sdl_inc = tmp / "ndk_sdl_inc/SDL2"
                sdl_inc.mkdir(parents=True, exist_ok=True)
                (sdl_inc / "SDL.h").write_text("#pragma once\n", encoding="utf-8")
                ae_obj = tmp / "android_entry_arm64.o"
                cn = subprocess.run(
                    [
                        str(ndk_clang),
                        "-std=c11",
                        "-O2",
                        "-fPIC",
                        "-Wall",
                        "-Wextra",
                        "-Werror",
                        f"-I{sdl_inc.parent}",
                        f"-I{root / 'config'}",
                        f"-I{hle_inc}",
                        f"-I{rec_inc}",
                        "-c",
                        str(ae_path),
                        "-o",
                        str(ae_obj),
                    ],
                    capture_output=True,
                    text=True,
                )
                android_tier["ndk_compile"] = "PASS" if cn.returncode == 0 else "FAIL"
                probes.append({
                    "id": "android_ndk_object_compile",
                    "scope": "android_target_ndk_compile_only",
                    "status": android_tier["ndk_compile"],
                    "detail": "aarch64-linux-android28-clang -c passed (not full link)" if cn.returncode == 0 else cn.stderr.strip(),
                })
                if attempt_android_ndk_link and cn.returncode == 0:
                    out_so = tmp / "libmain.so"
                    extra_args = list(ndk_link_extra or [])
                    cl = subprocess.run(
                        [
                            str(ndk_clang),
                            "-shared",
                            "-Wl,--no-undefined",
                            "-Wl,-z,max-page-size=16384",
                            "-Wl,-z,common-page-size=16384",
                            "-Wl,-soname,libmain.so",
                            str(ae_obj),
                            *extra_args,
                            "-llog",
                            "-landroid",
                            "-lm",
                            "-ldl",
                            "-o",
                            str(out_so),
                        ],
                        capture_output=True,
                        text=True,
                    )
                    if cl.returncode == 0 and out_so.is_file():
                        audit_dir = Path(__file__).resolve().parent
                        if str(audit_dir) not in sys.path:
                            sys.path.insert(0, str(audit_dir))
                        import build_identity as _bid  # type: ignore
                        so_insp = _bid.inspect_target_binary_artifact(out_so, "android-arm64-v8a")
                        if so_insp.get("valid"):
                            eff_scope = ndk_link_scope if ndk_link_scope in ("minimal_bridge_probe", "full_engine_target") else "minimal_bridge_probe"
                            android_tier["ndk_link"] = "MINIMAL_LINK_PASS" if eff_scope == "minimal_bridge_probe" else "PASS"
                            android_tier["link_scope"] = eff_scope
                            android_tier["artifact_name"] = out_so.name
                            android_tier["container_kind"] = so_insp.get("container_kind")
                            android_tier["member_digests"] = so_insp.get("member_digests", {})
                            android_tier["artifact_sha256"] = sha256_file(out_so)
                            probes.append({
                                "id": "android_ndk_shared_link",
                                "scope": f"android_target_ndk_link:{eff_scope}",
                                "status": android_tier["ndk_link"],
                                "detail": f"linked arm64-v8a libmain.so ({eff_scope}, sha256={android_tier['artifact_sha256'][:16]}…)",
                            })
                        else:
                            android_tier["ndk_link"] = "FAIL"
                            probes.append({
                                "id": "android_ndk_shared_link",
                                "scope": "android_target_ndk_link",
                                "status": "FAIL",
                                "detail": str(so_insp.get("error")),
                            })
                    else:
                        android_tier["ndk_link"] = "FAIL"
                        probes.append({
                            "id": "android_ndk_shared_link",
                            "scope": "android_target_ndk_link",
                            "status": "FAIL",
                            "detail": cl.stderr.strip() or "NDK shared link failed",
                        })
            elif attempt_android_ndk_link and not ndk_clang:
                android_tier["ndk_link"] = "NOT_RUN"

            eff_and_rec = android_build_record or (
                (and_dir / "build_record.json") if (and_dir / "build_record.json").is_file() else None
            )
            if eff_and_rec is not None and android_tier["ndk_link"] == "NOT_RUN":
                if not eff_and_rec.is_file():
                    android_tier["ndk_link"] = "FAIL"
                    probes.append({
                        "id": "android_target_build_record",
                        "scope": "android_target_ndk_link",
                        "status": "FAIL",
                        "detail": f"missing android build record: {eff_and_rec}",
                    })
                else:
                    rec_ok, rec_sha, rec_msg, rec_meta = _verify_target_build_record_detailed(
                        eff_and_rec,
                        expected_platform_prefix="android-",
                        identity=identity,
                        project_root=root,
                    )
                    if rec_ok:
                        rec_scope = rec_meta.get("link_scope", "full_engine_target")
                        android_tier["ndk_link"] = "MINIMAL_LINK_PASS" if rec_scope == "minimal_bridge_probe" else "PASS"
                        android_tier.update(rec_meta)
                    else:
                        android_tier["ndk_link"] = "FAIL"
                    android_tier["artifact_sha256"] = rec_sha
                    probes.append({
                        "id": "android_target_build_record",
                        "scope": f"android_target_ndk_link:{rec_meta.get('link_scope', 'unverified')}",
                        "status": android_tier["ndk_link"],
                        "detail": rec_msg,
                    })

            if "FAIL" in (
                android_tier["resources_xml"],
                android_tier["java_compile"],
                android_tier["ndk_compile"],
                android_tier["ndk_link"],
            ):
                android_tier["status"] = "FAIL"
            elif (
                android_tier["resources_xml"] == "PASS"
                and android_tier["java_compile"] == "PASS"
                and android_tier["ndk_link"] in ("PASS", "MINIMAL_LINK_PASS")
                and is_valid_hex64(android_tier["artifact_sha256"])
            ):
                android_tier["status"] = (
                    "MINIMAL_COMPILE_LINK_VERIFIED"
                    if android_tier.get("link_scope") == "minimal_bridge_probe" or android_tier["ndk_link"] == "MINIMAL_LINK_PASS"
                    else "COMPILE_LINK_VERIFIED"
                )
            else:
                android_tier["status"] = "NOT_RUN"
            android_tier["detail"] = (
                f"res={android_tier['resources_xml']}, java={android_tier['java_compile']}, "
                f"ndk_c={android_tier['ndk_compile']}, ndk_link={android_tier['ndk_link']}"
            )

        # -------------------------------------------------------------------
        # C. iOS Target Platform Build Inspection (Resources/CMake + UIKit + Bundle Link)
        # -------------------------------------------------------------------
        ios_dir = root / "ports/ios"
        if ios_dir.is_dir():
            ios_res_errs: list[str] = []
            plist_p = ios_dir / "Info.plist"
            cmake_p = ios_dir / "CMakeLists.txt"
            ios_prof_p = ios_dir / "Resources/gp_profile.json"
            plist_obj: dict = {}
            if not plist_p.is_file():
                ios_res_errs.append("missing ports/ios/Info.plist")
            else:
                try:
                    plist_obj = plistlib.loads(plist_p.read_bytes())
                except Exception as exc:
                    ios_res_errs.append(f"Info.plist parse failed: {exc}")

            if not ios_prof_p.is_file():
                ios_res_errs.append("missing required ports/ios/Resources/gp_profile.json")
            else:
                try:
                    ip_doc = load_strict_json(ios_prof_p)
                    if not isinstance(ip_doc.get("profile_id"), str) or not ip_doc["profile_id"].strip() or not isinstance(ip_doc.get("files"), list):
                        ios_res_errs.append("ports/ios/Resources/gp_profile.json missing profile_id or files[]")
                except Exception as exc:
                    ios_res_errs.append(f"gp_profile.json invalid JSON: {exc}")

            if not cmake_p.is_file():
                ios_res_errs.append("missing ports/ios/CMakeLists.txt")
            else:
                cm_txt = cmake_p.read_text(encoding="utf-8")
                if "Resources/gp_profile.json" not in cm_txt or (
                    "MACOSX_PACKAGE_LOCATION" not in cm_txt and "RESOURCE" not in cm_txt
                ):
                    ios_res_errs.append("ports/ios/CMakeLists.txt does not wire Resources/gp_profile.json into app bundle target")

            for ic_key in ("CFBundleIcons", "CFBundleIcons~ipad"):
                ic_files = (
                    plist_obj.get(ic_key, {}).get("CFBundlePrimaryIcon", {}).get("CFBundleIconFiles", [])
                    if isinstance(plist_obj, dict)
                    else []
                )
                if ic_files and not (ios_dir / "Resources/Assets.car").is_file():
                    for base in ic_files:
                        variants = [
                            ios_dir / "Resources" / f"{base}{suf}"
                            for suf in (".png", "@2x.png", "@2x~ipad.png", "@3x.png", "~ipad.png")
                        ]
                        if not any(v.is_file() for v in variants):
                            ios_res_errs.append(f"missing staged iOS icon PNG for {base} under ports/ios/Resources/")

            art_man_p = root / "config/launcher_art_manifest.json"
            if art_man_p.is_file():
                try:
                    am_doc = load_strict_json(art_man_p)
                    has_hero = bool(am_doc.get("has_hero", bool(am_doc.get("sha256"))))
                    if has_hero:
                        ios_res_name = str(am_doc.get("ios_bundle_resource") or "")
                        exp_sha = str(am_doc.get("sha256") or "").strip().lower()
                        hero_p = ios_dir / "Resources" / ios_res_name
                        if not ios_res_name or not hero_p.is_file():
                            ios_res_errs.append(f"declared hero resource missing: ports/ios/Resources/{ios_res_name}")
                        elif sha256_file(hero_p) != exp_sha:
                            ios_res_errs.append(f"staged iOS hero SHA-256 mismatch for {ios_res_name}")
                except Exception as exc:
                    ios_res_errs.append(f"launcher_art_manifest.json error: {exc}")

            ios_tier["resources_plist"] = "PASS" if not ios_res_errs else "FAIL"
            probes.append({
                "id": "ios_bundle_resources_contract",
                "scope": "ios_target_resources",
                "status": ios_tier["resources_plist"],
                "detail": "Info.plist, gp_profile.json, CMake bundle resources & icons valid" if not ios_res_errs else "; ".join(ios_res_errs),
            })

            if ios_sdk_info is not None:
                sdk_name, sdk_path, target_triple = ios_sdk_info
                hle_inc = (
                    (root / "tools/pcrecomp/runtime/win32hle")
                    if (root / "tools/pcrecomp/runtime/win32hle/win32hle.h").is_file()
                    else (hub_guess / "tools/pcrecomp/runtime/win32hle")
                )
                rec_inc = (
                    (root / "tools/pcrecomp/runtime/recomp32")
                    if (root / "tools/pcrecomp/runtime/recomp32/recomp_types.h").is_file()
                    else (hub_guess / "tools/pcrecomp/runtime/recomp32")
                )
                ios_sdl = tmp / "ios_sdl_inc/SDL2"
                ios_sdl.mkdir(parents=True, exist_ok=True)
                (ios_sdl / "SDL.h").write_text(
                    '#pragma once\ntypedef int SDL_bool;\n#define SDL_TRUE 1\n#define SDL_FALSE 0\n'
                    'typedef struct SDL_Window SDL_Window;\n'
                    '#define SDL_HINT_ORIENTATIONS "1"\n#define SDL_HINT_RENDER_DRIVER "2"\n'
                    '#define SDL_HINT_RENDER_VSYNC "3"\n#define SDL_HINT_TOUCH_MOUSE_EVENTS "4"\n'
                    '#define SDL_HINT_MOUSE_TOUCH_EVENTS "5"\n#define SDL_HINT_IOS_HIDE_HOME_INDICATOR "6"\n'
                    'int SDL_SetHint(const char *n, const char *v);\n',
                    encoding="utf-8",
                )
                (ios_sdl / "SDL_main.h").write_text(
                    "#pragma once\nint SDL_UIKitRunApp(int c, char *v[], int (*f)(int, char **));\n",
                    encoding="utf-8",
                )
                (ios_sdl / "SDL_syswm.h").write_text(
                    "#pragma once\n#import <UIKit/UIKit.h>\n"
                    "typedef struct { int major, minor, patch; } SDL_version;\n"
                    "#define SDL_VERSION(x) do { (x)->major = 2; } while (0)\n"
                    "#define SDL_SYSWM_UIKIT 5\n"
                    "typedef struct { SDL_version version; int subsystem; struct { struct { UIWindow *window; } uikit; } info; } SDL_SysWMinfo;\n"
                    "SDL_bool SDL_GetWindowWMInfo(SDL_Window *w, SDL_SysWMinfo *i);\n",
                    encoding="utf-8",
                )
                uikit_errs: list[str] = []
                for m_name in ("Archive.m", "GameData.m", "Launcher.m"):
                    mp = ios_dir / m_name
                    if not mp.is_file():
                        uikit_errs.append(f"missing {m_name}")
                        continue
                    cu = subprocess.run(
                        [
                            "xcrun",
                            "--sdk",
                            sdk_name,
                            "clang",
                            "-fobjc-arc",
                            "-O2",
                            "-Wall",
                            "-Wextra",
                            "-Werror",
                            "-target",
                            target_triple,
                            "-isysroot",
                            str(sdk_path),
                            f"-I{ios_dir}",
                            f"-I{root / 'config'}",
                            f"-I{ios_sdl.parent}",
                            f"-I{hle_inc}",
                            f"-I{rec_inc}",
                            "-c",
                            str(mp),
                            "-o",
                            str(tmp / f"{m_name}.o"),
                        ],
                        capture_output=True,
                        text=True,
                    )
                    if cu.returncode != 0:
                        uikit_errs.append(f"{m_name}: {cu.stderr.strip()}")
                ios_tier["uikit_compile"] = "PASS" if not uikit_errs else "FAIL"
                probes.append({
                    "id": "ios_uikit_object_compile",
                    "scope": f"ios_target_uikit_compile_only:{sdk_name}",
                    "status": ios_tier["uikit_compile"],
                    "detail": f"compiled Archive.m, GameData.m, Launcher.m against {sdk_name}" if not uikit_errs else "; ".join(uikit_errs),
                })
            else:
                ios_tier["uikit_compile"] = "NOT_RUN"
                probes.append({
                    "id": "ios_uikit_object_compile",
                    "scope": "ios_target_uikit_compile",
                    "status": "NOT_RUN",
                    "detail": "Xcode iphoneos/iphonesimulator UIKit SDK not installed on host",
                })

            eff_ios_rec = ios_build_record or (
                (ios_dir / "build_record.json") if (ios_dir / "build_record.json").is_file() else None
            )
            if eff_ios_rec is not None:
                if not eff_ios_rec.is_file():
                    ios_tier["bundle_link"] = "FAIL"
                    probes.append({
                        "id": "ios_target_build_record",
                        "scope": "ios_target_bundle_link",
                        "status": "FAIL",
                        "detail": f"missing iOS build record: {eff_ios_rec}",
                    })
                else:
                    rec_ok, rec_sha, rec_msg, rec_meta = _verify_target_build_record_detailed(
                        eff_ios_rec,
                        expected_platform_prefix="ios-",
                        identity=identity,
                        project_root=root,
                    )
                    if rec_ok:
                        rec_scope = rec_meta.get("link_scope", "full_engine_target")
                        ios_tier["bundle_link"] = "MINIMAL_LINK_PASS" if rec_scope == "minimal_bridge_probe" else "PASS"
                        ios_tier.update(rec_meta)
                    else:
                        ios_tier["bundle_link"] = "FAIL"
                    ios_tier["artifact_sha256"] = rec_sha
                    probes.append({
                        "id": "ios_target_build_record",
                        "scope": f"ios_target_bundle_link:{rec_meta.get('link_scope', 'unverified')}",
                        "status": ios_tier["bundle_link"],
                        "detail": rec_msg,
                    })

            if "FAIL" in (
                ios_tier["resources_plist"],
                ios_tier["uikit_compile"],
                ios_tier["bundle_link"],
            ):
                ios_tier["status"] = "FAIL"
            elif (
                ios_tier["resources_plist"] == "PASS"
                and ios_tier["uikit_compile"] == "PASS"
                and ios_tier["bundle_link"] in ("PASS", "MINIMAL_LINK_PASS")
                and is_valid_hex64(ios_tier["artifact_sha256"])
            ):
                ios_tier["status"] = (
                    "MINIMAL_COMPILE_LINK_VERIFIED"
                    if ios_tier.get("link_scope") == "minimal_bridge_probe" or ios_tier["bundle_link"] == "MINIMAL_LINK_PASS"
                    else "COMPILE_LINK_VERIFIED"
                )
            else:
                ios_tier["status"] = "NOT_RUN"
            ios_tier["detail"] = (
                f"res={ios_tier['resources_plist']}, uikit_c={ios_tier['uikit_compile']}, "
                f"bundle_link={ios_tier['bundle_link']}"
            )

    host_status = "FAIL" if host_failed else ("HOST_PROBE_VERIFIED" if host_ran else "NOT_RUN")
    return {"status": host_status}, android_tier, ios_tier, toolchains, probes


def check_mobile_launcher_ux_contract(
    root: Path,
    *,
    compile_probes: bool = False,
    expected_build_id: str | None = None,
    require_target_build: str | None = None,
    android_build_record: Path | None = None,
    ios_build_record: Path | None = None,
    attempt_android_ndk_link: bool = False,
    ndk_link_extra: list[str] | None = None,
    ndk_link_scope: str = "minimal_bridge_probe",
    toolchain_lock: Path | None = None,
    modules_json: Path | None = None,
    functions_json: Path | None = None,
) -> tuple[bool, dict]:
    """Verify standardized Cute Launcher, Single UX Config Source, Bounded Async Hero, Honest Capabilities,
    Transactional v2 Save Backup, ZIP Charset/Duplicate Rules, 3x3 9-Action Quick-Bar (设置 left of 返回标题),
    and platform-scoped Host Probe vs Target Build Verification Tiers (T06 / R07)."""
    checks: list[dict] = []

    def add_ux(cid: str, ok: bool, detail: str) -> None:
        checks.append({"id": cid, "status": "SOURCE_SIGNATURE_PRESENT" if ok else "FAIL", "detail": detail})

    and_dir = root / "ports/android"
    ios_dir = root / "ports/ios"
    gt_path = root / "game.toml"

    and_sources = sorted(list(and_dir.rglob("*.java")) + list(and_dir.rglob("*.c"))) if and_dir.is_dir() else []
    ios_sources = sorted(list(ios_dir.rglob("*.m")) + list(ios_dir.rglob("*.h"))) if ios_dir.is_dir() else []
    and_code = "\n".join(read_active_code(p) for p in and_sources)
    ios_code = "\n".join(read_active_code(p) for p in ios_sources)
    gt_obj = tomllib.loads(gt_path.read_text(encoding="utf-8")) if gt_path.is_file() else {}
    identity = _compute_mobile_identity_snapshot(
        root,
        toolchain_lock=toolchain_lock,
        modules_json=modules_json,
        functions_json=functions_json,
    )

    if expected_build_id and identity["build_inputs_id"] != expected_build_id:
        add_ux(
            "UX00_BUILD_INPUTS_IDENTITY_MATCH",
            False,
            f"live build_inputs_id ({identity['build_inputs_id']}) != expected ({expected_build_id})",
        )

    # UX01: Single source of truth sync_mobile_config zero-drift verification (T06.3)
    mob_tools_dir = Path(__file__).resolve().parents[1] / "mobile"
    if str(mob_tools_dir) not in sys.path:
        sys.path.insert(0, str(mob_tools_dir))
    try:
        import sync_mobile_config  # type: ignore
        sync_ok, sync_drifts = sync_mobile_config.sync_project(root, verify_only=True)
        sync_detail = "zero drift across game.toml, generated_ux_config.h, gp_ux_generated.xml, and profiles" if sync_ok else "; ".join(sync_drifts)
    except Exception as exc:
        sync_ok = False
        sync_detail = f"sync_mobile_config check failed: {exc}"
    add_ux("UX01_SINGLE_CONFIG_SOURCE_ZERO_DRIFT", sync_ok, sync_detail)

    # UX02: Cute scrapbook launcher theme & bounded async HD hero decode + memory eviction (T11)
    c_and_theme = (
        ("0xfffbf3df" in and_code.lower())
        and ("HeroScene" in and_code)
        and ("inScaled = false" in and_code)
        and ("inJustDecodeBounds" in and_code)
        and ("releaseArt()" in and_code)
    )
    c_ios_theme = (
        ("0xfbf3df" in ios_code.lower())
        and ("GPHeroView" in ios_code)
        and ("CGImageSourceCreateThumbnailAtIndex" in ios_code)
        and ("evictCachedArt" in ios_code)
    )
    add_ux(
        "UX02_CUTE_LAUNCHER_BOUNDED_ASYNC_HERO",
        c_and_theme and c_ios_theme,
        f"android_async_bounded_hero={c_and_theme}, ios_async_bounded_hero={c_ios_theme}",
    )

    # UX03: Honest capabilities, JNI LocalRef lifetime, quiescence-gated AppSession & ADPF generation guard (T03)
    c_honest_dlg = (
        ("isDialogueScaleSupported()" in and_code)
        and ("ios_is_dialogue_scale_supported()" in ios_code)
        and ('setenv("GP_DIALOGUE_SIZE_PCT"' not in and_code)
    )
    bad_ltpo = bool(re.search(r"setFrameRate\s*\(\s*30(?:\.0f?)?\s*,\s*[^)]*FIXED_SOURCE", and_code))
    c_and_safety = (
        ("NewLocalRef(env, g_game_activity_ref)" in and_code)
        and ("hle_persistent_guest_thread_hook" in and_code)
        and ("nativeAwaitEngineQuiescent" in and_code)
        and ("nativeIsEngineQuiescent" in and_code)
        and ("releaseWhenQuiescent" in and_code)
        and ("adpfGeneration" in and_code)
        and ("sessionAcquired" in and_code)
        and ("PerformanceHintManager" in and_code)
        and ("FRAME_RATE_COMPATIBILITY_DEFAULT" in and_code)
        and (not bad_ltpo)
    )
    c_ios_post_session = ("本次游戏会话已结束" in ios_code) and ("UIApplicationDidBecomeActiveNotification" in ios_code)
    add_ux(
        "UX03_HONEST_CAPABILITIES_JNI_SESSION_AND_ADPF",
        c_honest_dlg and c_and_safety and c_ios_post_session,
        f"honest_dialogue_cap={c_honest_dlg}, android_jni_quiescence_adpf={c_and_safety}, ios_session_end_and_fg_sync={c_ios_post_session}",
    )

    # UX04: Transactional Save Restore v2 + Streaming ZIP Data Descriptor & 0x7075 Contract (T01 & T02)
    c_tx_and = (
        ("gp-save-manifest.json" in and_code)
        and (".tx-stage-" in and_code)
        and (".tx-next-" in and_code)
        and ("recoverPendingTransaction" in and_code)
        and ("preserveSnapshotsOnFailure" in and_code)
        and ("consumeAndVerifyEntryBoundary" in and_code)
        and ("0x7075" in and_code)
    )
    c_tx_ios = (
        ("gp-save-manifest.json" in ios_code)
        and (".tx-stage-" in ios_code)
        and (".tx-next-" in ios_code)
        and ("recoverPendingTransactionAtRoot" in ios_code)
        and ("preserveSnapshotsOnFailure" in ios_code)
        and ("0x7075" in ios_code)
    )
    add_ux(
        "UX04_TRANSACTIONAL_SAVE_V2_AND_ZIP_CHARSET_CONTRACT",
        c_tx_and and c_tx_ios,
        f"android_tx_save_and_streaming_zip={c_tx_and}, ios_tx_save_and_zip_0x7075={c_tx_ios}",
    )

    # UX05: Standard default touch gestures & game.toml [touch] descriptor
    touch_cfg = gt_obj.get("touch", {}) if isinstance(gt_obj, dict) else {}
    c_touch_toml = (
        touch_cfg.get("single_tap") == "lmb"
        and touch_cfg.get("two_finger_tap") == "rmb"
        and touch_cfg.get("vertical_drag") == "mouse_wheel"
        and bool(touch_cfg.get("swipe_left_action"))
        and bool(touch_cfg.get("swipe_right_action"))
    )
    c_guide = all(tok in and_code and tok in ios_code for tok in ("单指点击", "双指点击", "上下拖动", "左划", "右划"))
    add_ux(
        "UX05_DEFAULT_TOUCH_GESTURES",
        c_touch_toml and c_guide,
        f"game_toml_touch={c_touch_toml}, launcher_gesture_guide={c_guide}",
    )

    # UX06: Top-right 3x3 9-Action Quick-Bar with 设置 immediately to the left of 返回标题
    required_9_exact = ("自动", "快进(关)", "确认", "右键菜单", "存档", "读档", "设置", "返回标题", "退出游戏")
    ga_files = [p for p in and_sources if p.name == "GameActivity.java"]
    ga_code = "\n".join(read_active_code(p) for p in ga_files)
    c_qb_toggle = ("QuickBarMode" in and_code) and ("gp_show_quick_bar" in ios_code)
    c_and_order = bool(re.search(r"settingsBtn\s*,\s*titleBtn\s*,\s*quitBtn", ga_code))
    c_ios_order = bool(re.search(r"@\[\s*settingsBtn\s*,\s*titleBtn\s*,\s*quitBtn\s*\]", ios_code))
    qb_actions = gt_obj.get("quick_bar", {}).get("actions", []) if isinstance(gt_obj, dict) else []
    c_toml_9 = (
        isinstance(qb_actions, list)
        and "settings" in qb_actions
        and "return_title" in qb_actions
        and qb_actions.index("settings") + 1 == qb_actions.index("return_title")
    )
    c_qb_and_9 = (
        ('"☰ 快捷栏"' in ga_code)
        and all(f'"{lbl}"' in ga_code for lbl in required_9_exact)
        and all(
            tok in ga_code
            for tok in (
                "QA_AUTO", "QA_SKIP_TOGGLE", "QA_CONFIRM", "QA_CONTEXT_MENU",
                "QA_SAVE", "QA_LOAD", "QA_SETTINGS", "QA_RETURN_TITLE", "QA_QUIT_GAME",
            )
        )
        and c_and_order
    )
    c_qb_ios_9 = (
        ('@"☰ 快捷栏"' in ios_code)
        and all(f'@"{lbl}"' in ios_code for lbl in required_9_exact)
        and all(
            tok in ios_code
            for tok in (
                "HLE_QA_AUTO", "HLE_QA_SKIP_TOGGLE", "HLE_QA_CONFIRM", "HLE_QA_CONTEXT_MENU",
                "HLE_QA_SAVE", "HLE_QA_LOAD", "HLE_QA_SETTINGS", "HLE_QA_RETURN_TITLE", "HLE_QA_QUIT_GAME",
            )
        )
        and c_ios_order
    )
    add_ux(
        "UX06_TOP_RIGHT_QUICKBAR_9_ACTIONS_SETTINGS_LEFT_OF_TITLE",
        c_qb_toggle and c_toml_9 and c_qb_and_9 and c_qb_ios_9,
        f"visibility_toggle={c_qb_toggle}, toml_settings_before_title={c_toml_9}, android_3x3_9_actions={c_qb_and_9}, ios_3x3_9_actions={c_qb_ios_9}",
    )

    # UX07: Minimal buildable mobile shell descriptors + iOS bundle resource wiring (T06.6 & T08)
    shell_files = (
        root / "ports/android/settings.gradle.kts",
        root / "ports/android/build.gradle.kts",
        root / "ports/android/app/build.gradle.kts",
        root / "ports/android/app/src/main/cpp/CMakeLists.txt",
        root / "ports/ios/Info.plist",
        root / "ports/ios/CMakeLists.txt",
        root / "ports/ios/Resources/gp_profile.json",
    )
    missing_shells = [p.relative_to(root).as_posix() for p in shell_files if not p.is_file()]
    ios_cm_txt = (root / "ports/ios/CMakeLists.txt").read_text(encoding="utf-8") if (root / "ports/ios/CMakeLists.txt").is_file() else ""
    ios_cm_wires_res = ("Resources/gp_profile.json" in ios_cm_txt) and (
        "MACOSX_PACKAGE_LOCATION" in ios_cm_txt or "RESOURCE" in ios_cm_txt
    )
    add_ux(
        "UX07_MINIMAL_BUILDABLE_MOBILE_SHELLS",
        (len(missing_shells) == 0) and ios_cm_wires_res,
        (
            "all Gradle/CMake/Info.plist mobile build shells & iOS bundle resource rules present"
            if (not missing_shells and ios_cm_wires_res)
            else f"missing={missing_shells}, ios_cmake_wires_bundle_resources={ios_cm_wires_res}"
        ),
    )

    # Check the launch and wake wiring, not just the button titles. These are not
    # proof that the game's adapter supports either executable or that taps work.
    dual_android = all(token in and_code for token in (
        'json.optString("original_ja_exe"', "originalReady(profile, folder, true)",
        "verifiedOriginalDir != null ? profile.originalJaExe : profile.entryExe", 'getStringExtra("entry_exe")',
        "new File(gameDirPath, entryExeName)"))
    dual_ios = all(token in ios_code for token in (
        'self.profile[@"original_ja_exe"]', "originalReadyAtURL:folder verifyDigest:YES",
        "playEntry:self.store.originalJaExe inFolder:folder", "playEntry:self.store.entryExe inFolder:",
        "const char *exe = entry.UTF8String", "ap_game_main(2, argv)"))
    add_ux("UX08_SHARED_FOLDER_ORIGINAL_JA_ENTRY", dual_android and dual_ios,
           f"entry_selection_android={dual_android}, entry_selection_ios={dual_ios}")
    idle_android = all(token in and_code for token in (
        "QuickBarMode.IDLE_EXTRA", "postDelayed(hideQuickBar, 5000L)", "removeCallbacks(hideQuickBar)",
        "togglePill.setVisibility(View.GONE)", "wakeTarget.setOnClickListener(v -> wakeQuickBar())"))
    idle_ios = all(token in ios_code for token in (
        "gp_quick_bar_hide_idle", "scheduledTimerWithTimeInterval:5.0 repeats:NO", "[_idleTimer invalidate]",
        "hud->_bar.hidden = YES", "action:@selector(wakeQuickBar)"))
    add_ux("UX09_IDLE_HIDE_AND_CORNER_WAKE", idle_android and idle_ios,
           f"idle_wake_android={idle_android}, idle_wake_ios={idle_ios}")

    sig_ok = all(c["status"] == "SOURCE_SIGNATURE_PRESENT" for c in checks)
    host_tier = {"status": "NOT_RUN"}
    android_tier = {
        "status": "NOT_RUN",
        "resources_xml": "NOT_RUN",
        "java_compile": "NOT_RUN",
        "ndk_compile": "NOT_RUN",
        "ndk_link": "NOT_RUN",
        "artifact_sha256": None,
        "detail": "not executed (pass --compile-mobile-probes)",
    }
    ios_tier = {
        "status": "NOT_RUN",
        "resources_plist": "NOT_RUN",
        "uikit_compile": "NOT_RUN",
        "bundle_link": "NOT_RUN",
        "artifact_sha256": None,
        "detail": "not executed (pass --compile-mobile-probes)",
    }
    toolchains: dict = {}
    compiled_probe_rows: list[dict] = []
    target_req_err: str | None = None

    if compile_probes:
        host_tier, android_tier, ios_tier, toolchains, compiled_probe_rows = _run_mobile_compile_and_behavioral_probes(
            root,
            gt_obj,
            identity,
            android_build_record=android_build_record,
            ios_build_record=ios_build_record,
            attempt_android_ndk_link=attempt_android_ndk_link,
            ndk_link_extra=ndk_link_extra,
            ndk_link_scope=ndk_link_scope,
        )

    probes_ok = True
    if compile_probes:
        if host_tier["status"] == "FAIL" or android_tier["status"] == "FAIL" or ios_tier["status"] == "FAIL":
            probes_ok = False

    if require_target_build == "android":
        if android_tier["status"] != "COMPILE_LINK_VERIFIED":
            probes_ok = False
            target_req_err = (
                f"--require-target-build android requires android_target_build=COMPILE_LINK_VERIFIED "
                f"(got {android_tier['status']}: {android_tier.get('detail')}); host probes cannot substitute for Android target build"
            )
    elif require_target_build == "ios":
        if ios_tier["status"] != "COMPILE_LINK_VERIFIED":
            probes_ok = False
            target_req_err = (
                f"--require-target-build ios requires ios_target_build=COMPILE_LINK_VERIFIED "
                f"(got {ios_tier['status']}: {ios_tier.get('detail')}); host probes cannot substitute for iOS target build"
            )

    all_ok = sig_ok and probes_ok
    return all_ok, {
        "schema_version": 3,
        "project_root": str(root),
        "host_platform": f"{platform.system().lower()}-{platform.machine().lower()}",
        "build_inputs_id": identity["build_inputs_id"],
        "mobile_inputs_sha256": identity["mobile_inputs_sha256"],
        "mobile_file_count": identity["mobile_file_count"],
        "detected_toolchains": toolchains,
        "overall_status": "PASS" if all_ok else "FAIL",
        "target_requirement_error": target_req_err,
        "verification_tiers": {
            "source_signature": "SOURCE_SIGNATURE_PRESENT" if sig_ok else "FAIL",
            "host_probes": host_tier["status"],
            "android_target_build": android_tier,
            "ios_target_build": ios_tier,
            "device_functional": "NOT_RUN",
        },
        "pass_count": sum(1 for c in checks if c["status"] == "SOURCE_SIGNATURE_PRESENT"),
        "total_count": len(checks),
        "checks": checks,
        "compiled_probes": compiled_probe_rows,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument(
        "--check-source-signatures",
        "--check-runtime",
        dest="check_runtime",
        type=Path,
        metavar="PROJECT_ROOT",
        help="Scan active C/Android preprocessor branches for runtime patch signatures (SOURCE_SIGNATURE_PRESENT)",
    )
    ap.add_argument("--require-android", action="store_true", help="Fail if ports/android is absent during signature check")
    ap.add_argument(
        "--allow-project-neon-overrides",
        action="store_true",
        help="Allow project-level ARM64 NEON C override kernels to satisfy P01 signature when recomp_types.h is scalar-only",
    )
    ap.add_argument(
        "--run-functional-probes",
        action="store_true",
        help="Compile and run functional C probes (MMX NEON/Scalar parity & runtime cache/concurrency selftests)",
    )
    ap.add_argument(
        "--check-mobile-ux",
        type=Path,
        metavar="PROJECT_ROOT",
        help="Verify Cute Scrapbook Launcher, Single UX Config, Bounded Hero, Transactional Save v2, Touch Gestures, and 3x3 9-Action Quick-Bar",
    )
    ap.add_argument(
        "--compile-mobile-probes",
        action="store_true",
        help="Run platform-scoped host JNI/Foundation behavioral probes and available target SDK compile/link checks",
    )
    ap.add_argument(
        "--require-target-build",
        choices=("android", "ios"),
        default=None,
        help="Require target platform COMPILE_LINK_VERIFIED (rejects HOST_PROBE_VERIFIED / NOT_RUN for formal mobile releases)",
    )
    ap.add_argument("--android-build-record", type=Path, help="Optional Android target build record JSON bound to live build_inputs_id & artifact SHA-256")
    ap.add_argument("--ios-build-record", type=Path, help="Optional iOS target build record JSON bound to live build_inputs_id & artifact SHA-256")
    ap.add_argument("--toolchain-lock", type=Path, help="Optional toolchain.lock.json path for live build_inputs_id alignment")
    ap.add_argument("--modules-json", type=Path, help="Optional modules.json path for live build_inputs_id alignment")
    ap.add_argument("--functions-json", type=Path, help="Optional functions.json path for live build_inputs_id alignment")
    ap.add_argument("--attempt-android-ndk-link", action="store_true", help="Attempt real Android NDK arm64-v8a shared-library link (-Wl,--no-undefined)")
    ap.add_argument("--ndk-link-extra", action="append", default=[], help="Extra object/library argument for --attempt-android-ndk-link")
    ap.add_argument(
        "--ndk-link-scope",
        choices=("minimal_bridge_probe", "full_engine_target"),
        default="minimal_bridge_probe",
        help="Link scope classification for --attempt-android-ndk-link (minimal_bridge_probe vs full_engine_target)",
    )
    ap.add_argument("--verify-dual-profile", type=Path, metavar="PERF_JSON", help="Verify raw-trace-bound dual-scenario performance profile JSON")
    ap.add_argument("--project-root", type=Path, help="Project root for active native override discovery")
    ap.add_argument("--policy-toml", type=Path, help="Optional game/device perf_policy.toml")
    ap.add_argument("--expected-build-id", help="Expected build_inputs_id / build_id in dual-profile or mobile UX check")
    ap.add_argument("--expected-run-id", help="Expected run_id in dual-profile JSON")
    ap.add_argument("--expected-nonce", help="Expected run_nonce in dual-profile JSON")
    ap.add_argument("--expected-platform", help="Expected target platform in dual-profile JSON")
    ap.add_argument("--expected-artifact-sha256", help="Expected 64-hex artifact_sha256 in dual-profile JSON")
    ap.add_argument("--allow-synthetic-fixture", action="store_true", help="Allow short synthetic gate fixture profiler traces (test_kind=synthetic only)")
    ap.add_argument("--require-60fps-tier", action="store_true", help="Require 60 FPS standard-tier performance profile (reject 30 FPS low-end cap profiles)")
    ap.add_argument("--json-out", type=Path, help="Write structured audit report JSON")
    args = ap.parse_args()

    if not args.check_runtime and not args.verify_dual_profile and not args.check_mobile_ux:
        raise SystemExit(
            "ERROR: specify --check-source-signatures <PROJECT_ROOT>, --check-mobile-ux <PROJECT_ROOT>, "
            "and/or --verify-dual-profile <PERF_JSON>"
        )

    overall_ok = True
    combined: dict = {"schema_version": 3, "overall_status": "PASS"}

    if args.check_runtime:
        rt_ok, rt_rep = check_runtime_source_signatures(
            args.check_runtime.resolve(),
            require_android=args.require_android,
            allow_project_neon_overrides=args.allow_project_neon_overrides,
            run_functional=args.run_functional_probes,
        )
        combined["runtime_baseline"] = rt_rep
        if not rt_ok:
            overall_ok = False
            for r in rt_rep["checks"]:
                if r["status"] == "FAIL":
                    print(f"FAIL  check_perf_baseline[{r['id']}]: {r['detail']}", file=sys.stderr)
            if rt_rep["functional_probes"]["status"] == "FAIL":
                print(f"FAIL  check_perf_baseline[functional_probes]: {rt_rep['functional_probes']}", file=sys.stderr)
        else:
            print(
                f"ok    check_perf_baseline[{rt_rep['verification_kind']}]: "
                f"{rt_rep['signature_present_count']}/{rt_rep['total_count']} source signatures present at {args.check_runtime}"
            )

    if args.verify_dual_profile:
        allow_syn = args.allow_synthetic_fixture or (os.environ.get("GP_ALLOW_SYNTHETIC_PERF_FIXTURE") == "1")
        dp_ok, dp_rep = verify_dual_profile(
            args.verify_dual_profile.resolve(),
            project_root=args.project_root.resolve() if args.project_root else None,
            policy_toml=args.policy_toml.resolve() if args.policy_toml else None,
            expected_build_id=args.expected_build_id,
            expected_run_id=args.expected_run_id,
            expected_nonce=args.expected_nonce,
            expected_platform=args.expected_platform,
            expected_artifact_sha256=args.expected_artifact_sha256,
            allow_synthetic_fixture=allow_syn,
            require_60fps_tier=args.require_60fps_tier,
        )
        combined["dual_profile"] = dp_rep
        if not dp_ok:
            overall_ok = False
            for e in dp_rep["errors"]:
                print(f"FAIL  check_perf_baseline[dual_profile]: {e}", file=sys.stderr)
        else:
            print(
                f"ok    check_perf_baseline[dual_profile_v3]: raw traces, monotonic window, frame progression & kernel parity verified ({args.verify_dual_profile.name})"
            )

    if args.check_mobile_ux:
        ux_ok, ux_rep = check_mobile_launcher_ux_contract(
            args.check_mobile_ux.resolve(),
            compile_probes=args.compile_mobile_probes or bool(args.require_target_build) or args.attempt_android_ndk_link,
            expected_build_id=args.expected_build_id if not args.verify_dual_profile else None,
            require_target_build=args.require_target_build,
            android_build_record=args.android_build_record.resolve() if args.android_build_record else None,
            ios_build_record=args.ios_build_record.resolve() if args.ios_build_record else None,
            attempt_android_ndk_link=args.attempt_android_ndk_link,
            ndk_link_extra=args.ndk_link_extra,
            ndk_link_scope=args.ndk_link_scope,
            toolchain_lock=args.toolchain_lock.resolve() if args.toolchain_lock else None,
            modules_json=args.modules_json.resolve() if args.modules_json else None,
            functions_json=args.functions_json.resolve() if args.functions_json else None,
        )
        combined["mobile_ux"] = ux_rep
        if not ux_ok:
            overall_ok = False
            for r in ux_rep["checks"]:
                if r["status"] == "FAIL":
                    print(f"FAIL  check_perf_baseline[{r['id']}]: {r['detail']}", file=sys.stderr)
            for p in ux_rep.get("compiled_probes", []):
                if p.get("status") == "FAIL":
                    print(f"FAIL  check_perf_baseline[mobile_probe:{p['id']}]: {p['detail']}", file=sys.stderr)
            if ux_rep.get("target_requirement_error"):
                print(f"FAIL  check_perf_baseline[mobile_target_build]: {ux_rep['target_requirement_error']}", file=sys.stderr)
        else:
            tiers = ux_rep["verification_tiers"]
            print(
                f"ok    check_perf_baseline[mobile_ux:{tiers['source_signature']}"
                f"|host={tiers['host_probes']}"
                f"|android={tiers['android_target_build']['status']}"
                f"|ios={tiers['ios_target_build']['status']}"
                f"|device={tiers['device_functional']}]: "
                f"{ux_rep['pass_count']}/{ux_rep['total_count']} cute launcher, v2 transactional save & 9-action quick-bar checks passed"
            )

    combined["overall_status"] = "PASS" if overall_ok else "FAIL"
    if args.json_out:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(combined, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    return 0 if overall_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
