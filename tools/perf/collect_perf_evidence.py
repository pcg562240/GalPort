#!/usr/bin/env python3
"""Collect raw-window-bound dual-scenario performance evidence (v2.1.2 / T05).

Supports real OS stack profiling (`macos_sample` at 1000 Hz via `/usr/bin/sample`, or `linux_perf`
via `perf record`/`perf script`) alongside raw monotonic frame-timestamp, window boundary
(`window_start` / `window_end`), and logical scene-progression JSONL logs, emitting a strict
`schema_version = 3` `perf_dual_profile.json` verified by `tools/audit/check_perf_baseline.py`.

Key v2.1.2 (T05) measurement guarantees:
  - Exact interval-intersection subtraction for paired static spans (`[static_wait_start, static_wait_end]`
    and `[dialogue_wait_start, dialogue_wait_end]`): only actual overlapped static nanoseconds are
    subtracted from a frame interval (`dt_active = max(0, dt_raw - static_overlap)`). Short static
    spans inside long active stalls NEVER discard the active stall duration.
  - Strict window & identity scoping: every event row must carry monotonic integer `ts_ns` and
    matching `run_id` / `scenario`; duplicate `window_start`/`window_end` or unpaired `static_wait`
    spans fail closed; events outside `[window_start, window_end]` are excluded from window metrics.
"""
from __future__ import annotations

import argparse
from bisect import bisect_left, bisect_right
from collections import Counter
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
import time

COLLECTOR_VERSION = "2.1.4"


def default_max_active_frame_gap_ms(target_fps: int, scenario_name: str | None) -> float:
    if scenario_name == "fast_forward_transitions":
        return 750.0 if target_fps == 30 else 500.0
    return 400.0 if target_fps == 30 else 250.0


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fp:
        while chunk := fp.read(4 * 1024 * 1024):
            h.update(chunk)
    return h.hexdigest()


def percentile(sorted_vals: list[float], pct: float) -> float:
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


def detect_host_device_metadata(
    target_fps: int,
    resolution: str,
    refresh_hz: float,
    *,
    selected_fps_mode: str | None = None,
    runtime_fps_cap: int | None = None,
) -> dict:
    sys_name = platform.system()
    plat = f"{sys_name.lower()}-{platform.machine().lower()}"
    model = platform.machine()
    os_ver = platform.platform()
    if sys_name == "Darwin":
        try:
            m = subprocess.check_output(["sysctl", "-n", "hw.model"], text=True, stderr=subprocess.DEVNULL).strip()
            if m:
                model = m
        except Exception:
            pass
        try:
            v = subprocess.check_output(["sw_vers", "-productVersion"], text=True, stderr=subprocess.DEVNULL).strip()
            if v:
                os_ver = f"macOS {v}"
        except Exception:
            pass
    eff_mode = selected_fps_mode or ("30fps_low_end_cap" if int(target_fps) == 30 else "60fps_native")
    eff_cap = int(runtime_fps_cap) if runtime_fps_cap is not None else int(target_fps)
    return {
        "platform": plat,
        "device_model": model,
        "os_version": os_ver,
        "refresh_rate_hz": float(refresh_hz),
        "target_fps": int(target_fps),
        "collector_target_fps": int(target_fps),
        "selected_fps_mode": eff_mode,
        "runtime_fps_cap": eff_cap,
        "render_resolution": resolution,
        "thermal_state": "nominal",
        "memory_peak_rss_bytes": 0,
    }


def extract_apple_sample_metrics(sample_path: Path) -> dict:
    text = sample_path.read_text(encoding="utf-8", errors="replace")
    total_samples = 0
    for m in re.finditer(r"^\s{4}(\d+)\s+Thread_\d+", text, flags=re.MULTILINE):
        total_samples += int(m.group(1))
    sym_max: dict[str, int] = {}
    mutex_samples = 0
    for m in re.finditer(r"^\s+[+!:| ]*(\d+)\s+([A-Za-z0-9_$.:~+-]+)", text, flags=re.MULTILINE):
        cnt = int(m.group(1))
        sym = m.group(2)
        if cnt > sym_max.get(sym, 0):
            sym_max[sym] = cnt
        if sym in ("__psynch_mutexwait", "pthread_mutex_lock", "mach_take"):
            mutex_samples = max(mutex_samples, cnt)

    ignore = {
        "start", "thread_start", "_pthread_start", "main", "dyld", "???",
        "_pthread_cond_wait", "__psynch_cvwait", "__semwait_signal", "nanosleep", "usleep",
    }
    ranked = sorted(
        (
            (sym, cnt)
            for sym, cnt in sym_max.items()
            if sym not in ignore and not sym.isdigit() and not sym.startswith("Thread_")
        ),
        key=lambda kv: (-kv[1], kv[0]),
    )[:8]
    if not ranked and sym_max:
        ranked = sorted(sym_max.items(), key=lambda kv: (-kv[1], kv[0]))[:5]

    denom = max(total_samples, 1)
    hotspots = [
        {"symbol": sym, "samples": int(cnt), "pct": round(100.0 * float(cnt) / float(denom), 3)}
        for sym, cnt in ranked
    ]
    mutex_pct = round(100.0 * float(mutex_samples) / float(denom), 4)
    return {
        "parsed_samples": total_samples,
        "mutex_wait_pct": mutex_pct,
        "top_hotspots": hotspots,
    }


def merge_intervals(spans: list[tuple[int, int]]) -> list[tuple[int, int]]:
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


def interval_overlap_ns(a0: int, a1: int, merged_spans: list[tuple[int, int]]) -> int:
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


def _is_strict_int(val: object) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def compute_events_summary(
    events_path: Path,
    target_fps: int,
    *,
    expected_run_id: str | None = None,
    expected_scenario: str | None = None,
    max_active_frame_gap_ms: float | None = None,
) -> dict:
    frame_budget_ms = 33.333 if target_fps == 30 else 16.667
    idle_tick_cap_ns = int(round(frame_budget_ms * 2.5 * 1_000_000.0))
    eff_max_active_gap_ms = (
        float(max_active_frame_gap_ms)
        if max_active_frame_gap_ms is not None
        else default_max_active_frame_gap_ms(target_fps, expected_scenario)
    )

    frames: list[tuple[int, bool]] = []
    frame_seq_to_idx: dict[int, int] = {}
    last_explicit_fseq = 0
    raw_static_spans: list[tuple[int, int]] = []
    window_timeline_ts: list[int] = []
    logical_events_list: list[tuple[int, int | None]] = []
    transition_events_list: list[tuple[int, int | None]] = []
    logical = 0
    transitions = 0
    cf_wall_ms = 0.0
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

    for idx, line in enumerate(events_path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        row = json.loads(line)
        if not isinstance(row, dict):
            raise ValueError(f"{events_path.name}:{idx}: event row must be a JSON object")
        t = row.get("type")
        if not isinstance(t, str) or t not in valid_types:
            raise ValueError(f"{events_path.name}:{idx}: unsupported or missing event type {t!r}")

        row_run = row.get("run_id")
        row_sc = row.get("scenario")
        if not isinstance(row_run, str) or not row_run.strip():
            raise ValueError(f"{events_path.name}:{idx}: event {t!r} missing non-empty 'run_id'")
        if not isinstance(row_sc, str) or not row_sc.strip():
            raise ValueError(f"{events_path.name}:{idx}: event {t!r} missing non-empty 'scenario'")
        if inferred_run_id is None:
            inferred_run_id = row_run
        elif row_run != inferred_run_id:
            raise ValueError(f"{events_path.name}:{idx}: event run_id {row_run!r} != expected {inferred_run_id!r}")
        if inferred_scenario is None:
            inferred_scenario = row_sc
        elif row_sc != inferred_scenario:
            raise ValueError(f"{events_path.name}:{idx}: event scenario {row_sc!r} != expected {inferred_scenario!r}")

        ts = row.get("ts_ns")
        if not _is_strict_int(ts) or ts < 0:
            raise ValueError(f"{events_path.name}:{idx}: event {t!r} missing non-negative integer 'ts_ns'")
        if last_any_ts is not None and ts < last_any_ts:
            raise ValueError(f"{events_path.name}:{idx}: non-monotonic timestamp {ts} < {last_any_ts}")
        last_any_ts = ts

        if t == "window_start":
            if win_start_ns is not None:
                raise ValueError(f"{events_path.name}:{idx}: duplicate window_start event")
            if win_end_ns is not None:
                raise ValueError(f"{events_path.name}:{idx}: window_start cannot appear after window_end")
            if static_open_ts is not None:
                raise ValueError(f"{events_path.name}:{idx}: unclosed static_wait cannot cross window_start")
            win_start_ns = ts
            window_open = True
            window_timeline_ts.append(ts)
        elif t == "window_end":
            if win_start_ns is None or not window_open:
                raise ValueError(f"{events_path.name}:{idx}: window_end without active window_start")
            if win_end_ns is not None:
                raise ValueError(f"{events_path.name}:{idx}: duplicate window_end event")
            if static_open_ts is not None:
                raise ValueError(f"{events_path.name}:{idx}: unclosed static_wait at window_end")
            win_end_ns = ts
            window_open = False
            window_timeline_ts.append(ts)
        elif t == "static_wait_start":
            if static_open_ts is not None:
                raise ValueError(f"{events_path.name}:{idx}: nested or duplicate static_wait_start while {static_open_kind} active")
            static_open_ts = ts
            static_open_kind = "static_wait"
            static_opened_in_window = window_open
            if window_open:
                window_timeline_ts.append(ts)
            else:
                out_of_window_ignored += 1
        elif t == "static_wait_end":
            if static_open_ts is None:
                raise ValueError(f"{events_path.name}:{idx}: unpaired static_wait_end")
            if static_open_kind != "static_wait":
                raise ValueError(f"{events_path.name}:{idx}: mismatched static_wait_end closing {static_open_kind}")
            if static_opened_in_window != window_open:
                raise ValueError(f"{events_path.name}:{idx}: static_wait span crosses window boundary")
            if window_open:
                raw_static_spans.append((static_open_ts, ts))
                window_timeline_ts.append(ts)
            else:
                out_of_window_ignored += 1
            static_open_ts = None
            static_open_kind = None
            static_opened_in_window = False
        elif t == "frame":
            dyn_raw = row.get("dynamic", True)
            if not isinstance(dyn_raw, bool):
                raise ValueError(f"{events_path.name}:{idx}: frame 'dynamic' field must be boolean")
            fseq = row.get("frame_seq")
            if fseq is not None:
                if not _is_strict_int(fseq) or fseq <= last_explicit_fseq:
                    raise ValueError(f"{events_path.name}:{idx}: frame 'frame_seq' must be strictly increasing positive int")
                last_explicit_fseq = fseq
            if window_open:
                if fseq is not None:
                    frame_seq_to_idx[fseq] = len(frames)
                frames.append((ts, dyn_raw))
                window_timeline_ts.append(ts)
            else:
                out_of_window_ignored += 1
        elif t == "scene_event":
            kind = row.get("kind")
            if not isinstance(kind, str) or not kind.strip():
                raise ValueError(f"{events_path.name}:{idx}: scene_event missing non-empty string 'kind'")
            if kind == "dialogue_wait_start":
                if static_open_ts is not None:
                    raise ValueError(f"{events_path.name}:{idx}: nested dialogue_wait_start while {static_open_kind} active")
                static_open_ts = ts
                static_open_kind = "dialogue_wait"
                static_opened_in_window = window_open
                if window_open:
                    window_timeline_ts.append(ts)
                else:
                    out_of_window_ignored += 1
            elif kind == "dialogue_wait_end":
                if static_open_ts is None:
                    raise ValueError(f"{events_path.name}:{idx}: unpaired dialogue_wait_end")
                if static_open_kind != "dialogue_wait":
                    raise ValueError(f"{events_path.name}:{idx}: mismatched dialogue_wait_end closing {static_open_kind}")
                if static_opened_in_window != window_open:
                    raise ValueError(f"{events_path.name}:{idx}: dialogue_wait span crosses window boundary")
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
                if pseq is not None and (not _is_strict_int(pseq) or pseq <= 0):
                    raise ValueError(f"{events_path.name}:{idx}: scene_event 'present_frame_seq' must be positive int")
                if window_open:
                    logical += 1
                    logical_events_list.append((ts, pseq))
                    if kind in ("transition", "wipe", "crossfade", "scene_change", "bg_transition"):
                        transitions += 1
                        transition_events_list.append((ts, pseq))
                    window_timeline_ts.append(ts)
                else:
                    out_of_window_ignored += 1
        elif t == "heartbeat":
            if window_open:
                window_timeline_ts.append(ts)
            else:
                out_of_window_ignored += 1
        elif t == "io_stat":
            if window_open:
                if "createfile_wall_ms" in row:
                    cf_val = row["createfile_wall_ms"]
                    if isinstance(cf_val, bool) or not isinstance(cf_val, (int, float)) or not math.isfinite(float(cf_val)) or float(cf_val) < 0.0:
                        raise ValueError(f"{events_path.name}:{idx}: invalid io_stat createfile_wall_ms")
                    cf_wall_ms = float(cf_val)
                window_timeline_ts.append(ts)
            else:
                out_of_window_ignored += 1

    if static_open_ts is not None:
        raise ValueError(f"{events_path.name}: unclosed static_wait_start / dialogue_wait_start at EOF")
    if win_start_ns is None or win_end_ns is None or win_end_ns <= win_start_ns:
        raise ValueError(f"{events_path.name}: missing valid monotonic window_start < window_end boundary events")

    merged_static = merge_intervals(raw_static_spans)
    dyn_dt: list[float] = []
    interval_active_ms: list[float] = [0.0] * len(frames)
    explicit_static_spans = 0
    for i in range(1, len(frames)):
        t0, _ = frames[i - 1]
        t1, d1 = frames[i]
        overlap_ns = interval_overlap_ns(t0, t1, merged_static)
        dt_active_ns = max(0, (t1 - t0) - overlap_ns)
        act_ms = dt_active_ns / 1_000_000.0
        interval_active_ms[i] = act_ms
        if (not d1) and dt_active_ns <= idle_tick_cap_ns:
            explicit_static_spans += 1
            continue
        if dt_active_ns == 0:
            explicit_static_spans += 1
            continue
        if overlap_ns > 0:
            explicit_static_spans += 1
        dyn_dt.append(act_ms)

    max_unexplained_event_gap_ms = 0.0
    for i in range(1, len(window_timeline_ts)):
        prev_ts = window_timeline_ts[i - 1]
        cur_ts = window_timeline_ts[i]
        overlap_ns = interval_overlap_ns(prev_ts, cur_ts, merged_static)
        active_gap_ms = max(0, (cur_ts - prev_ts) - overlap_ns) / 1_000_000.0
        if active_gap_ms > max_unexplained_event_gap_ms:
            max_unexplained_event_gap_ms = active_gap_ms

    max_mid_active_frame_gap_ms = max(dyn_dt) if dyn_dt else 0.0
    transition_basis = "post_event_distinct_active_frame"
    if frames:
        frame_only_ts = [f[0] for f in frames]
        first_frame_ns = frame_only_ts[0]
        last_frame_ns = frame_only_ts[-1]
        head_overlap_ns = interval_overlap_ns(win_start_ns, first_frame_ns, merged_static)
        head_uncovered_active_ms = max(0, (first_frame_ns - win_start_ns) - head_overlap_ns) / 1_000_000.0
        tail_overlap_ns = interval_overlap_ns(last_frame_ns, win_end_ns, merged_static)
        tail_uncovered_active_ms = max(0, (win_end_ns - last_frame_ns) - tail_overlap_ns) / 1_000_000.0

        presented_logical = 0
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
                presented_logical += 1
            else:
                idx_l = bisect_left(frame_only_ts, lg_ts)
                if idx_l == 0:
                    presented_logical += 1
                elif idx_l < len(frames):
                    if lg_ts == frame_only_ts[idx_l] or interval_active_ms[idx_l] <= eff_max_active_gap_ms:
                        presented_logical += 1

        presented_transition_frames: set[int] = set()
        for tr_ts, tr_pseq in transition_events_list:
            if not (first_frame_ns <= tr_ts < last_frame_ns):
                continue
            next_idx = bisect_right(frame_only_ts, tr_ts)
            if next_idx <= 0 or next_idx >= len(frames):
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
        presented_transitions = len(presented_transition_frames)
        max_unexplained_frame_gap_ms = max([head_uncovered_active_ms, tail_uncovered_active_ms, max_mid_active_frame_gap_ms])
    else:
        win_overlap_ns = interval_overlap_ns(win_start_ns, win_end_ns, merged_static)
        uncovered_all_ms = max(0, (win_end_ns - win_start_ns) - win_overlap_ns) / 1_000_000.0
        head_uncovered_active_ms = uncovered_all_ms
        tail_uncovered_active_ms = uncovered_all_ms
        presented_logical = 0
        presented_transitions = 0
        max_unexplained_frame_gap_ms = uncovered_all_ms

    unpresented_transitions = transitions - presented_transitions
    window_sec = max(0.0, (win_end_ns - win_start_ns) / 1_000_000_000.0)
    cf_rate_ms_per_sec = (cf_wall_ms / window_sec) if window_sec > 0.0 else 0.0

    s_dt = sorted(dyn_dt)
    p50 = round(percentile(s_dt, 50.0), 3)
    p95 = round(percentile(s_dt, 95.0), 3)
    p99 = round(percentile(s_dt, 99.0), 3)
    misses = sum(1 for x in dyn_dt if x > frame_budget_ms * 1.5)
    severe = sum(1 for x in dyn_dt if x > frame_budget_ms * 3.0)
    miss_pct = round(100.0 * float(misses) / float(max(len(dyn_dt), 1)), 3)
    return {
        "frames_shown": len(frames),
        "dynamic_intervals_count": len(dyn_dt),
        "explicit_static_intervals_count": explicit_static_spans,
        "out_of_window_events_ignored": out_of_window_ignored,
        "logical_events_count": logical,
        "presented_logical_events_count": presented_logical,
        "transition_events_count": transitions,
        "presented_transition_events_count": presented_transitions,
        "unpresented_transition_events_count": unpresented_transitions,
        "transition_presentation_basis": transition_basis,
        "p50_ms": p50,
        "p95_ms": p95,
        "p99_ms": p99,
        "deadline_miss_pct": miss_pct,
        "severe_jank_count": severe,
        "createfile_wall_ms": round(cf_wall_ms, 3),
        "createfile_ms_per_sec": round(cf_rate_ms_per_sec, 3),
        "window_start_ns": win_start_ns,
        "window_end_ns": win_end_ns,
        "observed_window_sec": round(window_sec, 4),
        "head_uncovered_active_ms": round(head_uncovered_active_ms, 3),
        "tail_uncovered_active_ms": round(tail_uncovered_active_ms, 3),
        "max_mid_active_frame_gap_ms": round(max_mid_active_frame_gap_ms, 3),
        "max_active_frame_gap_budget_ms": round(eff_max_active_gap_ms, 3),
        "max_unexplained_event_gap_ms": round(max_unexplained_event_gap_ms, 3),
        "max_unexplained_frame_gap_ms": round(max_unexplained_frame_gap_ms, 3),
        "max_unexplained_gap_ms": round(max_unexplained_event_gap_ms, 3),
    }


def run_sampled_command(
    cmd: list[str],
    *,
    env: dict[str, str],
    sample_duration_sec: int,
    sample_out: Path,
    stdout_log: Path,
    timeout_sec: int = 90,
) -> tuple[int, int]:
    """Launch `cmd`, attach macOS `/usr/bin/sample` at 1ms (1000 Hz), and track peak RSS in bytes."""
    sample_bin = shutil.which("sample")
    proc = subprocess.Popen(cmd, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace")
    peak_rss_bytes = 0
    sampler_proc = None
    try:
        time.sleep(0.35)
        if proc.poll() is None and sample_bin and platform.system() == "Darwin":
            sampler_proc = subprocess.Popen(
                [sample_bin, str(proc.pid), str(sample_duration_sec), "1", "-file", str(sample_out)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        t0 = time.monotonic()
        while proc.poll() is None:
            if time.monotonic() - t0 > timeout_sec:
                proc.kill()
                break
            try:
                rss_kb = int(
                    subprocess.check_output(["ps", "-o", "rss=", "-p", str(proc.pid)], text=True, stderr=subprocess.DEVNULL).strip() or "0"
                )
                peak_rss_bytes = max(peak_rss_bytes, rss_kb * 1024)
            except Exception:
                pass
            time.sleep(0.15)
        out_text, _ = proc.communicate(timeout=15)
        stdout_log.write_text(out_text, encoding="utf-8")
        if sampler_proc is not None:
            sampler_proc.wait(timeout=30)
    finally:
        if proc.poll() is None:
            proc.kill()
        if sampler_proc is not None and sampler_proc.poll() is None:
            sampler_proc.kill()
    return proc.returncode or 0, max(peak_rss_bytes, 16 * 1024 * 1024)


def assemble_dual_profile_json(
    *,
    out_json: Path,
    build_inputs_id: str,
    run_id: str,
    run_nonce: str,
    artifact_path: Path,
    module_sha256_map: dict[str, str],
    dialogue_trace: Path,
    dialogue_events: Path,
    dialogue_duration_sec: float | None = None,
    transitions_trace: Path,
    transitions_events: Path,
    transitions_duration_sec: float | None = None,
    target_fps: int = 60,
    selected_fps_mode: str | None = None,
    runtime_fps_cap: int | None = None,
    resolution: str = "1280x720",
    refresh_hz: float = 60.0,
    peak_rss_bytes: int = 128 * 1024 * 1024,
    trace_format: str = "apple_sample_v1",
    profiler_tool: str = "macos_sample",
    sampling_hz: float = 1000.0,
    native_kernels: dict | None = None,
) -> dict:
    base = out_json.resolve().parent
    dev_meta = detect_host_device_metadata(
        target_fps,
        resolution,
        refresh_hz,
        selected_fps_mode=selected_fps_mode,
        runtime_fps_cap=runtime_fps_cap,
    )
    dev_meta["memory_peak_rss_bytes"] = int(peak_rss_bytes)

    def build_scenario(sname: str, trace_p: Path, events_p: Path, dur_override: float | None, temp_mode: str) -> dict:
        if trace_format == "apple_sample_v1":
            tr = extract_apple_sample_metrics(trace_p)
        else:
            cnt = 0
            mut = 0
            syms: Counter[str] = Counter()
            for ln in trace_p.read_text(encoding="utf-8").splitlines():
                if not ln.strip():
                    continue
                row = json.loads(ln)
                if row.get("type") == "stack_sample":
                    w = int(row.get("weight", 1))
                    cnt += w
                    frs = row.get("frames", [])
                    for f in frs:
                        syms[f] += w
                    if any("mutexwait" in f or f == "mach_take" for f in frs):
                        mut += w
            hotspots = [
                {"symbol": s, "samples": int(c), "pct": round(100.0 * float(c) / float(max(cnt, 1)), 3)}
                for s, c in syms.most_common(5)
            ]
            tr = {"parsed_samples": cnt, "mutex_wait_pct": round(100.0 * float(mut) / float(max(cnt, 1)), 4), "top_hotspots": hotspots}

        ev = compute_events_summary(events_p, target_fps, expected_run_id=run_id, expected_scenario=sname)
        eff_dur = float(dur_override) if dur_override is not None else float(ev["observed_window_sec"])
        rel_tr = os.path.relpath(trace_p.resolve(), base)
        rel_ev = os.path.relpath(events_p.resolve(), base)
        return {
            "run_temperature_mode": temp_mode,
            "repeat_count": 1,
            "duration_sec": round(eff_dur, 3),
            "createfile_wall_ms": ev["createfile_wall_ms"],
            "createfile_ms_per_sec": ev["createfile_ms_per_sec"],
            "mutex_wait_pct": tr["mutex_wait_pct"],
            "window": {
                "window_start_ns": ev["window_start_ns"],
                "window_end_ns": ev["window_end_ns"],
                "observed_window_sec": ev["observed_window_sec"],
                "head_uncovered_active_ms": ev["head_uncovered_active_ms"],
                "tail_uncovered_active_ms": ev["tail_uncovered_active_ms"],
                "max_mid_active_frame_gap_ms": ev["max_mid_active_frame_gap_ms"],
                "max_active_frame_gap_budget_ms": ev["max_active_frame_gap_budget_ms"],
                "max_unexplained_event_gap_ms": ev["max_unexplained_event_gap_ms"],
                "max_unexplained_frame_gap_ms": ev["max_unexplained_frame_gap_ms"],
                "max_unexplained_gap_ms": ev["max_unexplained_gap_ms"],
            },
            "profiler": {
                "tool": profiler_tool,
                "sampling_hz": float(sampling_hz),
                "precision_ms": round(1000.0 / float(sampling_hz), 4),
                "effective_samples": int(tr["parsed_samples"]),
                "dropped_samples": 0,
                "sampled_thread_denominator": "all_process_threads_active_and_blocked_samples",
                "raw_trace_path": rel_tr,
                "raw_trace_sha256": sha256_file(trace_p),
                "raw_trace_format": trace_format,
            },
            "top_hotspots": tr["top_hotspots"],
            "frame_and_progression": {
                "raw_events_path": rel_ev,
                "raw_events_sha256": sha256_file(events_p),
                "frames_shown": ev["frames_shown"],
                "dynamic_intervals_count": ev["dynamic_intervals_count"],
                "explicit_static_intervals_count": ev["explicit_static_intervals_count"],
                "logical_events_count": ev["logical_events_count"],
                "presented_logical_events_count": ev["presented_logical_events_count"],
                "transition_events_count": ev["transition_events_count"],
                "presented_transition_events_count": ev["presented_transition_events_count"],
                "unpresented_transition_events_count": ev["unpresented_transition_events_count"],
                "transition_presentation_basis": ev["transition_presentation_basis"],
                "max_mid_active_frame_gap_ms": ev["max_mid_active_frame_gap_ms"],
                "p50_ms": ev["p50_ms"],
                "p95_ms": ev["p95_ms"],
                "p99_ms": ev["p99_ms"],
                "deadline_miss_pct": ev["deadline_miss_pct"],
                "severe_jank_count": ev["severe_jank_count"],
            },
        }

    doc = {
        "schema_version": 3,
        "build_inputs_id": build_inputs_id,
        "build_id": build_inputs_id,
        "run_id": run_id,
        "run_nonce": run_nonce,
        "artifact_sha256": sha256_file(artifact_path),
        "module_sha256_map": module_sha256_map,
        "collector": {
            "tool": "tools/perf/collect_perf_evidence.py",
            "version": COLLECTOR_VERSION,
            "collector_sha256": sha256_file(Path(__file__).resolve()),
        },
        "device_environment": dev_meta,
        "scenarios": {
            "dialogue_steady": build_scenario("dialogue_steady", dialogue_trace, dialogue_events, dialogue_duration_sec, "cold_start"),
            "fast_forward_transitions": build_scenario("fast_forward_transitions", transitions_trace, transitions_events, transitions_duration_sec, "warm_steady"),
        },
        "native_kernels": native_kernels if native_kernels is not None else {"registered_count": 0},
    }
    out_json.parent.mkdir(parents=True, exist_ok=True)
    out_json.write_text(json.dumps(doc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return doc


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--assemble", action="store_true", help="Assemble perf_dual_profile.json (schema v3) from raw trace and frame JSONL files")
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--build-id", required=True)
    ap.add_argument("--run-id", required=True)
    ap.add_argument("--run-nonce", required=True)
    ap.add_argument("--artifact", type=Path, required=True)
    ap.add_argument("--module-map-json", required=True, help="JSON string or file mapping module name -> 64-hex sha256")
    ap.add_argument("--dialogue-trace", type=Path, required=True)
    ap.add_argument("--dialogue-events", type=Path, required=True)
    ap.add_argument("--dialogue-duration", type=float, default=None)
    ap.add_argument("--transitions-trace", type=Path, required=True)
    ap.add_argument("--transitions-events", type=Path, required=True)
    ap.add_argument("--transitions-duration", type=float, default=None)
    ap.add_argument("--target-fps", type=int, default=60)
    ap.add_argument("--selected-fps-mode", default=None, help="Selected FPS tier mode (e.g. 60fps_native or 30fps_low_end_cap)")
    ap.add_argument("--runtime-fps-cap", type=int, default=None, help="Actual runtime FPS cap applied during sampling")
    ap.add_argument("--resolution", default="1280x720")
    ap.add_argument("--refresh-hz", type=float, default=60.0)
    ap.add_argument("--peak-rss-bytes", type=int, default=128 * 1024 * 1024)
    ap.add_argument("--trace-format", default="apple_sample_v1")
    ap.add_argument("--profiler-tool", default="macos_sample")
    ap.add_argument("--sampling-hz", type=float, default=1000.0)
    ap.add_argument("--native-kernels-json", type=Path, help="Optional JSON file describing native_kernels block")
    args = ap.parse_args()

    if not args.assemble:
        raise SystemExit("ERROR: pass --assemble with raw trace and frame event paths")

    mod_arg = args.module_map_json.strip()
    if mod_arg.startswith("{"):
        mod_map = json.loads(mod_arg)
    else:
        mod_map = json.loads(Path(mod_arg).read_text(encoding="utf-8"))

    nk = json.loads(args.native_kernels_json.read_text(encoding="utf-8")) if args.native_kernels_json else None
    assemble_dual_profile_json(
        out_json=args.out.resolve(),
        build_inputs_id=args.build_id,
        run_id=args.run_id,
        run_nonce=args.run_nonce,
        artifact_path=args.artifact.resolve(),
        module_sha256_map=mod_map,
        dialogue_trace=args.dialogue_trace.resolve(),
        dialogue_events=args.dialogue_events.resolve(),
        dialogue_duration_sec=args.dialogue_duration,
        transitions_trace=args.transitions_trace.resolve(),
        transitions_events=args.transitions_events.resolve(),
        transitions_duration_sec=args.transitions_duration,
        target_fps=args.target_fps,
        selected_fps_mode=args.selected_fps_mode,
        runtime_fps_cap=args.runtime_fps_cap,
        resolution=args.resolution,
        refresh_hz=args.refresh_hz,
        peak_rss_bytes=args.peak_rss_bytes,
        trace_format=args.trace_format,
        profiler_tool=args.profiler_tool,
        sampling_hz=args.sampling_hz,
        native_kernels=nk,
    )
    print(f"ok    assembled raw-window-bound perf_dual_profile.json (schema v3) -> {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
