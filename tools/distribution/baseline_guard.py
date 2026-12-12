#!/usr/bin/env python3
"""Create and strictly verify read-only baseline manifests for original game directories.

Enforces fail-closed baseline contracts:
  - Refuses to overwrite an existing baseline manifest on `create` unless `--replace`
    and a non-empty `--reason` are explicitly provided.
  - Requires valid relative paths, non-negative integer sizes, and 64-hex SHA-256 digests
    for every entry; rejects normalized NFC path duplicates, path traversal, symlinks,
    and empty manifests (unless `--allow-empty` is explicitly passed in non-release mode).
  - Separates two verification policies:
      * `--mode strict-origin` (default): verifies original directory was never touched
        (requires `mtime_ns` in manifest and checks `SHA-256 + size + mtime_ns`).
      * `--mode content-only`: verifies copied content identity across filesystems where
        timestamps legitimately differ (checks `SHA-256 + size`; incompatible with `--fast`).
  - `--strict-release` locks release-gate verification: forbids `--fast`, `--allow-empty`,
    `--allow-renamed-dir`, and ad-hoc `--exclude` widening.

Usage:
  baseline_guard.py create <game_dir> --out baseline_manifest.json [--replace --reason "..."]
  baseline_guard.py verify <game_dir> --baseline baseline_manifest.json [--mode strict-origin|content-only]
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import sys
import unicodedata

RE_SHA256 = re.compile(r"^[0-9a-f]{64}$")


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while chunk := f.read(4 * 1024 * 1024):
            h.update(chunk)
    return h.hexdigest()


def is_safe_rel_posix_path(rel: str) -> bool:
    if not rel or rel.startswith("/") or rel.endswith("/") or "\\" in rel:
        return False
    for seg in rel.split("/"):
        if not seg or seg in (".", ".."):
            return False
        if any(ord(ch) < 32 for ch in seg):
            return False
    return True


def compute_manifest_content_sha256(entries: list[dict]) -> str:
    canonical = [
        {"path": e["path"], "size": e["size"], "sha256": e["sha256"]}
        for e in sorted(entries, key=lambda item: item["path"])
    ]
    raw = json.dumps(canonical, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
    return hashlib.sha256(raw).hexdigest()


def cmd_create(
    game_dir: Path,
    out_path: Path,
    exclude_names: set[str],
    *,
    allow_empty: bool = False,
    replace: bool = False,
    reason: str | None = None,
) -> int:
    if not game_dir.is_dir():
        raise SystemExit(f"ERROR: game directory not found: {game_dir}")
    if game_dir.is_symlink():
        raise SystemExit(f"ERROR: game directory root must not be a symlink: {game_dir}")

    gdir_res = game_dir.resolve()
    out_parent_res = out_path.parent.resolve() if out_path.parent.exists() else out_path.resolve().parent
    out_res = out_parent_res / out_path.name
    if out_res == gdir_res or gdir_res in out_res.parents:
        raise SystemExit(f"ERROR: refusing to write baseline manifest inside read-only game directory: {out_path}")

    prev_manifest_sha256: str | None = None
    if out_path.exists():
        if not replace:
            raise SystemExit(
                f"ERROR: baseline manifest already exists: {out_path} "
                f"(refusing to overwrite; pass --replace --reason '...' if intentionally re-baselining)"
            )
        if not reason or not reason.strip():
            raise SystemExit("ERROR: --replace requires a non-empty --reason explaining why the baseline is replaced")
        prev_manifest_sha256 = sha256_file(out_path)
    elif replace:
        if not reason or not reason.strip():
            raise SystemExit("ERROR: --replace requires a non-empty --reason")

    for ex in exclude_names:
        if not ex or "/" in ex or "\\" in ex or ex in (".", ".."):
            raise SystemExit(f"ERROR: --exclude must be a bare filename, got: {ex!r}")

    entries = []
    seen_rel: set[str] = set()
    total_bytes = 0
    for p in sorted(game_dir.rglob("*")):
        if p.is_symlink():
            raise SystemExit(f"ERROR: unexpected symlink inside read-only game directory: {p}")
        if not p.is_file():
            continue
        if p.name in exclude_names:
            continue
        rel = unicodedata.normalize("NFC", p.relative_to(game_dir).as_posix())
        if not is_safe_rel_posix_path(rel):
            raise SystemExit(f"ERROR: unsafe relative file path inside game directory: {rel!r}")
        if rel in seen_rel:
            raise SystemExit(f"ERROR: Unicode normalization collision in game directory for path: {rel}")
        seen_rel.add(rel)
        st = p.stat()
        entries.append({
            "path": rel,
            "size": st.st_size,
            "mtime_ns": st.st_mtime_ns,
            "sha256": sha256_file(p),
        })
        total_bytes += st.st_size

    if not entries and not allow_empty:
        raise SystemExit(f"ERROR: game directory has zero tracked files: {game_dir}")

    entries.sort(key=lambda e: e["path"])
    manifest: dict[str, object] = {
        "schema_version": 1,
        "created_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "source_dir_name": unicodedata.normalize("NFC", gdir_res.name),
        "excluded_names": sorted(exclude_names),
        "file_count": len(entries),
        "total_bytes": total_bytes,
        "content_sha256": compute_manifest_content_sha256(entries),
        "files": entries,
    }
    if prev_manifest_sha256 is not None:
        manifest["replaced_previous_manifest_sha256"] = prev_manifest_sha256
        manifest["replace_reason"] = reason.strip() if reason else ""

    out_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_out = out_path.with_name(f".{out_path.name}.tmp")
    tmp_out.write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    tmp_out.replace(out_path)
    print(f"ok    baseline_guard create: {len(entries)} files, {total_bytes:,} B -> {out_path}")
    return 0


def validate_manifest_contract(
    manifest: object,
    baseline_path: Path,
    *,
    require_mtime: bool,
    allow_empty: bool,
) -> tuple[dict[str, dict], set[str]]:
    if not isinstance(manifest, dict):
        raise ValueError(f"invalid baseline manifest root in {baseline_path}: expected JSON object")
    if manifest.get("schema_version") != 1 or not isinstance(manifest.get("files"), list):
        raise ValueError(f"invalid baseline manifest schema in {baseline_path}")

    if "excluded_names" in manifest:
        raw_ex = manifest["excluded_names"]
        if (
            not isinstance(raw_ex, list)
            or not all(isinstance(x, str) and x and "/" not in x and "\\" not in x for x in raw_ex)
        ):
            raise ValueError(f"{baseline_path}: 'excluded_names' must be a list of bare filenames")
        excluded = set(raw_ex)
    else:
        # Do not silently invent exclusions if an old manifest omitted excluded_names
        excluded = set()

    files = manifest["files"]
    if "file_count" in manifest:
        fc = manifest["file_count"]
        if isinstance(fc, bool) or not isinstance(fc, int) or fc != len(files):
            raise ValueError(f"{baseline_path}: file_count ({fc!r}) != len(files) ({len(files)})")

    expected: dict[str, dict] = {}
    sum_bytes = 0
    for idx, entry in enumerate(files):
        if not isinstance(entry, dict):
            raise ValueError(f"{baseline_path}: files[{idx}] must be an object")
        raw_path = entry.get("path")
        if not isinstance(raw_path, str):
            raise ValueError(f"{baseline_path}: files[{idx}] missing string 'path'")
        rel = unicodedata.normalize("NFC", raw_path)
        if not is_safe_rel_posix_path(rel):
            raise ValueError(f"{baseline_path}: files[{idx}] contains unsafe relative path {raw_path!r}")
        if rel in expected:
            raise ValueError(f"{baseline_path}: duplicate normalized path in manifest: {rel}")

        sz = entry.get("size")
        if isinstance(sz, bool) or not isinstance(sz, int) or sz < 0:
            raise ValueError(f"{baseline_path}: files[{idx}] ({rel}) missing valid non-negative integer 'size'")

        sha = entry.get("sha256")
        if not isinstance(sha, str) or not RE_SHA256.fullmatch(sha):
            raise ValueError(
                f"{baseline_path}: files[{idx}] ({rel}) missing required 64-hex 'sha256' digest contract"
            )

        if "mtime_ns" in entry and entry["mtime_ns"] is not None:
            mt = entry["mtime_ns"]
            if isinstance(mt, bool) or not isinstance(mt, int) or mt < 0:
                raise ValueError(f"{baseline_path}: files[{idx}] ({rel}) has invalid 'mtime_ns': {mt!r}")
        elif require_mtime:
            raise ValueError(
                f"{baseline_path}: files[{idx}] ({rel}) missing required 'mtime_ns' for strict-origin verification"
            )

        expected[rel] = entry
        sum_bytes += sz

    if "total_bytes" in manifest:
        tb = manifest["total_bytes"]
        if isinstance(tb, bool) or not isinstance(tb, int) or tb != sum_bytes:
            raise ValueError(f"{baseline_path}: total_bytes ({tb!r}) != sum of entry sizes ({sum_bytes})")

    if "content_sha256" in manifest:
        csha = manifest["content_sha256"]
        actual_csha = compute_manifest_content_sha256(
            [{"path": k, "size": v["size"], "sha256": v["sha256"]} for k, v in expected.items()]
        )
        if csha != actual_csha:
            raise ValueError(f"{baseline_path}: manifest content_sha256 integrity mismatch")

    if not expected and not allow_empty:
        raise ValueError(f"{baseline_path}: baseline manifest contains zero files")

    return expected, excluded


def cmd_verify(
    game_dir: Path,
    baseline_path: Path,
    *,
    mode: str = "strict-origin",
    fast: bool = False,
    extra_exclude: set[str] | None = None,
    allow_renamed_dir: bool = False,
    allow_empty: bool = False,
    strict_release: bool = False,
) -> int:
    if strict_release:
        if fast:
            print("FAIL: --strict-release forbids --fast metadata-only verification", file=sys.stderr)
            return 1
        if allow_empty:
            print("FAIL: --strict-release forbids --allow-empty", file=sys.stderr)
            return 1
        if allow_renamed_dir:
            print("FAIL: --strict-release forbids --allow-renamed-dir", file=sys.stderr)
            return 1
        if extra_exclude:
            print("FAIL: --strict-release forbids ad-hoc --exclude widening", file=sys.stderr)
            return 1

    if mode == "content-only" and fast:
        print("FAIL: --mode content-only requires full SHA-256 verification and cannot be combined with --fast", file=sys.stderr)
        return 1

    if not game_dir.is_dir():
        print(f"FAIL: game directory not found: {game_dir}", file=sys.stderr)
        return 1
    if game_dir.is_symlink():
        print(f"FAIL: game directory root must not be a symlink: {game_dir}", file=sys.stderr)
        return 1
    if not baseline_path.is_file():
        print(f"FAIL: baseline manifest not found: {baseline_path}", file=sys.stderr)
        return 1

    try:
        manifest = json.loads(baseline_path.read_text(encoding="utf-8"))
        require_mtime = mode == "strict-origin"
        expected, excluded = validate_manifest_contract(
            manifest,
            baseline_path,
            require_mtime=require_mtime,
            allow_empty=allow_empty,
        )
    except (json.JSONDecodeError, ValueError, OSError) as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1

    expected_dir_name = unicodedata.normalize("NFC", str(manifest.get("source_dir_name", "")))
    actual_dir_name = unicodedata.normalize("NFC", game_dir.resolve().name)
    if expected_dir_name and not allow_renamed_dir and actual_dir_name != expected_dir_name:
        print(
            f"FAIL: directory basename mismatch: '{actual_dir_name}' != '{expected_dir_name}' "
            f"(pass --allow-renamed-dir if intentional)",
            file=sys.stderr,
        )
        return 1

    if extra_exclude:
        for ex in extra_exclude:
            if not ex or "/" in ex or "\\" in ex or ex in (".", ".."):
                print(f"FAIL: invalid --exclude filename {ex!r}", file=sys.stderr)
                return 1
        excluded |= extra_exclude

    actual: dict[str, Path] = {}
    for p in sorted(game_dir.rglob("*")):
        if p.is_symlink():
            print(f"FAIL: unexpected symlink found in game directory: {p}", file=sys.stderr)
            return 1
        if p.is_file():
            if p.name in excluded:
                continue
            rel = unicodedata.normalize("NFC", p.relative_to(game_dir).as_posix())
            if rel in actual:
                print(f"FAIL: Unicode normalization collision in game directory for {rel}", file=sys.stderr)
                return 1
            actual[rel] = p

    extra = sorted(set(actual) - set(expected))
    missing = sorted(set(expected) - set(actual))
    if extra:
        print(f"FAIL: baseline violation: {len(extra)} unexpected file(s) added: {extra[:5]}", file=sys.stderr)
        return 1
    if missing:
        print(f"FAIL: baseline violation: {len(missing)} file(s) missing: {missing[:5]}", file=sys.stderr)
        return 1

    total_bytes = 0
    for rel, entry in expected.items():
        p = actual[rel]
        st = p.stat()
        if st.st_size != entry["size"]:
            print(f"FAIL: size changed for {rel}: {st.st_size} != {entry['size']}", file=sys.stderr)
            return 1
        if mode == "strict-origin":
            if st.st_mtime_ns != entry["mtime_ns"]:
                print(f"FAIL: mtime changed for {rel}: {st.st_mtime_ns} != {entry['mtime_ns']}", file=sys.stderr)
                return 1
        if not fast:
            digest = sha256_file(p)
            if digest != entry["sha256"]:
                print(f"FAIL: SHA-256 changed for {rel}: {digest} != {entry['sha256']}", file=sys.stderr)
                return 1
        total_bytes += st.st_size

    if fast:
        label = "size+mtime metadata-only; SHA-256 NOT_RUN"
    elif mode == "content-only":
        label = "SHA-256+size content-only"
    else:
        label = "SHA-256+size+mtime"
    print(f"ok    baseline_guard verify: {len(expected)} files, {total_bytes:,} B ({label}) intact")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_create = sub.add_parser("create", help="Snapshot a read-only original game directory")
    p_create.add_argument("game_dir", type=Path)
    p_create.add_argument("--out", type=Path, required=True)
    p_create.add_argument("--exclude", action="append", default=None, help="Bare filenames to ignore (default: .DS_Store)")
    p_create.add_argument("--allow-empty", action="store_true", help="Allow snapshotting an empty directory")
    p_create.add_argument("--replace", action="store_true", help="Explicitly replace an existing baseline manifest")
    p_create.add_argument("--reason", help="Mandatory reason when --replace is used")

    p_verify = sub.add_parser("verify", help="Verify a game directory has zero mutations")
    p_verify.add_argument("game_dir", type=Path)
    p_verify.add_argument("--baseline", type=Path, required=True)
    p_verify.add_argument(
        "--mode",
        choices=("strict-origin", "content-only"),
        default="strict-origin",
        help="strict-origin checks SHA-256+size+mtime_ns on original dir; content-only checks SHA-256+size on copies",
    )
    p_verify.add_argument("--fast", action="store_true", help="Skip SHA-256 re-hash when size+mtime match (non-release only)")
    p_verify.add_argument("--exclude", action="append", default=[], help="Additional bare filenames to ignore (forbidden in --strict-release)")
    p_verify.add_argument("--allow-renamed-dir", action="store_true", help="Allow verifying a renamed directory")
    p_verify.add_argument("--allow-empty", action="store_true", help="Allow empty manifest")
    p_verify.add_argument("--strict-release", action="store_true", help="Enforce strict release-gate rules (no --fast, no extra --exclude)")

    args = ap.parse_args()
    if args.cmd == "create":
        excludes = set(args.exclude) if args.exclude is not None else {".DS_Store"}
        return cmd_create(
            args.game_dir,
            args.out,
            excludes,
            allow_empty=args.allow_empty,
            replace=args.replace,
            reason=args.reason,
        )
    return cmd_verify(
        args.game_dir,
        args.baseline,
        mode=args.mode,
        fast=args.fast,
        extra_exclude=set(args.exclude),
        allow_renamed_dir=args.allow_renamed_dir,
        allow_empty=args.allow_empty,
        strict_release=args.strict_release,
    )


if __name__ == "__main__":
    raise SystemExit(main())
