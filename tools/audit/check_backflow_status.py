#!/usr/bin/env python3
"""Validate docs/backflow_status.json state machine, source-digest freshness, and bound evidence (v2.0.1 / 5.2).

Distinguishes "referenced hub file exists on disk" (`promoted_to_shared_runtime`) from
"this exact source revision was verified with fresh evidence" (`generated_template_verified`
and `migrated_to_other_games`):
  - Recomputes live SHA-256 of every file in `hub_files` and rejects stale proofs (`STALE_VERIFICATION`)
    whenever any tracked tool/runtime/template file has changed since its evidence was recorded.
  - Verifies top-level `workspace_digest` over all hub tools, runtime sources, and templates.
  - Verifies each `verification_runs[ref]` entry points to an existing JSON `evidence_file`
    matching `evidence_sha256`, `run_id`, `verified_platforms`, and embedded `verified_hub_digests`.
  - Requires `migrated_to_other_games` items to carry non-empty `migrated_projects` bound to a
    real game verification run (`run_id`, `build_inputs_id`, `artifact_sha256`, `evidence_sha256`)
    while honestly retaining unmigrated titles in `pending_migration_projects`.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

CANONICAL_STATES = (
    "proposed",
    "implemented_in_game",
    "promoted_to_shared_runtime",
    "generated_template_verified",
    "migrated_to_other_games",
)
VERIFIED_STATES = {"generated_template_verified", "migrated_to_other_games"}
RE_HEX64 = re.compile(r"^[0-9a-f]{64}$")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fp:
        while chunk := fp.read(4 * 1024 * 1024):
            h.update(chunk)
    return h.hexdigest()


# Keep the initializer's vendored source list and the hub proof in lockstep.
SOURCE_SUFFIXES = {".py", ".sh", ".c", ".h", ".json", ".template", ".xml",
                   ".toml", ".cmake", ".txt", ".md", ".cpp", ".m", ".mm", ".java"}


def source_files(root: Path):
    if root.is_symlink() or not root.is_dir():
        raise ValueError(f"Missing or linked source directory: {root}")
    for path in sorted(root.rglob("*")):
        parts = path.relative_to(root).parts
        if any(name.startswith(".") or name == "__pycache__" for name in parts):
            continue
        if path.is_symlink():
            raise ValueError(f"Linked source is not a reusable file: {path}")
        if path.is_file() and (path.name in {"LICENSE", "NOTICE"} or path.suffix in SOURCE_SUFFIXES):
            yield path


def collect_hub_core_digests(hub: Path) -> dict[str, str]:
    """Include nested tools, tests, auxiliary headers, license notices and self_check.sh."""
    return {fp.relative_to(hub).as_posix(): sha256_file(fp)
            for tree in ("scaffold", "tools") for fp in source_files(hub / tree)}


def _unique_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"Duplicate JSON key: {key}")
        result[key] = value
    return result


def _read_object(path: Path) -> dict:
    doc = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=_unique_keys)
    if not isinstance(doc, dict):
        raise ValueError("Expected a JSON object")
    return doc


def _local_file(hub: Path, rel: str) -> bool:
    if not isinstance(rel, str) or not rel or Path(rel).is_absolute() or ".." in Path(rel).parts:
        return False
    fp = hub / rel
    return fp.is_file() and fp.resolve().is_relative_to(hub.resolve())


def _digest_map(core: dict[str, str]) -> str:
    canonical = json.dumps(core, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
    return sha256_bytes(canonical)


def compute_workspace_digest(hub: Path) -> str:
    return _digest_map(collect_hub_core_digests(hub))


def validate_backflow_status(status_file: Path, hub: Path) -> list[str]:
    errors: list[str] = []
    if not status_file.is_file():
        return [f"Missing status file: {status_file}"]

    try:
        raw = _read_object(status_file)
    except (OSError, ValueError) as exc:
        return [f"Malformed JSON in {status_file}: {exc}"]

    if raw.get("schema_version") != 2:
        errors.append(
            f"Unsupported schema_version {raw.get('schema_version')!r} in {status_file} "
            f"(v2.0.1 requires schema_version == 2 with source/evidence digest binding)"
        )
        return errors

    if raw.get("allowed_states") != list(CANONICAL_STATES):
        errors.append("allowed_states does not match canonical 5-stage backflow state machine")

    for ver_field in ("shared_runtime_version", "scaffold_version"):
        if not isinstance(raw.get(ver_field), str) or not raw[ver_field].strip():
            errors.append(f"Missing non-empty top-level '{ver_field}'")

    actual_ws_digest = compute_workspace_digest(hub)
    claimed_ws_digest = raw.get("workspace_digest")
    if not isinstance(claimed_ws_digest, str) or not RE_HEX64.fullmatch(claimed_ws_digest):
        errors.append(f"Invalid or missing 64-hex 'workspace_digest': {claimed_ws_digest!r}")
    elif claimed_ws_digest != actual_ws_digest:
        errors.append(
            f"STALE_VERIFICATION: top-level workspace_digest ({claimed_ws_digest}) != live hub digest ({actual_ws_digest}); "
            f"hub tools/runtime/templates changed after backflow proof was recorded"
        )

    runs_raw = raw.get("verification_runs")
    if not isinstance(runs_raw, dict) or not runs_raw:
        errors.append("Missing or empty top-level 'verification_runs' map")
        runs_raw = {}

    verified_run_payloads: dict[str, dict] = {}
    for run_key, rmeta in runs_raw.items():
        if not isinstance(rmeta, dict):
            errors.append(f"verification_runs[{run_key!r}] must be an object")
            continue
        rid = rmeta.get("run_id")
        ev_rel = rmeta.get("evidence_file")
        ev_sha = rmeta.get("evidence_sha256")
        plat = rmeta.get("host_platform")
        if not isinstance(rid, str) or not rid.strip():
            errors.append(f"verification_runs[{run_key!r}] missing non-empty 'run_id'")
            continue
        if not isinstance(plat, str) or not plat.strip():
            errors.append(f"verification_runs[{run_key!r}] missing non-empty 'host_platform'")
        if not isinstance(ev_rel, str) or not ev_rel.strip():
            errors.append(f"verification_runs[{run_key!r}] missing 'evidence_file'")
            continue
        if not isinstance(ev_sha, str) or not RE_HEX64.fullmatch(ev_sha):
            errors.append(f"verification_runs[{run_key!r}] invalid 64-hex 'evidence_sha256'")
            continue
        ev_path = hub / ev_rel
        if not _local_file(hub, ev_rel):
            errors.append(f"verification_runs[{run_key!r}] evidence_file missing on disk: {ev_rel}")
            continue
        live_ev_sha = sha256_file(ev_path)
        if live_ev_sha != ev_sha:
            errors.append(
                f"STALE_VERIFICATION: verification_runs[{run_key!r}] evidence_sha256 ({ev_sha}) "
                f"!= on-disk {ev_rel} ({live_ev_sha})"
            )
            continue
        try:
            ev_doc = _read_object(ev_path)
        except (OSError, ValueError) as exc:
            errors.append(f"verification_runs[{run_key!r}] evidence_file {ev_rel} is malformed JSON: {exc}")
            continue
        if ev_doc.get("run_id") != rid:
            errors.append(
                f"verification_runs[{run_key!r}] run_id ({rid!r}) != evidence JSON run_id ({ev_doc.get('run_id')!r})"
            )
        if plat != ev_doc.get("host_platform"):
            errors.append(f"verification_runs[{run_key!r}] host_platform mismatch")
        if "build_inputs_id" in rmeta and rmeta["build_inputs_id"] != ev_doc.get("build_inputs_id"):
            errors.append(f"verification_runs[{run_key!r}] build_inputs_id mismatch")
        verified_run_payloads[run_key] = ev_doc

    items = raw.get("items")
    if not isinstance(items, list) or not items:
        errors.append("backflow_status.json contains no items")
        return errors

    seen_ids: set[str] = set()
    for idx, item in enumerate(items):
        if not isinstance(item, dict):
            errors.append(f"Invalid backflow item at #{idx}: expected object")
            continue
        iid = item.get("id")
        if not isinstance(iid, str) or not iid or iid in seen_ids:
            errors.append(f"Invalid or duplicate backflow item id at #{idx}: {iid!r}")
            continue
        seen_ids.add(iid)

        st = item.get("status")
        if st not in CANONICAL_STATES:
            errors.append(f"Item {iid}: invalid status {st!r}")
            continue

        hub_files = item.get("hub_files")
        if st in ("promoted_to_shared_runtime", *VERIFIED_STATES):
            if not isinstance(hub_files, list) or not hub_files:
                errors.append(f"Item {iid} ({st}): must list non-empty 'hub_files'")
                continue
            if not all(_local_file(hub, rel) for rel in hub_files) or len(set(hub_files)) != len(hub_files):
                errors.append(f"Item {iid}: invalid, missing or duplicate hub file")
                continue

        reg = str(item.get("regression_test", ""))
        reg_file = reg.split("::", 1)[0]
        if not _local_file(hub, reg_file):
            errors.append(f"Item {iid}: references missing regression_test file: {reg!r}")

        pending = item.get("pending_migration_projects")
        if not isinstance(pending, list) or not all(isinstance(x, str) and x.strip() for x in pending):
            errors.append(f"Item {iid}: invalid 'pending_migration_projects' list")
            continue

        if st in VERIFIED_STATES:
            if item.get("scaffold_version") != raw.get("scaffold_version"):
                errors.append(
                    f"STALE_VERIFICATION: item {iid} scaffold_version ({item.get('scaffold_version')!r}) "
                    f"!= current ({raw.get('scaffold_version')!r})"
                )

            v_plats = item.get("verified_platforms")
            if not isinstance(v_plats, list) or not v_plats or not all(isinstance(x, str) and x for x in v_plats):
                errors.append(f"Item {iid} ({st}): requires non-empty 'verified_platforms' list")

            sha_map = item.get("hub_files_sha256")
            if not isinstance(sha_map, dict) or set(sha_map.keys()) != set(hub_files or []):
                errors.append(
                    f"Item {iid} ({st}): 'hub_files_sha256' keys must match 'hub_files' 1-to-1"
                )
            else:
                for rel in hub_files or []:
                    fp = hub / rel
                    if not fp.is_file():
                        continue
                    live_sha = sha256_file(fp)
                    rec_sha = sha_map.get(rel)
                    if rec_sha != live_sha:
                        errors.append(
                            f"STALE_VERIFICATION: item {iid} file '{rel}' changed on disk "
                            f"(recorded {rec_sha} != live {live_sha})"
                        )

            run_ref = item.get("verification_run_ref")
            if not isinstance(run_ref, str) or run_ref not in runs_raw:
                errors.append(f"Item {iid} ({st}): missing valid 'verification_run_ref' in verification_runs")
            elif run_ref in verified_run_payloads:
                ev_doc = verified_run_payloads[run_ref]
                for key in ("workspace_digest", "scaffold_version", "shared_runtime_version"):
                    if ev_doc.get(key) != raw.get(key):
                        errors.append(f"STALE_VERIFICATION: item {iid} {key} mismatch against {run_ref}")
                platforms = ev_doc.get("verified_platforms")
                if (not isinstance(platforms, list) or not isinstance(v_plats, list)
                        or not all(isinstance(p, str) and p in platforms for p in v_plats)):
                    errors.append(f"Item {iid}: verified_platforms not attested by {run_ref}")
                ev_digests = ev_doc.get("verified_hub_digests", {})
                if not isinstance(ev_digests, dict):
                    errors.append(f"Item {iid}: invalid verified_hub_digests in {run_ref}")
                    continue
                if _digest_map(ev_digests) != actual_ws_digest:
                    errors.append(f"STALE_VERIFICATION: item {iid} incomplete workspace attestation in {run_ref}")
                if isinstance(sha_map, dict):
                    for rel, rec_sha in sha_map.items():
                        if ev_digests.get(rel) != rec_sha:
                            errors.append(
                                f"STALE_VERIFICATION: item {iid} file '{rel}' digest ({rec_sha}) "
                                f"is not attested by evidence '{run_ref}' ({ev_digests.get(rel)})"
                            )

            # Enforce P1-3 separation of historical source-project device evidence vs current revision verification
            dev_ver = str(item.get("device_verified", ""))
            if dev_ver.startswith("PASS"):
                cur_rev = item.get("current_revision_verification")
                if not isinstance(cur_rev, dict) or not any(
                    k.startswith(("android-", "ios-")) and str(v).startswith("PASS")
                    and isinstance(v_plats, list) and k in v_plats
                    for k, v in cur_rev.items()
                ):
                    errors.append(
                        f"Item {iid}: device_verified cannot claim 'PASS' without current_revision_verification "
                        f"recording a physical mobile platform ('android-*' / 'ios-*') == 'PASS' on this exact revision"
                    )

        if st == "migrated_to_other_games":
            mig_list = item.get("migrated_projects")
            if not isinstance(mig_list, list) or not mig_list:
                errors.append(f"Item {iid} (migrated_to_other_games): requires non-empty 'migrated_projects'")
            else:
                pending_set = set(item.get("pending_migration_projects", []))
                seen_projects: set[str] = set()
                for m_idx, mrow in enumerate(mig_list):
                    if not isinstance(mrow, dict):
                        errors.append(f"Item {iid}: migrated_projects[{m_idx}] must be an object")
                        continue
                    proj = mrow.get("project")
                    if not isinstance(proj, str) or not proj.strip():
                        errors.append(f"Item {iid}: migrated_projects[{m_idx}] missing 'project'")
                    elif proj in pending_set or proj in seen_projects:
                        errors.append(
                            f"Item {iid}: project '{proj}' must not be duplicated or still pending"
                        )
                    elif isinstance(proj, str):
                        seen_projects.add(proj)
                    for req_k in ("migrated_version", "run_id", "build_inputs_id"):
                        if not isinstance(mrow.get(req_k), str) or not mrow[req_k].strip():
                            errors.append(f"Item {iid}: migrated_projects[{m_idx}] missing '{req_k}'")
                    for sha_k in ("artifact_sha256", "evidence_sha256"):
                        v = mrow.get(sha_k)
                        if not isinstance(v, str) or not RE_HEX64.fullmatch(v) or v == ("0" * 64):
                            errors.append(f"Item {iid}: migrated_projects[{m_idx}] invalid 64-hex '{sha_k}'")
                    m_ref = mrow.get("verification_run_ref")
                    if not isinstance(m_ref, str) or m_ref not in verified_run_payloads:
                        errors.append(
                            f"Item {iid}: migrated_projects[{m_idx}] missing valid 'verification_run_ref'"
                        )
                    else:
                        m_ev = verified_run_payloads[m_ref]
                        for key in ("project", "run_id", "build_inputs_id", "artifact_sha256", "migrated_version"):
                            actual = m_ev.get(key, m_ev.get("scaffold_version") if key == "migrated_version" else None)
                            if actual != mrow.get(key):
                                errors.append(f"Item {iid}: migrated_projects[{m_idx}] {key} mismatch against {m_ref}")
                        if mrow.get("evidence_sha256") != runs_raw[m_ref]["evidence_sha256"]:
                            errors.append(f"Item {iid}: migrated_projects[{m_idx}] evidence_sha256 mismatch against {m_ref}")

    return errors


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument(
        "--status-file",
        type=Path,
        default=Path(__file__).resolve().parents[2] / "docs/backflow_status.json",
    )
    ap.add_argument(
        "--hub-root",
        type=Path,
        default=Path(__file__).resolve().parents[2],
    )
    ap.add_argument(
        "--print-workspace-digest",
        action="store_true",
        help="Print current deterministic hub workspace_digest and exit",
    )
    args = ap.parse_args()

    hub = args.hub_root.resolve()
    try:
        if args.print_workspace_digest:
            print(compute_workspace_digest(hub))
            return 0
        errs = validate_backflow_status(args.status_file.resolve(), hub)
    except (OSError, ValueError) as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1
    if errs:
        for e in errs:
            print(f"FAIL: {e}", file=sys.stderr)
        return 1

    raw = json.loads(args.status_file.read_text(encoding="utf-8"))
    items = raw["items"]
    counts = {s: sum(1 for x in items if x["status"] == s) for s in CANONICAL_STATES if any(x["status"] == s for x in items)}
    print(
        f"ok    check_backflow_status: {len(items)} tracked items verified "
        f"(workspace_digest={raw['workspace_digest'][:16]}..., states={counts})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
