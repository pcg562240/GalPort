#!/usr/bin/env python3
"""Read-only real-engine preflight, scaffold, legacy-upgrade, PAK & mobile-UX verification runner (v2.1.3).

Accepts one or more `--spec <project_slug>:<game_id>:<display_title>:<exe_name>:<readonly_game_dir>`
arguments and executes an isolated, strictly read-only verification pass per engine in a temporary
workspace:
  1. `baseline_guard.py create` + pre-run `verify --strict-release` on `<readonly_game_dir>`
  2. `build_identity.py modules` PE32 module inspection (`modules.json`)
  3. Fresh `init_port_project.py` initialization AND `--force` idempotent upgrade consistency check
  4. Read-only `prepare_launcher_assets.py --game-dir` (or `--clear` procedural fallback when packed in engine archive)
  5. Read-only `build_offline_pack.py --pak-only` + `--verify-pak --release-gate` on entry PE32 profile
  6. `check_perf_baseline.py --check-mobile-ux --compile-mobile-probes` (recording separated host probe vs target SDK tiers)
  7. Post-run `baseline_guard.py verify --strict-release` proving zero byte/mtime mutation on `<readonly_game_dir>`

Emits a copyright-free JSON report suitable for `docs/evidence/`.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import platform
import subprocess
import sys
import tempfile

HUB_ROOT = Path(__file__).resolve().parents[2]


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fp:
        while chunk := fp.read(4 * 1024 * 1024):
            h.update(chunk)
    return h.hexdigest()


def parse_spec(raw: str) -> tuple[str, str, str, str, Path]:
    parts = raw.split(":", 4)
    if len(parts) != 5:
        raise ValueError(
            f"Invalid --spec {raw!r}; expected '<project_slug>:<game_id>:<display_title>:<exe_name>:<readonly_game_dir>'"
        )
    slug, gid, title, exe, gdir_raw = parts
    return slug.strip(), gid.strip(), title.strip(), exe.strip(), Path(gdir_raw).expanduser().resolve()


def verify_one_target(slug: str, gid: str, title: str, exe_name: str, game_dir: Path, tmp_root: Path) -> dict:
    if not game_dir.is_dir():
        raise FileNotFoundError(f"Read-only game directory not found: {game_dir}")
    exe_path = game_dir / exe_name
    if not exe_path.is_file():
        raise FileNotFoundError(f"Entry executable not found: {exe_path}")

    proj = tmp_root / f"port_{gid}"
    baseline_json = tmp_root / f"baseline_{gid}.json"

    # 1. Lock & verify pre-run read-only baseline
    subprocess.run(
        [sys.executable, str(HUB_ROOT / "tools/distribution/baseline_guard.py"), "create", str(game_dir), "--out", str(baseline_json)],
        check=True,
        capture_output=True,
        text=True,
    )
    subprocess.run(
        [sys.executable, str(HUB_ROOT / "tools/distribution/baseline_guard.py"), "verify", str(game_dir), "--baseline", str(baseline_json), "--strict-release"],
        check=True,
        capture_output=True,
        text=True,
    )
    base_doc = json.loads(baseline_json.read_text(encoding="utf-8"))

    # 2. Fresh init vs --force upgrade vs --force --migrate-identity 3-way equivalence (Deliverable #6)
    init_cmd = [
        sys.executable,
        str(HUB_ROOT / "tools/init_port_project.py"),
        "--dest",
        str(proj),
        "--project-slug",
        slug,
        "--game-id",
        gid,
        "--display-title",
        title,
        "--exe-name",
        exe_name,
        "--with-pcrecomp",
    ]
    subprocess.run(init_cmd, check=True, capture_output=True, text=True)

    def tree_digest_map(root_p: Path) -> dict[str, str]:
        return {
            p.relative_to(root_p).as_posix(): sha256_file(p)
            for p in sorted(root_p.rglob("*"))
            if p.is_file()
        }

    def calc_proj_bid(root_p: Path) -> str:
        return subprocess.check_output(
            [
                sys.executable,
                str(root_p / "tools/audit/build_identity.py"),
                "build-id",
                "--project-root",
                str(root_p),
                "--game-toml",
                str(root_p / "game.toml"),
                "--project-json",
                str(root_p / "config/project.json"),
                "--toolchain-lock",
                str(root_p / "config/toolchain.lock.json"),
                "--print-only",
            ],
            text=True,
        ).strip()

    fresh_tree = tree_digest_map(proj)
    bid_fresh = calc_proj_bid(proj)

    # Simulate an older pre-v2.1.2 / different-identity project upgraded & migrated to target identity
    mig_proj = tmp_root / f"migrated_{gid}"
    subprocess.run(
        [
            sys.executable,
            str(HUB_ROOT / "tools/init_port_project.py"),
            "--dest",
            str(mig_proj),
            "--project-slug",
            "legacy_slug",
            "--game-id",
            "legacy_game",
            "--app-id",
            "org.example.legacy.nested",
            "--display-title",
            "Legacy Placeholder",
            "--exe-name",
            "Legacy.exe",
            "--with-pcrecomp",
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    subprocess.run(
        [
            sys.executable,
            str(HUB_ROOT / "tools/init_port_project.py"),
            "--dest",
            str(mig_proj),
            "--project-slug",
            slug,
            "--game-id",
            gid,
            "--display-title",
            title,
            "--exe-name",
            exe_name,
            "--with-pcrecomp",
            "--force",
            "--migrate-identity",
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    migrated_tree = tree_digest_map(mig_proj)
    bid_migrated = calc_proj_bid(mig_proj)
    assert fresh_tree == migrated_tree, f"Migrated file tree diverged from fresh init for {gid}"
    assert bid_fresh == bid_migrated, f"Migrated build_inputs_id diverged from fresh init: {bid_migrated} != {bid_fresh}"

    subprocess.run([*init_cmd, "--force"], check=True, capture_output=True, text=True)
    upgraded_tree = tree_digest_map(proj)
    bid_after_force = calc_proj_bid(proj)
    assert fresh_tree == upgraded_tree and bid_fresh == bid_after_force, (
        f"build_inputs_id drifted across idempotent --force: {bid_fresh} != {bid_after_force}"
    )

    # 2b. Simulate customized v2.1.1 & poisoned-v2.1.2 workspaces upgraded twice via --force (v2.1.3 / T01)
    cust_proj = tmp_root / f"customized_legacy_{gid}"
    subprocess.run([*init_cmd[:3], str(cust_proj), *init_cmd[4:]], check=True, capture_output=True, text=True)
    ga_file = next((cust_proj / "ports/android/app/src/main/java").rglob("GameActivity.java"))
    gt_file = cust_proj / "game.toml"
    ip_file = cust_proj / "ports/ios/Resources/gp_profile.json"
    ga_custom = ga_file.read_bytes() + b"\n// USER_CUSTOM_GAME_ACTIVITY_HOOK\n"
    gt_custom = gt_file.read_text(encoding="utf-8").replace('default_fps_mode = "60fps"', 'default_fps_mode = "30fps"').encode("utf-8")
    ip_doc = json.loads(ip_file.read_text(encoding="utf-8"))
    ip_doc["files"] = [{"name": exe_name, "bytes": exe_path.stat().st_size, "sha256": sha256_file(exe_path), "required": True}]
    ip_custom = (json.dumps(ip_doc, indent=4, ensure_ascii=False) + "\n").encode("utf-8")
    ga_file.write_bytes(ga_custom)
    gt_file.write_bytes(gt_custom)
    ip_file.write_bytes(ip_custom)
    # Simulate poisoned v2.1.2 manifest where sha256 recorded user file without template_sha256
    sm_path = cust_proj / "config/scaffold_manifest.json"
    sm_doc = json.loads(sm_path.read_text(encoding="utf-8"))
    sm_doc["scaffold_version"] = "2.1.1"
    sm_doc.pop("digest_semantics", None)
    for row in sm_doc.get("managed_files", []):
        row.pop("template_sha256", None)
        p_on_disk = cust_proj / row["path"]
        if p_on_disk.is_file():
            row["sha256"] = sha256_file(p_on_disk)
    sm_path.write_text(json.dumps(sm_doc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    for _round in range(2):
        subprocess.run(
            [*init_cmd[:3], str(cust_proj), *init_cmd[4:], "--force"],
            check=True,
            capture_output=True,
            text=True,
        )
    assert ga_file.read_bytes() == ga_custom, f"Customized GameActivity.java mutated during --force on {gid}"
    assert gt_file.read_bytes() == gt_custom, f"Customized game.toml mutated during --force on {gid}"
    assert ip_file.read_bytes() == ip_custom, f"Customized iOS gp_profile.json mutated during --force on {gid}"
    subprocess.run(
        [sys.executable, str(cust_proj / "tools/mobile/sync_mobile_config.py"), "--project-root", str(cust_proj), "--verify"],
        check=True,
        capture_output=True,
        text=True,
    )

    # 3. PE32 module preflight
    modules_json = proj / "config/modules.json"
    subprocess.run(
        [sys.executable, str(proj / "tools/audit/build_identity.py"), "modules", str(exe_path), "--out", str(modules_json)],
        check=True,
        capture_output=True,
        text=True,
    )
    mod_doc = json.loads(modules_json.read_text(encoding="utf-8"))["modules"][0]

    # 4. Read-only hero discovery (or explicit procedural fallback when CGs live inside packed archives)
    r_hero = subprocess.run(
        [
            sys.executable,
            str(proj / "tools/mobile/prepare_launcher_assets.py"),
            "--project-root",
            str(proj),
            "--game-dir",
            str(game_dir),
            "--allow-low-res",
        ],
        capture_output=True,
        text=True,
    )
    if r_hero.returncode == 0:
        hero_mode = "discovered_standalone_image"
    else:
        subprocess.run(
            [sys.executable, str(proj / "tools/mobile/prepare_launcher_assets.py"), "--project-root", str(proj), "--clear"],
            check=True,
            capture_output=True,
            text=True,
        )
        hero_mode = "procedural_fallback_explicit_has_hero_false"

    # 5. Encrypted .PAK build & --verify-pak --release-gate on entry PE32 (in temp workspace; deleted on exit)
    exe_sha = sha256_file(exe_path)
    exe_bytes = exe_path.stat().st_size
    pak_prof = tmp_root / f"pak_profile_{gid}.json"
    pak_prof.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "profile_id": gid,
                "title": title,
                "entry_exe": exe_name,
                "files": [{"name": exe_name, "bytes": exe_bytes, "sha256": exe_sha, "required": True}],
            },
            indent=2,
            ensure_ascii=False,
        )
        + "\n",
        encoding="utf-8",
    )
    pak_out = tmp_root / f"{gid}-data.pak"
    key_mat = f"gp-offline-pack-v1:{gid}"
    subprocess.run(
        [
            sys.executable,
            str(proj / "tools/distribution/build_offline_pack.py"),
            "--game-dir",
            str(game_dir),
            "--profile",
            str(pak_prof),
            "--key-material",
            key_mat,
            "--pak-only",
            str(pak_out),
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    subprocess.run(
        [
            sys.executable,
            str(proj / "tools/distribution/build_offline_pack.py"),
            "--verify-pak",
            str(pak_out),
            "--release-gate",
            "--profile",
            str(pak_prof),
            "--key-material",
            key_mat,
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    pak_sha = sha256_file(pak_out)
    pak_size = pak_out.stat().st_size

    # 6. Mobile UX contract + host/SDK compile probes
    ux_json = tmp_root / f"ux_{gid}.json"
    subprocess.run(
        [
            sys.executable,
            str(proj / "tools/audit/check_perf_baseline.py"),
            "--check-mobile-ux",
            str(proj),
            "--compile-mobile-probes",
            "--json-out",
            str(ux_json),
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    ux_doc = json.loads(ux_json.read_text(encoding="utf-8"))["mobile_ux"]

    # 7. Post-run strict-release read-only baseline check (0 bytes / 0 mtimes modified)
    subprocess.run(
        [sys.executable, str(HUB_ROOT / "tools/distribution/baseline_guard.py"), "verify", str(game_dir), "--baseline", str(baseline_json), "--strict-release"],
        check=True,
        capture_output=True,
        text=True,
    )

    return {
        "project_slug": slug,
        "game_id": gid,
        "display_title": title,
        "entry_exe": {
            "name": exe_name,
            "size_bytes": exe_bytes,
            "sha256": exe_sha,
            "image_base": mod_doc["preferred_image_base"],
            "entry_rva": mod_doc["entry_rva"],
            "section_count": len(mod_doc["sections"]),
            "import_dlls": [row["dll"] for row in mod_doc["imports"]],
        },
        "readonly_baseline": {
            "tracked_file_count": len(base_doc.get("files", [])),
            "baseline_manifest_sha256": sha256_file(baseline_json),
            "pre_verify_strict_release": "PASS",
            "post_verify_strict_release": "PASS",
            "mutations_detected": 0,
        },
        "scaffold_and_identity": {
            "managed_and_generated_file_count": len(fresh_tree),
            "fresh_build_inputs_id": bid_fresh,
            "after_force_build_inputs_id": bid_after_force,
            "after_migrate_identity_build_inputs_id": bid_migrated,
            "fresh_vs_upgrade_vs_migrated_exact_match": True,
            "legacy_customized_two_round_upgrade_byte_identical": True,
            "hero_staging_mode": hero_mode,
        },
        "offline_pak_gate": {
            "status": "PASS",
            "scope": "entry_exe_only",
            "pak_size_bytes": pak_size,
            "pak_sha256": pak_sha,
        },
        "game_stage_matrix": {
            "entry_exe_pack": {
                "status": "PASS",
                "detail": f"Entry PE32 ({exe_name}, {exe_bytes} bytes) packed into encrypted .pak and verified via --verify-pak --release-gate",
                "pak_size_bytes": pak_size,
                "pak_sha256": pak_sha,
            },
            "full_resource_verify": {
                "status": "NOT_RUN",
                "readonly_directory_sha256_inventory": "PASS",
                "tracked_file_count": len(base_doc.get("files", [])),
                "detail": "Read-only SHA-256 baseline of all files in game directory verified (pre+post 0 mutations); full multi-archive .pak bundling & mobile full-resource import not executed in hub read-only audit",
            },
            "run_to_dialogue_transitions": {
                "status": "NOT_RUN",
                "detail": "Running lifted/adapted title executable through dialogue and fast-forward scene transitions requires per-title port build; not executed in generic hub read-only audit",
            },
            "load_and_background_lifecycle": {
                "status": "NOT_RUN",
                "detail": "In-game save/load and mobile background/foreground lifecycle require per-title runtime and mobile device; not executed in generic hub read-only audit",
            },
            "target_device_perf": {
                "status": "NOT_RUN",
                "detail": "Target mobile device dual-scenario performance profiling not executed on macOS host",
            },
        },
        "mobile_ux_verification_tiers": ux_doc["verification_tiers"],
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument(
        "--spec",
        action="append",
        required=True,
        help="Target spec '<project_slug>:<game_id>:<display_title>:<exe_name>:<readonly_game_dir>' (repeatable)",
    )
    ap.add_argument("--json-out", type=Path, help="Optional JSON report output path")
    args = ap.parse_args()

    targets = [parse_spec(s) for s in args.spec]
    results = []
    with tempfile.TemporaryDirectory(prefix="gp-readonly-engines-") as td:
        tmp = Path(td)
        for slug, gid, title, exe_name, gdir in targets:
            res = verify_one_target(slug, gid, title, exe_name, gdir, tmp)
            results.append(res)
            print(
                f"ok    readonly_engine_target[{gid}]: exe_sha256={res['entry_exe']['sha256'][:16]}… "
                f"files={res['readonly_baseline']['tracked_file_count']} mutations=0 "
                f"build_id={res['scaffold_and_identity']['fresh_build_inputs_id']}"
            )

    report = {
        "schema_version": 1,
        "tool": "tools/audit/verify_readonly_engine_targets.py",
        "host_platform": f"{platform.system().lower()}-{platform.machine().lower()}",
        "target_count": len(results),
        "targets": results,
    }
    if args.json_out:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
