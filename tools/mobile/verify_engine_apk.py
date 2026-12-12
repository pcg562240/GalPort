#!/usr/bin/env python3
"""Generic Android engine APK verifier (v2.0.1 / V08):
  - APK Signature Scheme v2/v3 verification
  - 16 KiB ELF/ZIP alignment and p_offset/p_vaddr page congruence
  - Zero unexpected system permissions
  - ABI / SONAME / NEEDED transitive dependency closure (with libc++_shared.so
    treated strictly as an app-bundled library per Android NDK)
  - Fail-closed FFmpeg decoder capability verification:
      * Separates `required_ffmpeg_decoders` from `verified_ffmpeg_decoders`.
      * NEVER claims a decoder was checked when no decoder provider or probe evidence exists.
      * Supports both dynamic (`libavcodec.so`) and static (`ffmpeg_provider_lib`, e.g. `libmain.so`)
        linking, prioritizing strip-immune runtime capability probe JSON (`--decoder-probe-json`
        generated via `avcodec_find_decoder_by_name` / `av_codec_iterate` + sample decode bound to
        the packaged `.so` SHA-256) and falling back to unstripped ELF symbol verification when
        internal `ff_<name>_decoder` symbols are retained.
  - Strict copyright separation (zero original game assets inside APK).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import zipfile

DEFAULT_SYSTEM_LIBS = {
    f"lib{name}.so"
    for name in (
        "c", "m", "dl", "log", "android", "z", "GLESv1_CM", "GLESv2", "GLESv3",
        "EGL", "OpenSLES", "aaudio", "atomic", "jnigraphics", "mediandk", "vulkan",
    )
}

DEFAULT_FORBIDDEN_EXTS = (
    ".npa", ".ngs", ".npf", ".pac", ".xp3", ".arc", ".pfs", ".cpk", ".exe",
    ".dll", ".wmv", ".mpg", ".mpeg", ".avi", ".ogg", ".wav", ".ttf", ".otf",
    ".dat", ".zip", ".pak",
)

RE_ELF_LOAD = re.compile(
    r"^\s*LOAD\s+(0x[0-9A-Fa-f]+|\d+)\s+(0x[0-9A-Fa-f]+|\d+)\s+(0x[0-9A-Fa-f]+|\d+)\s+"
    r"(0x[0-9A-Fa-f]+|\d+)\s+(0x[0-9A-Fa-f]+|\d+)\s+.+?\s+(0x[0-9A-Fa-f]+|\d+)\s*$"
)
RE_FFMPEG_PUBLIC_API = re.compile(
    r"\b(?:avcodec_find_decoder|avcodec_find_decoder_by_name|av_codec_iterate|avcodec_version)\b"
)


def run(*args) -> str:
    return subprocess.check_output([str(x) for x in args], text=True, stderr=subprocess.STDOUT)


def parse_aapt2_badging(badging: str) -> dict:
    pkg_m = re.search(r"package:\s+name='([^']+)'", badging)
    sdk_m = re.search(r"\b(minSdkVersion|sdkVersion):'(\d+)'", badging)
    native_m = re.findall(r"native-code:\s+([^\n]+)", badging)
    abis: set[str] = set()
    for line in native_m:
        abis.update(re.findall(r"'([^']+)'", line))
    return {
        "app_id": pkg_m.group(1) if pkg_m else None,
        "min_sdk_label": sdk_m.group(1) if sdk_m else None,
        "min_sdk": int(sdk_m.group(2)) if sdk_m else None,
        "abis": abis,
        "debuggable": "application-debuggable" in badging,
    }


def check_elf_load_segments_16k(elf_text: str, lib_name: str, page_size: int = 16384) -> list[dict]:
    segments = []
    for line in elf_text.splitlines():
        if not re.match(r"^\s*LOAD\s", line):
            continue
        m = RE_ELF_LOAD.match(line)
        if not m:
            raise ValueError(f"Unable to parse ELF LOAD header in {lib_name}: {line.strip()}")
        p_offset = int(m.group(1), 0)
        p_vaddr = int(m.group(2), 0)
        p_align = int(m.group(6), 0)
        if p_align < page_size or (p_align & (p_align - 1)) != 0:
            raise ValueError(
                f"ELF does not meet {page_size}-byte power-of-two LOAD p_align: {lib_name} (p_align={p_align})"
            )
        if (p_vaddr - p_offset) % p_align != 0 or (p_vaddr - p_offset) % page_size != 0:
            raise ValueError(
                f"ELF LOAD segment violates p_vaddr/p_offset page congruence in {lib_name}: "
                f"p_offset=0x{p_offset:X}, p_vaddr=0x{p_vaddr:X}, p_align=0x{p_align:X}"
            )
        segments.append({"p_offset": p_offset, "p_vaddr": p_vaddr, "p_align": p_align})
    if not segments:
        raise ValueError(f"No ELF LOAD segments found in {lib_name}")
    return segments


def verify_ffmpeg_decoder_capabilities(
    required_decoders: list[str],
    libraries: dict[str, dict],
    extracted_paths: dict[str, Path],
    readelf: Path,
    *,
    provider_lib_hint: str | None = None,
    decoder_probe: dict | None = None,
) -> tuple[list[str], str, str | None]:
    """Verify required FFmpeg decoders via SHA-256-bound runtime probe JSON or ELF symbols.

    Fail-closed rules (V08):
      - If `required_decoders` is empty -> returns `([], "not_required", None)`.
      - Priority 1 (`decoder_probe` supplied from `avcodec_find_decoder_by_name` / `av_codec_iterate`
        + sample packet decode): works reliably on stripped release `.so` and static-FFmpeg builds;
        verifies `provider_lib` exists in APK and `provider_sha256` matches the packaged `.so`.
      - Priority 2 (no `decoder_probe`): inspects candidate provider library (`provider_lib_hint` or
        `libavcodec.so`). If no provider library is packaged, raises `ValueError`. Queries `readelf -W -s`;
        if internal `ff_<dec>_decoder` symbols are present, verifies every required decoder; if symbols
        were stripped (`avcodec_*` public API present without `.symtab` `ff_*`), raises an actionable
        `ValueError` requiring `--decoder-probe-json` rather than guessing or falsely reporting `PASS`.
    """
    if not required_decoders:
        return [], "not_required", None

    if decoder_probe is not None:
        if not isinstance(decoder_probe, dict):
            raise ValueError("decoder_probe must be a JSON object")
        prov = decoder_probe.get("provider_lib")
        prov_sha = str(decoder_probe.get("provider_sha256") or "").strip().lower()
        if not isinstance(prov, str) or prov not in libraries:
            raise ValueError(
                f"decoder_probe provider_lib {prov!r} is not among packaged APK libraries {sorted(libraries)}"
            )
        actual_sha = libraries[prov]["sha256"].lower()
        if prov_sha != actual_sha:
            raise ValueError(
                f"decoder_probe provider_sha256 ({prov_sha!r}) does not match packaged {prov} ({actual_sha})"
            )
        api_used = decoder_probe.get("discovery_api")
        if api_used not in ("avcodec_find_decoder", "avcodec_find_decoder_by_name", "av_codec_iterate"):
            raise ValueError(
                f"decoder_probe must record discovery_api in "
                f"{{'avcodec_find_decoder', 'avcodec_find_decoder_by_name', 'av_codec_iterate'}}, got {api_used!r}"
            )
        dec_map = decoder_probe.get("decoders")
        if not isinstance(dec_map, dict):
            raise ValueError("decoder_probe missing 'decoders' map")

        verified: list[str] = []
        missing: list[str] = []
        for dec in required_decoders:
            row = dec_map.get(dec)
            if (
                isinstance(row, dict)
                and row.get("registered") is True
                and row.get("sample_decode") == "PASS"
            ):
                verified.append(dec)
            else:
                missing.append(dec)
        if missing:
            raise ValueError(
                f"decoder_probe for {prov} failed capability/sample-decode check for required decoder(s): {missing}"
            )
        return verified, f"runtime_probe_json:{api_used}+sample_decode", prov

    # Fallback: static ELF symbol table inspection on explicit provider or libavcodec.so
    candidate_provider = provider_lib_hint or ("libavcodec.so" if "libavcodec.so" in extracted_paths else None)
    if not candidate_provider or candidate_provider not in extracted_paths:
        raise ValueError(
            f"Required FFmpeg decoder(s) {required_decoders} cannot be verified: neither 'libavcodec.so', "
            f"explicit 'ffmpeg_provider_lib', nor '--decoder-probe-json' was provided (packaged libs: {sorted(libraries)})"
        )

    syms = run(readelf, "-W", "-s", extracted_paths[candidate_provider])
    verified = [
        dec for dec in required_decoders if re.search(rf"\bff_{re.escape(dec)}_decoder\b", syms)
    ]
    missing = [dec for dec in required_decoders if dec not in verified]
    if not missing:
        return verified, "elf_unstripped_symbol_table", candidate_provider

    if RE_FFMPEG_PUBLIC_API.search(syms):
        raise ValueError(
            f"{candidate_provider} exports public libavcodec API but internal symbols for {missing} are absent or "
            f"stripped in release build; pass --decoder-probe-json generated via avcodec_find_decoder_by_name / "
            f"av_codec_iterate + sample decode bound to {candidate_provider} sha256={libraries[candidate_provider]['sha256']}"
        )

    raise ValueError(
        f"{candidate_provider} is missing required mobile FFmpeg decoder(s) (PIT-065 / V08): {missing}"
    )


def _merge_art_manifest_contract(
    expected_assets: set[str],
    expected_asset_sha256: dict[str, str],
    art_manifest: dict | None,
    *,
    apk_name: str,
) -> str | None:
    if not art_manifest:
        return None
    if not isinstance(art_manifest, dict) or art_manifest.get("schema_version") not in (1, 2):
        raise ValueError(f"Invalid launcher_art_manifest schema_version: {art_manifest!r}")
    has_hero = bool(art_manifest.get("has_hero", bool(art_manifest.get("sha256"))))
    if not has_hero:
        stale_none = {a for a in expected_assets if a.startswith("assets/launcher_hero.")}
        expected_assets.difference_update(stale_none)
        for st in stale_none:
            expected_asset_sha256.pop(st, None)
        return "procedural_fallback"
    fmt = str(art_manifest.get("format") or "").strip().lower()
    sha = str(art_manifest.get("sha256") or "").strip().lower()
    if fmt not in ("png", "webp", "jpg") or not re.fullmatch(r"[0-9a-f]{64}", sha):
        raise ValueError(f"Invalid format/sha256 in launcher_art_manifest: format={fmt!r}, sha256={sha!r}")
    android_asset = str(art_manifest.get("android_asset") or f"assets/launcher_hero.{fmt}")
    if android_asset != f"assets/launcher_hero.{fmt}":
        raise ValueError(f"Unexpected android_asset in launcher_art_manifest: {android_asset!r}")
    origin = str(art_manifest.get("art_origin") or "original").strip().lower()
    if origin not in ("original", "local-game"):
        raise ValueError(f"Invalid art_origin in launcher_art_manifest: {origin!r}")
    if origin == "local-game":
        local_allowed = os.environ.get("AP_ALLOW_LOCAL_ART") == "1" and "Local-Art" in apk_name
        if not local_allowed:
            raise ValueError(
                "Hero visual has art_origin='local-game'; set AP_ALLOW_LOCAL_ART=1 and include 'Local-Art' in APK filename, "
                "or stage reviewed original art (--origin original)"
            )
    # Remove any stale launcher_hero.<other_ext> from expected_assets so format switches reject stale assets
    stale = {a for a in expected_assets if a.startswith("assets/launcher_hero.") and a != android_asset}
    expected_assets.difference_update(stale)
    for st in stale:
        expected_asset_sha256.pop(st, None)
    expected_assets.add(android_asset)
    expected_asset_sha256[android_asset] = sha
    return origin


def verify(
    apk: Path,
    build_tools: Path,
    readelf: Path,
    flavor_cfg: dict,
    common_cfg: dict,
    *,
    require_release: bool = False,
    decoder_probe: dict | None = None,
    art_manifest: dict | None = None,
) -> dict:
    app_id = flavor_cfg["app_id"]
    expected_assets = set(flavor_cfg["expected_assets"])
    expected_asset_sha256: dict[str, str] = {
        str(k): str(v).strip().lower()
        for k, v in (flavor_cfg.get("expected_asset_sha256") or {}).items()
    }
    art_origin = _merge_art_manifest_contract(
        expected_assets, expected_asset_sha256, art_manifest, apk_name=apk.name
    ) or flavor_cfg.get("art_origin")
    if art_origin == "local-game":
        if not (os.environ.get("AP_ALLOW_LOCAL_ART") == "1" and "Local-Art" in apk.name):
            raise ValueError(
                "Flavor uses art_origin='local-game'; set AP_ALLOW_LOCAL_ART=1 and include 'Local-Art' in APK filename"
            )
    min_sdk = int(flavor_cfg.get("min_sdk", common_cfg.get("min_sdk", 28)))
    abi = flavor_cfg.get("abi", common_cfg.get("abi", "arm64-v8a"))
    libs = set(flavor_cfg.get("libs", common_cfg["libs"]))
    system_libs = set(common_cfg.get("system_libs", DEFAULT_SYSTEM_LIBS))
    if "libc++_shared.so" in system_libs and not common_cfg.get("allow_unbundled_libcxx_shared", False):
        raise ValueError("libc++_shared.so is not an Android system library and must be bundled in APK libs")
    forbidden_exts = tuple(e.lower() for e in common_cfg.get("forbidden_exts", DEFAULT_FORBIDDEN_EXTS))
    allow_permissions = bool(common_cfg.get("allow_permissions", False))
    enforce_release = require_release or bool(
        flavor_cfg.get("require_release", common_cfg.get("require_release", False))
    )
    required_decoders = list(
        flavor_cfg.get("required_ffmpeg_decoders", common_cfg.get("required_ffmpeg_decoders", []))
    )
    provider_lib_hint = flavor_cfg.get("ffmpeg_provider_lib", common_cfg.get("ffmpeg_provider_lib"))

    signature = run(build_tools / "apksigner", "verify", "--verbose", "--print-certs", apk)
    if not re.search(r"Verified using v[23] scheme.*: true", signature):
        raise ValueError("No APK v2/v3 signature")
    run(build_tools / "zipalign", "-c", "-P", "16", "4", apk)

    badging = run(build_tools / "aapt2", "dump", "badging", apk)
    parsed_badging = parse_aapt2_badging(badging)
    if parsed_badging["app_id"] != app_id or parsed_badging["min_sdk"] != min_sdk:
        raise ValueError(
            f"Unexpected application ID or minSdkVersion in {apk}: "
            f"got {parsed_badging['app_id']} / {parsed_badging['min_sdk']}, expected {app_id} / {min_sdk}"
        )
    if abi not in parsed_badging["abis"]:
        raise ValueError(f"Unexpected ABI in {apk}: got {sorted(parsed_badging['abis'])}, expected {abi}")
    if enforce_release and parsed_badging["debuggable"]:
        raise ValueError(f"Debuggable APK rejected in release mode: {apk}")

    if not allow_permissions:
        permissions = run(build_tools / "aapt2", "dump", "permissions", apk)
        if "uses-permission" in permissions:
            raise ValueError("Engine APK requested unexpected system permissions")

    libraries: dict[str, dict] = {}
    verified_decoders: list[str] = []
    decoder_method = "not_required"
    decoder_provider: str | None = None

    with zipfile.ZipFile(apk) as z, tempfile.TemporaryDirectory() as tmp:
        entries = z.namelist()
        if len(entries) != len(set(entries)) or z.testzip():
            raise ValueError("Invalid ZIP entries")
        actual_assets = {n for n in entries if n.startswith("assets/") and not n.endswith("/")}
        if actual_assets != expected_assets:
            raise ValueError(f"Unexpected resource in APK assets: {actual_assets} != {expected_assets}")
        for asset_name, exp_sha in sorted(expected_asset_sha256.items()):
            if not re.fullmatch(r"[0-9a-f]{64}", exp_sha):
                raise ValueError(f"Invalid expected_asset_sha256 for {asset_name}: {exp_sha!r}")
            got_sha = hashlib.sha256(z.read(asset_name)).hexdigest().lower()
            if got_sha != exp_sha:
                raise ValueError(
                    f"APK asset SHA-256 mismatch for {asset_name}: got {got_sha}, expected manifest {exp_sha}"
                )
        actual_libs = {n for n in entries if n.startswith("lib/") and not n.endswith("/")}
        expected_libs = {f"lib/{abi}/{n}" for n in libs}
        if actual_libs != expected_libs:
            raise ValueError(f"APK native library set mismatch: {actual_libs} != {expected_libs}")
        bad_files = [n for n in entries if n.lower().endswith(forbidden_exts)]
        if bad_files:
            raise ValueError(f"Original game or unreviewed copyrighted data inside APK: {bad_files[:5]}")

        extracted_paths: dict[str, Path] = {}
        for name in sorted(libs):
            p = Path(tmp) / name
            p.write_bytes(z.read(f"lib/{abi}/{name}"))
            extracted_paths[name] = p
            elf = run(readelf, "-W", "-h", "-l", "-d", p)
            if abi == "arm64-v8a" and (
                not re.search(r"Machine:\s+AArch64", elf) or not re.search(r"Type:\s+DYN", elf)
            ):
                raise ValueError(f"{name} is not AArch64 shared ELF")
            if re.findall(r"\(SONAME\).*?\[([^\]]+)\]", elf) != [name]:
                raise ValueError(f"Wrong SONAME: {name}")
            if re.search(r"\((?:RPATH|RUNPATH|TEXTREL)\)", elf):
                raise ValueError(f"Unexpected RPATH/RUNPATH/TEXTREL in {name}")
            needed = sorted(re.findall(r"\(NEEDED\).*?\[([^\]]+)\]", elf))
            unapproved = sorted(set(needed) - (libs | system_libs))
            if unapproved:
                raise ValueError(f"Unbundled or unapproved dynamic dependency in {name}: {unapproved}")
            segments = check_elf_load_segments_16k(elf, name, page_size=16384)
            aligns = [s["p_align"] for s in segments]

            libraries[name] = {
                "needed": needed,
                "min_load_alignment": min(aligns),
                "load_congruence_16k": True,
                "sha256": hashlib.sha256(p.read_bytes()).hexdigest(),
            }

        verified_decoders, decoder_method, decoder_provider = verify_ffmpeg_decoder_capabilities(
            required_decoders,
            libraries,
            extracted_paths,
            readelf,
            provider_lib_hint=provider_lib_hint,
            decoder_probe=decoder_probe,
        )

        entry_lib = common_cfg.get("entry_lib", "libmain.so")
        if entry_lib in libraries and common_cfg.get("require_entry_links_all", True):
            reachable = {entry_lib}
            queue = [entry_lib]
            while queue:
                cur = queue.pop()
                for dep in libraries[cur]["needed"]:
                    if dep in libraries and dep not in reachable:
                        reachable.add(dep)
                        queue.append(dep)
            if not libs <= reachable:
                raise ValueError(
                    f"{entry_lib} dependency closure did not reach packaged native libraries: {sorted(libs - reachable)}"
                )

    apk_sha = hashlib.sha256(apk.read_bytes()).hexdigest()
    return {
        "schema_version": 3,
        "verification_scope": "static_package_gate_only",
        "distribution_stage": "internal_test_candidate",
        "release_approved": False,
        "app_id": app_id,
        "abi": abi,
        "min_sdk": min_sdk,
        "aapt2_min_sdk_tag": parsed_badging["min_sdk_label"],
        "debuggable": parsed_badging["debuggable"],
        "apk": str(apk.resolve()),
        "size": apk.stat().st_size,
        "sha256": apk_sha,
        "zip_alignment_16k": True,
        "elf_load_congruence_16k": True,
        "required_ffmpeg_decoders": required_decoders,
        "verified_ffmpeg_decoders": verified_decoders,
        "required_ffmpeg_decoders_checked": verified_decoders,
        "ffmpeg_decoder_verification_method": decoder_method,
        "ffmpeg_decoder_provider": decoder_provider,
        "assets": sorted(expected_assets),
        "verified_asset_sha256": expected_asset_sha256,
        "launcher_art_origin": art_origin,
        "libraries": libraries,
        "stages": {
            "package": "PASS",
            "signature": "PASS",
            "ffmpeg_decoders": "PASS" if required_decoders else "NOT_APPLICABLE",
            "install": "NOT_RUN",
            "device_16kb_runtime": "NOT_RUN",
            "lifecycle": "NOT_RUN",
        },
        "release_ready": False,
    }


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("apk", type=Path)
    p.add_argument("--rules", type=Path, required=True, help="JSON rules file defining flavors & approved libraries")
    p.add_argument("--flavor", required=True, help="Flavor key inside --rules")
    p.add_argument("--build-tools", type=Path, required=True, help="Android SDK build-tools directory")
    p.add_argument("--readelf", type=Path, required=True, help="Path to llvm-readelf")
    p.add_argument("--decoder-probe-json", type=Path, help="Optional SHA-256-bound FFmpeg runtime decoder probe JSON")
    p.add_argument(
        "--art-manifest",
        type=Path,
        help="Optional config/launcher_art_manifest.json (auto-discovered sibling to --rules when present)",
    )
    p.add_argument("--require-release", action="store_true", help="Reject debuggable APKs")
    p.add_argument(
        "--approve-release",
        action="store_true",
        help="Approve formal release distribution (requires --release-result bound to this exact APK + Android device runtime/perf PASS)",
    )
    p.add_argument("--release-result", type=Path, help="Completed release result.json for --approve-release")
    p.add_argument("--game-toml", type=Path, help="Optional authoritative game.toml for --approve-release")
    a = p.parse_args()

    if a.approve_release and not a.release_result:
        raise SystemExit("FAIL: --approve-release requires --release-result <result.json> bound to this exact APK")

    rules = json.loads(a.rules.read_text(encoding="utf-8"))
    flavors = rules.get("flavors", {})
    if a.flavor not in flavors:
        raise SystemExit(f"ERROR: unknown flavor '{a.flavor}' (available: {sorted(flavors)})")
    probe_data = json.loads(a.decoder_probe_json.read_text(encoding="utf-8")) if a.decoder_probe_json else None
    art_manifest_path = a.art_manifest
    if art_manifest_path is None:
        cand = a.rules.resolve().parent / "launcher_art_manifest.json"
        if cand.is_file():
            art_manifest_path = cand
    art_manifest_data = (
        json.loads(art_manifest_path.read_text(encoding="utf-8"))
        if (art_manifest_path and art_manifest_path.is_file())
        else None
    )
    try:
        report = verify(
            a.apk,
            a.build_tools,
            a.readelf,
            flavors[a.flavor],
            rules,
            require_release=a.require_release or a.approve_release,
            decoder_probe=probe_data,
            art_manifest=art_manifest_data,
        )
    except ValueError as exc:
        raise SystemExit(f"FAIL: {exc}")

    if a.approve_release:
        import sys as _sys
        audit_dir = Path(__file__).resolve().parents[1] / "audit"
        if str(audit_dir) not in _sys.path:
            _sys.path.insert(0, str(audit_dir))
        import build_identity  # type: ignore

        if not a.release_result or not a.release_result.is_file():
            raise SystemExit(f"FAIL: missing release result.json: {a.release_result}")
        res_doc = json.loads(a.release_result.read_text(encoding="utf-8"))
        plat = str(res_doc.get("platform") or "")
        if not plat.lower().startswith("android-"):
            raise SystemExit(f"FAIL: --approve-release requires Android target platform in result.json, got {plat!r}")
        cand_proj = a.game_toml.resolve().parent if (a.game_toml and a.game_toml.is_file()) else a.rules.resolve().parent.parent
        has_proj = (cand_proj / "game.toml").is_file() or (cand_proj / "config/project.json").is_file()
        eff_gt = a.game_toml or ((cand_proj / "game.toml") if (cand_proj / "game.toml").is_file() else None)
        elig = build_identity.evaluate_formal_release_eligibility(
            artifact_path=a.apk.resolve(),
            result_json_path=a.release_result.resolve(),
            expected_platform=plat,
            game_toml_path=eff_gt,
            project_root=cand_proj if has_proj else None,
        )
        if not elig.get("release_approved"):
            raise SystemExit(
                f"FAIL: APK formal release approval rejected [stage={elig.get('distribution_stage')}]:\n  - "
                + "\n  - ".join(elig.get("errors") or ["unapproved"])
            )
        report["verification_scope"] = elig["verification_scope"]
        report["distribution_stage"] = elig["distribution_stage"]
        report["release_approved"] = True
        report["release_ready"] = True
        report["approved_run_id"] = elig.get("run_id")
        report["device_evidence_summary"] = elig.get("device_evidence_summary")
        report["stages"]["install"] = "PASS"
        report["stages"]["device_16kb_runtime"] = "PASS"
        report["stages"]["lifecycle"] = "PASS"

    report["flavor"] = a.flavor
    print(json.dumps(report, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
