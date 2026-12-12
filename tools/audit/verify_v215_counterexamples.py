#!/usr/bin/env python3
"""In-repo regression suite for GALGAME v2.1.5 iOS release-eligibility & lineage fixes (T01..T04).

Covers:
  - T01: Common explicit invalid/rejected LC_CODE_SIGNATURE rejection across ALL artifact identity
         branches (tb_sha == ipa_sha AND tb_sha != ipa_sha) without duplicate error emission or
         weakening member containment / full unsigned-content signing lineage.
  - T02: Legacy pre-signing target record on-disk invariant recomputation using verified `plat_str`
         (never undefined `plat_l`, never swallowing internal exceptions, and enforcing SHA-256
         verification before invariant extraction across missing-path, SHA-mismatch/overwritten,
         mutated-content, conflicting-__text, and platform-mismatch negative controls).
  - T03: Unified formal signed iOS device release eligibility across `build_identity.py approve-release`,
         `package_ios_ipa.sh --approve-release`, and `evaluate_formal_release_eligibility`, strictly
         separating:
           1. Unsigned candidate / user-self-signing package (`UNSIGNED_PENDING_SIGNATURE`)
           2. Structural CodeDirectory page-hash lineage without Apple trust tool (`NOT_RUN`)
           3. Apple codesign-verified package with device runtime gates `NOT_RUN`
           4. Formal signed device release (`CODESIGN_TOOL_VERIFIED` + matched device evidence)
  - T04: Current hub version propagation and `--force` upgrade preservation of user-customized files.

Portable across Linux and macOS: host tests use explicit `codesign_verifier` test doubles and
isolated tool `PATH` directories for decision-tree coverage, while real `/usr/bin/codesign` +
`/usr/bin/vtool` bundle checks run on Darwin and report `NOT_RUN` when absent. Never claims
physical iOS device execution or full Xcode `iphoneos` UIKit SDK compilation when not run.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import platform
import plistlib
import shutil
import struct
import subprocess
import sys
import tempfile
import zipfile

HUB_ROOT = Path(__file__).resolve().parents[2]


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fp:
        while chunk := fp.read(1024 * 1024):
            h.update(chunk)
    return h.hexdigest()


def _load_mod(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Cannot load {name} from {path}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _init_cmd(
    dest: Path,
    *,
    slug: str = "p215",
    game_id: str = "g215",
    app_id: str = "org.example.g215",
    title: str = "V215 Game",
    exe: str = "Game.exe",
) -> list[str]:
    return [
        sys.executable,
        "-B",
        str(HUB_ROOT / "tools/init_port_project.py"),
        "--dest",
        str(dest),
        "--project-slug",
        slug,
        "--game-id",
        game_id,
        "--app-id",
        app_id,
        "--display-title",
        title,
        "--exe-name",
        exe,
    ]


def build_synthetic_ios_macho(
    code_byte: int = 0xC0,
    cstr: bytes = b"HELLO_100",
    data_val: int = 100,
    sig_mode: str = "none",
    platform_id: int = 2,
) -> bytes:
    """Build a deterministic 64-bit ARM64 Mach-O MH_EXECUTE fixture with controllable signature state."""
    page = 0x4000
    text_code = bytes([code_byte]) * 64
    cstr_padded = cstr + b"\x00" * ((16 - (len(cstr) % 16)) % 16 or 16)
    data_bytes = struct.pack("<Q", data_val) + b"\x00" * 24

    text_off = 0x0400
    cstr_off = text_off + len(text_code)
    data_off = page
    linkedit_off = page * 2
    pre_linkedit = b"SYMTAB00" * 4

    def pack_sect(sectname: bytes, segname: bytes, addr: int, size: int, offset: int, flags: int) -> bytes:
        return struct.pack(
            "<16s16sQQIIIIIIII",
            sectname.ljust(16, b"\x00"),
            segname.ljust(16, b"\x00"),
            addr,
            size,
            offset,
            4,
            0,
            0,
            flags,
            0,
            0,
            0,
        )

    def pack_seg(
        segname: bytes,
        vmaddr: int,
        vmsize: int,
        fileoff: int,
        filesize: int,
        maxp: int,
        initp: int,
        sects: list[bytes],
    ) -> bytes:
        cmdsize = 72 + 80 * len(sects)
        hdr = struct.pack(
            "<II16sQQQQiiII",
            0x19,
            cmdsize,
            segname.ljust(16, b"\x00"),
            vmaddr,
            vmsize,
            fileoff,
            filesize,
            maxp,
            initp,
            len(sects),
            0,
        )
        return hdr + b"".join(sects)

    s_text = pack_sect(b"__text", b"__TEXT", 0x100000000 + text_off, len(text_code), text_off, 0x80000400)
    s_cstr = pack_sect(b"__cstring", b"__TEXT", 0x100000000 + cstr_off, len(cstr_padded), cstr_off, 0x2)
    cmd_text = pack_seg(b"__TEXT", 0x100000000, page, 0, page, 5, 5, [s_text, s_cstr])
    s_data = pack_sect(b"__data", b"__DATA", 0x100000000 + data_off, len(data_bytes), data_off, 0x0)
    cmd_data = pack_seg(b"__DATA", 0x100000000 + data_off, page, data_off, page, 3, 3, [s_data])
    cmd_bv = struct.pack("<IIIIII", 0x32, 24, platform_id, 0x000F0000, 0x000F0000, 0)

    cs_off = linkedit_off + len(pre_linkedit)
    ident = b"org.galport.synth\x00"
    ncode = (cs_off + page - 1) // page
    if sig_mode == "none":
        sig_blob = b""
    elif sig_mode == "placeholder":
        sig_blob = b"SYNTHETIC-NOT-A-CODESIGN-SIGNATURE\x00\x00"
    else:
        hoff = 44 + len(ident)
        cd_len = hoff + ncode * 32
        sb_len = 20 + cd_len
        sig_blob = b"\x00" * sb_len

    has_sig = len(sig_blob) > 0
    cs_sz = len(sig_blob)
    linkedit_filesz = len(pre_linkedit) + cs_sz
    linkedit_vmsz = ((linkedit_filesz + page - 1) // page) * page
    cmd_link = pack_seg(b"__LINKEDIT", 0x100000000 + linkedit_off, linkedit_vmsz, linkedit_off, linkedit_filesz, 1, 1, [])
    cmds = [cmd_text, cmd_data, cmd_link, cmd_bv]
    if has_sig:
        cmds.append(struct.pack("<IIII", 0x1D, 16, cs_off, cs_sz))
    cmds_blob = b"".join(cmds)
    mach_hdr = struct.pack("<IIIIIIII", 0xFEEDFACF, 0x0100000C, 0, 2, len(cmds), len(cmds_blob), 0x00200085, 0)

    buf = bytearray(linkedit_off + linkedit_filesz)
    buf[0 : len(mach_hdr)] = mach_hdr
    buf[len(mach_hdr) : len(mach_hdr) + len(cmds_blob)] = cmds_blob
    buf[text_off : text_off + len(text_code)] = text_code
    buf[cstr_off : cstr_off + len(cstr_padded)] = cstr_padded
    buf[data_off : data_off + len(data_bytes)] = data_bytes
    buf[linkedit_off : linkedit_off + len(pre_linkedit)] = pre_linkedit

    if sig_mode in ("valid_cd", "corrupt_cd"):
        hoff = 44 + len(ident)
        cd_len = hoff + ncode * 32
        sb_len = 20 + cd_len
        hashes = bytearray()
        for pidx in range(ncode):
            p0 = pidx * page
            p1 = min(p0 + page, cs_off)
            dg = bytearray(hashlib.sha256(bytes(buf[p0:p1])).digest())
            if sig_mode == "corrupt_cd" and pidx == 0:
                dg[0] ^= 0xFF
            hashes.extend(dg)
        cd = (
            struct.pack(">IIIIIIIIIBBBBI", 0xFADE0C02, cd_len, 0x20400, 0, hoff, 44, 0, ncode, cs_off, 32, 2, 0, 14, 0)
            + ident
            + bytes(hashes)
        )
        sb = struct.pack(">IIIII", 0xFADE0CC0, sb_len, 1, 0, 20) + cd
        buf[cs_off : cs_off + cs_sz] = sb
    elif has_sig:
        buf[cs_off : cs_off + cs_sz] = sig_blob

    return bytes(buf)


def _make_isolated_tool_envs(tmp: Path) -> tuple[dict[str, str], dict[str, str]]:
    """Create isolated PATH environments: (1) without `codesign`, (2) with failing `codesign`."""
    no_cs = tmp / "bin_no_codesign"
    no_cs.mkdir(parents=True, exist_ok=True)
    for tname in ("sh", "bash", "env", "uname", "dirname", "basename", "shasum", "sha256sum", "python3"):
        real_t = shutil.which(tname)
        if real_t and not (no_cs / tname).exists():
            (no_cs / tname).symlink_to(real_t)
    if not (no_cs / "python3").exists():
        (no_cs / "python3").symlink_to(sys.executable)
    xc = no_cs / "xcrun"
    xc.write_text('#!/bin/sh\nprintf "Game (architecture arm64):\\n    platform IOS\\n"\n', encoding="utf-8")
    xc.chmod(0o755)

    fail_cs = tmp / "bin_fail_codesign"
    shutil.copytree(no_cs, fail_cs, symlinks=True)
    cs = fail_cs / "codesign"
    cs.write_text('#!/bin/sh\necho "codesign test-double: signature rejected" >&2\nexit 1\n', encoding="utf-8")
    cs.chmod(0o755)

    return dict(os.environ, PATH=str(no_cs)), dict(os.environ, PATH=str(fail_cs))


def _check_t01_and_t02_signature_and_legacy_disk_lineage(tmp: Path, env_no_cs: dict[str, str]) -> tuple[dict, dict]:
    bid = _load_mod("bid_v215_t01", HUB_ROOT / "tools/audit/build_identity.py")
    cpb = _load_mod("cpb_v215_t01", HUB_ROOT / "tools/audit/check_perf_baseline.py")

    proj = tmp / "t01_proj"
    subprocess.run(_init_cmd(proj), check=True, capture_output=True)
    snap = cpb._compute_mobile_identity_snapshot(proj)
    build_id = snap["build_inputs_id"]
    req_gates = sorted(
        bid.MANDATORY_UNIVERSAL_GATES
        | bid.MANDATORY_PCRECOMP_GATES
        | {"L0.3_media", "L0.5_mobile_ux_contract", "device_install", "device_runtime", "device_lifecycle"}
    )
    plist_bytes = plistlib.dumps(
        {"CFBundleSupportedPlatforms": ["iPhoneOS"], "UIDeviceFamily": [1, 2], "CFBundleExecutable": "Game"}
    )

    cs_not_run = lambda _p: ("NOT_RUN", "test double: no codesign tool")
    cs_fail = lambda _p: ("FAIL", "test double: codesign --verify failed")

    ref_unsig = tmp / "Ref_unsig_ios"
    ref_unsig.write_bytes(build_synthetic_ios_macho(0xC0, b"HELLO_100", 100, "none", platform_id=2))
    ref_insp = bid.inspect_target_binary_artifact(ref_unsig, "ios-arm64", codesign_verifier=cs_not_run)
    ref_sha = sha256_file(ref_unsig)
    assert ref_insp["valid"] and ref_insp["signature_verification_status"] == "UNSIGNED"

    def build_ipa(tag: str, mach_bytes: bytes) -> tuple[Path, Path, str]:
        bp = tmp / f"exec_{tag}"
        bp.write_bytes(mach_bytes)
        ip = tmp / f"{tag}.ipa"
        with zipfile.ZipFile(ip, "w", zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("Payload/Game.app/Info.plist", plist_bytes)
            zf.write(bp, "Payload/Game.app/Game")
        return ip, bp, sha256_file(ip)

    def make_result_and_ev(
        tag: str,
        ip: Path,
        bp: Path,
        ip_sha: str,
        tb_entry: dict,
        *,
        include_lin_inv: bool = True,
        unsig_path_in_lin: str | None = None,
    ) -> tuple[Path, Path, dict]:
        ev = tmp / f"ev_{tag}"
        ev.mkdir(parents=True, exist_ok=True)
        (ev / "mobile_ux_contract.json").write_text(
            json.dumps({"mobile_ux": {"build_inputs_id": build_id, "verification_tiers": {"ios_target_build": tb_entry}}}),
            encoding="utf-8",
        )
        lin: dict[str, object] = {
            "unsigned_executable_sha256": tb_entry["artifact_sha256"],
            "signed_executable_sha256": sha256_file(bp),
            "macho_text_section_sha256": ref_insp["macho_text_section_sha256"],
        }
        if include_lin_inv:
            lin["macho_unsigned_invariant_sha256"] = ref_insp["macho_unsigned_invariant_sha256"]
        if unsig_path_in_lin is not None:
            lin["unsigned_executable_path"] = unsig_path_in_lin
        rdoc = {
            "schema_version": 2,
            "build_id": build_id,
            "build_inputs_id": build_id,
            "test_kind": "device",
            "gate_mode": "release",
            "platform": "ios-arm64",
            "artifact_sha256": ip_sha,
            "signing_lineage": lin,
            "run_id": f"r-{tag}",
            "run_nonce": f"n-{tag}",
            "release_ready": True,
            "gates": [
                {"id": g, "status": "PASS", "reason": "structural fixture", "command": ["chk"], "exit_code": 0, "evidence_files": []}
                for g in req_gates
            ],
        }
        rp = ev / "result.json"
        rp.write_text(json.dumps(rdoc, indent=2), encoding="utf-8")
        return ev, rp, rdoc

    # ---- T01: Same-IPA & Reference-Mach-O bad signatures MUST fail everywhere without duplicate errors ----
    for bad_mode, want_sig_st in (
        ("placeholder", "INVALID_SIGNATURE_STRUCTURE"),
        ("corrupt_cd", "INVALID_CODEDIRECTORY_HASH"),
    ):
        ip_bad, bp_bad, sha_bad = build_ipa(f"t01_{bad_mode}", build_synthetic_ios_macho(0xC0, b"HELLO_100", 100, bad_mode))
        insp_bad = bid.inspect_target_binary_artifact(ip_bad, "ios-arm64", codesign_verifier=cs_not_run)
        assert insp_bad["signature_verification_status"] == want_sig_st

        # 1. Same-IPA digest (tb_sha == ipa_sha)
        ev_same, rp_same, rdoc_same = make_result_and_ev(
            f"same_{bad_mode}",
            ip_bad,
            bp_bad,
            sha_bad,
            {"status": "COMPILE_LINK_VERIFIED", "link_scope": "full_engine_target", "artifact_sha256": sha_bad},
        )
        errs_same = bid.validate_gate_result_dict(
            rdoc_same,
            require_release_ready=True,
            base_dir=ev_same,
            expected_build_id=build_id,
            expected_platform="ios-arm64",
            expected_artifact_sha256=sha_bad,
            game_toml_path=proj / "game.toml",
            artifact_path=ip_bad,
            codesign_verifier=cs_not_run,
        )
        assert len(errs_same) == 1 and want_sig_st in errs_same[0], f"Expected single {want_sig_st} error on same_ipa: {errs_same}"
        cli_same = subprocess.run(
            [
                sys.executable,
                "-B",
                str(HUB_ROOT / "tools/audit/build_identity.py"),
                "approve-release",
                "--artifact",
                str(ip_bad),
                "--result",
                str(rp_same),
                "--platform",
                "ios-arm64",
                "--game-toml",
                str(proj / "game.toml"),
            ],
            capture_output=True,
            text=True,
            env=env_no_cs,
        )
        assert cli_same.returncode != 0 and want_sig_st in cli_same.stderr

        # 2. Pre-sign reference Mach-O digest (tb_sha != ipa_sha)
        ev_ref, rp_ref, rdoc_ref = make_result_and_ev(
            f"ref_{bad_mode}",
            ip_bad,
            bp_bad,
            sha_bad,
            {
                "status": "COMPILE_LINK_VERIFIED",
                "link_scope": "full_engine_target",
                "artifact_sha256": ref_sha,
                "macho_text_section_sha256": ref_insp["macho_text_section_sha256"],
                "macho_unsigned_invariant_sha256": ref_insp["macho_unsigned_invariant_sha256"],
            },
        )
        errs_ref = bid.validate_gate_result_dict(
            rdoc_ref,
            require_release_ready=True,
            base_dir=ev_ref,
            expected_build_id=build_id,
            expected_platform="ios-arm64",
            expected_artifact_sha256=sha_bad,
            game_toml_path=proj / "game.toml",
            artifact_path=ip_bad,
            codesign_verifier=cs_not_run,
        )
        assert len(errs_ref) == 1 and want_sig_st in errs_ref[0], f"Expected single {want_sig_st} error on ref_macho: {errs_ref}"
        cli_ref = subprocess.run(
            [
                sys.executable,
                "-B",
                str(HUB_ROOT / "tools/audit/build_identity.py"),
                "approve-release",
                "--artifact",
                str(ip_bad),
                "--result",
                str(rp_ref),
                "--platform",
                "ios-arm64",
                "--game-toml",
                str(proj / "game.toml"),
            ],
            capture_output=True,
            text=True,
            env=env_no_cs,
        )
        assert cli_ref.returncode != 0 and want_sig_st in cli_ref.stderr

    # Explicit codesign tool FAIL on valid_cd with same-IPA digest MUST also fail validate_gate_result_dict!
    ip_vcd, bp_vcd, sha_vcd = build_ipa("t01_valid_cd", build_synthetic_ios_macho(0xC0, b"HELLO_100", 100, "valid_cd"))
    ev_vcd_same, rp_vcd_same, rdoc_vcd_same = make_result_and_ev(
        "same_vcd",
        ip_vcd,
        bp_vcd,
        sha_vcd,
        {"status": "COMPILE_LINK_VERIFIED", "link_scope": "full_engine_target", "artifact_sha256": sha_vcd},
    )
    errs_cs_fail = bid.validate_gate_result_dict(
        rdoc_vcd_same,
        require_release_ready=True,
        base_dir=ev_vcd_same,
        expected_build_id=build_id,
        expected_platform="ios-arm64",
        expected_artifact_sha256=sha_vcd,
        game_toml_path=proj / "game.toml",
        artifact_path=ip_vcd,
        codesign_verifier=cs_fail,
    )
    assert len(errs_cs_fail) == 1 and "INVALID_CODESIGN_TOOL_REJECTED" in errs_cs_fail[0]

    # Positive structural control on same-IPA digest (structural validation passes; formal release rejected without trust tool)
    errs_struct_same_ok = bid.validate_gate_result_dict(
        rdoc_vcd_same,
        require_release_ready=True,
        require_formal_signed_release=False,
        base_dir=ev_vcd_same,
        expected_build_id=build_id,
        expected_platform="ios-arm64",
        expected_artifact_sha256=sha_vcd,
        game_toml_path=proj / "game.toml",
        artifact_path=ip_vcd,
        codesign_verifier=cs_not_run,
    )
    assert errs_struct_same_ok == []

    # Same-IPA metadata consistency: if member_digests or macho_unsigned_invariant_sha256 is forged, reject!
    ev_forged, _, rdoc_forged = make_result_and_ev(
        "same_forged_inv",
        ip_vcd,
        bp_vcd,
        sha_vcd,
        {
            "status": "COMPILE_LINK_VERIFIED",
            "link_scope": "full_engine_target",
            "artifact_sha256": sha_vcd,
            "macho_unsigned_invariant_sha256": "e" * 64,
        },
    )
    assert bid.validate_gate_result_dict(
        rdoc_forged,
        require_release_ready=True,
        base_dir=ev_forged,
        expected_build_id=build_id,
        expected_platform="ios-arm64",
        expected_artifact_sha256=sha_vcd,
        game_toml_path=proj / "game.toml",
        artifact_path=ip_vcd,
        codesign_verifier=cs_not_run,
    )

    t01_rep = {
        "status": "PASS",
        "same_ipa_placeholder_rejected": True,
        "same_ipa_corrupt_cd_rejected": True,
        "same_ipa_codesign_tool_fail_rejected": True,
        "ref_macho_bad_signatures_rejected": True,
        "no_duplicate_signature_errors": True,
        "same_ipa_valid_structural_lineage_preserved": True,
    }

    # ---- T02: Legacy pre-signing record on-disk invariant recomputation (`plat_str`) & 5 negative controls ----
    # Positive A: relative artifact_path under project_root (e.g. output/Ref_unsig_ios) without macho_unsigned_invariant_sha256
    proj_out = proj / "output"
    proj_out.mkdir(exist_ok=True)
    shutil.copy2(ref_unsig, proj_out / "Ref_unsig_ios")
    ev_leg_ok, _, rdoc_leg_ok = make_result_and_ev(
        "t02_leg_ok",
        ip_vcd,
        bp_vcd,
        sha_vcd,
        {
            "status": "COMPILE_LINK_VERIFIED",
            "link_scope": "full_engine_target",
            "artifact_path": "output/Ref_unsig_ios",
            "artifact_sha256": ref_sha,
        },
        include_lin_inv=False,
    )
    errs_leg_ok = bid.validate_gate_result_dict(
        rdoc_leg_ok,
        require_release_ready=True,
        base_dir=ev_leg_ok,
        expected_build_id=build_id,
        expected_platform="ios-arm64",
        expected_artifact_sha256=sha_vcd,
        game_toml_path=proj / "game.toml",
        artifact_path=ip_vcd,
        codesign_verifier=cs_not_run,
    )
    assert errs_leg_ok == [], f"Legacy on-disk reference recomputation failed: {errs_leg_ok}"

    # Positive B: unsigned_executable_path in signing_lineage (relative to base_dir)
    ev_leg_lin, _, rdoc_leg_lin = make_result_and_ev(
        "t02_leg_lin",
        ip_vcd,
        bp_vcd,
        sha_vcd,
        {
            "status": "COMPILE_LINK_VERIFIED",
            "link_scope": "full_engine_target",
            "artifact_sha256": ref_sha,
        },
        include_lin_inv=False,
        unsig_path_in_lin="local_ref_unsig.macho",
    )
    shutil.copy2(ref_unsig, ev_leg_lin / "local_ref_unsig.macho")
    assert (
        bid.validate_gate_result_dict(
            rdoc_leg_lin,
            require_release_ready=True,
            base_dir=ev_leg_lin,
            expected_build_id=build_id,
            expected_platform="ios-arm64",
            expected_artifact_sha256=sha_vcd,
            game_toml_path=proj / "game.toml",
            artifact_path=ip_vcd,
            codesign_verifier=cs_not_run,
        )
        == []
    )

    # Negative 1: Missing path on disk
    ev_leg_missing, _, rdoc_leg_missing = make_result_and_ev(
        "t02_leg_missing",
        ip_vcd,
        bp_vcd,
        sha_vcd,
        {
            "status": "COMPILE_LINK_VERIFIED",
            "link_scope": "full_engine_target",
            "artifact_path": "output/DOES_NOT_EXIST",
            "artifact_sha256": ref_sha,
        },
        include_lin_inv=False,
    )
    errs_leg_missing = bid.validate_gate_result_dict(
        rdoc_leg_missing,
        require_release_ready=True,
        base_dir=ev_leg_missing,
        expected_build_id=build_id,
        expected_platform="ios-arm64",
        expected_artifact_sha256=sha_vcd,
        game_toml_path=proj / "game.toml",
        artifact_path=ip_vcd,
        codesign_verifier=cs_not_run,
    )
    assert errs_leg_missing and any("target_invariant=MISSING" in e for e in errs_leg_missing)

    # Negative 2: On-disk reference file overwritten by the NEW signed Mach-O (SHA-256 != tb_sha_norm -> MUST NOT trust path!)
    ip_tamper, bp_tamper, sha_tamper = build_ipa(
        "t02_tamper_ipa", build_synthetic_ios_macho(0xC0, b"TAMPERED_STR", 999, "valid_cd")
    )
    overwritten_ref = tmp / "Overwritten_with_signed"
    shutil.copy2(bp_tamper, overwritten_ref)
    ev_leg_ovw, _, rdoc_leg_ovw = make_result_and_ev(
        "t02_leg_ovw",
        ip_tamper,
        bp_tamper,
        sha_tamper,
        {
            "status": "COMPILE_LINK_VERIFIED",
            "link_scope": "full_engine_target",
            "artifact_path": str(overwritten_ref),
            "artifact_sha256": ref_sha,
        },
        include_lin_inv=False,
    )
    errs_leg_ovw = bid.validate_gate_result_dict(
        rdoc_leg_ovw,
        require_release_ready=True,
        base_dir=ev_leg_ovw,
        expected_build_id=build_id,
        expected_platform="ios-arm64",
        expected_artifact_sha256=sha_tamper,
        game_toml_path=proj / "game.toml",
        artifact_path=ip_tamper,
        codesign_verifier=cs_not_run,
    )
    assert errs_leg_ovw and any("target_invariant=MISSING" in e for e in errs_leg_ovw)

    # Negative 3: Authentic Ref_unsig on disk (SHA matches), but signed IPA packaged mutated content
    ev_leg_mut, _, rdoc_leg_mut = make_result_and_ev(
        "t02_leg_mut",
        ip_tamper,
        bp_tamper,
        sha_tamper,
        {
            "status": "COMPILE_LINK_VERIFIED",
            "link_scope": "full_engine_target",
            "artifact_path": str(ref_unsig),
            "artifact_sha256": ref_sha,
        },
        include_lin_inv=False,
    )
    errs_leg_mut = bid.validate_gate_result_dict(
        rdoc_leg_mut,
        require_release_ready=True,
        base_dir=ev_leg_mut,
        expected_build_id=build_id,
        expected_platform="ios-arm64",
        expected_artifact_sha256=sha_tamper,
        game_toml_path=proj / "game.toml",
        artifact_path=ip_tamper,
        codesign_verifier=cs_not_run,
    )
    assert errs_leg_mut and any("fails full unsigned-content signing lineage" in e for e in errs_leg_mut)

    # Negative 4: Platform mismatch on legacy on-disk reference (PLATFORM_MACOS=1 and PLATFORM_IOSSIMULATOR=7 rejected for ios-arm64)
    for bad_plat_id in (1, 7):
        bad_plat_ref = tmp / f"Ref_bad_plat_{bad_plat_id}"
        bad_plat_ref.write_bytes(build_synthetic_ios_macho(0xC0, b"HELLO_100", 100, "none", platform_id=bad_plat_id))
        bad_plat_sha = sha256_file(bad_plat_ref)
        ev_bp, _, rdoc_bp = make_result_and_ev(
            f"t02_bad_plat_{bad_plat_id}",
            ip_vcd,
            bp_vcd,
            sha_vcd,
            {
                "status": "COMPILE_LINK_VERIFIED",
                "link_scope": "full_engine_target",
                "artifact_path": str(bad_plat_ref),
                "artifact_sha256": bad_plat_sha,
            },
            include_lin_inv=False,
        )
        errs_bp = bid.validate_gate_result_dict(
            rdoc_bp,
            require_release_ready=True,
            base_dir=ev_bp,
            expected_build_id=build_id,
            expected_platform="ios-arm64",
            expected_artifact_sha256=sha_vcd,
            game_toml_path=proj / "game.toml",
            artifact_path=ip_vcd,
            codesign_verifier=cs_not_run,
        )
        assert errs_bp and any("failed 'ios-arm64' binary inspection" in e for e in errs_bp), errs_bp

    t02_rep = {
        "status": "PASS",
        "legacy_disk_ref_positive_recovered": True,
        "missing_path_rejected": True,
        "sha_mismatch_or_overwritten_ref_rejected": True,
        "mutated_signed_content_rejected": True,
        "macos_and_simulator_platform_mismatch_rejected": True,
    }
    return t01_rep, t02_rep


def _check_t03_unified_ios_release_eligibility(
    tmp: Path,
    cc: str | None,
    env_no_cs: dict[str, str],
    env_fail_cs: dict[str, str],
) -> dict:
    bid = _load_mod("bid_v215_t03", HUB_ROOT / "tools/audit/build_identity.py")
    cpb = _load_mod("cpb_v215_t03", HUB_ROOT / "tools/audit/check_perf_baseline.py")
    ipa_sh = HUB_ROOT / "tools/mobile/package_ios_ipa.sh"

    proj = tmp / "t03_proj"
    subprocess.run(_init_cmd(proj, slug="t03s", game_id="t03_g", app_id="org.example.t03"), check=True, capture_output=True)
    snap = cpb._compute_mobile_identity_snapshot(proj)
    build_id = snap["build_inputs_id"]
    req_gates = sorted(
        bid.MANDATORY_UNIVERSAL_GATES
        | bid.MANDATORY_PCRECOMP_GATES
        | {"L0.3_media", "L0.5_mobile_ux_contract", "device_install", "device_runtime", "device_lifecycle"}
    )
    art_dis = tmp / "art_disabled.json"
    art_dis.write_text(json.dumps({"schema_version": 2, "has_hero": False, "art_origin": "procedural_fallback"}), encoding="utf-8")

    def make_app_bundle(tag: str, exec_bytes: bytes) -> Path:
        app_d = tmp / f"{tag}.app"
        app_d.mkdir(parents=True, exist_ok=True)
        (app_d / "Game").write_bytes(exec_bytes)
        (app_d / "Game").chmod(0o755)
        shutil.copy2(proj / "ports/ios/Info.plist", app_d / "Info.plist")
        pl = plistlib.loads((app_d / "Info.plist").read_bytes())
        pl["CFBundleExecutable"] = "Game"
        (app_d / "Info.plist").write_bytes(plistlib.dumps(pl))
        shutil.copy2(proj / "ports/ios/Resources/gp_profile.json", app_d / "gp_profile.json")
        for ic in (proj / "ports/ios/Resources").glob("AppIcon*.png"):
            shutil.copy2(ic, app_d / ic.name)
        return app_d

    cs_not_run = lambda _p: ("NOT_RUN", "test double: Apple codesign unavailable")
    cs_fail = lambda _p: ("FAIL", "test double: Apple codesign rejected signature")
    cs_pass = lambda _p: ("PASS", "test double: codesign --verify --strict passed")

    ref_unsig_bytes = build_synthetic_ios_macho(0xC0, b"HELLO_100", 100, "none")
    ref_unsig_p = tmp / "t03_Ref_unsig"
    ref_unsig_p.write_bytes(ref_unsig_bytes)
    ref_sha = sha256_file(ref_unsig_p)
    ref_insp = bid.inspect_target_binary_artifact(ref_unsig_p, "ios-arm64", codesign_verifier=cs_not_run)

    # 1. Unsigned bundle packaging: internal candidate & explicit --unsigned-distribution succeed with release_approved=False,
    #    while BOTH approve-release CLIs reject unsigned IPA!
    app_unsig = make_app_bundle("UnsigApp", ref_unsig_bytes)
    ipa_cand = tmp / "unsig_internal.ipa"
    subprocess.run(
        ["sh", str(ipa_sh), "--art-manifest", str(art_dis), "Game", str(app_unsig), str(ipa_cand)],
        check=True,
        capture_output=True,
        env=env_no_cs,
    )
    gate_cand = json.loads(Path(str(ipa_cand) + ".gate.json").read_text(encoding="utf-8"))
    assert gate_cand["distribution_stage"] == "internal_test_candidate"
    assert gate_cand["release_approved"] is False and gate_cand["release_ready"] is False
    assert gate_cand["stages"]["signature"] == "UNSIGNED" and gate_cand["stages"]["install"] == "NOT_RUN"

    ipa_selfsign = tmp / "unsig_selfsign.ipa"
    subprocess.run(
        ["sh", str(ipa_sh), "--unsigned-distribution", "--art-manifest", str(art_dis), "Game", str(app_unsig), str(ipa_selfsign)],
        check=True,
        capture_output=True,
        env=env_no_cs,
    )
    gate_self = json.loads(Path(str(ipa_selfsign) + ".gate.json").read_text(encoding="utf-8"))
    assert gate_self["distribution_stage"] == "unsigned_pending_user_signature"
    assert gate_self["verification_scope"] == "unsigned_ipa_for_user_self_signing_only"
    assert gate_self["requires_user_codesign_before_device_install"] is True
    assert gate_self["release_approved"] is False and gate_self["release_ready"] is False

    # Mutually exclusive flags (--approve-release + --unsigned-distribution) MUST exit 64
    mut_excl = subprocess.run(
        [
            "sh",
            str(ipa_sh),
            "--approve-release",
            str(art_dis),
            "--unsigned-distribution",
            "Game",
            str(app_unsig),
            str(tmp / "mut_excl.ipa"),
        ],
        capture_output=True,
        env=env_no_cs,
    )
    assert mut_excl.returncode == 64

    # --unsigned-distribution MUST reject an already-signed .app bundle
    valid_cd_bytes = build_synthetic_ios_macho(0xC0, b"HELLO_100", 100, "valid_cd")
    app_vcd = make_app_bundle("ValidCdApp", valid_cd_bytes)
    signed_in_unsig = subprocess.run(
        ["sh", str(ipa_sh), "--unsigned-distribution", "--art-manifest", str(art_dis), "Game", str(app_vcd), str(tmp / "bad_unsig_dist.ipa")],
        capture_output=True,
        env=env_no_cs,
    )
    assert signed_in_unsig.returncode != 0 and not (tmp / "bad_unsig_dist.ipa").exists()

    # Package valid_cd IPA once to obtain deterministic IPA SHA-256
    ipa_vcd_base = tmp / "vcd_base.ipa"
    subprocess.run(
        ["sh", str(ipa_sh), "--art-manifest", str(art_dis), "Game", str(app_vcd), str(ipa_vcd_base)],
        check=True,
        capture_output=True,
        env=env_no_cs,
    )

    def write_complete_3gate_device_evidence(
        ev_dir: Path,
        *,
        run_id_val: str,
        nonce_val: str,
        ipa_sha_val: str,
        signed_exec_sha_val: str,
        inv_sha_val: str,
        scope_val: str = "host_test_double_fixture",
        device_anon_id: str = "ios-arm64-anon-fixture-001",
    ) -> dict[str, list[str]]:
        gate_files: dict[str, list[str]] = {}
        for gid in ("device_install", "device_runtime", "device_lifecycle"):
            cap_name = f"{gid}.capture.log"
            cap_bytes = (
                f"[{gid}] run_id={run_id_val} nonce={nonce_val} scope={scope_val} "
                f"artifact={ipa_sha_val[:16]} status=PASS\n"
            ).encode("utf-8")
            (ev_dir / cap_name).write_bytes(cap_bytes)
            ev_json_name = f"{gid}_evidence.json"
            doc = {
                "schema_version": 1,
                "format": "galport-device-gate-evidence-v1",
                "gate_id": gid,
                "evidence_scope": scope_val,
                "build_inputs_id": build_id,
                "build_id": build_id,
                "run_id": run_id_val,
                "run_nonce": nonce_val,
                "platform": "ios-arm64",
                "artifact_sha256": ipa_sha_val,
                "signed_executable_sha256": signed_exec_sha_val,
                "macho_unsigned_invariant_sha256": inv_sha_val,
                "device_anon_id": device_anon_id,
                "measured_status": "PASS",
                "raw_captures": [
                    {
                        "kind": f"{gid}_log",
                        "path": cap_name,
                        "bytes": len(cap_bytes),
                        "sha256": sha256_bytes(cap_bytes),
                    }
                ],
            }
            (ev_dir / ev_json_name).write_text(json.dumps(doc, indent=2), encoding="utf-8")
            gate_files[gid] = [ev_json_name, cap_name]
        return gate_files

    def write_release_bundle(
        tag: str,
        ipa_p: Path,
        exec_bytes: bytes,
        *,
        use_ref_macho: bool,
        device_not_run: bool = False,
        device_evidence: dict | None = None,
        complete_evidence_scope: str | None = None,
    ) -> Path:
        ev = tmp / f"ev_t03_{tag}"
        ev.mkdir(parents=True, exist_ok=True)
        ip_sha = sha256_file(ipa_p)
        run_id_val = f"run-{tag}"
        nonce_val = f"nonce-{tag}"
        if use_ref_macho:
            tb_entry = {
                "status": "COMPILE_LINK_VERIFIED",
                "link_scope": "full_engine_target",
                "artifact_sha256": ref_sha,
                "macho_text_section_sha256": ref_insp["macho_text_section_sha256"],
                "macho_unsigned_invariant_sha256": ref_insp["macho_unsigned_invariant_sha256"],
            }
        else:
            tb_entry = {
                "status": "COMPILE_LINK_VERIFIED",
                "link_scope": "full_engine_target",
                "artifact_sha256": ip_sha,
            }
        (ev / "mobile_ux_contract.json").write_text(
            json.dumps({"mobile_ux": {"build_inputs_id": build_id, "verification_tiers": {"ios_target_build": tb_entry}}}),
            encoding="utf-8",
        )
        gate_ev_map: dict[str, list[str]] = {}
        if complete_evidence_scope is not None:
            gate_ev_map = write_complete_3gate_device_evidence(
                ev,
                run_id_val=run_id_val,
                nonce_val=nonce_val,
                ipa_sha_val=ip_sha,
                signed_exec_sha_val=sha256_bytes(exec_bytes),
                inv_sha_val=ref_insp["macho_unsigned_invariant_sha256"],
                scope_val=complete_evidence_scope,
            )
        gates = []
        for g in req_gates:
            if device_not_run and g in ("device_install", "device_runtime", "device_lifecycle"):
                gates.append({"id": g, "status": "NOT_RUN", "reason": "no physical iOS device", "command": [], "exit_code": None, "evidence_files": []})
            else:
                ev_list: list[str] = list(gate_ev_map.get(g, []))
                if device_evidence is not None and g == "device_runtime":
                    (ev / "device_runtime_evidence.json").write_text(json.dumps(device_evidence), encoding="utf-8")
                    ev_list = ["device_runtime_evidence.json"]
                gates.append({"id": g, "status": "PASS", "reason": "decision test", "command": ["chk"], "exit_code": 0, "evidence_files": ev_list})
        rdoc: dict[str, object] = {
            "schema_version": 2,
            "build_id": build_id,
            "build_inputs_id": build_id,
            "test_kind": "device",
            "gate_mode": "release",
            "platform": "ios-arm64",
            "artifact_sha256": ip_sha,
            "signing_lineage": {
                "unsigned_executable_sha256": ref_sha,
                "signed_executable_sha256": sha256_bytes(exec_bytes),
                "macho_text_section_sha256": ref_insp["macho_text_section_sha256"],
                "macho_unsigned_invariant_sha256": ref_insp["macho_unsigned_invariant_sha256"],
            },
            "run_id": f"run-{tag}",
            "run_nonce": f"nonce-{tag}",
            "release_ready": not device_not_run,
            "gates": gates,
        }
        if device_evidence is not None:
            rdoc["device_evidence"] = device_evidence
        rp = ev / "result.json"
        rp.write_text(json.dumps(rdoc, indent=2), encoding="utf-8")
        return rp

    # 2. Unsigned IPA rejected by BOTH entry points across same_ipa & ref_macho
    for use_ref in (False, True):
        rp_u = write_release_bundle(f"unsig_ref{int(use_ref)}", ipa_cand, ref_unsig_bytes, use_ref_macho=use_ref)
        elig_u = bid.evaluate_formal_release_eligibility(
            artifact_path=ipa_cand,
            result_json_path=rp_u,
            expected_platform="ios-arm64",
            game_toml_path=proj / "game.toml",
            codesign_verifier=cs_not_run,
        )
        assert not elig_u["release_approved"] and elig_u["distribution_stage"] == "unsigned_pending_signature_candidate"
        assert (
            subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(HUB_ROOT / "tools/audit/build_identity.py"),
                    "approve-release",
                    "--artifact",
                    str(ipa_cand),
                    "--result",
                    str(rp_u),
                    "--platform",
                    "ios-arm64",
                    "--game-toml",
                    str(proj / "game.toml"),
                ],
                capture_output=True,
                env=env_no_cs,
            ).returncode
            != 0
        )
        out_u_pkg = tmp / f"unsig_rejected_{int(use_ref)}.ipa"
        assert (
            subprocess.run(
                [
                    "sh",
                    str(ipa_sh),
                    "--approve-release",
                    str(rp_u),
                    "--project-root",
                    str(proj),
                    "--art-manifest",
                    str(art_dis),
                    "Game",
                    str(app_unsig),
                    str(out_u_pkg),
                ],
                capture_output=True,
                env=env_no_cs,
            ).returncode
            != 0
        )
        assert not out_u_pkg.exists(), "Rejected --approve-release must not leave behind unapproved IPA"

    # 3. Valid CodeDirectory hashes WITHOUT trust tool (NOT_RUN) AND with explicit tool FAIL -> rejected by BOTH entry points!
    for use_ref in (False, True):
        rp_v = write_release_bundle(f"vcd_ref{int(use_ref)}", ipa_vcd_base, valid_cd_bytes, use_ref_macho=use_ref)
        elig_notool = bid.evaluate_formal_release_eligibility(
            artifact_path=ipa_vcd_base,
            result_json_path=rp_v,
            expected_platform="ios-arm64",
            game_toml_path=proj / "game.toml",
            codesign_verifier=cs_not_run,
        )
        assert not elig_notool["release_approved"]
        assert elig_notool["distribution_stage"] == "structural_lineage_verified_pending_trust_tool"
        assert elig_notool["codesign_tool_verified"] == "NOT_RUN"

        elig_fail = bid.evaluate_formal_release_eligibility(
            artifact_path=ipa_vcd_base,
            result_json_path=rp_v,
            expected_platform="ios-arm64",
            game_toml_path=proj / "game.toml",
            codesign_verifier=cs_fail,
        )
        assert not elig_fail["release_approved"]
        assert elig_fail["distribution_stage"] == "rejected_invalid_signature_or_package"

        for env_cur in (env_no_cs, env_fail_cs):
            assert (
                subprocess.run(
                    [
                        sys.executable,
                        "-B",
                        str(HUB_ROOT / "tools/audit/build_identity.py"),
                        "approve-release",
                        "--artifact",
                        str(ipa_vcd_base),
                        "--result",
                        str(rp_v),
                        "--platform",
                        "ios-arm64",
                        "--game-toml",
                        str(proj / "game.toml"),
                    ],
                    capture_output=True,
                    env=env_cur,
                ).returncode
                != 0
            )
            out_v_pkg = tmp / f"vcd_rej_{int(use_ref)}_{id(env_cur)}.ipa"
            assert (
                subprocess.run(
                    [
                        "sh",
                        str(ipa_sh),
                        "--approve-release",
                        str(rp_v),
                        "--project-root",
                        str(proj),
                        "--art-manifest",
                        str(art_dis),
                        "Game",
                        str(app_vcd),
                        str(out_v_pkg),
                    ],
                    capture_output=True,
                    env=env_cur,
                ).returncode
                != 0
            )
            assert not out_v_pkg.exists()

    # 4. Codesign tool PASS (test double), but device runtime gates NOT_RUN -> rejected as signed_verified_pending_device_gates
    rp_dev_nr = write_release_bundle("vcd_dev_not_run", ipa_vcd_base, valid_cd_bytes, use_ref_macho=True, device_not_run=True)
    elig_dev_nr = bid.evaluate_formal_release_eligibility(
        artifact_path=ipa_vcd_base,
        result_json_path=rp_dev_nr,
        expected_platform="ios-arm64",
        game_toml_path=proj / "game.toml",
        codesign_verifier=cs_pass,
    )
    assert not elig_dev_nr["release_approved"]
    assert elig_dev_nr["distribution_stage"] == "signed_verified_pending_device_gates"
    assert elig_dev_nr["device_gates_verified"] is False

    # 5. Codesign tool PASS (test double), but missing/partial/mismatched device evidence MUST ALL be rejected!
    rp_no_ev = write_release_bundle("ev_missing_all", ipa_vcd_base, valid_cd_bytes, use_ref_macho=True)
    elig_no_ev = bid.evaluate_formal_release_eligibility(
        artifact_path=ipa_vcd_base,
        result_json_path=rp_no_ev,
        expected_platform="ios-arm64",
        game_toml_path=proj / "game.toml",
        codesign_verifier=cs_pass,
    )
    assert not elig_no_ev["release_approved"] and not elig_no_ev["device_gates_verified"]
    assert elig_no_ev["distribution_stage"] == "rejected_missing_or_invalid_device_evidence", elig_no_ev

    for bad_ev_tag, bad_ev in (
        ("empty_obj", {}),
        ("status_pass_only", {"status": "PASS", "measured_status": "PASS"}),
        ("wrong_ipa_sha", {"artifact_sha256": sha256_file(ipa_cand), "run_id": "run-ev_wrong_ipa_sha"}),
        ("wrong_exec_sha", {"signed_executable_sha256": ref_sha, "run_id": "run-ev_wrong_exec_sha"}),
        ("synthetic_ev", {"artifact_sha256": sha256_file(ipa_vcd_base), "synthetic": True, "run_id": "run-ev_synthetic_ev"}),
    ):
        rp_bad_ev = write_release_bundle(f"ev_{bad_ev_tag}", ipa_vcd_base, valid_cd_bytes, use_ref_macho=True, device_evidence=bad_ev)
        elig_bad_ev = bid.evaluate_formal_release_eligibility(
            artifact_path=ipa_vcd_base,
            result_json_path=rp_bad_ev,
            expected_platform="ios-arm64",
            game_toml_path=proj / "game.toml",
            codesign_verifier=cs_pass,
        )
        assert not elig_bad_ev["release_approved"] and not elig_bad_ev["device_gates_verified"]
        assert elig_bad_ev["distribution_stage"] == "rejected_missing_or_invalid_device_evidence", elig_bad_ev

    # 6. Complete host_test_double_fixture evidence:
    #    - Rejected when misused for formal release (allow_host_fixture_evidence=False)
    #    - Validated cleanly under allow_host_fixture_evidence=True while STILL keeping release_approved=False!
    for use_ref in (False, True):
        tag_fx = f"host_fixture_ref{int(use_ref)}"
        rp_fx = write_release_bundle(
            tag_fx,
            ipa_vcd_base,
            valid_cd_bytes,
            use_ref_macho=use_ref,
            complete_evidence_scope="host_test_double_fixture",
        )
        elig_fx_prod = bid.evaluate_formal_release_eligibility(
            artifact_path=ipa_vcd_base,
            result_json_path=rp_fx,
            expected_platform="ios-arm64",
            game_toml_path=proj / "game.toml",
            codesign_verifier=cs_pass,
            allow_host_fixture_evidence=False,
        )
        assert not elig_fx_prod["release_approved"] and not elig_fx_prod["device_gates_verified"]
        assert elig_fx_prod["distribution_stage"] == "rejected_missing_or_invalid_device_evidence"

        elig_fx_schema = bid.evaluate_formal_release_eligibility(
            artifact_path=ipa_vcd_base,
            result_json_path=rp_fx,
            expected_platform="ios-arm64",
            game_toml_path=proj / "game.toml",
            codesign_verifier=cs_pass,
            allow_host_fixture_evidence=True,
        )
        assert elig_fx_schema["fixture_schema_verified"] is True
        assert elig_fx_schema["verification_scope"] == "host_test_double_fixture_only"
        assert elig_fx_schema["distribution_stage"] == "host_fixture_verified_not_for_release"
        assert elig_fx_schema["release_approved"] is False and elig_fx_schema["device_gates_verified"] is False

    # 6b. Isolated schema-validator unit check of complete 3-gate physical_device contract (in ephemeral tmp; never published!)
    for use_ref in (False, True):
        tag_unit = f"schema_unit_ref{int(use_ref)}"
        rp_unit = write_release_bundle(
            tag_unit,
            ipa_vcd_base,
            valid_cd_bytes,
            use_ref_macho=use_ref,
            complete_evidence_scope="physical_device",
        )
        elig_unit = bid.evaluate_formal_release_eligibility(
            artifact_path=ipa_vcd_base,
            result_json_path=rp_unit,
            expected_platform="ios-arm64",
            game_toml_path=proj / "game.toml",
            codesign_verifier=cs_pass,
        )
        assert elig_unit["release_approved"] is True and elig_unit["device_gates_verified"] is True
        assert elig_unit["signature_verification_status"] == "CODESIGN_TOOL_VERIFIED"

    # 7. Real Apple /usr/bin/codesign + /usr/bin/vtool bundle verification on Darwin (NOT_RUN on Linux)
    real_apple_codesign_bundle_status = "NOT_RUN"
    vtool_bin = shutil.which("vtool")
    codesign_bin = shutil.which("codesign")
    if platform.system() == "Darwin" and cc and vtool_bin and codesign_bin:
        c_src = tmp / "real_ios_app.c"
        c_src.write_text('const char *k_msg = "REAL_BUNDLE"; int main(void) { return k_msg[0] == \'R\' ? 0 : 1; }\n', encoding="utf-8")
        u_bin = tmp / "RealGame_unsig"
        subprocess.run([cc, "-arch", "arm64", "-O1", str(c_src), "-o", str(u_bin)], check=True)
        subprocess.run([vtool_bin, "-set-build-version", "ios", "15.0", "15.0", "-replace", "-output", str(u_bin), str(u_bin)], check=True)
        subprocess.run([codesign_bin, "--remove-signature", str(u_bin)], check=True, capture_output=True)
        u_sha = sha256_file(u_bin)
        u_insp = bid.inspect_target_binary_artifact(u_bin, "ios-arm64")
        assert u_insp["valid"] and u_insp["signature_verification_status"] == "UNSIGNED"

        app_real = make_app_bundle("RealSigned", u_bin.read_bytes())
        subprocess.run([codesign_bin, "-f", "-s", "-", str(app_real)], check=True, capture_output=True)
        assert (app_real / "_CodeSignature/CodeResources").is_file()
        sig_exec_bytes = (app_real / "Game").read_bytes()

        ipa_real_cand = tmp / "real_signed_cand.ipa"
        subprocess.run(
            ["sh", str(ipa_sh), "--art-manifest", str(art_dis), "Game", str(app_real), str(ipa_real_cand)],
            check=True,
            capture_output=True,
        )
        real_ipa_insp = bid.inspect_target_binary_artifact(ipa_real_cand, "ios-arm64")
        assert real_ipa_insp["signature_verification_status"] == "CODESIGN_TOOL_VERIFIED"
        assert real_ipa_insp["macho_unsigned_invariant_sha256"] == u_insp["macho_unsigned_invariant_sha256"]

        # Real codesigned bundle with honest device NOT_RUN gates -> BOTH CLIs MUST REJECT!
        ev_real_nr = tmp / "ev_real_not_run"
        ev_real_nr.mkdir()
        (ev_real_nr / "mobile_ux_contract.json").write_text(
            json.dumps(
                {
                    "mobile_ux": {
                        "build_inputs_id": build_id,
                        "verification_tiers": {
                            "ios_target_build": {
                                "status": "COMPILE_LINK_VERIFIED",
                                "link_scope": "full_engine_target",
                                "artifact_sha256": u_sha,
                                "macho_text_section_sha256": u_insp["macho_text_section_sha256"],
                                "macho_unsigned_invariant_sha256": u_insp["macho_unsigned_invariant_sha256"],
                            }
                        },
                    }
                }
            ),
            encoding="utf-8",
        )
        rp_real_nr = ev_real_nr / "result.json"
        rp_real_nr.write_text(
            json.dumps(
                {
                    "schema_version": 2,
                    "build_id": build_id,
                    "build_inputs_id": build_id,
                    "test_kind": "device",
                    "gate_mode": "release",
                    "platform": "ios-arm64",
                    "artifact_sha256": sha256_file(ipa_real_cand),
                    "signing_lineage": {
                        "unsigned_executable_sha256": u_sha,
                        "signed_executable_sha256": sha256_bytes(sig_exec_bytes),
                        "macho_text_section_sha256": u_insp["macho_text_section_sha256"],
                        "macho_unsigned_invariant_sha256": u_insp["macho_unsigned_invariant_sha256"],
                    },
                    "run_id": "run-real-nr",
                    "run_nonce": "nonce-real-nr",
                    "release_ready": False,
                    "gates": [
                        {
                            "id": g,
                            "status": "NOT_RUN" if g.startswith("device_") else "PASS",
                            "reason": "no physical iOS device connected",
                            "command": [] if g.startswith("device_") else ["chk"],
                            "exit_code": None if g.startswith("device_") else 0,
                            "evidence_files": [],
                        }
                        for g in req_gates
                    ],
                }
            ),
            encoding="utf-8",
        )
        assert (
            subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(HUB_ROOT / "tools/audit/build_identity.py"),
                    "approve-release",
                    "--artifact",
                    str(ipa_real_cand),
                    "--result",
                    str(rp_real_nr),
                    "--platform",
                    "ios-arm64",
                    "--game-toml",
                    str(proj / "game.toml"),
                ],
                capture_output=True,
            ).returncode
            != 0
        )
        assert (
            subprocess.run(
                [
                    "sh",
                    str(ipa_sh),
                    "--approve-release",
                    str(rp_real_nr),
                    "--project-root",
                    str(proj),
                    "--art-manifest",
                    str(art_dis),
                    "Game",
                    str(app_real),
                    str(tmp / "real_nr_rejected.ipa"),
                ],
                capture_output=True,
            ).returncode
            != 0
        )

        # Bundle resource tampering AFTER `codesign -f -s -` (Mach-O pages untouched, CodeResources broken) -> real codesign FAIL!
        app_tampered = tmp / "RealTampered.app"
        shutil.copytree(app_real, app_tampered)
        prof_obj = json.loads((app_tampered / "gp_profile.json").read_text(encoding="utf-8"))
        prof_obj["profile_id"] = "tampered_after_codesign"
        (app_tampered / "gp_profile.json").write_text(json.dumps(prof_obj), encoding="utf-8")
        assert (
            subprocess.run(
                ["sh", str(ipa_sh), "--art-manifest", str(art_dis), "Game", str(app_tampered), str(tmp / "real_tampered.ipa")],
                capture_output=True,
            ).returncode
            != 0
        )

        # Even with real `/usr/bin/codesign` PASS, bare PASS gates WITHOUT complete device evidence OR with host_test_double_fixture
        # scope MUST be rejected by BOTH `build_identity.py approve-release` AND `package_ios_ipa.sh --approve-release`!
        rp_real_bare_pass = ev_real_nr / "result_bare_pass_no_device_ev.json"
        cli_doc = json.loads(rp_real_nr.read_text(encoding="utf-8"))
        cli_doc["release_ready"] = True
        cli_doc["gates"] = [
            {"id": g, "status": "PASS", "reason": "bare pass without device evidence", "command": ["chk"], "exit_code": 0, "evidence_files": []}
            for g in req_gates
        ]
        rp_real_bare_pass.write_text(json.dumps(cli_doc), encoding="utf-8")
        assert (
            subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(HUB_ROOT / "tools/audit/build_identity.py"),
                    "approve-release",
                    "--artifact",
                    str(ipa_real_cand),
                    "--result",
                    str(rp_real_bare_pass),
                    "--platform",
                    "ios-arm64",
                    "--game-toml",
                    str(proj / "game.toml"),
                ],
                capture_output=True,
            ).returncode
            != 0
        )
        ipa_real_bare_rej = tmp / "real_bare_pass_rejected.ipa"
        assert (
            subprocess.run(
                [
                    "sh",
                    str(ipa_sh),
                    "--approve-release",
                    str(rp_real_bare_pass),
                    "--project-root",
                    str(proj),
                    "--art-manifest",
                    str(art_dis),
                    "Game",
                    str(app_real),
                    str(ipa_real_bare_rej),
                ],
                capture_output=True,
            ).returncode
            != 0
        )
        assert not ipa_real_bare_rej.exists()

        # Host fixture scope (`host_test_double_fixture`) ALSO rejected by both formal release CLIs, while schema validation passes
        ev_real_fx = tmp / "ev_real_host_fx"
        ev_real_fx.mkdir()
        shutil.copy2(ev_real_nr / "mobile_ux_contract.json", ev_real_fx / "mobile_ux_contract.json")
        fx_map = write_complete_3gate_device_evidence(
            ev_real_fx,
            run_id_val="run-real-nr",
            nonce_val="nonce-real-nr",
            ipa_sha_val=sha256_file(ipa_real_cand),
            signed_exec_sha_val=sha256_bytes(sig_exec_bytes),
            inv_sha_val=u_insp["macho_unsigned_invariant_sha256"],
            scope_val="host_test_double_fixture",
        )
        fx_doc = copy.deepcopy(cli_doc)
        for g in fx_doc["gates"]:
            if g["id"] in fx_map:
                g["evidence_files"] = fx_map[g["id"]]
        rp_real_fx = ev_real_fx / "result.json"
        rp_real_fx.write_text(json.dumps(fx_doc), encoding="utf-8")
        assert (
            subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(HUB_ROOT / "tools/audit/build_identity.py"),
                    "approve-release",
                    "--artifact",
                    str(ipa_real_cand),
                    "--result",
                    str(rp_real_fx),
                    "--platform",
                    "ios-arm64",
                    "--game-toml",
                    str(proj / "game.toml"),
                ],
                capture_output=True,
            ).returncode
            != 0
        )
        assert (
            subprocess.run(
                [
                    "sh",
                    str(ipa_sh),
                    "--approve-release",
                    str(rp_real_fx),
                    "--project-root",
                    str(proj),
                    "--art-manifest",
                    str(art_dis),
                    "Game",
                    str(app_real),
                    str(tmp / "real_fx_rejected.ipa"),
                ],
                capture_output=True,
            ).returncode
            != 0
        )
        elig_real_fx = bid.evaluate_formal_release_eligibility(
            artifact_path=ipa_real_cand,
            result_json_path=rp_real_fx,
            expected_platform="ios-arm64",
            game_toml_path=proj / "game.toml",
            allow_host_fixture_evidence=True,
        )
        assert elig_real_fx["fixture_schema_verified"] is True and elig_real_fx["release_approved"] is False
        real_apple_codesign_bundle_status = (
            "FORMAT_FIXTURE_AND_CODESIGN_VERIFIED (vtool IOS Mach-O + real /usr/bin/codesign bundle verification; "
            "bare PASS & host_test_double_fixture rejected for formal release; not an Xcode UIKit SDK compile or physical iOS device run)"
        )

    return {
        "status": "PASS",
        "unsigned_rejected_for_formal_release_both_clis": True,
        "unsigned_self_signing_distribution_tier_isolated": True,
        "no_trust_tool_codedirectory_only_rejected_both_clis": True,
        "explicit_codesign_tool_fail_rejected_both_clis": True,
        "signed_but_device_not_run_rejected": True,
        "mismatched_device_evidence_rejected": True,
        "decision_logic_double_parity_verified": "DECISION_LOGIC_DOUBLE_ONLY (not physical device proof)",
        "real_apple_codesign_bundle_matrix": real_apple_codesign_bundle_status,
        "physical_ios_device_execution": "NOT_RUN",
    }


def _check_t04_version_and_upgrade_preservation(tmp: Path) -> dict:
    ipp = _load_mod("ipp_v215_t04", HUB_ROOT / "tools/init_port_project.py")
    # v2.1.5 is the regression suite version; pin generated files to the current release.
    assert ipp.SCAFFOLD_VERSION == "2.1.7" and ipp.SHARED_RUNTIME_VERSION == "2.1.7"

    pdir = tmp / "t04_upgrade_proj"
    subprocess.run(_init_cmd(pdir, slug="t04s", game_id="t04_g", app_id="org.example.t04"), check=True, capture_output=True)

    # Simulate a customized v2.1.4 project and verify --force updates shared tools to the current release while preserving user edits
    gt = pdir / "game.toml"
    ga = pdir / "ports/android/app/src/main/java/org/example/t04/GameActivity.java"
    cl = pdir / "docs/PORTING_CHECKLIST.md"
    custom_java = pdir / "ports/android/app/src/main/java/org/example/t04/UserAddon.java"

    gt_edit = gt.read_text(encoding="utf-8").replace('settings_key = "O"', 'settings_key = "F9"')
    ga_edit = ga.read_text(encoding="utf-8") + "\n// USER_V214_EDIT\n"
    cl_edit = cl.read_text(encoding="utf-8").replace("- [ ] **Step 0**", "- [x] **Step 0** (done)", 1)
    gt.write_text(gt_edit, encoding="utf-8")
    ga.write_text(ga_edit, encoding="utf-8")
    cl.write_text(cl_edit, encoding="utf-8")
    custom_java.write_text("package org.example.t04;\npublic final class UserAddon {}\n", encoding="utf-8")

    # Simulate older shared tool copy before --force upgrade
    proj_bid = pdir / "tools/audit/build_identity.py"
    assert "evaluate_formal_release_eligibility" in proj_bid.read_text(encoding="utf-8")
    assert "--unsigned-distribution" in (pdir / "tools/mobile/package_ios_ipa.sh").read_text(encoding="utf-8")

    for _ in range(2):
        subprocess.run(
            [*_init_cmd(pdir, slug="t04s", game_id="t04_g", app_id="org.example.t04"), "--force"],
            check=True,
            capture_output=True,
        )

    assert gt.read_text(encoding="utf-8") == gt_edit
    assert ga.read_text(encoding="utf-8") == ga_edit
    assert cl.read_text(encoding="utf-8") == cl_edit
    assert custom_java.is_file()
    sm = json.loads((pdir / "config/scaffold_manifest.json").read_text(encoding="utf-8"))
    assert sm["scaffold_version"] == ipp.SCAFFOLD_VERSION
    assert sm["shared_runtime_version"] == ipp.SHARED_RUNTIME_VERSION

    return {
        "status": "PASS",
        "scaffold_version": sm["scaffold_version"],
        "shared_tools_propagated": True,
        "user_customizations_preserved_across_force_upgrade": True,
    }


def _check_t05_mandatory_device_evidence_completeness(tmp: Path) -> dict:
    """Comprehensive negative & fixture-schema positive matrix for galport-device-gate-evidence-v1."""
    bid = _load_mod("bid_v215_t05", HUB_ROOT / "tools/audit/build_identity.py")
    cpb = _load_mod("cpb_v215_t05", HUB_ROOT / "tools/audit/check_perf_baseline.py")

    proj = tmp / "t05_dev_ev_proj"
    subprocess.run(_init_cmd(proj, slug="t05d", game_id="t05_d", app_id="org.example.t05d"), check=True, capture_output=True)
    snap = cpb._compute_mobile_identity_snapshot(proj)
    build_id = snap["build_inputs_id"]
    req_gates = sorted(
        bid.MANDATORY_UNIVERSAL_GATES
        | bid.MANDATORY_PCRECOMP_GATES
        | {"L0.3_media", "L0.5_mobile_ux_contract", "device_install", "device_runtime", "device_lifecycle"}
    )
    cs_pass = lambda _p: ("PASS", "test double: codesign passed")

    exec_b = build_synthetic_ios_macho(0xC0, b"HELLO_100", 100, "valid_cd")
    exec_sha = sha256_bytes(exec_b)
    plist_b = plistlib.dumps({"CFBundleSupportedPlatforms": ["iPhoneOS"], "UIDeviceFamily": [1, 2], "CFBundleExecutable": "Game"})
    ipa_p = tmp / "t05_dev.ipa"
    with zipfile.ZipFile(ipa_p, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("Payload/Game.app/Info.plist", plist_b)
        zf.writestr("Payload/Game.app/Game", exec_b)
    ipa_sha = sha256_file(ipa_p)
    pkg_insp = bid.inspect_target_binary_artifact(ipa_p, "ios-arm64", codesign_verifier=cs_pass)
    inv_sha = pkg_insp["macho_unsigned_invariant_sha256"]

    def build_case_dir(name: str, *, scope: str = "host_test_double_fixture") -> tuple[Path, dict]:
        d = tmp / f"t05_case_{name}"
        d.mkdir(parents=True, exist_ok=True)
        (d / "mobile_ux_contract.json").write_text(
            json.dumps(
                {
                    "mobile_ux": {
                        "build_inputs_id": build_id,
                        "verification_tiers": {
                            "ios_target_build": {
                                "status": "COMPILE_LINK_VERIFIED",
                                "link_scope": "full_engine_target",
                                "artifact_sha256": ipa_sha,
                            }
                        },
                    }
                }
            ),
            encoding="utf-8",
        )
        gates = []
        for g in req_gates:
            if g in ("device_install", "device_runtime", "device_lifecycle"):
                cap_p = d / f"{g}.log"
                cap_b = f"[{g}] device telemetry capture line for {name} (ok)\n".encode("utf-8")
                cap_p.write_bytes(cap_b)
                ev_j = {
                    "schema_version": 1,
                    "format": "galport-device-gate-evidence-v1",
                    "gate_id": g,
                    "evidence_scope": scope,
                    "build_inputs_id": build_id,
                    "run_id": f"r-{name}",
                    "run_nonce": f"n-{name}",
                    "platform": "ios-arm64",
                    "artifact_sha256": ipa_sha,
                    "signed_executable_sha256": exec_sha,
                    "macho_unsigned_invariant_sha256": inv_sha,
                    "device_anon_id": "anon-dev-sha256-9a8b7c6d",
                    "measured_status": "PASS",
                    "raw_captures": [
                        {"kind": f"{g}_log", "path": cap_p.name, "bytes": len(cap_b), "sha256": sha256_bytes(cap_b)}
                    ],
                }
                (d / f"{g}.json").write_text(json.dumps(ev_j, indent=2), encoding="utf-8")
                gates.append({"id": g, "status": "PASS", "reason": "ok", "command": ["dev"], "exit_code": 0, "evidence_files": [f"{g}.json", cap_p.name]})
            else:
                gates.append({"id": g, "status": "PASS", "reason": "ok", "command": ["chk"], "exit_code": 0, "evidence_files": []})
        rdoc = {
            "schema_version": 2,
            "build_id": build_id,
            "build_inputs_id": build_id,
            "test_kind": "device",
            "gate_mode": "release",
            "platform": "ios-arm64",
            "artifact_sha256": ipa_sha,
            "run_id": f"r-{name}",
            "run_nonce": f"n-{name}",
            "release_ready": True,
            "gates": gates,
        }
        (d / "result.json").write_text(json.dumps(rdoc, indent=2), encoding="utf-8")
        return d, rdoc

    # 1. Positive host fixture schema check (validates complete schema, keeps release_approved=False!)
    d_pos, _ = build_case_dir("pos_fixture", scope="host_test_double_fixture")
    rep_pos = bid.evaluate_formal_release_eligibility(
        artifact_path=ipa_p,
        result_json_path=d_pos / "result.json",
        expected_platform="ios-arm64",
        game_toml_path=proj / "game.toml",
        codesign_verifier=cs_pass,
        allow_host_fixture_evidence=True,
    )
    assert rep_pos["fixture_schema_verified"] is True and rep_pos["errors"] == []
    assert rep_pos["release_approved"] is False and rep_pos["device_gates_verified"] is False

    # 2. 14 Negative mutations (MUST ALL fail schema check even under allow_host_fixture_evidence=True, or fail scope under False)
    def assert_case_rejected(case_name: str, mutator, *, allow_fx: bool = True) -> None:
        d_c, r_c = build_case_dir(case_name, scope="host_test_double_fixture")
        mutator(d_c, r_c)
        (d_c / "result.json").write_text(json.dumps(r_c, indent=2), encoding="utf-8")
        rep_c = bid.evaluate_formal_release_eligibility(
            artifact_path=ipa_p,
            result_json_path=d_c / "result.json",
            expected_platform="ios-arm64",
            game_toml_path=proj / "game.toml",
            codesign_verifier=cs_pass,
            allow_host_fixture_evidence=allow_fx,
        )
        assert not rep_c["release_approved"] and not rep_c["fixture_schema_verified"] and rep_c["errors"], (
            f"Expected device-evidence rejection for {case_name}: {rep_c}"
        )

    def _mut_json(d: Path, fname: str, fn) -> None:
        p = d / fname
        obj = json.loads(p.read_text(encoding="utf-8"))
        fn(obj)
        p.write_text(json.dumps(obj, indent=2), encoding="utf-8")

    assert_case_rejected("host_fx_in_prod", lambda _d, _r: None, allow_fx=False)
    assert_case_rejected(
        "missing_lifecycle_ev",
        lambda _d, r: next(g for g in r["gates"] if g["id"] == "device_lifecycle").__setitem__("evidence_files", []),
    )
    assert_case_rejected("empty_json_obj", lambda d, _r: (d / "device_install.json").write_text("{}", encoding="utf-8"))
    assert_case_rejected(
        "pass_only_obj",
        lambda d, _r: (d / "device_runtime.json").write_text('{"status":"PASS","measured_status":"PASS"}', encoding="utf-8"),
    )
    assert_case_rejected("missing_run_nonce", lambda _d, r: r.pop("run_nonce", None))
    assert_case_rejected("missing_device_anon_id", lambda d, _r: _mut_json(d, "device_install.json", lambda o: o.pop("device_anon_id", None)))
    assert_case_rejected(
        "inconsistent_device_anon_id",
        lambda d, _r: _mut_json(d, "device_lifecycle.json", lambda o: o.__setitem__("device_anon_id", "anon-dev-different-999")),
    )
    assert_case_rejected(
        "missing_ios_signed_exec_sha",
        lambda d, _r: _mut_json(d, "device_runtime.json", lambda o: o.pop("signed_executable_sha256", None)),
    )
    assert_case_rejected(
        "missing_ios_invariant_sha",
        lambda d, _r: _mut_json(d, "device_runtime.json", lambda o: o.pop("macho_unsigned_invariant_sha256", None)),
    )
    assert_case_rejected(
        "wrong_build_inputs_id",
        lambda d, _r: _mut_json(d, "device_install.json", lambda o: o.__setitem__("build_inputs_id", "gp1-000000000000000000000000")),
    )
    assert_case_rejected(
        "missing_raw_capture_file",
        lambda d, r: (
            (d / "device_runtime.log").unlink(),
            next(g for g in r["gates"] if g["id"] == "device_runtime").__setitem__("evidence_files", ["device_runtime.json"]),
        ),
    )
    assert_case_rejected(
        "stale_modified_raw_capture",
        lambda d, _r: (d / "device_lifecycle.log").write_bytes(b"[device_lifecycle] modified after sha256 recorded!\n"),
    )
    assert_case_rejected(
        "trivial_pass_raw_capture",
        lambda d, _r: (
            (d / "device_install.log").write_bytes(b"PASS\n"),
            _mut_json(
                d,
                "device_install.json",
                lambda o: o["raw_captures"][0].update({"bytes": 5, "sha256": sha256_bytes(b"PASS\n")}),
            ),
        ),
    )
    assert_case_rejected(
        "shared_identical_capture_across_gates",
        lambda d, _r: _mut_json(
            d,
            "device_runtime.json",
            lambda o: o.__setitem__(
                "raw_captures",
                json.loads((d / "device_install.json").read_text(encoding="utf-8"))["raw_captures"],
            ),
        ),
    )

    return {
        "status": "PASS",
        "complete_host_fixture_schema_verified_without_release_approval": True,
        "host_fixture_rejected_for_formal_release": True,
        "missing_empty_partial_wrong_id_stale_and_shared_captures_rejected": 14,
    }


def run_all_checks() -> dict:
    cc = os.environ.get("CC") or shutil.which("cc") or shutil.which("clang")
    with tempfile.TemporaryDirectory(prefix="gp-v215-verify-") as td:
        tmp = Path(td)
        env_no_cs, env_fail_cs = _make_isolated_tool_envs(tmp)
        t01_rep, t02_rep = _check_t01_and_t02_signature_and_legacy_disk_lineage(tmp, env_no_cs)
        t03_rep = _check_t03_unified_ios_release_eligibility(tmp, cc, env_no_cs, env_fail_cs)
        t04_rep = _check_t04_version_and_upgrade_preservation(tmp)
        t05_rep = _check_t05_mandatory_device_evidence_completeness(tmp)
    return {
        "schema_version": 1,
        "suite": "verify_v215_counterexamples",
        "version": "2.1.5",
        "host_platform": f"{platform.system().lower()}-{platform.machine().lower()}",
        "results": {
            "T01_common_invalid_signature_rejection": t01_rep,
            "T02_legacy_presign_disk_recomputation": t02_rep,
            "T03_unified_ios_formal_release_and_unsigned_tiers": t03_rep,
            "T04_version_propagation_and_upgrade_preservation": t04_rep,
            "T05_mandatory_device_evidence_completeness": t05_rep,
        },
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--json-out", type=Path, help="Optional JSON summary output path")
    args = ap.parse_args()
    rep = run_all_checks()
    if args.json_out:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(rep, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"ok    verify_v215_counterexamples: all T01-T05 checks verified ({list(rep['results'].keys())})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
