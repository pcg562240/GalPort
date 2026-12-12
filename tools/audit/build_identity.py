#!/usr/bin/env python3
"""Deterministic module preflight, toolchain lock, build_inputs_id & gate-result validator.

Implements the machine-readable project identity and evidence contracts for
GalPort (v2.0.1):
  - modules.json        : PE32 module digests, sections, imports/exports, TLS, relocs
                          (with optional LIEF cross-check and DiE fingerprint when installed)
  - toolchain.lock.json : Compiler/SDK flags, Python/Capstone, optional ccache/LIEF/Unicorn/Ghidra
                          status, shared runtime/tool digests, full project execution-input digests
                          (lifter, HLE, host C/C++, game config, lifted shards, build/gate scripts),
                          and license boundaries
  - build_inputs_id     : Timestamp-free reproducible execution-input identity hash (aliased as
                          `build_id` for schema compatibility; excludes final output binaries to
                          prevent circular self-embedding, while `artifact_sha256` tracks built outputs)
  - result.json         : Strict run-bound gate evidence validator enforcing mandatory PASS gates,
                          capability-manifest-bound conditional NOT_APPLICABLE gates, expected
                          build/run/nonce/platform/artifact matching, and platform release readiness
"""
from __future__ import annotations

import argparse
from collections.abc import Callable
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import platform
import plistlib
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import tomllib
import zipfile

VALID_GATE_STATUSES = {"PASS", "FAIL", "NOT_RUN", "NOT_APPLICABLE"}
VALID_TEST_KINDS = {"bootstrap", "synthetic", "game", "device"}
RE_HEX64 = re.compile(r"^[0-9a-f]{64}$")

FORBIDDEN_PLACEHOLDERS = {
    "actual-derived-build-identity",
    "actual-run-identity",
    "actual-run-nonce",
    "actual-platform",
    "actual-digest-if-built",
    "actual-gate-id",
    "PASS_OR_FAIL_OR_NOT_RUN_OR_NOT_APPLICABLE",
    "actual-reason",
    "synthetic_or_game_or_device",
    "todo",
    "placeholder",
    "unknown-build",
    "unknown-run",
}

# Core mandatory gates can NEVER escape verification via NOT_APPLICABLE on their active engine route.
# In bootstrap mode they may be NOT_RUN (with release_ready=false, rc=3);
# in functional mode L5.6_perf_dual_profile may be NOT_RUN (with release_ready=false);
# in release / strict mode EVERY expected gate for the route MUST be present and PASS.
MANDATORY_UNIVERSAL_GATES = {
    "L0.0_evidence_dir_freshness",
    "L0.0_baseline_pre",
    "L0.5_host_generic_purity",
    "L0.2_storage",
    "L0.4_resources",
    "L1_L5_e2e_saveload",
    "L1_L5_engine_gates",
    "L5.6_perf_dual_profile",
    "L6_baseline_post",
}

MANDATORY_PCRECOMP_GATES = {
    "L0.0_module_preflight",
    "L0.1_win32hle_selftests",
    "L0.5_eh_and_runtime_isolation",
    "L0.5_audit_traps",
    "L0.5_analyze_liveness",
    "L0.5_audit_discovery",
    "L0.5_lifter_diff_selftest",
    "L0.5_win32_parity_selftest",
    "L0.5_perf_runtime_baseline",
    "L5.5_coverage_contract",
}

MANDATORY_CORE_GATES = MANDATORY_UNIVERSAL_GATES | MANDATORY_PCRECOMP_GATES
MANDATORY_MOBILE_DEVICE_GATES = ("device_install", "device_runtime", "device_lifecycle")
DEVICE_EVIDENCE_SCHEMA_FORMAT = "galport-device-gate-evidence-v1"
VALID_DEVICE_EVIDENCE_SCOPES = {"physical_device", "host_test_double_fixture"}
FORBIDDEN_TRIVIAL_CAPTURE_TOKENS = {"", "pass", "ok", "true", "todo", "placeholder", "{}", "null", "not_run", "skip"}
VALID_GATE_MODES = {"bootstrap", "functional", "release", "strict"}

# Conditional gates that may be NOT_APPLICABLE only when derived from a verified capability manifest.
CAPABILITY_CONDITIONAL_GATES = {
    "L0.3_media": ("capabilities", "has_audio_video"),
    "L0.5_mobile_ux_contract": ("capabilities", "has_mobile_launcher"),
}

_EXEC_SOURCE_EXTS = {".c", ".h", ".cc", ".cpp", ".hpp", ".m", ".mm", ".py", ".sh", ".cmake"}
_MOBILE_PORT_EXTS = {
    ".c", ".h", ".cc", ".cpp", ".hpp", ".m", ".mm",
    ".java", ".kt", ".kts", ".gradle",
    ".xml", ".plist", ".pbxproj", ".entitlements", ".xcprivacy",
    ".cmake", ".json", ".toml", ".sh", ".py", ".pro",
    ".png", ".webp", ".jpg", ".jpeg", ".icns", ".car", ".storyboard", ".xib", ".strings",
}
_SKIP_DIR_NAMES = {
    ".git",
    ".gradle",
    ".cxx",
    ".idea",
    "__pycache__",
    ".pytest_cache",
    "evidence",
    "output",
    "outputs",
    "intermediates",
    "captures",
    "cxx",
    "DerivedData",
    "xcuserdata",
    "Pods",
    "TestResults",
    "reports",
    "logs",
    "tmp",
    "build",
    "dist",
    "bin",
    "obj",
    "node_modules",
}


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fp:
        while chunk := fp.read(4 * 1024 * 1024):
            h.update(chunk)
    return h.hexdigest()


def canonical_json_bytes(obj: object) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def is_valid_non_trivial_sha256(val: object) -> bool:
    if not isinstance(val, str):
        return False
    s = val.strip().lower()
    return bool(RE_HEX64.fullmatch(s)) and s != ("0" * 64)


def _inspect_elf64_shared_bytes(data: bytes, label: str, expected_machine: int = 183) -> dict:
    """Validate an authentic linked ELF64 ET_DYN shared library (rejecting text, .o objects, and 64-byte header stubs)."""
    if len(data) < 128 or data[:4] != b"\x7fELF":
        return {"valid": False, "error": f"{label}: not an ELF binary (size={len(data)})"}
    ei_class, ei_data, ei_version = data[4], data[5], data[6]
    if ei_class != 2 or ei_data != 1 or ei_version != 1:
        return {
            "valid": False,
            "error": f"{label}: expected little-endian ELFCLASS64 v1, got class={ei_class} data={ei_data} ver={ei_version}",
        }
    (
        _ident,
        e_type,
        e_machine,
        e_version,
        _e_entry,
        e_phoff,
        _e_shoff,
        _e_flags,
        e_ehsize,
        e_phentsize,
        e_phnum,
        _e_shentsize,
        _e_shnum,
        _e_shstrndx,
    ) = struct.unpack_from("<16sHHIQQQIHHHHHH", data, 0)
    if e_type != 3:
        return {"valid": False, "error": f"{label}: expected linked shared object ET_DYN (3), got e_type={e_type}"}
    if e_machine != expected_machine:
        return {
            "valid": False,
            "error": f"{label}: ELF e_machine={e_machine} does not match target architecture ({expected_machine})",
        }
    if e_version != 1 or e_ehsize != 64 or e_phentsize < 56 or e_phnum < 2 or e_phoff < 64:
        return {
            "valid": False,
            "error": f"{label}: malformed or stub ELF64 program header metadata (ehsize={e_ehsize}, phentsize={e_phentsize}, phnum={e_phnum}, phoff={e_phoff})",
        }
    ph_end = e_phoff + e_phentsize * e_phnum
    if ph_end > len(data):
        return {"valid": False, "error": f"{label}: truncated ELF64 program header table ({ph_end} > {len(data)})"}

    has_exec_load = False
    has_dynamic = False
    for idx in range(e_phnum):
        off = e_phoff + idx * e_phentsize
        p_type, p_flags, p_offset, _p_vaddr, _p_paddr, p_filesz, _p_memsz, _p_align = struct.unpack_from(
            "<IIQQQQQQ", data, off
        )
        if p_filesz > 0 and (p_offset + p_filesz > len(data)):
            return {
                "valid": False,
                "error": f"{label}: truncated ELF64 segment[{idx}] (offset={p_offset}, filesz={p_filesz}, len={len(data)})",
            }
        if p_type == 1 and p_filesz > 0 and (p_flags & 0x1) != 0:  # PT_LOAD + PF_X
            has_exec_load = True
        elif p_type == 2 and p_filesz >= 16:  # PT_DYNAMIC
            has_dynamic = True

    if not has_exec_load or not has_dynamic:
        return {
            "valid": False,
            "error": f"{label}: ELF64 lacks required executable PT_LOAD ({has_exec_load}) or PT_DYNAMIC ({has_dynamic}) segment",
        }
    return {
        "valid": True,
        "arch": "x86_64" if expected_machine == 62 else "arm64-v8a",
        "sha256": sha256_bytes(data),
    }


def _verify_macho_embedded_code_signature(slice_data: bytes, cs_off: int, cs_sz: int) -> dict:
    """Validate Apple CS_SuperBlob (0xFADE0CC0) + CS_CodeDirectory (0xFADE0C02) structure and per-page hashes."""
    if cs_sz < 20 or cs_off < 32 or (cs_off + cs_sz) > len(slice_data):
        return {
            "embedded_signature_blob_valid": False,
            "code_directory_hashes_match": False,
            "signature_detail": "out-of-bounds or truncated LC_CODE_SIGNATURE range",
        }
    sb = slice_data[cs_off : cs_off + cs_sz]
    smagic, slen, scount = struct.unpack_from(">III", sb, 0)
    if smagic != 0xFADE0CC0:
        return {
            "embedded_signature_blob_valid": False,
            "code_directory_hashes_match": False,
            "signature_detail": f"LC_CODE_SIGNATURE payload lacks CSMAGIC_EMBEDDED_SIGNATURE (got 0x{smagic:08X})",
        }
    if scount < 1 or scount > 64 or slen < (12 + scount * 8) or slen > len(sb):
        return {
            "embedded_signature_blob_valid": False,
            "code_directory_hashes_match": False,
            "signature_detail": f"invalid CS_SuperBlob header (len={slen}, count={scount}, avail={len(sb)})",
        }

    cd_slots: list[tuple[int, int, int]] = []
    for i in range(scount):
        stype, soff = struct.unpack_from(">II", sb, 12 + i * 8)
        if soff < (12 + scount * 8) or (soff + 8) > slen:
            return {
                "embedded_signature_blob_valid": False,
                "code_directory_hashes_match": False,
                "signature_detail": f"CS_BlobIndex[{i}] offset {soff} out of SuperBlob bounds ({slen})",
            }
        bmagic, blen = struct.unpack_from(">II", sb, soff)
        if blen < 8 or (soff + blen) > slen:
            return {
                "embedded_signature_blob_valid": False,
                "code_directory_hashes_match": False,
                "signature_detail": f"CS_BlobIndex[{i}] length {blen} exceeds SuperBlob ({slen})",
            }
        if bmagic == 0xFADE0C02 and (stype == 0 or (0x1000 <= stype <= 0x1005)):
            cd_slots.append((stype, soff, blen))

    if not cd_slots:
        return {
            "embedded_signature_blob_valid": False,
            "code_directory_hashes_match": False,
            "signature_detail": "CS_SuperBlob contains no CSMAGIC_CODEDIRECTORY (0xFADE0C02) slot",
        }

    # Prefer SHA-256 alternate CodeDirectory if multiple exist, otherwise primary slot 0
    best_match = False
    last_reason = "unverified"
    valid_cd_seen = False
    for _stype, soff, blen in cd_slots:
        if blen < 44:
            last_reason = f"truncated CS_CodeDirectory ({blen} < 44)"
            continue
        ver, _flags, hoff, _ioff, _nspec, ncode, clen, hsz, htype, _plat, pgsz = struct.unpack_from(
            ">IIIIIIIBBBB", sb, soff + 8
        )
        if ver < 0x20001 or ncode < 1 or clen != cs_off or hoff < 44 or (hoff + ncode * hsz) > blen:
            last_reason = (
                f"invalid CS_CodeDirectory layout (ver=0x{ver:X}, hoff={hoff}, ncode={ncode}, "
                f"codeLimit={clen}, expected_cs_off={cs_off}, hsz={hsz}, blen={blen})"
            )
            continue
        page_bytes = clen if pgsz == 0 else (1 << pgsz)
        expected_slots = (clen + page_bytes - 1) // page_bytes
        if expected_slots != ncode:
            last_reason = f"CS_CodeDirectory nCodeSlots={ncode} != expected {expected_slots} for codeLimit={clen}"
            continue
        if htype == 2 and hsz == 32:
            hash_fn = lambda chunk: hashlib.sha256(chunk).digest()
        elif htype == 1 and hsz == 20:
            hash_fn = lambda chunk: hashlib.sha1(chunk).digest()
        elif htype == 3 and hsz == 20:
            hash_fn = lambda chunk: hashlib.sha256(chunk).digest()[:20]
        elif htype == 4 and hsz == 48:
            hash_fn = lambda chunk: hashlib.sha384(chunk).digest()
        else:
            last_reason = f"unsupported CS_CodeDirectory hashType={htype}/hashSize={hsz}"
            continue

        valid_cd_seen = True
        all_pages_ok = True
        for page_idx in range(ncode):
            p0 = page_idx * page_bytes
            p1 = min(p0 + page_bytes, clen)
            expected_h = sb[soff + hoff + page_idx * hsz : soff + hoff + (page_idx + 1) * hsz]
            if hash_fn(slice_data[p0:p1]) != expected_h:
                all_pages_ok = False
                last_reason = f"CodeDirectory page[{page_idx}] digest mismatch over Mach-O bytes [{p0}:{p1}]"
                break
        if all_pages_ok:
            best_match = True
            last_reason = f"verified {ncode} CodeDirectory page hashes (hashType={htype}, pageSize={page_bytes})"
            break

    return {
        "embedded_signature_blob_valid": valid_cd_seen,
        "code_directory_hashes_match": best_match,
        "signature_detail": last_reason,
    }


def _run_apple_codesign_verify(target_path: Path) -> tuple[str, str]:
    codesign_bin = shutil.which("codesign")
    if platform.system() != "Darwin" or not codesign_bin:
        return "NOT_RUN", "Apple codesign tool unavailable on this host"
    proc = subprocess.run(
        [codesign_bin, "--verify", "--strict", str(target_path)],
        capture_output=True,
        text=True,
    )
    if proc.returncode == 0:
        return "PASS", "codesign --verify --strict passed"
    msg = (proc.stderr or proc.stdout or "codesign --verify failed").strip()
    return "FAIL", msg


def _finalize_signature_verification_status(
    has_code_sig: bool,
    blob_valid: bool,
    cd_hashes_ok: bool,
    tool_status: str,
) -> str:
    if not has_code_sig:
        return "UNSIGNED"
    if not blob_valid:
        return "INVALID_SIGNATURE_STRUCTURE"
    if not cd_hashes_ok:
        return "INVALID_CODEDIRECTORY_HASH"
    if tool_status == "FAIL":
        return "INVALID_CODESIGN_TOOL_REJECTED"
    if tool_status == "PASS":
        return "CODESIGN_TOOL_VERIFIED"
    return "CODEDIRECTORY_HASH_VERIFIED_NO_TRUST_TOOL"


def _classify_ios_signature_tier(sig_status: str) -> str:
    if sig_status == "UNSIGNED":
        return "UNSIGNED_PENDING_SIGNATURE"
    if sig_status == "CODEDIRECTORY_HASH_VERIFIED_NO_TRUST_TOOL":
        return "STRUCTURAL_CODEDIRECTORY_ONLY_PENDING_TRUST_TOOL"
    if sig_status == "CODESIGN_TOOL_VERIFIED":
        return "CODESIGN_TOOL_VERIFIED"
    return "INVALID_REJECTED_SIGNATURE"


def _is_explicitly_invalid_ios_signature(pkg_inspect: dict | None) -> bool:
    if not isinstance(pkg_inspect, dict) or not pkg_inspect.get("valid"):
        return False
    sig_st = str(pkg_inspect.get("signature_verification_status") or "")
    if sig_st in (
        "INVALID_SIGNATURE_STRUCTURE",
        "INVALID_CODEDIRECTORY_HASH",
        "INVALID_CODESIGN_TOOL_REJECTED",
    ):
        return True
    if pkg_inspect.get("has_code_signature") is True and (
        pkg_inspect.get("embedded_signature_blob_valid") is not True
        or pkg_inspect.get("code_directory_hashes_match") is not True
        or pkg_inspect.get("codesign_tool_verified") == "FAIL"
    ):
        return True
    return False


def _inspect_ios_macho_bytes(data: bytes, label: str, *, allow_simulator: bool = False) -> dict:
    """Validate an authentic linked ARM64 iOS Mach-O MH_EXECUTE image and hash its __TEXT,__text code section."""
    if len(data) < 64:
        return {"valid": False, "error": f"{label}: file too small to be a Mach-O executable ({len(data)} bytes)"}

    slice_data = data
    be_magic = struct.unpack_from(">I", data, 0)[0]
    if be_magic in (0xCAFEBABE, 0xCAFEBABF):
        nfat = struct.unpack_from(">I", data, 4)[0]
        if nfat <= 0 or nfat > 16:
            return {"valid": False, "error": f"{label}: invalid Mach-O universal fat_header nfat_arch={nfat}"}
        found_slice: bytes | None = None
        pos = 8
        for idx in range(nfat):
            if be_magic == 0xCAFEBABE:
                if pos + 20 > len(data):
                    return {"valid": False, "error": f"{label}: truncated fat_arch[{idx}]"}
                cputype, _cpusub, off, sz, _align = struct.unpack_from(">IIIII", data, pos)
                pos += 20
            else:
                if pos + 32 > len(data):
                    return {"valid": False, "error": f"{label}: truncated fat_arch_64[{idx}]"}
                cputype, _cpusub, off, sz, _align, _res = struct.unpack_from(">IIQQII", data, pos)
                pos += 32
            if off + sz > len(data) or sz < 64:
                return {"valid": False, "error": f"{label}: universal slice[{idx}] out of bounds"}
            if cputype == 0x0100000C:  # CPU_TYPE_ARM64
                found_slice = data[off : off + sz]
                break
        if found_slice is None:
            return {"valid": False, "error": f"{label}: universal Mach-O contains no CPU_TYPE_ARM64 slice"}
        slice_data = found_slice

    magic, cputype, cpusubtype, filetype, ncmds, sizeofcmds, flags, reserved = struct.unpack_from(
        "<IiiIIIII", slice_data, 0
    )
    if magic != 0xFEEDFACF:
        return {"valid": False, "error": f"{label}: not a 64-bit Mach-O image (magic=0x{magic:08X})"}
    if cputype != 0x0100000C:
        return {"valid": False, "error": f"{label}: expected CPU_TYPE_ARM64 (0x0100000C), got 0x{cputype & 0xFFFFFFFF:08X}"}
    if filetype != 2:
        return {"valid": False, "error": f"{label}: expected linked executable MH_EXECUTE (2), got filetype={filetype}"}
    if ncmds < 2 or sizeofcmds < 32 or (32 + sizeofcmds) > len(slice_data):
        return {"valid": False, "error": f"{label}: invalid Mach-O load commands (ncmds={ncmds}, sizeofcmds={sizeofcmds})"}

    has_text_seg = False
    text_sect_sha: str | None = None
    min_text_sect_off: int | None = None
    text_seg_range: tuple[int, int] | None = None
    non_linkedit_segments: list[tuple[str, int, int]] = []
    linkedit_range: tuple[int, int] | None = None
    normalized_cmds: list[bytes] = []
    cs_cmd_count = 0
    cs_cmd_bytes = 0
    cs_off = 0
    cs_sz = 0
    platforms_seen: list[int] = []
    has_code_sig = False
    pos = 32
    cmd_end = 32 + sizeofcmds
    for idx in range(ncmds):
        if pos + 8 > cmd_end:
            return {"valid": False, "error": f"{label}: truncated load command header at index {idx}"}
        cmd, cmdsize = struct.unpack_from("<II", slice_data, pos)
        if cmdsize < 8 or (pos + cmdsize) > cmd_end:
            return {"valid": False, "error": f"{label}: invalid load command[{idx}] size={cmdsize}"}
        raw_cmd_bytes = slice_data[pos : pos + cmdsize]
        if cmd == 0x19:  # LC_SEGMENT_64
            if cmdsize < 72:
                return {"valid": False, "error": f"{label}: truncated LC_SEGMENT_64"}
            seg_raw, _vmaddr, _vmsize, fileoff, filesize, _maxp, _initp, nsects, _sflags = struct.unpack_from(
                "<16sQQQQiiII", slice_data, pos + 8
            )
            segname = seg_raw.split(b"\x00", 1)[0].decode("ascii", errors="replace")
            if filesize > 0 and (fileoff + filesize) > len(slice_data):
                return {"valid": False, "error": f"{label}: truncated Mach-O segment {segname!r}"}
            if 72 + nsects * 80 > cmdsize:
                return {"valid": False, "error": f"{label}: truncated section table in {segname!r}"}
            if segname == "__LINKEDIT":
                linkedit_range = (fileoff, filesize)
                norm_le = bytearray(raw_cmd_bytes)
                # Normalize ONLY __LINKEDIT vmsize (+32..+40) and filesize (+48..+56), which grow when LC_CODE_SIGNATURE is appended
                norm_le[32:40] = b"\x00" * 8
                norm_le[48:56] = b"\x00" * 8
                normalized_cmds.append(bytes(norm_le))
            else:
                normalized_cmds.append(raw_cmd_bytes)
                if segname == "__TEXT" and filesize > 0:
                    has_text_seg = True
                    text_seg_range = (fileoff, filesize)
                    for s_idx in range(nsects):
                        s_off_hdr = pos + 72 + s_idx * 80
                        sect_name = slice_data[s_off_hdr : s_off_hdr + 16].split(b"\x00", 1)[0].decode("ascii", errors="replace")
                        _s_addr, s_size, s_fileoff = struct.unpack_from("<QQI", slice_data, s_off_hdr + 32)
                        if s_size > 0 and s_fileoff > 0:
                            if s_fileoff + s_size > len(slice_data):
                                return {"valid": False, "error": f"{label}: truncated section {sect_name!r}"}
                            if min_text_sect_off is None or s_fileoff < min_text_sect_off:
                                min_text_sect_off = s_fileoff
                            if sect_name == "__text" and text_sect_sha is None:
                                text_sect_sha = sha256_bytes(slice_data[s_fileoff : s_fileoff + s_size])
                elif filesize > 0:
                    non_linkedit_segments.append((segname, fileoff, filesize))
        elif cmd == 0x32:  # LC_BUILD_VERSION
            if cmdsize < 24:
                return {"valid": False, "error": f"{label}: truncated LC_BUILD_VERSION"}
            plat_id = struct.unpack_from("<I", slice_data, pos + 8)[0]
            platforms_seen.append(plat_id)
            normalized_cmds.append(raw_cmd_bytes)
        elif cmd == 0x25:  # LC_VERSION_MIN_IPHONEOS
            platforms_seen.append(2)
            normalized_cmds.append(raw_cmd_bytes)
        elif cmd == 0x24:  # LC_VERSION_MIN_MACOSX
            platforms_seen.append(1)
            normalized_cmds.append(raw_cmd_bytes)
        elif cmd == 0x1D:  # LC_CODE_SIGNATURE
            if cmdsize < 16:
                return {"valid": False, "error": f"{label}: truncated LC_CODE_SIGNATURE"}
            if has_code_sig:
                return {"valid": False, "error": f"{label}: duplicate LC_CODE_SIGNATURE load command"}
            cs_off, cs_sz = struct.unpack_from("<II", slice_data, pos + 8)
            if cs_sz == 0 or (cs_off + cs_sz) > len(slice_data):
                return {"valid": False, "error": f"{label}: out-of-bounds LC_CODE_SIGNATURE blob"}
            has_code_sig = True
            cs_cmd_count += 1
            cs_cmd_bytes += cmdsize
        else:
            normalized_cmds.append(raw_cmd_bytes)
        pos += cmdsize

    allowed_platforms = {2, 7} if allow_simulator else {2}  # 2 = PLATFORM_IOS, 7 = PLATFORM_IOSSIMULATOR, 1 = PLATFORM_MACOS
    if not platforms_seen or not all(p in allowed_platforms for p in platforms_seen):
        return {
            "valid": False,
            "error": f"{label}: Mach-O platform load commands {platforms_seen} do not match required iOS platform {sorted(allowed_platforms)} (macOS/host binaries forbidden)",
        }
    if not has_text_seg or not text_sect_sha or text_seg_range is None or min_text_sect_off is None:
        return {"valid": False, "error": f"{label}: Mach-O lacks executable __TEXT,__text code section"}
    if min_text_sect_off < cmd_end:
        return {"valid": False, "error": f"{label}: __TEXT first section offset ({min_text_sect_off}) overlaps load commands ({cmd_end})"}

    # Ensure no hidden non-zero data is smuggled inside the Mach-O header pad region [cmd_end : min_text_sect_off]
    hdr_pad = slice_data[cmd_end:min_text_sect_off]
    if any(b != 0 for b in hdr_pad):
        return {"valid": False, "error": f"{label}: unexpected non-zero bytes in Mach-O header padding [{cmd_end}:{min_text_sect_off}]"}

    # Recompute deterministic full unsigned-content invariant digest (v2.1.4 / T04):
    # Covers normalized mach_header_64, all non-signature load commands, ALL __TEXT sections/bytes
    # (__text, __stubs, __cstring, __const, __unwind_info, etc.), ALL __DATA_CONST / __DATA segments,
    # and all pre-signature __LINKEDIT symbol/fixup payload bytes.
    inv_h = hashlib.sha256()
    inv_h.update(b"gp-macho64-unsigned-invariant-v1\x00")
    norm_hdr = struct.pack(
        "<IiiIIIII",
        magic,
        cputype,
        cpusubtype,
        filetype,
        ncmds - cs_cmd_count,
        sizeofcmds - cs_cmd_bytes,
        flags,
        reserved,
    )
    inv_h.update(norm_hdr)
    for c_blob in normalized_cmds:
        inv_h.update(struct.pack("<I", len(c_blob)))
        inv_h.update(c_blob)
    t_foff, t_fsz = text_seg_range
    text_body = slice_data[min_text_sect_off : t_foff + t_fsz]
    inv_h.update(b"SEG:__TEXT\x00")
    inv_h.update(struct.pack("<QQ", min_text_sect_off, len(text_body)))
    inv_h.update(text_body)
    for seg_n, s_foff, s_fsz in non_linkedit_segments:
        seg_body = slice_data[s_foff : s_foff + s_fsz]
        inv_h.update(f"SEG:{seg_n}\x00".encode("utf-8"))
        inv_h.update(struct.pack("<QQ", s_foff, len(seg_body)))
        inv_h.update(seg_body)
    if linkedit_range is not None:
        le_off, le_fsz = linkedit_range
        le_pre_end = cs_off if (has_code_sig and cs_off >= le_off) else (le_off + le_fsz)
        le_pre = slice_data[le_off:le_pre_end].rstrip(b"\x00")
        inv_h.update(b"SEG:__LINKEDIT_PRESIG\x00")
        inv_h.update(struct.pack("<QQ", le_off, len(le_pre)))
        inv_h.update(le_pre)
    unsigned_invariant_sha = inv_h.hexdigest()

    sig_info = {
        "embedded_signature_blob_valid": False,
        "code_directory_hashes_match": False,
        "signature_detail": "no LC_CODE_SIGNATURE load command",
    }
    if has_code_sig:
        sig_info = _verify_macho_embedded_code_signature(slice_data, cs_off, cs_sz)

    return {
        "valid": True,
        "arch": "arm64",
        "platforms": platforms_seen,
        "has_code_signature": has_code_sig,
        "has_code_signature_lc": has_code_sig,
        "embedded_signature_blob_valid": sig_info["embedded_signature_blob_valid"],
        "code_directory_hashes_match": sig_info["code_directory_hashes_match"],
        "signature_detail": sig_info["signature_detail"],
        "macho_text_section_sha256": text_sect_sha,
        "macho_unsigned_invariant_sha256": unsigned_invariant_sha,
    }


def inspect_target_binary_artifact(
    art_path: Path,
    expected_platform_prefix: str,
    *,
    codesign_verifier: Callable[[Path], tuple[str, str]] | None = None,
) -> dict:
    """Inspect an on-disk Android (.so/.apk) or iOS (Mach-O/.ipa/.app) artifact for authentic platform/binary structure."""
    plat_l = expected_platform_prefix.strip().lower()
    if not art_path.exists():
        return {"valid": False, "error": f"artifact does not exist: {art_path}"}

    if plat_l.startswith("android-"):
        if not art_path.is_file():
            return {"valid": False, "error": f"Android target artifact must be a regular file (.so or .apk): {art_path}"}
        want_x86_64 = "x86_64" in plat_l
        want_machine = 62 if want_x86_64 else 183
        want_abi = "x86_64" if want_x86_64 else "arm64-v8a"
        data = art_path.read_bytes()
        if data[:4] == b"PK\x03\x04" or art_path.suffix.lower() in (".apk", ".aab"):
            try:
                with zipfile.ZipFile(art_path, "r") as zf:
                    bad_entry = zf.testzip()
                    if bad_entry is not None:
                        return {"valid": False, "error": f"{art_path.name}: corrupted ZIP entry {bad_entry!r}"}
                    names = set(zf.namelist())
                    if "AndroidManifest.xml" not in names:
                        return {"valid": False, "error": f"{art_path.name}: APK missing AndroidManifest.xml"}
                    lib_prefix = f"lib/{want_abi}/"
                    so_entries = sorted(n for n in names if n.startswith(lib_prefix) and n.endswith(".so"))
                    if not so_entries:
                        return {"valid": False, "error": f"{art_path.name}: APK contains no {lib_prefix}*.so native libraries"}
                    member_digests: dict[str, str] = {}
                    for entry in so_entries:
                        so_bytes = zf.read(entry)
                        so_chk = _inspect_elf64_shared_bytes(so_bytes, f"{art_path.name}!{entry}", want_machine)
                        if not so_chk.get("valid"):
                            return {"valid": False, "error": str(so_chk.get("error"))}
                        member_digests[entry] = sha256_bytes(so_bytes)
                    return {
                        "valid": True,
                        "container_kind": "android_apk",
                        "arch": want_abi,
                        "artifact_sha256": sha256_bytes(data),
                        "member_digests": member_digests,
                    }
            except zipfile.BadZipFile as exc:
                return {"valid": False, "error": f"{art_path.name}: invalid APK ZIP container: {exc}"}

        elf_chk = _inspect_elf64_shared_bytes(data, art_path.name, want_machine)
        if not elf_chk.get("valid"):
            return elf_chk
        sha = sha256_bytes(data)
        return {
            "valid": True,
            "container_kind": "elf64_shared_library",
            "arch": want_abi,
            "artifact_sha256": sha,
            "member_digests": {art_path.name: sha},
        }

    if plat_l.startswith("ios-"):
        allow_sim = "simulator" in plat_l
        verifier_fn = codesign_verifier or _run_apple_codesign_verify
        can_run_cs = codesign_verifier is not None or (
            platform.system() == "Darwin" and bool(shutil.which("codesign"))
        )
        if art_path.is_dir():
            plist_p = art_path / "Info.plist"
            if art_path.suffix.lower() != ".app" or not plist_p.is_file():
                return {"valid": False, "error": f"iOS directory artifact must be a .app bundle with Info.plist: {art_path}"}
            try:
                pl = plistlib.loads(plist_p.read_bytes())
            except Exception as exc:
                return {"valid": False, "error": f"{art_path.name}/Info.plist parse failed: {exc}"}
            exec_name = str(pl.get("CFBundleExecutable") or "").strip()
            exec_p = art_path / exec_name
            if not exec_name or not exec_p.is_file():
                return {"valid": False, "error": f"{art_path.name}: missing CFBundleExecutable {exec_name!r}"}
            exec_bytes = exec_p.read_bytes()
            m_chk = _inspect_ios_macho_bytes(exec_bytes, f"{art_path.name}/{exec_name}", allow_simulator=allow_sim)
            if not m_chk.get("valid"):
                return m_chk
            ex_sha = sha256_bytes(exec_bytes)
            tool_st = "NOT_RUN"
            tool_detail = (
                "no LC_CODE_SIGNATURE load command"
                if not m_chk["has_code_signature"]
                else "Apple codesign tool unavailable on this host"
            )
            if m_chk["has_code_signature"] and can_run_cs:
                cs_target = art_path if (art_path / "_CodeSignature/CodeResources").is_file() else exec_p
                tool_st, tool_detail = verifier_fn(cs_target)
            sig_ver = _finalize_signature_verification_status(
                m_chk["has_code_signature"],
                m_chk["embedded_signature_blob_valid"],
                m_chk["code_directory_hashes_match"],
                tool_st,
            )
            return {
                "valid": True,
                "container_kind": "ios_app_bundle",
                "arch": "arm64",
                "artifact_sha256": ex_sha,
                "member_digests": {f"{art_path.name}/{exec_name}": ex_sha},
                "macho_text_section_sha256": m_chk["macho_text_section_sha256"],
                "macho_unsigned_invariant_sha256": m_chk["macho_unsigned_invariant_sha256"],
                "has_code_signature": m_chk["has_code_signature"],
                "has_code_signature_lc": m_chk["has_code_signature_lc"],
                "embedded_signature_blob_valid": m_chk["embedded_signature_blob_valid"],
                "code_directory_hashes_match": m_chk["code_directory_hashes_match"],
                "codesign_tool_verified": tool_st,
                "codesign_tool_detail": tool_detail,
                "signature_verification_status": sig_ver,
                "signature_tier": _classify_ios_signature_tier(sig_ver),
                "signature_detail": m_chk["signature_detail"],
            }

        if not art_path.is_file():
            return {"valid": False, "error": f"iOS target artifact must be a regular file (Mach-O or .ipa): {art_path}"}
        data = art_path.read_bytes()
        if data[:4] == b"PK\x03\x04" or art_path.suffix.lower() == ".ipa":
            try:
                with zipfile.ZipFile(art_path, "r") as zf:
                    bad_entry = zf.testzip()
                    if bad_entry is not None:
                        return {"valid": False, "error": f"{art_path.name}: corrupted IPA ZIP entry {bad_entry!r}"}
                    names = zf.namelist()
                    plist_entries = [
                        n for n in names
                        if n.startswith("Payload/") and n.count("/") == 2 and n.split("/")[1].endswith(".app") and n.endswith("/Info.plist")
                    ]
                    if len(plist_entries) != 1:
                        return {"valid": False, "error": f"{art_path.name}: IPA requires exactly one Payload/<App>.app/Info.plist"}
                    app_prefix = plist_entries[0][: -len("Info.plist")]
                    pl = plistlib.loads(zf.read(plist_entries[0]))
                    sup_plats = pl.get("CFBundleSupportedPlatforms")
                    if not allow_sim and sup_plats != ["iPhoneOS"]:
                        return {"valid": False, "error": f"{art_path.name}: Info.plist CFBundleSupportedPlatforms={sup_plats!r} != ['iPhoneOS']"}
                    exec_name = str(pl.get("CFBundleExecutable") or "").strip()
                    exec_entry = app_prefix + exec_name
                    if not exec_name or exec_entry not in names:
                        return {"valid": False, "error": f"{art_path.name}: missing executable {exec_entry!r} in IPA"}
                    exec_bytes = zf.read(exec_entry)
                    m_chk = _inspect_ios_macho_bytes(exec_bytes, f"{art_path.name}!{exec_entry}", allow_simulator=allow_sim)
                    if not m_chk.get("valid"):
                        return m_chk
                    tool_st = "NOT_RUN"
                    tool_detail = (
                        "no LC_CODE_SIGNATURE load command"
                        if not m_chk["has_code_signature"]
                        else "Apple codesign tool unavailable on this host"
                    )
                    if m_chk["has_code_signature"] and can_run_cs:
                        with tempfile.TemporaryDirectory(prefix="gp-ipa-cs-") as cs_td:
                            cs_tmp = Path(cs_td)
                            if f"{app_prefix}_CodeSignature/CodeResources" in names:
                                for member_n in names:
                                    if member_n.startswith(app_prefix) and not member_n.endswith("/"):
                                        dst_m = (cs_tmp / member_n).resolve()
                                        if cs_tmp.resolve() in dst_m.parents:
                                            dst_m.parent.mkdir(parents=True, exist_ok=True)
                                            dst_m.write_bytes(zf.read(member_n))
                                tool_st, tool_detail = verifier_fn(cs_tmp / app_prefix.rstrip("/"))
                            else:
                                standalone_p = cs_tmp / exec_name
                                standalone_p.write_bytes(exec_bytes)
                                tool_st, tool_detail = verifier_fn(standalone_p)
                    sig_ver = _finalize_signature_verification_status(
                        m_chk["has_code_signature"],
                        m_chk["embedded_signature_blob_valid"],
                        m_chk["code_directory_hashes_match"],
                        tool_st,
                    )
                    return {
                        "valid": True,
                        "container_kind": "ios_ipa",
                        "arch": "arm64",
                        "artifact_sha256": sha256_bytes(data),
                        "member_digests": {exec_entry: sha256_bytes(exec_bytes)},
                        "macho_text_section_sha256": m_chk["macho_text_section_sha256"],
                        "macho_unsigned_invariant_sha256": m_chk["macho_unsigned_invariant_sha256"],
                        "has_code_signature": m_chk["has_code_signature"],
                        "has_code_signature_lc": m_chk["has_code_signature_lc"],
                        "embedded_signature_blob_valid": m_chk["embedded_signature_blob_valid"],
                        "code_directory_hashes_match": m_chk["code_directory_hashes_match"],
                        "codesign_tool_verified": tool_st,
                        "codesign_tool_detail": tool_detail,
                        "signature_verification_status": sig_ver,
                        "signature_tier": _classify_ios_signature_tier(sig_ver),
                        "signature_detail": m_chk["signature_detail"],
                    }
            except Exception as exc:
                return {"valid": False, "error": f"{art_path.name}: invalid IPA container: {exc}"}

        m_chk = _inspect_ios_macho_bytes(data, art_path.name, allow_simulator=allow_sim)
        if not m_chk.get("valid"):
            return m_chk
        sha = sha256_bytes(data)
        tool_st = "NOT_RUN"
        tool_detail = (
            "no LC_CODE_SIGNATURE load command"
            if not m_chk["has_code_signature"]
            else "Apple codesign tool unavailable on this host"
        )
        if m_chk["has_code_signature"] and can_run_cs:
            tool_st, tool_detail = verifier_fn(art_path)
        sig_ver = _finalize_signature_verification_status(
            m_chk["has_code_signature"],
            m_chk["embedded_signature_blob_valid"],
            m_chk["code_directory_hashes_match"],
            tool_st,
        )
        return {
            "valid": True,
            "container_kind": "ios_macho64_executable",
            "arch": "arm64",
            "artifact_sha256": sha,
            "member_digests": {art_path.name: sha},
            "macho_text_section_sha256": m_chk["macho_text_section_sha256"],
            "macho_unsigned_invariant_sha256": m_chk["macho_unsigned_invariant_sha256"],
            "has_code_signature": m_chk["has_code_signature"],
            "has_code_signature_lc": m_chk["has_code_signature_lc"],
            "embedded_signature_blob_valid": m_chk["embedded_signature_blob_valid"],
            "code_directory_hashes_match": m_chk["code_directory_hashes_match"],
            "codesign_tool_verified": tool_st,
            "codesign_tool_detail": tool_detail,
            "signature_verification_status": sig_ver,
            "signature_tier": _classify_ios_signature_tier(sig_ver),
            "signature_detail": m_chk["signature_detail"],
        }

    return {"valid": False, "error": f"unsupported mobile target platform prefix: {expected_platform_prefix!r}"}


def _rva_to_offset(rva: int, sections: list[dict], file_len: int) -> int | None:
    for sec in sections:
        va = sec["virtual_address"]
        vsz = max(sec["virtual_size"], sec["raw_size"])
        if va <= rva < va + vsz:
            delta = rva - va
            if delta < sec["raw_size"]:
                off = sec["raw_offset"] + delta
                if 0 <= off < file_len:
                    return off
    return None


def _read_cstr(buf: bytes, off: int, max_len: int = 256) -> str:
    if off < 0 or off >= len(buf):
        return ""
    end = buf.find(b"\x00", off, min(len(buf), off + max_len))
    raw = buf[off : (len(buf) if end < 0 else end)]
    return raw.decode("ascii", errors="replace")


def inspect_pe32_module(pe_path: Path, mapped_base: int | None = None, functions_json: Path | None = None) -> dict:
    data = pe_path.read_bytes()
    if len(data) < 0x40 or data[:2] != b"MZ":
        raise ValueError(f"{pe_path}: not a valid MZ/PE binary")
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    if e_lfanew + 24 > len(data) or data[e_lfanew : e_lfanew + 4] != b"PE\x00\x00":
        raise ValueError(f"{pe_path}: missing PE\\0\\0 signature")
    coff_off = e_lfanew + 4
    machine, num_sections, timestamp, _, _, opt_size, characteristics = struct.unpack_from(
        "<HHIIIHH", data, coff_off
    )
    if machine != 0x014C:
        raise ValueError(f"{pe_path}: expected 32-bit x86 PE (0x014C), got 0x{machine:04X}")
    opt_off = coff_off + 20
    if opt_size < 0x60 or opt_off + opt_size > len(data):
        raise ValueError(f"{pe_path}: truncated PE32 optional header")
    magic = struct.unpack_from("<H", data, opt_off)[0]
    if magic != 0x010B:
        raise ValueError(f"{pe_path}: expected PE32 magic 0x010B, got 0x{magic:04X}")

    entry_rva = struct.unpack_from("<I", data, opt_off + 16)[0]
    image_base = struct.unpack_from("<I", data, opt_off + 28)[0]
    size_of_image = struct.unpack_from("<I", data, opt_off + 56)[0]
    checksum = struct.unpack_from("<I", data, opt_off + 64)[0]
    subsystem, dll_chars = struct.unpack_from("<HH", data, opt_off + 68)
    num_rva_sizes = struct.unpack_from("<I", data, opt_off + 92)[0]

    dirs: list[tuple[int, int]] = []
    max_dirs = min(num_rva_sizes, max(0, (opt_size - 96) // 8), 16)
    for idx in range(max_dirs):
        rva, sz = struct.unpack_from("<II", data, opt_off + 96 + idx * 8)
        dirs.append((rva, sz))
    while len(dirs) < 16:
        dirs.append((0, 0))

    sec_off = opt_off + opt_size
    sections: list[dict] = []
    for idx in range(num_sections):
        off = sec_off + idx * 40
        if off + 40 > len(data):
            raise ValueError(f"{pe_path}: truncated section table at index {idx}")
        raw_name = data[off : off + 8].split(b"\x00", 1)[0].decode("ascii", errors="replace")
        vsize, vaddr, rsize, roff, _, _, _, _, sec_chars = struct.unpack_from("<IIIIIIHHI", data, off + 8)
        raw_slice = data[roff : min(len(data), roff + rsize)] if rsize > 0 and roff < len(data) else b""
        sections.append({
            "name": raw_name,
            "virtual_address": vaddr,
            "virtual_size": vsize,
            "raw_offset": roff,
            "raw_size": rsize,
            "characteristics": f"0x{sec_chars:08X}",
            "executable": bool(sec_chars & 0x20000000),
            "writable": bool(sec_chars & 0x80000000),
            "sha256": sha256_bytes(raw_slice),
        })

    # Parse Import Directory (index 1)
    import_dlls: list[dict] = []
    imp_rva, imp_sz = dirs[1]
    if imp_rva and imp_sz:
        imp_off = _rva_to_offset(imp_rva, sections, len(data))
        if imp_off is not None:
            pos = imp_off
            while pos + 20 <= len(data):
                ilt_rva, _, _, name_rva, iat_rva = struct.unpack_from("<IIIII", data, pos)
                if ilt_rva == 0 and name_rva == 0 and iat_rva == 0:
                    break
                name_off = _rva_to_offset(name_rva, sections, len(data))
                dll_name = _read_cstr(data, name_off) if name_off is not None else f"rva_0x{name_rva:X}"
                thunk_rva = ilt_rva or iat_rva
                thunk_off = _rva_to_offset(thunk_rva, sections, len(data)) if thunk_rva else None
                sym_count = 0
                if thunk_off is not None:
                    tpos = thunk_off
                    while tpos + 4 <= len(data) and sym_count < 65536:
                        val = struct.unpack_from("<I", data, tpos)[0]
                        if val == 0:
                            break
                        sym_count += 1
                        tpos += 4
                import_dlls.append({"dll": dll_name, "import_count": sym_count})
                pos += 20

    # Export / Reloc / TLS summary
    exp_rva, exp_sz = dirs[0]
    export_count = 0
    if exp_rva and exp_sz >= 40:
        exp_off = _rva_to_offset(exp_rva, sections, len(data))
        if exp_off is not None and exp_off + 40 <= len(data):
            export_count = struct.unpack_from("<I", data, exp_off + 20)[0]

    reloc_rva, reloc_sz = dirs[5]
    tls_rva, tls_sz = dirs[9]

    # Optional LIEF cross-check
    lief_status = "NOT_RUN"
    if importlib.util.find_spec("lief") is not None:
        import lief  # type: ignore
        lb = lief.PE.parse(str(pe_path))
        if lb is None:
            raise ValueError(f"{pe_path}: LIEF failed to parse PE32 image")
        if lb.optional_header.imagebase != image_base or lb.optional_header.addressof_entrypoint != entry_rva:
            raise ValueError(f"{pe_path}: LIEF header mismatch against built-in PE32 parser")
        if len(lb.sections) != len(sections):
            raise ValueError(f"{pe_path}: LIEF section count mismatch ({len(lb.sections)} != {len(sections)})")
        lief_status = "PASS"

    # Optional Detect It Easy (diec) fingerprint
    diec_bin = shutil.which("diec")
    diec_info: dict[str, object] = {"status": "NOT_RUN", "reason": "diec not installed on PATH"}
    if diec_bin:
        p = subprocess.run([diec_bin, "-j", str(pe_path)], capture_output=True, text=True, timeout=30, check=False)
        diec_info = {
            "status": "PASS" if p.returncode == 0 else "FAIL",
            "returncode": p.returncode,
            "summary": p.stdout.strip()[:1000],
        }

    effective_base = mapped_base if mapped_base is not None else image_base
    mod_sha = sha256_bytes(data)

    catalog_meta: dict[str, object] | None = None
    if functions_json is not None and functions_json.is_file():
        raw_cat = json.loads(functions_json.read_text(encoding="utf-8"))
        fn_list = raw_cat["functions"] if isinstance(raw_cat, dict) and "functions" in raw_cat else raw_cat
        if not isinstance(fn_list, list):
            raise ValueError(f"{functions_json}: invalid functions catalog")
        # Derive deterministic (module_sha256 + sorted RVA/size) catalog identity
        rva_entries: list[str] = []
        for entry in fn_list:
            if not isinstance(entry, dict):
                continue
            raw_va = entry.get("address") or entry.get("va")
            if isinstance(raw_va, str) and raw_va.strip().lower().startswith("0x"):
                va_int = int(raw_va.strip(), 16)
            elif isinstance(entry.get("address_int"), int):
                va_int = int(entry["address_int"])
            else:
                continue
            rva_int = va_int - effective_base
            sz_int = int(entry.get("size") or 0)
            rva_entries.append(f"{rva_int:08X}:{sz_int}")
        rva_digest = sha256_bytes((mod_sha + "|" + ",".join(sorted(rva_entries))).encode("ascii"))
        catalog_meta = {
            "path": functions_json.name,
            "sha256": sha256_file(functions_json),
            "module_rva_catalog_sha256": rva_digest,
            "function_count": len(fn_list),
        }

    return {
        "module_name": pe_path.name,
        "size_bytes": len(data),
        "sha256": mod_sha,
        "machine": "x86",
        "is_dll": bool(characteristics & 0x2000),
        "preferred_image_base": f"0x{image_base:08X}",
        "mapped_base": f"0x{effective_base:08X}",
        "entry_rva": f"0x{entry_rva:08X}",
        "entry_va": f"0x{(effective_base + entry_rva):08X}",
        "size_of_image": size_of_image,
        "pe_timestamp_raw": timestamp,
        "pe_checksum": f"0x{checksum:08X}",
        "subsystem": subsystem,
        "dll_characteristics": f"0x{dll_chars:04X}",
        "has_relocations": bool(reloc_rva and reloc_sz and not (characteristics & 0x0001)),
        "reloc_size_bytes": reloc_sz,
        "has_tls": bool(tls_rva and tls_sz),
        "tls_rva": f"0x{tls_rva:08X}" if tls_rva else None,
        "export_count": export_count,
        "imports": import_dlls,
        "sections": sections,
        "functions_catalog": catalog_meta,
        "lief_crosscheck": lief_status,
        "diec_preflight": diec_info,
    }


def collect_project_execution_inputs(project_root: Path) -> dict[str, str]:
    """Collect deterministic content SHA-256 digests of all project execution inputs.

    Tracks:
      - Host/runtime/game-config C/C++/ObjC sources & headers under `src/`
      - Lifter, PE analyzer, HLE, and runtime headers/sources under `tools/pcrecomp/`
      - Generated lifted C/header shards under `re_out/**/gen*/` or `re_out/**/recomp*.[ch]`
        (strictly excluding `evidence/`, logs, and built binaries under `bin/` / `output/`)
      - Build, packaging, and engine-gate scripts under `scripts/`, `CMakeLists.txt`, `Makefile`
      - Project configuration rules under `config/` (excluding generated lock/manifest files)
    """
    digests: dict[str, str] = {}
    if not project_root.is_dir():
        return digests

    def _walk_tree(sub_root: Path, *, exts: set[str], exclude_files: set[str] | None = None) -> None:
        if not sub_root.is_dir():
            return
        for dirpath, dirnames, filenames in os.walk(sub_root):
            dirnames[:] = sorted(
                d for d in dirnames
                if d not in _SKIP_DIR_NAMES and not d.startswith("hle-selftests.") and not d.startswith(".")
            )
            dp = Path(dirpath)
            for fn in sorted(filenames):
                if fn.startswith("."):
                    continue
                fp = dp / fn
                if not fp.is_file() or fp.is_symlink():
                    continue
                rel = fp.relative_to(project_root).as_posix()
                if exclude_files and rel in exclude_files:
                    continue
                if fp.suffix.lower() in exts or fn in ("CMakeLists.txt", "Makefile", "Podfile", "gradlew"):
                    digests[rel] = sha256_file(fp)

    _walk_tree(project_root / "src", exts=_EXEC_SOURCE_EXTS)
    _walk_tree(
        project_root / "ports",
        exts=_MOBILE_PORT_EXTS,
        exclude_files={"ports/android/build_record.json", "ports/ios/build_record.json"},
    )
    _walk_tree(project_root / "tools", exts=_EXEC_SOURCE_EXTS)
    _walk_tree(project_root / "scripts", exts=_EXEC_SOURCE_EXTS)
    _walk_tree(
        project_root / "config",
        exts={".cmake", ".json", ".toml", ".h", ".xml"},
        exclude_files={"config/toolchain.lock.json", "config/scaffold_manifest.json"},
    )

    re_out = project_root / "re_out"
    if re_out.is_dir():
        for dirpath, dirnames, filenames in os.walk(re_out):
            dirnames[:] = sorted(
                d for d in dirnames
                if d not in _SKIP_DIR_NAMES and not d.startswith(".")
            )
            dp = Path(dirpath)
            for fn in sorted(filenames):
                fp = dp / fn
                if not fp.is_file() or fp.is_symlink():
                    continue
                if fp.suffix.lower() in {".c", ".h", ".cc", ".cpp", ".hpp"}:
                    rel = fp.relative_to(project_root).as_posix()
                    digests[rel] = sha256_file(fp)

    for top_build in ("CMakeLists.txt", "Makefile"):
        fp = project_root / top_build
        if fp.is_file() and not fp.is_symlink():
            digests[top_build] = sha256_file(fp)

    return dict(sorted(digests.items()))


def collect_build_flags_lock() -> dict[str, str]:
    keys = (
        "CFLAGS",
        "CXXFLAGS",
        "CPPFLAGS",
        "LDFLAGS",
        "GP_OPT_FLAGS",
        "GP_ALLOW_AVX_CPUID_GATED",
        "SDKROOT",
        "MACOSX_DEPLOYMENT_TARGET",
        "ANDROID_NDK_HOME",
        "ANDROID_ABI",
        "ANDROID_PLATFORM",
    )
    out: dict[str, str] = {}
    for k in keys:
        val = os.environ.get(k)
        if val is not None and val.strip():
            out[k] = val.strip()
    return out


def build_toolchain_lock(project_root: Path, hub_root: Path | None = None) -> dict:
    cc_bin = os.environ.get("CC") or shutil.which("cc") or shutil.which("clang")
    cc_version = "NOT_AVAILABLE"
    if cc_bin:
        p = subprocess.run([cc_bin, "--version"], capture_output=True, text=True, timeout=10, check=False)
        if p.returncode == 0 and p.stdout.strip():
            cc_version = p.stdout.strip().splitlines()[0].strip()

    capstone_ver = "NOT_INSTALLED"
    if importlib.util.find_spec("capstone") is not None:
        import capstone  # type: ignore
        capstone_ver = getattr(capstone, "__version__", "installed")

    optional_tools = {
        "ccache": "AVAILABLE" if shutil.which("ccache") else "NOT_INSTALLED",
        "lief": "AVAILABLE" if importlib.util.find_spec("lief") is not None else "NOT_INSTALLED",
        "unicorn": "AVAILABLE" if importlib.util.find_spec("unicorn") is not None else "NOT_INSTALLED",
        "ghidra_headless": "AVAILABLE" if shutil.which("analyzeHeadless") else "NOT_INSTALLED",
        "diec": "AVAILABLE" if shutil.which("diec") else "NOT_INSTALLED",
    }

    tracked_rels = [
        "tools/audit/audit_traps.py",
        "tools/audit/audit_discovery.py",
        "tools/audit/coverage_report.py",
        "tools/audit/analyze_liveness.py",
        "tools/audit/check_host_generic.py",
        "tools/audit/check_perf_baseline.py",
        "tools/audit/build_identity.py",
        "tools/audit/verify_lifted_fixture.py",
        "tools/distribution/baseline_guard.py",
        "tools/distribution/build_offline_pack.py",
        "tools/mobile/verify_engine_apk.py",
        "tools/mobile/package_ios_ipa.sh",
        "tools/mobile/prepare_launcher_assets.py",
        "tools/mobile/sync_mobile_config.py",
        "tools/perf/collect_perf_evidence.py",
    ]
    base = project_root if (project_root / "tools/audit/coverage_report.py").is_file() else (hub_root or project_root)
    tool_digests: dict[str, str] = {}
    for rel in tracked_rels:
        p = base / rel
        if p.is_file():
            tool_digests[rel] = sha256_file(p)

    rt_digests: dict[str, str] = {}
    for rt_candidate in sorted((project_root / "src").glob("*_runtime")) if (project_root / "src").is_dir() else []:
        for fname in (
            "gp_game_config.h",
            "gp_coverage.h",
            "gp_coverage.c",
            "gp_native_overrides.h",
            "gp_native_overrides.c",
            "gp_crash_journal.h",
            "gp_crash_journal.c",
            "ehrt/eh_portable.c",
        ):
            fp = rt_candidate / fname
            if fp.is_file():
                rt_digests[f"{rt_candidate.name}/{fname}"] = sha256_file(fp)

    if not rt_digests and hub_root and (hub_root / "scaffold/runtime").is_dir():
        for fp in sorted((hub_root / "scaffold/runtime").glob("*.[ch]")):
            rt_digests[f"scaffold/runtime/{fp.name}"] = sha256_file(fp)

    exec_inputs = collect_project_execution_inputs(project_root) if hub_root is None or project_root != hub_root else {}
    build_flags = collect_build_flags_lock()

    return {
        "schema_version": 2,
        "host_os": platform.system().lower(),
        "host_arch": platform.machine().lower(),
        "python_major_minor": f"{sys.version_info.major}.{sys.version_info.minor}",
        "compiler_id": cc_version,
        "build_flags_env": build_flags,
        "capstone_version": capstone_ver,
        "optional_integrations": optional_tools,
        "tool_digests": tool_digests,
        "shared_runtime_digests": rt_digests,
        "execution_input_digests": exec_inputs,
        "license_boundaries": {
            "pcrecomp_vendored_runtime": "MIT",
            "x86_recomp_lifter_tools": "GPL-3.0-or-later (build-time tooling only)",
            "unicorn_reference_oracle": "GPL-2.0-only (dev-time differential testing only; never linked into shipped apps)",
            "lief_preflight": "Apache-2.0 (build-time analysis)",
            "tracy_client": "BSD-3-Clause (opt-in profiling build)",
            "perfetto_sdk": "Apache-2.0 (opt-in timeline analysis)",
        },
    }


def compute_build_id(
    game_toml: Path | None = None,
    project_json: Path | None = None,
    modules_json: Path | None = None,
    toolchain_lock_json: Path | None = None,
    functions_json: Path | None = None,
    project_root: Path | None = None,
    artifact_path: Path | None = None,
) -> dict:
    components: dict[str, object] = {"schema_version": 2}
    inferred_root = project_root
    if game_toml and game_toml.is_file():
        components["game_toml"] = tomllib.loads(game_toml.read_text(encoding="utf-8"))
        if inferred_root is None:
            inferred_root = game_toml.resolve().parent
    if project_json and project_json.is_file():
        cfg = dict(json.loads(project_json.read_text(encoding="utf-8")))
        cfg.pop("created_at_utc", None)
        components["project_config"] = cfg
        if inferred_root is None:
            inferred_root = project_json.resolve().parent.parent

    if modules_json and modules_json.is_file():
        raw_m = json.loads(modules_json.read_text(encoding="utf-8"))
        norm_mods = []
        for m in raw_m.get("modules", []):
            norm_mods.append({
                "module_name": m["module_name"],
                "sha256": m["sha256"],
                "size_bytes": m["size_bytes"],
                "mapped_base": m["mapped_base"],
                "entry_rva": m["entry_rva"],
                "functions_catalog": m.get("functions_catalog"),
            })
        components["modules"] = norm_mods

    if toolchain_lock_json and toolchain_lock_json.is_file():
        if inferred_root is None and toolchain_lock_json.resolve().parent.name == "config":
            inferred_root = toolchain_lock_json.resolve().parent.parent
        raw_t = json.loads(toolchain_lock_json.read_text(encoding="utf-8"))
        live_workspace = inferred_root is not None and (
            (inferred_root / "src").is_dir()
            or (inferred_root / "ports").is_dir()
            or (inferred_root / "config").is_dir()
        )
        if live_workspace and inferred_root is not None:
            exec_digests = collect_project_execution_inputs(inferred_root)
            live_tools = dict(raw_t.get("tool_digests") or {})
            for rel in (
                "tools/audit/audit_traps.py",
                "tools/audit/audit_discovery.py",
                "tools/audit/coverage_report.py",
                "tools/audit/analyze_liveness.py",
                "tools/audit/check_host_generic.py",
                "tools/audit/check_perf_baseline.py",
                "tools/audit/build_identity.py",
                "tools/audit/verify_lifted_fixture.py",
                "tools/distribution/baseline_guard.py",
                "tools/distribution/build_offline_pack.py",
                "tools/mobile/verify_engine_apk.py",
                "tools/mobile/package_ios_ipa.sh",
                "tools/mobile/prepare_launcher_assets.py",
                "tools/mobile/sync_mobile_config.py",
                "tools/perf/collect_perf_evidence.py",
            ):
                tp = inferred_root / rel
                if tp.is_file():
                    live_tools[rel] = sha256_file(tp)
        else:
            exec_digests = raw_t.get("execution_input_digests") or {}
            live_tools = raw_t.get("tool_digests") or {}
        components["toolchain"] = {
            "compiler_id": raw_t.get("compiler_id"),
            "build_flags_env": raw_t.get("build_flags_env", {}),
            "shared_runtime_digests": raw_t.get("shared_runtime_digests", {}),
            "tool_digests": dict(sorted(live_tools.items())),
            "execution_input_digests": exec_digests,
        }
    elif inferred_root is not None and ((inferred_root / "src").is_dir() or (inferred_root / "ports").is_dir()):
        components["execution_input_digests"] = collect_project_execution_inputs(inferred_root)

    if functions_json and functions_json.is_file():
        components["functions_catalog_sha256"] = sha256_file(functions_json)

    if len(components) <= 1:
        raise ValueError("compute_build_id requires at least one existing descriptor/module/catalog input")

    digest = sha256_bytes(canonical_json_bytes(components))
    bid = f"gp1-{digest[:24]}"
    artifact_sha = sha256_file(artifact_path) if (artifact_path and artifact_path.is_file()) else None
    return {
        "schema_version": 2,
        "build_inputs_id": bid,
        "build_id": bid,
        "build_inputs_sha256": digest,
        "build_sha256": digest,
        "artifact_sha256": artifact_sha,
        "inputs_included": sorted(k for k in components if k != "schema_version"),
    }


def _resolve_verified_engine_route(data: dict, game_toml_path: Path | None) -> tuple[str, list[str]]:
    """Derive engine route ('pcrecomp' default, or 'engine_native') strictly from verified game.toml."""
    if game_toml_path is None or not game_toml_path.is_file():
        return "pcrecomp", []
    actual_sha = sha256_file(game_toml_path)
    claimed_sha = data.get("capability_manifest_sha256")
    gt = tomllib.loads(game_toml_path.read_text(encoding="utf-8"))
    route = str(gt.get("engine", {}).get("route", "pcrecomp")).strip().lower() or "pcrecomp"
    if route not in ("pcrecomp", "engine_native"):
        return "pcrecomp", [f"Invalid [engine].route {route!r} in {game_toml_path} (expected 'pcrecomp' or 'engine_native')"]
    if route == "engine_native" and claimed_sha != actual_sha:
        return "pcrecomp", [
            f"engine_native route requires matching capability_manifest_sha256 ({claimed_sha!r} != {actual_sha})"
        ]
    return route, []


def _check_conditional_not_applicable(
    gid: str,
    gate: dict,
    data: dict,
    game_toml_path: Path | None,
) -> list[str]:
    errs: list[str] = []
    if gid in MANDATORY_UNIVERSAL_GATES:
        errs.append(f"Mandatory gate '{gid}' cannot be marked NOT_APPLICABLE")
        return errs

    if gid in MANDATORY_PCRECOMP_GATES:
        route, route_errs = _resolve_verified_engine_route(data, game_toml_path)
        errs.extend(route_errs)
        if route != "engine_native":
            errs.append(
                f"Mandatory pcrecomp-route gate '{gid}' cannot be marked NOT_APPLICABLE unless verified game.toml sets [engine].route = 'engine_native'"
            )
        return errs

    if gid in CAPABILITY_CONDITIONAL_GATES:
        sec_key, cap_key = CAPABILITY_CONDITIONAL_GATES[gid]
        if game_toml_path is None or not game_toml_path.is_file():
            errs.append(
                f"Conditional gate '{gid}' marked NOT_APPLICABLE without verifiable --game-toml capability manifest"
            )
            return errs
        actual_manifest_sha = sha256_file(game_toml_path)
        claimed_manifest_sha = data.get("capability_manifest_sha256") or gate.get("capability_manifest_sha256")
        if claimed_manifest_sha != actual_manifest_sha:
            errs.append(
                f"Conditional gate '{gid}' NOT_APPLICABLE capability_manifest_sha256 mismatch "
                f"({claimed_manifest_sha!r} != game.toml {actual_manifest_sha})"
            )
        gt = tomllib.loads(game_toml_path.read_text(encoding="utf-8"))
        cap_val = gt.get(sec_key, {}).get(cap_key, True)
        if cap_val is not False:
            errs.append(
                f"Conditional gate '{gid}' cannot be NOT_APPLICABLE when game.toml [{sec_key}].{cap_key} is {cap_val!r} (must be explicitly false)"
            )
        if gid == "L0.3_media":
            req_dec = gt.get("media", {}).get("required_ffmpeg_decoders", [])
            if req_dec:
                errs.append(
                    f"Conditional gate 'L0.3_media' cannot be NOT_APPLICABLE when game.toml [media].required_ffmpeg_decoders is non-empty ({req_dec})"
                )
        if gid == "L0.5_mobile_ux_contract":
            plat_l = str(data.get("platform") or "").strip().lower()
            if plat_l.startswith(("android-", "ios-")):
                errs.append(
                    f"Conditional gate 'L0.5_mobile_ux_contract' cannot be NOT_APPLICABLE on mobile target platform {plat_l!r}"
                )
            declared_targets = [str(x).lower() for x in (gt.get("targets", {}).get("platforms") or [])]
            if any(t.startswith(("android-", "ios-")) for t in declared_targets):
                errs.append(
                    f"Conditional gate 'L0.5_mobile_ux_contract' cannot be NOT_APPLICABLE when game.toml [targets].platforms includes mobile targets ({declared_targets})"
                )
        return errs

    # Unknown custom gate marked NOT_APPLICABLE still requires capability_manifest_sha256 binding in strict runs
    if game_toml_path is not None and game_toml_path.is_file():
        actual_manifest_sha = sha256_file(game_toml_path)
        claimed_manifest_sha = data.get("capability_manifest_sha256") or gate.get("capability_manifest_sha256")
        if claimed_manifest_sha != actual_manifest_sha:
            errs.append(
                f"Gate '{gid}' NOT_APPLICABLE requires matching capability_manifest_sha256 ({actual_manifest_sha})"
            )
    return errs


def validate_mobile_device_gate_evidence(
    data: dict,
    *,
    base_dir: Path | None,
    plat_str: str,
    art_sha: object,
    nonce_val: object,
    pkg_inspect: dict | None,
    allow_host_fixture_evidence: bool = False,
) -> tuple[list[str], dict]:
    """Validate mandatory complete per-gate mobile device evidence (`galport-device-gate-evidence-v1`).

    Enforces for formal mobile device release approval (`device_install`, `device_runtime`, `device_lifecycle`):
      1. Non-empty, parseable per-gate `.json` evidence file on disk (`schema_version=1`,
         `format='galport-device-gate-evidence-v1'`, matching `gate_id`).
      2. Exact session & artifact binding: `build_inputs_id`, `run_id`, non-empty `run_nonce`,
         `platform`, `artifact_sha256`, anonymized `device_anon_id` (consistent across the session),
         and `measured_status == 'PASS'`.
      3. Additional mandatory iOS signed-artifact bindings: `signed_executable_sha256` (matching
         packaged executable digest) and `macho_unsigned_invariant_sha256` (matching Mach-O invariant).
      4. Distinct non-trivial on-disk raw log/capture file(s) per gate (`raw_captures`) with verified
         SHA-256 and byte length (rejecting missing/stale files and bare `PASS` placeholders).
      5. Strict scope separation (`evidence_scope`): production formal release accepts ONLY
         `'physical_device'`; `'host_test_double_fixture'` is allowed ONLY when
         `allow_host_fixture_evidence=True` for schema testing and never grants `release_approved=True`.
    """
    errs: list[str] = []
    art_norm = str(art_sha).strip().lower() if is_valid_non_trivial_sha256(art_sha) else ""
    pkg_member_vals = {
        str(v).strip().lower() for v in ((pkg_inspect or {}).get("member_digests") or {}).values()
    }
    pkg_inv_sha = str((pkg_inspect or {}).get("macho_unsigned_invariant_sha256") or "").strip().lower()
    want_bid = str(data.get("build_id") or "").strip()
    want_rid = str(data.get("run_id") or "").strip()

    if not isinstance(nonce_val, str) or not nonce_val.strip() or nonce_val.strip().lower() in FORBIDDEN_PLACEHOLDERS:
        errs.append("formal mobile device release requires a non-empty valid 'run_nonce' in result.json")
        want_nonce = ""
    else:
        want_nonce = nonce_val.strip()

    if base_dir is None or not base_dir.is_dir():
        errs.append("formal mobile device release requires an on-disk evidence base_dir containing per-gate device evidence")
        return errs, {"verified_gates": [], "scopes_seen": [], "device_anon_id": None, "contains_host_fixture": False}

    if "device_evidence" in data and data["device_evidence"] is not None:
        top_de = data["device_evidence"]
        if not isinstance(top_de, dict) or not top_de:
            errs.append("Field 'device_evidence' cannot be empty or non-object when provided")
        elif set(top_de.keys()) <= {"status", "measured_status", "result"}:
            errs.append("Field 'device_evidence' cannot be a bare status-only placeholder object")

    gates_by_id: dict[str, dict] = {}
    if isinstance(data.get("gates"), list):
        for g in data["gates"]:
            if isinstance(g, dict) and isinstance(g.get("id"), str):
                gates_by_id[g["id"]] = g

    seen_device_ids: set[str] = set()
    scopes_seen: set[str] = set()
    verified_gates: list[str] = []
    per_gate_capture_sets: dict[str, set[tuple[str, str]]] = {}

    for gid in MANDATORY_MOBILE_DEVICE_GATES:
        g = gates_by_id.get(gid)
        if g is None or g.get("status") != "PASS":
            errs.append(f"formal mobile device release requires gate '{gid}' == 'PASS' with complete device evidence")
            continue
        ev_files = g.get("evidence_files")
        if not isinstance(ev_files, list) or not ev_files:
            errs.append(
                f"formal mobile device release gate '{gid}' has empty 'evidence_files'; "
                f"each device gate must reference its structured .json device evidence and raw capture"
            )
            continue
        json_candidates = [
            ef for ef in ev_files if isinstance(ef, str) and ef.strip().lower().endswith(".json")
        ]
        if not json_candidates:
            errs.append(
                f"formal mobile device release gate '{gid}' lists no .json device evidence file in 'evidence_files': {ev_files!r}"
            )
            continue

        matched_gate_docs = 0
        for ef in json_candidates:
            ef_p = Path(ef) if Path(ef).is_absolute() else (base_dir / ef)
            label = f"gate '{gid}' device evidence ({ef})"
            if not ef_p.is_file() or ef_p.stat().st_size == 0:
                errs.append(f"{label}: file missing or empty on disk")
                continue
            try:
                ev_doc = json.loads(ef_p.read_text(encoding="utf-8"))
            except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
                errs.append(f"{label}: malformed JSON: {exc}")
                continue
            if not isinstance(ev_doc, dict) or not ev_doc:
                errs.append(f"{label}: must be a non-empty JSON object")
                continue

            matched_gate_docs += 1
            gate_err_before = len(errs)

            if ev_doc.get("schema_version") != 1 or isinstance(ev_doc.get("schema_version"), bool):
                errs.append(f"{label}: schema_version must be integer 1, got {ev_doc.get('schema_version')!r}")
            if ev_doc.get("format") != DEVICE_EVIDENCE_SCHEMA_FORMAT:
                errs.append(
                    f"{label}: format must be {DEVICE_EVIDENCE_SCHEMA_FORMAT!r}, got {ev_doc.get('format')!r}"
                )
            if ev_doc.get("gate_id") != gid:
                errs.append(f"{label}: gate_id ({ev_doc.get('gate_id')!r}) must match gate {gid!r}")

            scope_raw = ev_doc.get("evidence_scope")
            scope_str = str(scope_raw).strip() if isinstance(scope_raw, str) else ""
            if scope_str not in VALID_DEVICE_EVIDENCE_SCOPES:
                errs.append(
                    f"{label}: invalid or missing evidence_scope {scope_raw!r} "
                    f"(expected one of {sorted(VALID_DEVICE_EVIDENCE_SCOPES)})"
                )
            else:
                scopes_seen.add(scope_str)
                if scope_str != "physical_device" and not allow_host_fixture_evidence:
                    errs.append(
                        f"{label}: non-device evidence_scope={scope_str!r} cannot be used for formal device release approval"
                    )
                if scope_str == "physical_device" and (
                    ev_doc.get("synthetic") is True
                    or str(ev_doc.get("test_kind") or "device").strip().lower() != "device"
                ):
                    errs.append(f"{label}: physical_device scope cannot set synthetic=true or non-device test_kind")

            ev_bid = ev_doc.get("build_inputs_id")
            if not isinstance(ev_bid, str) or not ev_bid.strip() or ev_bid.strip() != want_bid:
                errs.append(f"{label}: build_inputs_id ({ev_bid!r}) must match result build_id ({want_bid!r})")
            if "build_id" in ev_doc and ev_doc.get("build_id") != want_bid:
                errs.append(f"{label}: build_id ({ev_doc.get('build_id')!r}) != result build_id ({want_bid!r})")

            ev_rid = ev_doc.get("run_id")
            if not isinstance(ev_rid, str) or not ev_rid.strip() or ev_rid.strip() != want_rid:
                errs.append(f"{label}: run_id ({ev_rid!r}) must match result run_id ({want_rid!r})")

            ev_nonce = ev_doc.get("run_nonce")
            if not isinstance(ev_nonce, str) or not ev_nonce.strip() or (want_nonce and ev_nonce.strip() != want_nonce):
                errs.append(f"{label}: run_nonce ({ev_nonce!r}) must match result run_nonce ({want_nonce!r})")

            ev_plat = ev_doc.get("platform")
            if not isinstance(ev_plat, str) or ev_plat.strip().lower() != plat_str:
                errs.append(f"{label}: platform ({ev_plat!r}) must match result platform ({plat_str!r})")

            ev_art = ev_doc.get("artifact_sha256")
            if not is_valid_non_trivial_sha256(ev_art) or (art_norm and str(ev_art).strip().lower() != art_norm):
                errs.append(f"{label}: artifact_sha256 ({ev_art!r}) must match release artifact_sha256 ({art_norm!r})")

            dev_id = ev_doc.get("device_anon_id")
            if (
                not isinstance(dev_id, str)
                or len(dev_id.strip()) < 6
                or dev_id.strip().lower() in FORBIDDEN_PLACEHOLDERS
                or dev_id.strip().lower() in FORBIDDEN_TRIVIAL_CAPTURE_TOKENS
            ):
                errs.append(f"{label}: missing or invalid anonymized 'device_anon_id' ({dev_id!r})")
            else:
                seen_device_ids.add(dev_id.strip())

            m_st = ev_doc.get("measured_status")
            if m_st != "PASS":
                errs.append(f"{label}: measured_status must be 'PASS', got {m_st!r}")
            if "status" in ev_doc and ev_doc.get("status") != "PASS":
                errs.append(f"{label}: status must be 'PASS', got {ev_doc.get('status')!r}")

            if plat_str.startswith("ios-"):
                ev_sig_ex = ev_doc.get("signed_executable_sha256")
                if not is_valid_non_trivial_sha256(ev_sig_ex):
                    errs.append(f"{label}: iOS device evidence requires valid 64-hex 'signed_executable_sha256'")
                elif pkg_member_vals and str(ev_sig_ex).strip().lower() not in pkg_member_vals:
                    errs.append(
                        f"{label}: signed_executable_sha256 ({ev_sig_ex}) does not match packaged executable ({sorted(pkg_member_vals)})"
                    )
                ev_inv = ev_doc.get("macho_unsigned_invariant_sha256")
                if not is_valid_non_trivial_sha256(ev_inv):
                    errs.append(f"{label}: iOS device evidence requires valid 64-hex 'macho_unsigned_invariant_sha256'")
                elif pkg_inv_sha and str(ev_inv).strip().lower() != pkg_inv_sha:
                    errs.append(
                        f"{label}: macho_unsigned_invariant_sha256 ({ev_inv}) != packaged Mach-O invariant ({pkg_inv_sha})"
                    )

            raw_caps = ev_doc.get("raw_captures")
            if not isinstance(raw_caps, list) or not raw_caps:
                errs.append(f"{label}: requires non-empty 'raw_captures' list with real log/capture files & SHA-256 digests")
            else:
                gate_caps: set[tuple[str, str]] = set()
                for c_idx, cap in enumerate(raw_caps):
                    c_lbl = f"{label}.raw_captures[{c_idx}]"
                    if not isinstance(cap, dict):
                        errs.append(f"{c_lbl}: must be an object")
                        continue
                    c_path_raw = cap.get("path")
                    c_sha_raw = cap.get("sha256")
                    c_kind = cap.get("kind")
                    c_bytes_decl = cap.get("bytes")
                    if not isinstance(c_kind, str) or not c_kind.strip():
                        errs.append(f"{c_lbl}: missing non-empty capture 'kind'")
                    if not isinstance(c_path_raw, str) or not c_path_raw.strip():
                        errs.append(f"{c_lbl}: missing non-empty capture 'path'")
                        continue
                    if not is_valid_non_trivial_sha256(c_sha_raw):
                        errs.append(f"{c_lbl}: missing valid non-zero 64-hex 'sha256'")
                        continue
                    cp = Path(c_path_raw) if Path(c_path_raw).is_absolute() else (base_dir / c_path_raw)
                    if not cp.is_file():
                        errs.append(f"{c_lbl}: raw capture file does not exist on disk: {c_path_raw}")
                        continue
                    if cp.resolve() == ef_p.resolve():
                        errs.append(f"{c_lbl}: raw capture cannot self-reference its own JSON metadata file")
                        continue
                    cp_size = cp.stat().st_size
                    if cp_size < 16:
                        errs.append(f"{c_lbl}: raw capture file is empty or trivially short ({cp_size} bytes < 16): {c_path_raw}")
                        continue
                    if c_bytes_decl is not None:
                        if not isinstance(c_bytes_decl, int) or isinstance(c_bytes_decl, bool) or c_bytes_decl != cp_size:
                            errs.append(f"{c_lbl}: declared bytes ({c_bytes_decl!r}) != on-disk size ({cp_size})")
                    actual_c_sha = sha256_file(cp).lower()
                    if actual_c_sha != str(c_sha_raw).strip().lower():
                        errs.append(
                            f"{c_lbl}: raw capture SHA-256 mismatch (stale or modified file {c_path_raw}: "
                            f"on-disk {actual_c_sha} != declared {c_sha_raw})"
                        )
                        continue
                    sample_head = cp.read_bytes()[:256].decode("utf-8", errors="ignore").strip().lower()
                    if sample_head in FORBIDDEN_TRIVIAL_CAPTURE_TOKENS:
                        errs.append(f"{c_lbl}: raw capture contains only placeholder token {sample_head!r}")
                        continue
                    gate_caps.add((str(cp.resolve()), actual_c_sha))
                if gate_caps:
                    per_gate_capture_sets[gid] = gate_caps

            if len(errs) == gate_err_before:
                verified_gates.append(gid)

        if matched_gate_docs == 0:
            errs.append(f"formal mobile device release gate '{gid}' had no readable JSON device evidence document")

    if len(seen_device_ids) > 1:
        errs.append(
            f"device_install/device_runtime/device_lifecycle evidence spans inconsistent device_anon_id values: {sorted(seen_device_ids)}"
        )

    if len(per_gate_capture_sets) == len(MANDATORY_MOBILE_DEVICE_GATES):
        g_list = list(MANDATORY_MOBILE_DEVICE_GATES)
        for i in range(len(g_list)):
            for j in range(i + 1, len(g_list)):
                gi, gj = g_list[i], g_list[j]
                if per_gate_capture_sets[gi] == per_gate_capture_sets[gj]:
                    errs.append(
                        f"device gates '{gi}' and '{gj}' cannot share identical raw_captures without gate-specific log/capture output"
                    )

    meta = {
        "verified_gates": sorted(set(verified_gates)),
        "scopes_seen": sorted(scopes_seen),
        "device_anon_id": next(iter(seen_device_ids)) if len(seen_device_ids) == 1 else None,
        "contains_host_fixture": "host_test_double_fixture" in scopes_seen,
    }
    return errs, meta


def _validate_bound_device_evidence_identity(
    data: dict,
    *,
    base_dir: Path | None,
    plat_str: str,
    art_sha: object,
    nonce_val: object,
    pkg_inspect: dict | None,
    require_release: bool,
    require_complete_device_evidence: bool = False,
    allow_host_fixture_evidence: bool = False,
) -> list[str]:
    """Verify device_evidence / JSON evidence_files identity consistency (and full completeness on formal mobile release)."""
    errs: list[str] = []
    art_norm = str(art_sha).strip().lower() if is_valid_non_trivial_sha256(art_sha) else ""
    pkg_member_vals = {
        str(v).strip().lower() for v in ((pkg_inspect or {}).get("member_digests") or {}).values()
    }
    pkg_inv_sha = str((pkg_inspect or {}).get("macho_unsigned_invariant_sha256") or "").strip().lower()

    def _check_ev_obj(label: str, ev_obj: object) -> None:
        if not isinstance(ev_obj, dict):
            return
        if ev_obj.get("build_id") and ev_obj.get("build_id") != data.get("build_id"):
            errs.append(f"{label} build_id ({ev_obj.get('build_id')!r}) != result build_id ({data.get('build_id')!r})")
        if ev_obj.get("build_inputs_id") and ev_obj.get("build_inputs_id") != data.get("build_id"):
            errs.append(
                f"{label} build_inputs_id ({ev_obj.get('build_inputs_id')!r}) != result build_id ({data.get('build_id')!r})"
            )
        if ev_obj.get("run_id") and ev_obj.get("run_id") != data.get("run_id"):
            errs.append(f"{label} run_id ({ev_obj.get('run_id')!r}) != result run_id ({data.get('run_id')!r})")
        if nonce_val and ev_obj.get("run_nonce") and ev_obj.get("run_nonce") != nonce_val:
            errs.append(f"{label} run_nonce ({ev_obj.get('run_nonce')!r}) != result run_nonce ({nonce_val!r})")
        if ev_obj.get("platform") and str(ev_obj.get("platform")).strip().lower() != plat_str:
            errs.append(f"{label} platform ({ev_obj.get('platform')!r}) != result platform ({data.get('platform')!r})")
        for ak in ("artifact_sha256", "ipa_sha256", "package_sha256"):
            if ev_obj.get(ak) is not None:
                ev_ak = str(ev_obj.get(ak)).strip().lower()
                if art_norm and ev_ak != art_norm:
                    errs.append(f"{label} {ak} ({ev_obj.get(ak)!r}) != release artifact_sha256 ({art_norm})")
        if pkg_inspect is not None and pkg_inspect.get("valid"):
            if ev_obj.get("signed_executable_sha256") is not None:
                ev_sig_ex = str(ev_obj.get("signed_executable_sha256")).strip().lower()
                if ev_sig_ex not in pkg_member_vals:
                    errs.append(
                        f"{label} signed_executable_sha256 ({ev_sig_ex}) does not match packaged executable ({sorted(pkg_member_vals)})"
                    )
            if ev_obj.get("macho_unsigned_invariant_sha256") is not None and pkg_inv_sha:
                ev_inv = str(ev_obj.get("macho_unsigned_invariant_sha256")).strip().lower()
                if ev_inv != pkg_inv_sha:
                    errs.append(
                        f"{label} macho_unsigned_invariant_sha256 ({ev_inv}) != packaged Mach-O invariant ({pkg_inv_sha})"
                    )
        if require_release:
            ev_tk = str(ev_obj.get("test_kind") or "").strip().lower()
            ev_st = str(ev_obj.get("status") or "").strip().upper()
            ev_mst = str(ev_obj.get("measured_status") or "").strip().upper()
            ev_sc = str(ev_obj.get("evidence_scope") or "").strip().lower()
            if (
                ev_obj.get("synthetic") is True
                or ev_tk in ("synthetic", "bootstrap")
                or ev_st in ("FAIL", "NOT_RUN")
                or ev_mst in ("FAIL", "NOT_RUN")
                or (ev_sc and ev_sc != "physical_device" and not allow_host_fixture_evidence)
            ):
                errs.append(
                    f"{label} cannot substantiate formal device release "
                    f"(evidence_scope={ev_obj.get('evidence_scope')!r}, synthetic={ev_obj.get('synthetic')!r}, "
                    f"test_kind={ev_obj.get('test_kind')!r}, status={ev_obj.get('status')!r})"
                )

    if "device_evidence" in data and data["device_evidence"] is not None:
        if not isinstance(data["device_evidence"], dict):
            errs.append("Field 'device_evidence' must be a JSON object when provided")
        else:
            _check_ev_obj("device_evidence", data["device_evidence"])

    if base_dir is not None and isinstance(data.get("gates"), list):
        for g in data["gates"]:
            if not isinstance(g, dict) or g.get("status") != "PASS":
                continue
            gid = str(g.get("id") or "")
            ev_files = g.get("evidence_files")
            if not isinstance(ev_files, list):
                continue
            for ef in ev_files:
                if not isinstance(ef, str) or not ef.strip().lower().endswith(".json"):
                    continue
                ef_p = Path(ef) if Path(ef).is_absolute() else (base_dir / ef)
                if ef_p.is_file():
                    try:
                        ev_doc = json.loads(ef_p.read_text(encoding="utf-8"))
                    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
                        errs.append(f"gate '{gid}' JSON evidence {ef} is malformed: {exc}")
                        continue
                    _check_ev_obj(f"gate '{gid}' evidence {ef}", ev_doc)

    if require_complete_device_evidence:
        comp_errs, _ = validate_mobile_device_gate_evidence(
            data,
            base_dir=base_dir,
            plat_str=plat_str,
            art_sha=art_sha,
            nonce_val=nonce_val,
            pkg_inspect=pkg_inspect,
            allow_host_fixture_evidence=allow_host_fixture_evidence,
        )
        for ce in comp_errs:
            if ce not in errs:
                errs.append(ce)

    return errs


def validate_gate_result_dict(
    data: dict,
    *,
    is_engine_hook: bool = False,
    require_release_ready: bool = False,
    require_formal_signed_release: bool = False,
    allow_synthetic_pass: bool = False,
    allow_host_fixture_evidence: bool = False,
    base_dir: Path | None = None,
    expected_build_id: str | None = None,
    expected_run_id: str | None = None,
    expected_nonce: str | None = None,
    expected_platform: str | None = None,
    expected_artifact_sha256: str | None = None,
    game_toml_path: Path | None = None,
    artifact_path: Path | None = None,
    codesign_verifier: Callable[[Path], tuple[str, str]] | None = None,
) -> list[str]:
    if require_formal_signed_release:
        require_release_ready = True
        allow_synthetic_pass = False
    errors: list[str] = []
    if not isinstance(data, dict):
        return ["Result payload must be a JSON object"]
    if data.get("schema_version") not in (1, 2):
        errors.append(f"Unsupported or missing schema_version: {data.get('schema_version')!r} (expected 1 or 2)")

    test_kind = data.get("test_kind")
    if test_kind not in VALID_TEST_KINDS:
        errors.append(f"Invalid test_kind: {test_kind!r} (expected one of {sorted(VALID_TEST_KINDS)})")
    if is_engine_hook and test_kind == "bootstrap":
        errors.append("Engine hook result cannot declare test_kind='bootstrap'")

    for str_field in ("build_id", "run_id", "platform"):
        val = data.get(str_field)
        if not isinstance(val, str) or not val.strip():
            errors.append(f"Missing or empty required string field '{str_field}'")
        elif val.strip() in FORBIDDEN_PLACEHOLDERS or val.strip().lower() in FORBIDDEN_PLACEHOLDERS:
            errors.append(f"Field '{str_field}' contains forbidden placeholder value: {val!r}")

    if "build_inputs_id" in data and data["build_inputs_id"] is not None:
        if data["build_inputs_id"] != data.get("build_id"):
            errors.append(
                f"build_inputs_id ({data['build_inputs_id']!r}) must match build_id ({data.get('build_id')!r})"
            )

    if expected_build_id is not None and data.get("build_id") != expected_build_id:
        errors.append(f"build_id mismatch: result has {data.get('build_id')!r}, expected {expected_build_id!r}")
    if expected_run_id is not None and data.get("run_id") != expected_run_id:
        errors.append(f"run_id mismatch: result has {data.get('run_id')!r}, expected {expected_run_id!r}")
    if expected_platform is not None and data.get("platform") != expected_platform:
        errors.append(f"platform mismatch: result has {data.get('platform')!r}, expected {expected_platform!r}")

    nonce_val = data.get("run_nonce")
    if nonce_val is not None:
        if not isinstance(nonce_val, str) or not nonce_val.strip() or nonce_val.strip().lower() in FORBIDDEN_PLACEHOLDERS:
            errors.append(f"Invalid run_nonce field: {nonce_val!r}")
    if expected_nonce is not None and nonce_val != expected_nonce:
        errors.append(f"run_nonce mismatch: result has {nonce_val!r}, expected {expected_nonce!r}")

    art_sha = data.get("artifact_sha256")
    if art_sha is not None and not is_valid_non_trivial_sha256(art_sha):
        errors.append(f"Field 'artifact_sha256' must be null or a valid non-zero 64-hex SHA-256, got {art_sha!r}")
    if expected_artifact_sha256 is not None:
        if not is_valid_non_trivial_sha256(art_sha) or art_sha.strip().lower() != expected_artifact_sha256.strip().lower():
            errors.append(
                f"artifact_sha256 mismatch: result has {art_sha!r}, expected {expected_artifact_sha256!r}"
            )

    release_ready = data.get("release_ready")
    if not isinstance(release_ready, bool):
        errors.append("Field 'release_ready' must be a boolean")

    gates = data.get("gates")
    if not isinstance(gates, list) or not gates:
        errors.append("Field 'gates' must be a non-empty list")
        return errors

    seen_ids: set[str] = set()
    gate_status_map: dict[str, str] = {}
    any_fail = False
    any_not_run = False
    for idx, g in enumerate(gates):
        if not isinstance(g, dict):
            errors.append(f"gates[{idx}] must be an object")
            continue
        gid = g.get("id")
        if not isinstance(gid, str) or not gid.strip() or gid in FORBIDDEN_PLACEHOLDERS:
            errors.append(f"gates[{idx}].id is invalid or placeholder: {gid!r}")
            continue
        if gid in seen_ids:
            errors.append(f"Duplicate gate id: {gid!r}")
        else:
            seen_ids.add(gid)

        status = g.get("status")
        if status not in VALID_GATE_STATUSES:
            errors.append(f"gates[{idx}] ({gid}): invalid status {status!r}")
        else:
            gate_status_map[gid] = status
        if status == "FAIL":
            any_fail = True
        elif status == "NOT_RUN":
            any_not_run = True
        elif status == "NOT_APPLICABLE":
            errors.extend(_check_conditional_not_applicable(gid, g, data, game_toml_path))

        reason = g.get("reason")
        if not isinstance(reason, str) or reason.strip() in FORBIDDEN_PLACEHOLDERS:
            errors.append(f"gates[{idx}] ({gid}): invalid or placeholder reason")
        elif status in ("FAIL", "NOT_RUN", "NOT_APPLICABLE") and not reason.strip():
            errors.append(f"gates[{idx}] ({gid}): status {status} requires a non-empty reason")

        cmd = g.get("command")
        if not isinstance(cmd, list) or not all(isinstance(x, str) for x in cmd):
            errors.append(f"gates[{idx}] ({gid}): 'command' must be a list of strings")
        elif cmd == ["actual-command", "actual-argument"]:
            errors.append(f"gates[{idx}] ({gid}): 'command' contains example placeholder")
        elif status == "PASS" and not cmd:
            errors.append(f"gates[{idx}] ({gid}): PASS gate must record non-empty executed 'command'")

        ec = g.get("exit_code")
        if ec is not None and (not isinstance(ec, int) or isinstance(ec, bool)):
            errors.append(f"gates[{idx}] ({gid}): 'exit_code' must be int or null")
        if status == "PASS" and ec not in (0,):
            errors.append(f"gates[{idx}] ({gid}): PASS gate must have integer exit_code == 0, got {ec!r}")

        ev_files = g.get("evidence_files")
        if not isinstance(ev_files, list) or not all(isinstance(x, str) and x.strip() for x in ev_files):
            errors.append(f"gates[{idx}] ({gid}): 'evidence_files' must be a list of non-empty paths")
        elif status == "PASS" and is_engine_hook and not ev_files:
            errors.append(f"gates[{idx}] ({gid}): engine hook PASS gate must list at least one evidence file")
        elif base_dir is not None and isinstance(ev_files, list):
            for ef in ev_files:
                ef_path = Path(ef) if Path(ef).is_absolute() else (base_dir / ef)
                if status == "PASS" and (not ef_path.is_file() or ef_path.stat().st_size == 0):
                    errors.append(f"gates[{idx}] ({gid}): PASS evidence file missing or empty: {ef}")

    if is_engine_hook:
        required_engine_gates = {"L0.2_storage", "L0.3_media", "L0.4_resources", "L1_L5_e2e_saveload"}
        missing_gates = sorted(required_engine_gates - seen_ids)
        if missing_gates:
            errors.append(f"Engine hook missing required gate IDs: {missing_gates}")
        for mg in ("L0.2_storage", "L0.4_resources", "L1_L5_e2e_saveload"):
            if mg in gate_status_map and require_release_ready and gate_status_map[mg] != "PASS":
                errors.append(f"Mandatory engine gate '{mg}' must be PASS in strict mode, got {gate_status_map[mg]!r}")

        cov_files = data.get("coverage_files")
        if not isinstance(cov_files, list) or not cov_files:
            errors.append("Engine hook result must specify non-empty 'coverage_files' list")
        elif base_dir is not None:
            for cf in cov_files:
                cf_path = Path(cf) if Path(cf).is_absolute() else (base_dir / str(cf))
                if not cf_path.is_file() or cf_path.stat().st_size == 0:
                    errors.append(f"Engine hook coverage file missing or empty: {cf}")
                else:
                    # Cross-check coverage JSON identity consistency against engine result
                    try:
                        cd = json.loads(cf_path.read_text(encoding="utf-8"))
                        if isinstance(cd, dict):
                            if cd.get("build_id") and cd.get("build_id") != data.get("build_id"):
                                errors.append(
                                    f"Coverage file {cf} build_id ({cd.get('build_id')!r}) != engine result build_id ({data.get('build_id')!r})"
                                )
                            if cd.get("run_id") and cd.get("run_id") != data.get("run_id"):
                                errors.append(
                                    f"Coverage file {cf} run_id ({cd.get('run_id')!r}) != engine result run_id ({data.get('run_id')!r})"
                                )
                            if nonce_val and cd.get("run_nonce") and cd.get("run_nonce") != nonce_val:
                                errors.append(
                                    f"Coverage file {cf} run_nonce ({cd.get('run_nonce')!r}) != engine result run_nonce ({nonce_val!r})"
                                )
                    except json.JSONDecodeError:
                        errors.append(f"Engine hook coverage file is malformed JSON: {cf}")

    plat_str = str(data.get("platform") or "").lower()
    is_mobile_platform = plat_str.startswith(("android-", "ios-"))
    gate_mode_raw = data.get("gate_mode")
    gate_mode = str(gate_mode_raw).strip().lower() if isinstance(gate_mode_raw, str) and gate_mode_raw.strip() else "release"
    if gate_mode_raw is not None and gate_mode not in VALID_GATE_MODES:
        errors.append(f"Invalid gate_mode: {gate_mode_raw!r} (expected one of {sorted(VALID_GATE_MODES)})")

    engine_route, route_errs = _resolve_verified_engine_route(data, game_toml_path)
    errors.extend(route_errs)
    expected_mandatory_gates = set(MANDATORY_UNIVERSAL_GATES)
    if engine_route != "engine_native":
        expected_mandatory_gates |= MANDATORY_PCRECOMP_GATES

    if release_ready is True:
        if gate_mode in ("bootstrap", "functional"):
            errors.append(f"release_ready cannot be true when gate_mode={gate_mode!r}")
        if test_kind in ("bootstrap", "synthetic"):
            errors.append(f"release_ready cannot be true when test_kind={test_kind!r}")
        if any_fail or any_not_run:
            errors.append("release_ready cannot be true when any gate is FAIL or NOT_RUN")
        if not is_valid_non_trivial_sha256(art_sha):
            errors.append("release_ready cannot be true without a valid non-zero 64-hex 'artifact_sha256'")
        if not is_engine_hook:
            missing_rel = sorted((expected_mandatory_gates | {"L0.3_media", "L0.5_mobile_ux_contract"}) - seen_ids)
            if missing_rel:
                errors.append(f"release_ready=true missing mandatory release gate(s): {missing_rel}")
            for mg in sorted(expected_mandatory_gates):
                if mg in gate_status_map and gate_status_map[mg] != "PASS":
                    errors.append(f"release_ready=true requires mandatory gate '{mg}' == PASS, got {gate_status_map[mg]!r}")
            if is_mobile_platform and gate_status_map.get("L0.5_mobile_ux_contract") != "PASS":
                errors.append("release_ready=true on mobile target requires 'L0.5_mobile_ux_contract' == PASS")
        if is_mobile_platform and test_kind != "device":
            errors.append(
                f"release_ready cannot be true for mobile target platform {plat_str!r} unless test_kind='device'"
            )
        if test_kind == "device" or is_mobile_platform:
            for dev_gate in ("device_install", "device_runtime", "device_lifecycle"):
                if gate_status_map.get(dev_gate) != "PASS":
                    errors.append(
                        f"release_ready=true on device/mobile target requires PASS gate '{dev_gate}'"
                    )
        pkg_inspect_for_ev: dict | None = None
        if is_mobile_platform and not is_engine_hook and base_dir is None:
            errors.append(
                f"release_ready=true on mobile target {plat_str!r} requires base_dir containing 'mobile_ux_contract.json'"
            )
        if is_mobile_platform and not is_engine_hook and base_dir is not None:
            mux_p = base_dir / "mobile_ux_contract.json"
            if not mux_p.is_file():
                errors.append(
                    f"release_ready=true on mobile target {plat_str!r} requires evidence file 'mobile_ux_contract.json' verifying target platform COMPILE_LINK_VERIFIED"
                )
            else:
                try:
                    mux_raw = json.loads(mux_p.read_text(encoding="utf-8"))
                except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
                    errors.append(f"invalid mobile_ux_contract.json: {exc}")
                    mux_raw = None
                if mux_raw is not None and not isinstance(mux_raw, dict):
                    errors.append("invalid mobile_ux_contract.json: root payload must be a JSON object")
                    mux_raw = None
                if mux_raw is not None:
                    mux_doc = mux_raw.get("mobile_ux", {})
                    if not isinstance(mux_doc, dict):
                        errors.append("invalid mobile_ux_contract.json: 'mobile_ux' must be a JSON object")
                        mux_doc = {}
                    if mux_doc.get("build_inputs_id") != data.get("build_id"):
                        errors.append(
                            f"mobile_ux_contract.json build_inputs_id ({mux_doc.get('build_inputs_id')!r}) != result build_id ({data.get('build_id')!r})"
                        )
                    tiers = mux_doc.get("verification_tiers", {})
                    tier_key = "android_target_build" if plat_str.startswith("android-") else "ios_target_build"
                    tb = tiers.get(tier_key) if isinstance(tiers, dict) else None
                    tb_st = tb.get("status") if isinstance(tb, dict) else None
                    tb_sha = tb.get("artifact_sha256") if isinstance(tb, dict) else None
                    tb_scope = tb.get("link_scope") if isinstance(tb, dict) else None
                    if tb_scope == "minimal_bridge_probe":
                        errors.append(
                            f"release_ready=true on mobile target {plat_str!r} rejects {tier_key}.link_scope == 'minimal_bridge_probe' "
                            f"(minimal toolchain probe cannot substitute for full_engine_target link)"
                        )
                    if tb_st != "COMPILE_LINK_VERIFIED" or not is_valid_non_trivial_sha256(tb_sha):
                        errors.append(
                            f"release_ready=true on mobile target {plat_str!r} requires {tier_key}.status == 'COMPILE_LINK_VERIFIED' "
                            f"with valid artifact_sha256 (got status={tb_st!r}; host probes cannot substitute for target build)"
                        )
                    elif is_valid_non_trivial_sha256(art_sha):
                        tb_sha_norm = str(tb_sha).strip().lower()
                        art_sha_norm = str(art_sha).strip().lower()
                        eff_pkg_path = artifact_path
                        if eff_pkg_path is None:
                            raw_pkg = data.get("artifact_path") or (tb.get("package_path") if isinstance(tb, dict) else None)
                            if isinstance(raw_pkg, str) and raw_pkg.strip():
                                cand_pkg = Path(raw_pkg) if Path(raw_pkg).is_absolute() else (base_dir / raw_pkg)
                                if cand_pkg.exists():
                                    eff_pkg_path = cand_pkg

                        if require_formal_signed_release and eff_pkg_path is None:
                            errors.append(
                                f"formal mobile release approval on {plat_str!r} requires an on-disk package artifact_path"
                            )

                        pkg_inspect: dict | None = None
                        if eff_pkg_path is not None:
                            if not eff_pkg_path.is_file():
                                errors.append(f"release artifact_path is not a regular file on disk: {eff_pkg_path}")
                            else:
                                disk_pkg_sha = sha256_file(eff_pkg_path)
                                if disk_pkg_sha != art_sha_norm:
                                    errors.append(
                                        f"on-disk release artifact SHA-256 ({disk_pkg_sha}) != result artifact_sha256 ({art_sha_norm})"
                                    )
                                pkg_inspect = inspect_target_binary_artifact(
                                    eff_pkg_path,
                                    plat_str,
                                    codesign_verifier=codesign_verifier,
                                )
                                pkg_inspect_for_ev = pkg_inspect
                                if not pkg_inspect.get("valid"):
                                    errors.append(
                                        f"on-disk release artifact failed target binary/package inspection: {pkg_inspect.get('error')}"
                                    )

                        # T01: Common explicit invalid/rejected signature check across ALL iOS artifact identity branches
                        is_explicit_bad_ios_sig = False
                        if plat_str.startswith("ios-"):
                            rec_sig_st = str((tb.get("signature_verification_status") if isinstance(tb, dict) else "") or "")
                            if pkg_inspect is not None and pkg_inspect.get("valid") and _is_explicitly_invalid_ios_signature(pkg_inspect):
                                is_explicit_bad_ios_sig = True
                                errors.append(
                                    f"iOS release IPA ({art_sha_norm[:16]}…) carries an invalid, placeholder, or rejected "
                                    f"LC_CODE_SIGNATURE ({pkg_inspect.get('signature_verification_status')}: "
                                    f"{pkg_inspect.get('signature_detail')}; "
                                    f"codesign_tool={pkg_inspect.get('codesign_tool_verified')})"
                                )
                            elif pkg_inspect is None and rec_sig_st in (
                                "INVALID_SIGNATURE_STRUCTURE",
                                "INVALID_CODEDIRECTORY_HASH",
                                "INVALID_CODESIGN_TOOL_REJECTED",
                            ):
                                is_explicit_bad_ios_sig = True
                                errors.append(
                                    f"iOS target build record declares invalid signature_verification_status={rec_sig_st!r}"
                                )

                        # T03: Unified formal signed iOS device release eligibility (shared by build_identity.py & package_ios_ipa.sh)
                        if require_formal_signed_release and plat_str.startswith("ios-") and pkg_inspect is not None and pkg_inspect.get("valid"):
                            if pkg_inspect.get("container_kind") != "ios_ipa":
                                errors.append(
                                    f"formal signed iOS device release requires container_kind == 'ios_ipa', "
                                    f"got {pkg_inspect.get('container_kind')!r}"
                                )
                            if not is_explicit_bad_ios_sig:
                                sig_st_now = str(pkg_inspect.get("signature_verification_status") or "")
                                cs_tool_now = str(pkg_inspect.get("codesign_tool_verified") or "NOT_RUN")
                                if pkg_inspect.get("has_code_signature") is not True or sig_st_now == "UNSIGNED":
                                    errors.append(
                                        f"formal signed iOS device release rejects unsigned IPA ({art_sha_norm[:16]}…): "
                                        f"signature_verification_status='UNSIGNED' (unsigned builds are restricted to "
                                        f"internal structural checks or dedicated unsigned self-signing candidate packages)"
                                    )
                                elif (
                                    pkg_inspect.get("embedded_signature_blob_valid") is not True
                                    or pkg_inspect.get("code_directory_hashes_match") is not True
                                    or cs_tool_now != "PASS"
                                    or sig_st_now != "CODESIGN_TOOL_VERIFIED"
                                ):
                                    errors.append(
                                        f"formal signed iOS device release requires trusted Apple codesign verification == 'PASS' "
                                        f"(got signature_verification_status={sig_st_now!r}, codesign_tool_verified={cs_tool_now!r}; "
                                        f"CodeDirectory page-hash consistency without Apple codesign trust verification remains NOT_RUN/pending)"
                                    )

                        sig_lin = (
                            data.get("signing_lineage")
                            if isinstance(data.get("signing_lineage"), dict)
                            else (
                                tb.get("signing_lineage")
                                if isinstance(tb, dict) and isinstance(tb.get("signing_lineage"), dict)
                                else None
                            )
                        )

                        def _check_declared_ios_metadata_consistency(p_insp: dict) -> None:
                            pkg_m = {str(k): str(v).strip().lower() for k, v in (p_insp.get("member_digests") or {}).items()}
                            p_inv = str(p_insp.get("macho_unsigned_invariant_sha256") or "").strip().lower()
                            p_txt = str(p_insp.get("macho_text_section_sha256") or "").strip().lower()
                            rec_inv = str((tb.get("macho_unsigned_invariant_sha256") if isinstance(tb, dict) else None) or "").strip().lower()
                            rec_txt = str((tb.get("macho_text_section_sha256") if isinstance(tb, dict) else None) or "").strip().lower()
                            if is_valid_non_trivial_sha256(rec_inv) and p_inv and rec_inv != p_inv:
                                errors.append(
                                    f"packaged Mach-O invariant ({p_inv}) diverges from {tier_key}.macho_unsigned_invariant_sha256 ({rec_inv})"
                                )
                            if is_valid_non_trivial_sha256(rec_txt) and p_txt and rec_txt != p_txt:
                                errors.append(
                                    f"packaged Mach-O __text digest ({p_txt}) diverges from {tier_key}.macho_text_section_sha256 ({rec_txt})"
                                )
                            if sig_lin is not None:
                                lin_sig = str(sig_lin.get("signed_executable_sha256") or "").strip().lower()
                                lin_inv = str(sig_lin.get("macho_unsigned_invariant_sha256") or "").strip().lower()
                                lin_txt = str(sig_lin.get("macho_text_section_sha256") or "").strip().lower()
                                if lin_sig and lin_sig not in pkg_m.values():
                                    errors.append(
                                        f"signing_lineage.signed_executable_sha256 ({lin_sig}) does not match packaged executable ({pkg_m})"
                                    )
                                if lin_inv and p_inv and lin_inv != p_inv:
                                    errors.append(
                                        f"signing_lineage.macho_unsigned_invariant_sha256 ({lin_inv}) != packaged Mach-O invariant ({p_inv})"
                                    )
                                if lin_txt and p_txt and lin_txt != p_txt:
                                    errors.append(
                                        f"signing_lineage.macho_text_section_sha256 ({lin_txt}) != packaged Mach-O __text ({p_txt})"
                                    )

                        if tb_sha_norm == art_sha_norm:
                            rec_members = tb.get("member_digests") if isinstance(tb, dict) else None
                            if pkg_inspect is not None and pkg_inspect.get("valid"):
                                if isinstance(rec_members, dict) and rec_members:
                                    norm_rec = {str(k): str(v).strip().lower() for k, v in rec_members.items()}
                                    norm_pkg = {str(k): str(v).strip().lower() for k, v in (pkg_inspect.get("member_digests") or {}).items()}
                                    if norm_rec != norm_pkg:
                                        errors.append(
                                            f"packaged member digests {norm_pkg} diverge from {tier_key}.member_digests {norm_rec}"
                                        )
                                if plat_str.startswith("ios-"):
                                    _check_declared_ios_metadata_consistency(pkg_inspect)
                        else:
                            if pkg_inspect is None or not pkg_inspect.get("valid"):
                                errors.append(
                                    f"mobile_ux_contract.json {tier_key}.artifact_sha256 ({tb_sha_norm}) != result artifact_sha256 "
                                    f"({art_sha_norm}) without a verifiable on-disk APK/IPA package proving member containment or signing lineage"
                                )
                            elif plat_str.startswith("android-"):
                                if pkg_inspect.get("container_kind") != "android_apk":
                                    errors.append(
                                        f"Android target build SHA ({tb_sha_norm}) != release artifact SHA ({art_sha_norm}), "
                                        f"and release artifact is {pkg_inspect.get('container_kind')!r} instead of 'android_apk'"
                                    )
                                else:
                                    pkg_members = {
                                        str(k): str(v).strip().lower()
                                        for k, v in (pkg_inspect.get("member_digests") or {}).items()
                                    }
                                    art_name = str(tb.get("artifact_name") or "").strip() if isinstance(tb, dict) else ""
                                    matched_members = [
                                        k for k, v in pkg_members.items()
                                        if v == tb_sha_norm and (not art_name or k.endswith("/" + art_name) or k == art_name)
                                    ]
                                    if not matched_members:
                                        errors.append(
                                            f"Android release APK ({art_sha_norm[:16]}…) does not contain verified target library "
                                            f"sha256={tb_sha_norm} (expected name={art_name or '*.so'}, packaged={pkg_members})"
                                        )
                            else:
                                if pkg_inspect.get("container_kind") != "ios_ipa":
                                    errors.append(
                                        f"iOS target build SHA ({tb_sha_norm}) != release artifact SHA ({art_sha_norm}), "
                                        f"and release artifact is {pkg_inspect.get('container_kind')!r} instead of 'ios_ipa'"
                                    )
                                else:
                                    pkg_members = {
                                        str(k): str(v).strip().lower()
                                        for k, v in (pkg_inspect.get("member_digests") or {}).items()
                                    }
                                    if tb_sha_norm in pkg_members.values():
                                        _check_declared_ios_metadata_consistency(pkg_inspect)
                                    elif not is_explicit_bad_ios_sig:
                                        tb_text_sha = str(
                                            (tb.get("macho_text_section_sha256") if isinstance(tb, dict) else None)
                                            or ""
                                        ).strip().lower()
                                        tb_inv_sha = str(
                                            (tb.get("macho_unsigned_invariant_sha256") if isinstance(tb, dict) else None)
                                            or ""
                                        ).strip().lower()
                                        if not is_valid_non_trivial_sha256(tb_inv_sha):
                                            cand_unsig_paths: list[str] = []
                                            if isinstance(tb, dict) and isinstance(tb.get("artifact_path"), str):
                                                cand_unsig_paths.append(tb["artifact_path"])
                                            if sig_lin and isinstance(sig_lin.get("unsigned_executable_path"), str):
                                                cand_unsig_paths.append(sig_lin["unsigned_executable_path"])
                                            proj_base = game_toml_path.resolve().parent if (game_toml_path and game_toml_path.is_file()) else None
                                            for up_raw in cand_unsig_paths:
                                                raw_p = Path(up_raw)
                                                cand_files = (
                                                    [raw_p]
                                                    if raw_p.is_absolute()
                                                    else [
                                                        (base_dir or Path(".")) / raw_p,
                                                        *([proj_base / raw_p] if proj_base is not None else []),
                                                    ]
                                                )
                                                resolved_up: Path | None = None
                                                for cf in cand_files:
                                                    if cf.is_file():
                                                        resolved_up = cf
                                                        break
                                                if resolved_up is None:
                                                    continue
                                                # Security order (T02): verify on-disk reference SHA-256 == tb_sha_norm BEFORE inspecting invariant
                                                if sha256_file(resolved_up).lower() != tb_sha_norm:
                                                    continue
                                                u_insp = inspect_target_binary_artifact(
                                                    resolved_up,
                                                    plat_str,
                                                    codesign_verifier=codesign_verifier,
                                                )
                                                if not u_insp.get("valid"):
                                                    errors.append(
                                                        f"on-disk target reference artifact ({resolved_up.name}) failed {plat_str!r} "
                                                        f"binary inspection: {u_insp.get('error')}"
                                                    )
                                                    break
                                                u_txt = str(u_insp.get("macho_text_section_sha256") or "").strip().lower()
                                                if is_valid_non_trivial_sha256(tb_text_sha) and u_txt and tb_text_sha != u_txt:
                                                    errors.append(
                                                        f"on-disk target reference artifact __text ({u_txt}) != "
                                                        f"{tier_key}.macho_text_section_sha256 ({tb_text_sha})"
                                                    )
                                                    break
                                                tb_inv_sha = str(u_insp.get("macho_unsigned_invariant_sha256") or "").strip().lower()
                                                if not is_valid_non_trivial_sha256(tb_text_sha):
                                                    tb_text_sha = u_txt
                                                break
                                        claimed_lin_inv = (
                                            str(sig_lin.get("macho_unsigned_invariant_sha256") or "").strip().lower()
                                            if sig_lin
                                            else ""
                                        )
                                        claimed_lin_txt = (
                                            str(sig_lin.get("macho_text_section_sha256") or "").strip().lower()
                                            if sig_lin
                                            else ""
                                        )
                                        pkg_text_sha = str(pkg_inspect.get("macho_text_section_sha256") or "").strip().lower()
                                        pkg_inv_sha = str(pkg_inspect.get("macho_unsigned_invariant_sha256") or "").strip().lower()
                                        unsig_sha = str(sig_lin.get("unsigned_executable_sha256") or "").strip().lower() if sig_lin else ""
                                        sig_sha = str(sig_lin.get("signed_executable_sha256") or "").strip().lower() if sig_lin else ""
                                        sig_valid = (
                                            pkg_inspect.get("has_code_signature") is True
                                            and pkg_inspect.get("embedded_signature_blob_valid") is True
                                            and pkg_inspect.get("code_directory_hashes_match") is True
                                            and pkg_inspect.get("codesign_tool_verified") != "FAIL"
                                        )
                                        inv_match = (
                                            is_valid_non_trivial_sha256(tb_inv_sha)
                                            and tb_inv_sha == pkg_inv_sha
                                            and (not claimed_lin_inv or claimed_lin_inv == tb_inv_sha)
                                            and (not is_valid_non_trivial_sha256(tb_text_sha) or tb_text_sha == pkg_text_sha)
                                            and (not claimed_lin_txt or claimed_lin_txt == pkg_text_sha)
                                        )
                                        signed_ok = (
                                            sig_valid
                                            and inv_match
                                            and unsig_sha == tb_sha_norm
                                            and sig_sha in pkg_members.values()
                                        )
                                        if not signed_ok:
                                            errors.append(
                                                f"iOS release IPA ({art_sha_norm[:16]}…) fails full unsigned-content signing lineage "
                                                f"against verified target build sha256={tb_sha_norm} "
                                                f"(sig_status={pkg_inspect.get('signature_verification_status')}, "
                                                f"target_invariant={tb_inv_sha or 'MISSING'}, "
                                                f"packaged_invariant={pkg_inv_sha or 'MISSING'}, packaged={pkg_members})"
                                            )

        errors.extend(
            _validate_bound_device_evidence_identity(
                data,
                base_dir=base_dir,
                plat_str=plat_str,
                art_sha=art_sha,
                nonce_val=nonce_val,
                pkg_inspect=pkg_inspect_for_ev,
                require_release=True,
                require_complete_device_evidence=(require_formal_signed_release and is_mobile_platform and not is_engine_hook),
                allow_host_fixture_evidence=allow_host_fixture_evidence,
            )
        )

    if require_release_ready:
        if any_fail or any_not_run:
            errors.append("Strict verification failed: one or more gates are FAIL or NOT_RUN")
        if not is_engine_hook:
            missing_strict = sorted((expected_mandatory_gates | {"L0.3_media", "L0.5_mobile_ux_contract"}) - seen_ids)
            if missing_strict:
                errors.append(f"Strict verification missing mandatory gate(s): {missing_strict}")
            if is_mobile_platform and gate_status_map.get("L0.5_mobile_ux_contract") != "PASS":
                errors.append("Strict verification on mobile target requires 'L0.5_mobile_ux_contract' == PASS")
        for gid in sorted(expected_mandatory_gates):
            if gid in gate_status_map and gate_status_map[gid] != "PASS":
                errors.append(f"Strict verification requires mandatory gate '{gid}' == PASS, got {gate_status_map[gid]!r}")
        if test_kind == "bootstrap" or gate_mode in ("bootstrap", "functional"):
            errors.append(f"Non-release run (test_kind={test_kind!r}, gate_mode={gate_mode!r}) cannot pass strict release verification")
        if test_kind == "synthetic" and not allow_synthetic_pass:
            errors.append("Synthetic test_kind requires --allow-synthetic (never release_ready)")
        if test_kind in ("game", "device") and release_ready is not True:
            errors.append("Strict game/device verification requires release_ready == true (with valid artifact_sha256)")
        if require_formal_signed_release and release_ready is not True:
            errors.append("formal release approval requires release_ready == true")

    return errors


def evaluate_formal_release_eligibility(
    *,
    artifact_path: Path,
    result_json_path: Path,
    expected_platform: str,
    game_toml_path: Path | None = None,
    project_root: Path | None = None,
    codesign_verifier: Callable[[Path], tuple[str, str]] | None = None,
    allow_host_fixture_evidence: bool = False,
) -> dict:
    """Unified formal release eligibility evaluator shared by build_identity.py, package_ios_ipa.sh & verify_engine_apk.py."""
    if not artifact_path.is_file():
        raise ValueError(f"artifact not found: {artifact_path}")
    if not result_json_path.is_file():
        raise ValueError(f"release result.json not found: {result_json_path}")

    art_resolved = artifact_path.resolve()
    res_resolved = result_json_path.resolve()
    art_sha = sha256_file(art_resolved)
    data = json.loads(res_resolved.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"release result.json must be a JSON object: {res_resolved}")

    inferred_proj: Path | None = project_root.resolve() if project_root else None
    if inferred_proj is None and game_toml_path and game_toml_path.is_file():
        cand_root = game_toml_path.resolve().parent
        if (cand_root / "config/project.json").is_file() or (cand_root / "ports").is_dir() or (cand_root / "src").is_dir():
            inferred_proj = cand_root
    if inferred_proj is None:
        res_parts = res_resolved.parents
        if len(res_parts) >= 4 and res_parts[1].name == "evidence" and res_parts[3].name == "re_out":
            cand_root = res_parts[4] if len(res_parts) >= 5 else None
            if cand_root and (cand_root / "game.toml").is_file():
                inferred_proj = cand_root

    live_bid: str | None = None
    eff_gt = game_toml_path
    if inferred_proj is not None and (
        (inferred_proj / "game.toml").is_file() or (inferred_proj / "config/project.json").is_file()
    ):
        if eff_gt is None and (inferred_proj / "game.toml").is_file():
            eff_gt = inferred_proj / "game.toml"
        gid_hint = ""
        if eff_gt and eff_gt.is_file():
            try:
                gid_hint = str(tomllib.loads(eff_gt.read_text(encoding="utf-8")).get("game_id") or "").strip()
            except Exception:
                gid_hint = ""
        if not gid_hint and (inferred_proj / "config/project.json").is_file():
            try:
                gid_hint = str(
                    json.loads((inferred_proj / "config/project.json").read_text(encoding="utf-8")).get("game_id") or ""
                ).strip()
            except Exception:
                gid_hint = ""
        eff_funcs: Path | None = None
        for cand_f in (
            res_resolved.parent / "functions.json",
            *([(inferred_proj / "re_out" / gid_hint / "functions.json")] if gid_hint else []),
            inferred_proj / "re_out/functions.json",
        ):
            if cand_f.is_file():
                eff_funcs = cand_f
                break
        eff_mods: Path | None = None
        for cand_m in (
            res_resolved.parent / "modules.json",
            *([(inferred_proj / "re_out" / gid_hint / "modules.json")] if gid_hint else []),
            inferred_proj / "re_out/modules.json",
        ):
            if cand_m.is_file():
                eff_mods = cand_m
                break
        live_bid = str(
            compute_build_id(
                game_toml=eff_gt if (eff_gt and eff_gt.is_file()) else None,
                project_json=(inferred_proj / "config/project.json") if (inferred_proj / "config/project.json").is_file() else None,
                modules_json=eff_mods,
                toolchain_lock_json=(res_resolved.parent / "toolchain.lock.json")
                if (res_resolved.parent / "toolchain.lock.json").is_file()
                else (
                    (inferred_proj / "config/toolchain.lock.json")
                    if (inferred_proj / "config/toolchain.lock.json").is_file()
                    else None
                ),
                functions_json=eff_funcs,
                project_root=inferred_proj,
            )["build_inputs_id"]
        )

    plat_l = expected_platform.strip().lower()
    is_mobile = plat_l.startswith(("android-", "ios-"))
    pkg_inspect: dict | None = None
    if is_mobile:
        pkg_inspect = inspect_target_binary_artifact(
            art_resolved,
            expected_platform,
            codesign_verifier=codesign_verifier,
        )

    errs = validate_gate_result_dict(
        data,
        is_engine_hook=False,
        require_release_ready=True,
        require_formal_signed_release=True,
        allow_synthetic_pass=False,
        allow_host_fixture_evidence=allow_host_fixture_evidence,
        base_dir=res_resolved.parent,
        expected_build_id=live_bid,
        expected_platform=expected_platform,
        expected_artifact_sha256=art_sha,
        game_toml_path=eff_gt,
        artifact_path=art_resolved,
        codesign_verifier=codesign_verifier,
    )
    if data.get("release_ready") is not True and "approve-release requires release_ready == true" not in errs:
        if "formal release approval requires release_ready == true" not in errs:
            errs.append("formal release approval requires release_ready == true")

    gates_list = data.get("gates") if isinstance(data.get("gates"), list) else []
    gmap = {str(g.get("id")): str(g.get("status")) for g in gates_list if isinstance(g, dict)}
    dev_status_pass = (
        data.get("test_kind") == "device"
        and data.get("release_ready") is True
        and all(gmap.get(dg) == "PASS" for dg in MANDATORY_MOBILE_DEVICE_GATES)
    )
    dev_ev_errs: list[str] = []
    dev_ev_meta: dict = {"verified_gates": [], "scopes_seen": [], "device_anon_id": None, "contains_host_fixture": False}
    if is_mobile:
        dev_ev_errs, dev_ev_meta = validate_mobile_device_gate_evidence(
            data,
            base_dir=res_resolved.parent,
            plat_str=plat_l,
            art_sha=art_sha,
            nonce_val=data.get("run_nonce"),
            pkg_inspect=pkg_inspect,
            allow_host_fixture_evidence=allow_host_fixture_evidence,
        )
    contains_host_fixture = bool(dev_ev_meta.get("contains_host_fixture"))
    # True physical device verification requires zero device-evidence errors AND physical_device scope (never host fixture!)
    dev_gates_ok = dev_status_pass and (not is_mobile or (len(dev_ev_errs) == 0 and not contains_host_fixture))
    fixture_schema_verified = len(errs) == 0 and contains_host_fixture and allow_host_fixture_evidence
    # Host test-double fixture evidence can NEVER grant formal release_approved=True (Requirement 4)
    formal_release_approved = len(errs) == 0 and not contains_host_fixture

    sig_st = str((pkg_inspect or {}).get("signature_verification_status") or ("NOT_APPLICABLE" if not plat_l.startswith("ios-") else "UNKNOWN"))
    sig_tier = str((pkg_inspect or {}).get("signature_tier") or ("NOT_APPLICABLE" if not plat_l.startswith("ios-") else "UNKNOWN"))
    cs_tool = str((pkg_inspect or {}).get("codesign_tool_verified") or "NOT_RUN")

    if formal_release_approved:
        distribution_stage = "approved_release"
        verification_scope = "approved_formal_release"
    elif fixture_schema_verified:
        distribution_stage = "host_fixture_verified_not_for_release"
        verification_scope = "host_test_double_fixture_only"
    elif plat_l.startswith("ios-"):
        if pkg_inspect is None or not pkg_inspect.get("valid") or _is_explicitly_invalid_ios_signature(pkg_inspect):
            distribution_stage = "rejected_invalid_signature_or_package"
            verification_scope = "rejected_formal_release"
        elif sig_st == "UNSIGNED":
            distribution_stage = "unsigned_pending_signature_candidate"
            verification_scope = "unsigned_build_not_eligible_for_formal_signed_release"
        elif sig_st == "CODEDIRECTORY_HASH_VERIFIED_NO_TRUST_TOOL" or cs_tool != "PASS":
            distribution_stage = "structural_lineage_verified_pending_trust_tool"
            verification_scope = "codedirectory_hash_only_trust_tool_not_run"
        elif not dev_status_pass:
            distribution_stage = "signed_verified_pending_device_gates"
            verification_scope = "codesign_verified_device_runtime_not_run"
        elif dev_ev_errs or contains_host_fixture:
            distribution_stage = "rejected_missing_or_invalid_device_evidence"
            verification_scope = "rejected_formal_release"
        else:
            distribution_stage = "rejected_identity_or_evidence_mismatch"
            verification_scope = "rejected_formal_release"
    elif plat_l.startswith("android-") and (dev_ev_errs or contains_host_fixture):
        distribution_stage = "rejected_missing_or_invalid_device_evidence"
        verification_scope = "rejected_formal_release"
    else:
        distribution_stage = "rejected_formal_release"
        verification_scope = "rejected_formal_release"

    return {
        "release_approved": formal_release_approved,
        "release_ready": formal_release_approved,
        "fixture_schema_verified": fixture_schema_verified,
        "platform": expected_platform,
        "artifact_path": str(art_resolved),
        "artifact_sha256": art_sha,
        "build_inputs_id": live_bid or data.get("build_id"),
        "run_id": data.get("run_id"),
        "distribution_stage": distribution_stage,
        "verification_scope": verification_scope,
        "signature_verification_status": sig_st,
        "signature_tier": sig_tier,
        "codesign_tool_verified": cs_tool,
        "device_gates_verified": dev_gates_ok,
        "device_evidence_summary": dev_ev_meta,
        "macho_unsigned_invariant_sha256": (pkg_inspect or {}).get("macho_unsigned_invariant_sha256"),
        "package_inspection": pkg_inspect,
        "errors": errs,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_mod = sub.add_parser("modules", help="Inspect PE32 module(s) and write deterministic modules.json")
    p_mod.add_argument("pe_files", nargs="+", type=Path, help="Read-only PE32 .exe/.dll path(s)")
    p_mod.add_argument("--functions", type=Path, help="Optional functions.json for single-module catalog binding")
    p_mod.add_argument("--mapped-base", help="Optional hex mapped base override for single-module mode (e.g. 0x10000000)")
    p_mod.add_argument("--out", type=Path, required=True, help="Output modules.json path")

    p_lock = sub.add_parser("lock", help="Generate deterministic toolchain.lock.json")
    p_lock.add_argument("--project-root", type=Path, default=Path.cwd())
    p_lock.add_argument("--hub-root", type=Path)
    p_lock.add_argument("--out", type=Path, required=True)

    p_bid = sub.add_parser("build-id", help="Compute deterministic timestamp-free build_inputs_id / build_id")
    p_bid.add_argument("--game-toml", type=Path)
    p_bid.add_argument("--project-json", type=Path)
    p_bid.add_argument("--modules-json", type=Path)
    p_bid.add_argument("--toolchain-lock", type=Path)
    p_bid.add_argument("--functions-json", type=Path)
    p_bid.add_argument("--project-root", type=Path)
    p_bid.add_argument("--artifact", type=Path, help="Optional built executable/package for separate artifact_sha256")
    p_bid.add_argument("--print-only", action="store_true", help="Print bare build_id string to stdout")
    p_bid.add_argument("--json-out", type=Path)

    p_val = sub.add_parser("validate-result", help="Validate structured gate result JSON")
    p_val.add_argument("result_json", type=Path)
    p_val.add_argument("--engine-hook", action="store_true", help="Enforce engine hook required gates & coverage files")
    p_val.add_argument("--strict", action="store_true", help="Require zero FAIL/NOT_RUN gates and mandatory PASS")
    p_val.add_argument("--allow-synthetic", action="store_true", help="Allow test_kind=synthetic in --strict mode (with release_ready=false)")
    p_val.add_argument("--base-dir", type=Path, help="Base directory for relative evidence_files")
    p_val.add_argument("--expected-build-id", help="Expected build_id / build_inputs_id for this run")
    p_val.add_argument("--expected-run-id", help="Expected run_id for this run")
    p_val.add_argument("--expected-nonce", help="Expected per-run cryptographic nonce")
    p_val.add_argument("--expected-platform", help="Expected platform identifier (e.g. darwin-arm64, linux-x86_64)")
    p_val.add_argument("--expected-artifact-sha256", help="Expected 64-hex SHA-256 of the actual built artifact")
    p_val.add_argument("--artifact", type=Path, help="Optional built package/binary path for target-to-release member lineage inspection")
    p_val.add_argument("--game-toml", type=Path, help="Authoritative game.toml for capability-derived NOT_APPLICABLE verification")

    p_app = sub.add_parser("approve-release", help="Approve a built artifact for formal release against its same-artifact release result.json")
    p_app.add_argument("--artifact", type=Path, required=True, help="Actual built executable/APK/IPA/app artifact")
    p_app.add_argument("--result", type=Path, required=True, help="Completed release result.json for this exact artifact")
    p_app.add_argument("--platform", required=True, help="Expected target platform (e.g. darwin-arm64, android-arm64-v8a, ios-arm64)")
    p_app.add_argument("--game-toml", type=Path, help="Optional authoritative game.toml")
    p_app.add_argument("--project-root", type=Path, help="Optional project root to verify live build_inputs_id has not drifted since result.json")
    p_app.add_argument("--json-out", type=Path, help="Optional structured release-eligibility JSON report path")

    args = ap.parse_args()
    try:
        if args.cmd == "modules":
            if len(args.pe_files) > 1 and (args.functions or args.mapped_base):
                raise SystemExit("ERROR: --functions and --mapped-base apply only to single-module invocation")
            mbase = int(args.mapped_base, 16) if args.mapped_base else None
            mods = [
                inspect_pe32_module(pe, mapped_base=mbase, functions_json=args.functions)
                for pe in args.pe_files
            ]
            payload = {"schema_version": 2, "module_count": len(mods), "modules": mods}
            args.out.parent.mkdir(parents=True, exist_ok=True)
            args.out.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
            print(f"ok    build_identity modules: {len(mods)} PE32 module(s) -> {args.out}")
            return 0

        if args.cmd == "lock":
            payload = build_toolchain_lock(args.project_root.resolve(), args.hub_root.resolve() if args.hub_root else None)
            args.out.parent.mkdir(parents=True, exist_ok=True)
            args.out.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
            print(
                f"ok    build_identity lock: compiler='{payload['compiler_id']}', "
                f"exec_inputs={len(payload['execution_input_digests'])} -> {args.out}"
            )
            return 0

        if args.cmd == "build-id":
            res = compute_build_id(
                game_toml=args.game_toml,
                project_json=args.project_json,
                modules_json=args.modules_json,
                toolchain_lock_json=args.toolchain_lock,
                functions_json=args.functions_json,
                project_root=args.project_root.resolve() if args.project_root else None,
                artifact_path=args.artifact,
            )
            if args.json_out:
                args.json_out.parent.mkdir(parents=True, exist_ok=True)
                args.json_out.write_text(json.dumps(res, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
            if args.print_only:
                print(res["build_id"])
            else:
                print(f"ok    build_identity build-id: {res['build_id']} (inputs={res['inputs_included']})")
            return 0

        if args.cmd == "validate-result":
            data = json.loads(args.result_json.read_text(encoding="utf-8"))
            base_dir = args.base_dir.resolve() if args.base_dir else args.result_json.resolve().parent
            errs = validate_gate_result_dict(
                data,
                is_engine_hook=args.engine_hook,
                require_release_ready=args.strict,
                allow_synthetic_pass=args.allow_synthetic,
                base_dir=base_dir,
                expected_build_id=args.expected_build_id,
                expected_run_id=args.expected_run_id,
                expected_nonce=args.expected_nonce,
                expected_platform=args.expected_platform,
                expected_artifact_sha256=args.expected_artifact_sha256,
                game_toml_path=args.game_toml,
                artifact_path=args.artifact.resolve() if args.artifact else None,
            )
            if errs:
                for e in errs:
                    print(f"FAIL: {args.result_json}: {e}", file=sys.stderr)
                return 1
            print(
                f"ok    validate-result[{data.get('test_kind')}]: "
                f"{len(data.get('gates', []))} gate(s), release_ready={data.get('release_ready')}"
            )
            return 0

        if args.cmd == "approve-release":
            if not args.artifact.is_file():
                raise SystemExit(f"FAIL: artifact not found: {args.artifact}")
            if not args.result.is_file():
                raise SystemExit(f"FAIL: release result.json not found: {args.result}")
            rep = evaluate_formal_release_eligibility(
                artifact_path=args.artifact,
                result_json_path=args.result,
                expected_platform=args.platform,
                game_toml_path=args.game_toml,
                project_root=args.project_root,
            )
            if args.json_out:
                args.json_out.parent.mkdir(parents=True, exist_ok=True)
                args.json_out.write_text(json.dumps(rep, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
            if not rep["release_approved"]:
                for e in rep["errors"]:
                    print(
                        f"FAIL: approve-release ({args.artifact}) [stage={rep['distribution_stage']}]: {e}",
                        file=sys.stderr,
                    )
                return 1
            print(
                f"ok    approve-release[{args.platform}]: artifact={args.artifact.name} "
                f"sha256={rep['artifact_sha256']} sig={rep['signature_verification_status']} run_id={rep['run_id']}"
            )
            return 0
    except (ValueError, OSError, json.JSONDecodeError, tomllib.TOMLDecodeError) as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
