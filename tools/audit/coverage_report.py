#!/usr/bin/env python3
"""Merge and strictly validate runtime function-entry coverage with trap audit & catalog.

Enforces fail-closed data contracts across catalog, coverage, trap report, modules, and waivers (v2.0.1):
  - Rejects empty JSON, unknown schema versions, wrong target names, missing or mismatched
    build_id / run_id / run_nonce (never backfilling expected_build_id into artifacts that
    omitted build_id unless --allow-legacy-import is explicitly used for offline analysis),
    duplicate catalog/trap/executed entries, negative or non-integer counts, unknown VAs
    outside the function catalog, inconsistent executed_functions vs executed_vas/call_counts,
    and recorded runtime unknown_entry_hits.
  - Rejects legacy function-wide `audited_functions` waivers by default (unless --allow-legacy-import
    is explicitly passed for offline historical analysis).
  - Strictly validates `audited_unreachable_sites`: non-zero 64-hex `module_sha256` (cross-checked
    against `modules.json` when provided or when `--strict-waivers` is enabled), valid hex `site_rva`,
    `mapped_base + site_rva == site_va`, function span `[func_va, func_va + size)` membership, and
    trap-site correspondence.
  - Separates three distinct risk metrics:
      1. entered_functions_with_traps : executed entry of a function containing a trap site
      2. trap_site_hits               : actual runtime execution of a trap instruction
      3. audited_unreachable_sites    : control-flow-verified dead-block waivers
  - Computes associated function span bytes via non-overlapping interval union (never claiming
    true instruction/branch coverage).
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

KNOWN_SCHEMA_VERSIONS = {1, 2}
RE_HEX_VA = re.compile(r"^0[xX][0-9A-Fa-f]{1,8}$")
RE_SUB_FN = re.compile(r"^sub_([0-9A-Fa-f]{8})$")
RE_HEX64 = re.compile(r"^[0-9a-f]{64}$")


class ContractError(ValueError):
    """Raised when an audit/coverage artifact violates the strict data contract."""


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as fp:
        while chunk := fp.read(4 * 1024 * 1024):
            h.update(chunk)
    return h.hexdigest()


def load_json_strict(p: Path) -> object:
    if not p.is_file():
        raise ContractError(f"File not found: {p}")
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ContractError(f"Malformed JSON in {p}: {exc}") from exc


def check_schema_version(obj: dict, src: Path, *, require_v2: bool = False) -> None:
    if require_v2:
        sv = obj.get("schema_version")
        if isinstance(sv, bool) or sv != 2:
            raise ContractError(f"{src}: strict mode requires schema_version == 2, got {sv!r}")
        return
    if "schema_version" in obj:
        sv = obj["schema_version"]
        if isinstance(sv, bool) or not isinstance(sv, int) or sv not in KNOWN_SCHEMA_VERSIONS:
            raise ContractError(
                f"{src}: unsupported schema_version {sv!r} (supported: {sorted(KNOWN_SCHEMA_VERSIONS)})"
            )


def require_nonneg_int(val: object, field: str, src: Path, *, min_value: int = 0) -> int:
    if isinstance(val, bool) or not isinstance(val, int) or val < min_value:
        raise ContractError(f"{src}: field '{field}' must be an integer >= {min_value}, got {val!r}")
    return val


def parse_hex_va_str(raw: object, field: str, src: Path, *, allow_zero: bool = False) -> str:
    if not isinstance(raw, str) or not RE_HEX_VA.fullmatch(raw.strip()):
        raise ContractError(f"{src}: field '{field}' must be a 32-bit hex string '0x...', got {raw!r}")
    val = int(raw.strip(), 16)
    lo = 0 if allow_zero else 1
    if not (lo <= val <= 0xFFFFFFFF):
        raise ContractError(f"{src}: field '{field}' out of valid 32-bit range: {raw!r}")
    return f"0x{val:08X}"


def normalize_catalog_va(entry: object, idx: int, src: Path) -> str:
    if not isinstance(entry, dict):
        raise ContractError(f"{src}: catalog entry #{idx} must be an object, got {type(entry).__name__}")
    val: int | None = None
    for key in ("address", "va"):
        if key in entry:
            v = parse_hex_va_str(entry[key], f"functions[{idx}].{key}", src)
            iv = int(v, 16)
            if val is not None and val != iv:
                raise ContractError(f"{src}: catalog entry #{idx} has conflicting 'address' and 'va'")
            val = iv
    if "address_int" in entry:
        iv = require_nonneg_int(entry["address_int"], f"functions[{idx}].address_int", src, min_value=1)
        if iv > 0xFFFFFFFF:
            raise ContractError(f"{src}: functions[{idx}].address_int exceeds 32-bit VA space: {iv}")
        if val is not None and val != iv:
            raise ContractError(f"{src}: catalog entry #{idx} has conflicting hex VA and address_int")
        val = iv
    if val is None:
        raise ContractError(f"{src}: catalog entry #{idx} missing 'address', 'va', or 'address_int'")
    return f"0x{val:08X}"


def load_funcs_catalog(functions_json: Path) -> tuple[dict[str, dict], str | None, str | None]:
    raw = load_json_strict(functions_json)
    catalog_build_id: str | None = None
    catalog_mod_sha: str | None = None
    if isinstance(raw, dict):
        check_schema_version(raw, functions_json)
        if "build_id" in raw and raw["build_id"] is not None:
            if not isinstance(raw["build_id"], str) or not raw["build_id"].strip():
                raise ContractError(f"{functions_json}: 'build_id' must be a non-empty string")
            catalog_build_id = raw["build_id"].strip()
        if "module_sha256" in raw and raw["module_sha256"] is not None:
            ms = str(raw["module_sha256"]).strip().lower()
            if not RE_HEX64.fullmatch(ms) or ms == ("0" * 64):
                raise ContractError(f"{functions_json}: invalid 'module_sha256'")
            catalog_mod_sha = ms
        items = raw.get("functions")
        if not isinstance(items, list):
            raise ContractError(f"{functions_json}: dictionary catalog must contain a 'functions' list")
    elif isinstance(raw, list):
        items = raw
    else:
        raise ContractError(f"{functions_json}: expected list or dict with 'functions' list")

    if not items:
        raise ContractError(f"{functions_json}: function catalog cannot be empty")

    funcs: dict[str, dict] = {}
    for idx, f in enumerate(items):
        va = normalize_catalog_va(f, idx, functions_json)
        if va in funcs:
            raise ContractError(f"{functions_json}: duplicate function entry {va} in catalog")
        if "size" in f and f["size"] is not None:
            require_nonneg_int(f["size"], f"functions[{idx}].size", functions_json, min_value=0)
        if "num_instructions" in f and f["num_instructions"] is not None:
            require_nonneg_int(f["num_instructions"], f"functions[{idx}].num_instructions", functions_json, min_value=0)
        funcs[va] = f
    return funcs, catalog_build_id, catalog_mod_sha


def load_modules_index(modules_json: Path, functions_json: Path | None = None) -> dict[str, dict]:
    raw = load_json_strict(modules_json)
    if not isinstance(raw, dict) or not isinstance(raw.get("modules"), list) or not raw["modules"]:
        raise ContractError(f"{modules_json}: expected object with non-empty 'modules' list")
    by_sha: dict[str, dict] = {}
    catalog_sha_matches = 0
    want_cat_sha = sha256_file(functions_json) if (functions_json and functions_json.is_file()) else None
    has_any_cat_binding = False
    for idx, m in enumerate(raw["modules"]):
        if not isinstance(m, dict):
            raise ContractError(f"{modules_json}: modules[{idx}] must be an object")
        sha = str(m.get("sha256") or "").strip().lower()
        if not RE_HEX64.fullmatch(sha) or sha == ("0" * 64):
            raise ContractError(f"{modules_json}: modules[{idx}] has invalid sha256 {sha!r}")
        mbase = int(parse_hex_va_str(m.get("mapped_base"), f"modules[{idx}].mapped_base", modules_json), 16)
        vsize = require_nonneg_int(m.get("size_of_image", 0), f"modules[{idx}].size_of_image", modules_json, min_value=1)
        fc = m.get("functions_catalog")
        if isinstance(fc, dict) and fc.get("sha256"):
            has_any_cat_binding = True
            if want_cat_sha and fc.get("sha256") == want_cat_sha:
                catalog_sha_matches += 1
        by_sha[sha] = {
            "module_name": m.get("module_name", f"mod_{idx}"),
            "sha256": sha,
            "mapped_base": mbase,
            "size_of_image": vsize,
        }
    if want_cat_sha and has_any_cat_binding and catalog_sha_matches == 0:
        raise ContractError(
            f"{modules_json}: functions_catalog sha256 does not match '{functions_json}' ({want_cat_sha})"
        )
    return by_sha


def union_span_bytes(intervals: list[tuple[int, int]]) -> int:
    valid = sorted((lo, hi) for lo, hi in intervals if hi > lo)
    if not valid:
        return 0
    total = 0
    cur_lo, cur_hi = valid[0]
    for lo, hi in valid[1:]:
        if lo <= cur_hi:
            if hi > cur_hi:
                cur_hi = hi
        else:
            total += cur_hi - cur_lo
            cur_lo, cur_hi = lo, hi
    total += cur_hi - cur_lo
    return total


def verify_artifact_build_id(
    expected_build_id: str | None,
    candidate_build_id: str | None,
    src: Path,
    *,
    require_build_id: bool,
    allow_legacy_import: bool = False,
) -> str | None:
    """Enforce build_id on runtime/waiver artifacts without silently backfilling missing fields."""
    if (require_build_id or expected_build_id is not None) and not candidate_build_id:
        if not allow_legacy_import:
            raise ContractError(
                f"{src}: missing 'build_id' (cannot backfill expected build_id {expected_build_id!r}; "
                f"pass --allow-legacy-import only for non-release offline analysis)"
            )
        return None
    if expected_build_id and candidate_build_id and expected_build_id != candidate_build_id:
        raise ContractError(
            f"{src}: build_id mismatch ('{candidate_build_id}' != expected '{expected_build_id}')"
        )
    return candidate_build_id


def load_traps_map(traps_path: Path) -> dict[str, dict]:
    raw = load_json_strict(traps_path)
    if not isinstance(raw, list) or not raw:
        raise ContractError(f"{traps_path}: trap report must be a non-empty JSON list")
    traps_by_name: dict[str, dict] = {}
    for idx, r in enumerate(raw):
        if not isinstance(r, dict):
            raise ContractError(f"{traps_path}: entry #{idx} must be an object")
        check_schema_version(r, traps_path)
        target = r.get("target")
        if target is None and isinstance(r.get("gen_dir"), str) and r["gen_dir"].strip():
            target = Path(r["gen_dir"]).parent.name
        if not isinstance(target, str) or not target.strip():
            raise ContractError(f"{traps_path}: entry #{idx} missing valid 'target'")
        key = target.strip()
        if key in traps_by_name:
            raise ContractError(f"{traps_path}: duplicate trap report target '{key}'")
        if "affected_functions" not in r or not isinstance(r["affected_functions"], list):
            raise ContractError(f"{traps_path}: target '{key}' missing 'affected_functions' list")
        traps_by_name[key] = r
    return traps_by_name


def load_waivers_contract(
    waivers_path: Path,
    *,
    expected_target: str | None = None,
    expected_build_id: str | None = None,
    require_build_id: bool = False,
    strict_waivers: bool = False,
    allow_legacy_import: bool = False,
    modules_by_sha: dict[str, dict] | None = None,
) -> tuple[set[str], dict[str, list[dict]], str | None]:
    raw = load_json_strict(waivers_path)
    if not isinstance(raw, dict):
        raise ContractError(f"{waivers_path}: waivers file must be a JSON object")
    check_schema_version(raw, waivers_path, require_v2=strict_waivers)

    w_target = raw.get("target")
    if w_target is not None:
        if not isinstance(w_target, str) or not w_target.strip():
            raise ContractError(f"{waivers_path}: 'target' must be a non-empty string")
        if expected_target and w_target.strip() != expected_target:
            raise ContractError(f"{waivers_path}: waiver target '{w_target}' != '{expected_target}'")
    elif strict_waivers:
        raise ContractError(f"{waivers_path}: strict waivers require explicit 'target'")

    w_bid: str | None = None
    if "build_id" in raw and raw["build_id"] is not None:
        if not isinstance(raw["build_id"], str) or not raw["build_id"].strip():
            raise ContractError(f"{waivers_path}: 'build_id' must be a non-empty string")
        w_bid = raw["build_id"].strip()
    verified_w_bid = verify_artifact_build_id(
        expected_build_id,
        w_bid,
        waivers_path,
        require_build_id=require_build_id or strict_waivers,
        allow_legacy_import=allow_legacy_import,
    )

    has_af = "audited_functions" in raw
    has_sites = "audited_unreachable_sites" in raw
    if not has_af and not has_sites:
        raise ContractError(
            f"{waivers_path}: must contain 'audited_unreachable_sites' (or legacy 'audited_functions' with --allow-legacy-import)"
        )

    if has_af and not allow_legacy_import:
        raise ContractError(
            f"{waivers_path}: legacy function-wide 'audited_functions' waivers are rejected in strict verification; "
            f"migrate to 'audited_unreachable_sites' with verified module_sha256 + site_rva (or pass --allow-legacy-import for offline analysis)"
        )

    if strict_waivers and has_sites and not modules_by_sha:
        raise ContractError(
            f"{waivers_path}: --strict-waivers requires --modules-json to verify module_sha256 and site_rva bounds"
        )

    waived_funcs: set[str] = set()
    audited_sites_by_fn: dict[str, list[dict]] = {}

    if has_af:
        af = raw["audited_functions"]
        if not isinstance(af, dict):
            raise ContractError(f"{waivers_path}: 'audited_functions' must be an object")
        for k, meta in af.items():
            va = parse_hex_va_str(k, f"audited_functions.{k}", waivers_path)
            if va in waived_funcs:
                raise ContractError(f"{waivers_path}: duplicate normalized VA {va} in audited_functions")
            if not isinstance(meta, dict) or not isinstance(meta.get("reason"), str) or not meta["reason"].strip():
                raise ContractError(f"{waivers_path}: audited_functions[{k}] requires non-empty 'reason'")
            waived_funcs.add(va)

    if has_sites:
        sites = raw["audited_unreachable_sites"]
        if not isinstance(sites, list):
            raise ContractError(f"{waivers_path}: 'audited_unreachable_sites' must be a list")
        seen_sites: set[tuple[str, str]] = set()
        for idx, item in enumerate(sites):
            if not isinstance(item, dict):
                raise ContractError(f"{waivers_path}: audited_unreachable_sites[{idx}] must be an object")
            fn_va = parse_hex_va_str(
                item.get("function_va"), f"audited_unreachable_sites[{idx}].function_va", waivers_path
            )
            site_va = parse_hex_va_str(
                item.get("site_va"), f"audited_unreachable_sites[{idx}].site_va", waivers_path
            )
            site_rva = parse_hex_va_str(
                item.get("site_rva"), f"audited_unreachable_sites[{idx}].site_rva", waivers_path
            )
            fn_va_int = int(fn_va, 16)
            site_va_int = int(site_va, 16)
            site_rva_int = int(site_rva, 16)
            if site_va_int <= site_rva_int or ((site_va_int - site_rva_int) & 0xFFFF) != 0:
                raise ContractError(
                    f"{waivers_path}: audited_unreachable_sites[{idx}] inconsistent site_va ({site_va}) vs site_rva ({site_rva})"
                )
            if site_va_int < fn_va_int:
                raise ContractError(
                    f"{waivers_path}: audited_unreachable_sites[{idx}] site_va ({site_va}) precedes function_va ({fn_va})"
                )

            raw_sha = item.get("module_sha256")
            mod_sha = raw_sha.strip().lower() if isinstance(raw_sha, str) else ""
            if not RE_HEX64.fullmatch(mod_sha) or mod_sha == ("0" * 64):
                raise ContractError(
                    f"{waivers_path}: audited_unreachable_sites[{idx}].module_sha256 must be a non-zero 64-char hex digest"
                )
            if modules_by_sha is not None:
                if mod_sha not in modules_by_sha:
                    raise ContractError(
                        f"{waivers_path}: audited_unreachable_sites[{idx}].module_sha256 ({mod_sha}) does not match any verified module in modules.json"
                    )
                mod_meta = modules_by_sha[mod_sha]
                mbase = mod_meta["mapped_base"]
                msize = mod_meta["size_of_image"]
                if mbase + site_rva_int != site_va_int:
                    raise ContractError(
                        f"{waivers_path}: audited_unreachable_sites[{idx}] mapped_base(0x{mbase:08X}) + site_rva({site_rva}) != site_va({site_va})"
                    )
                if not (0 < site_rva_int < msize):
                    raise ContractError(
                        f"{waivers_path}: audited_unreachable_sites[{idx}] site_rva({site_rva}) outside module image size (0x{msize:X})"
                    )

            basis = item.get("control_flow_basis") or item.get("reason")
            if not isinstance(basis, str) or not basis.strip():
                raise ContractError(
                    f"{waivers_path}: audited_unreachable_sites[{idx}] requires non-empty 'control_flow_basis'"
                )
            pair = (fn_va, site_va)
            if pair in seen_sites:
                raise ContractError(f"{waivers_path}: duplicate audited site {site_va} in {fn_va}")
            seen_sites.add(pair)
            audited_sites_by_fn.setdefault(fn_va, []).append({
                "function_va": fn_va,
                "site_va": site_va,
                "site_rva": site_rva,
                "module_sha256": mod_sha,
                "control_flow_basis": basis.strip(),
            })

    return waived_funcs, audited_sites_by_fn, verified_w_bid


def analyze_target(
    label: str,
    cov_files: list[Path],
    functions_json: Path,
    traps_report: dict | None = None,
    waived_vas: set[str] | None = None,
    audited_sites_by_fn: dict[str, list[dict]] | None = None,
    *,
    expected_build_id: str | None = None,
    require_build_id: bool = False,
    expected_run_id: str | None = None,
    require_run_id: bool = False,
    expected_run_nonce: str | None = None,
    require_v2_schema: bool = False,
    require_complete_counts: bool = False,
    allow_legacy_import: bool = False,
    allow_zero_executed: bool = False,
    modules_by_sha: dict[str, dict] | None = None,
) -> dict:
    if not cov_files:
        raise ContractError(f"Target '{label}': no coverage files supplied")

    funcs, catalog_bid, catalog_mod_sha = load_funcs_catalog(functions_json)
    if catalog_bid is not None and expected_build_id is not None and catalog_bid != expected_build_id:
        raise ContractError(
            f"{functions_json}: catalog build_id '{catalog_bid}' != expected '{expected_build_id}'"
        )
    if catalog_mod_sha is not None and modules_by_sha is not None and catalog_mod_sha not in modules_by_sha:
        raise ContractError(
            f"{functions_json}: catalog module_sha256 '{catalog_mod_sha}' not present in modules.json"
        )
    catalog_count = len(funcs)

    if traps_report is not None:
        t_bid = traps_report.get("build_id")
        if t_bid is not None:
            if not isinstance(t_bid, str) or not t_bid.strip():
                raise ContractError(f"Trap report for '{label}' has invalid build_id")
            if expected_build_id and t_bid.strip() != expected_build_id:
                raise ContractError(f"Trap report build_id '{t_bid.strip()}' != expected '{expected_build_id}'")

    merged_calls: dict[str, int] = {}
    executed_set: set[str] = set()
    trap_site_hits: list[str] = []
    run_ids: list[str] = []
    observed_build_ids: set[str] = set()
    all_build_ids_present = True
    all_counts_complete = True

    for cf in cov_files:
        d = load_json_strict(cf)
        if not isinstance(d, dict) or not d:
            raise ContractError(f"{cf}: coverage artifact must be a non-empty JSON object")
        check_schema_version(d, cf, require_v2=require_v2_schema)

        cov_target = d.get("target")
        if not isinstance(cov_target, str) or not cov_target.strip():
            raise ContractError(f"{cf}: missing required non-empty string field 'target'")
        if cov_target.strip() != label:
            raise ContractError(f"{cf}: coverage target '{cov_target}' does not match requested target '{label}'")

        cov_bid = d.get("build_id")
        if cov_bid is not None:
            if not isinstance(cov_bid, str) or not cov_bid.strip():
                raise ContractError(f"{cf}: 'build_id' must be a non-empty string")
            cov_bid = cov_bid.strip()
        verified_cov_bid = verify_artifact_build_id(
            expected_build_id or catalog_bid,
            cov_bid,
            cf,
            require_build_id=require_build_id,
            allow_legacy_import=allow_legacy_import,
        )
        if verified_cov_bid:
            observed_build_ids.add(verified_cov_bid)
        else:
            all_build_ids_present = False
        if len(observed_build_ids) > 1:
            raise ContractError(f"{cf}: conflicting build_ids across coverage files: {sorted(observed_build_ids)}")

        cov_rid: str | None = None
        if "run_id" in d and d["run_id"] is not None:
            if not isinstance(d["run_id"], str) or not d["run_id"].strip():
                raise ContractError(f"{cf}: 'run_id' must be a non-empty string")
            cov_rid = d["run_id"].strip()
            run_ids.append(cov_rid)
        if (require_run_id or expected_run_id is not None) and not cov_rid:
            raise ContractError(f"{cf}: missing required 'run_id'")
        if expected_run_id is not None and cov_rid != expected_run_id:
            raise ContractError(f"{cf}: run_id mismatch ('{cov_rid}' != expected '{expected_run_id}')")

        if expected_run_nonce is not None:
            cov_nonce = d.get("run_nonce")
            if cov_nonce != expected_run_nonce:
                raise ContractError(f"{cf}: run_nonce mismatch ({cov_nonce!r} != expected {expected_run_nonce!r})")

        for unk_field in ("unknown_entry_hits", "out_of_window_functions"):
            if unk_field in d:
                unk_n = require_nonneg_int(d[unk_field], unk_field, cf, min_value=0)
                if unk_n > 0:
                    raise ContractError(f"{cf}: runtime recorded {unk_n} unknown/out-of-catalog entry hits ({unk_field})")

        file_total = require_nonneg_int(d.get("total_functions"), "total_functions", cf, min_value=1)
        if file_total != catalog_count:
            raise ContractError(
                f"{cf}: total_functions ({file_total}) does not match catalog '{functions_json}' ({catalog_count})"
            )

        file_exec_count = require_nonneg_int(d.get("executed_functions"), "executed_functions", cf, min_value=0)
        if file_exec_count > file_total:
            raise ContractError(
                f"{cf}: executed_functions ({file_exec_count}) exceeds total_functions ({file_total})"
            )

        raw_exec_vas = d.get("executed_vas")
        if not isinstance(raw_exec_vas, list):
            raise ContractError(f"{cf}: missing required list field 'executed_vas'")

        file_exec_set: set[str] = set()
        for idx, raw_va in enumerate(raw_exec_vas):
            va = parse_hex_va_str(raw_va, f"executed_vas[{idx}]", cf)
            if va in file_exec_set:
                raise ContractError(f"{cf}: duplicate VA {va} in 'executed_vas'")
            if va not in funcs:
                raise ContractError(f"{cf}: unknown executed VA {va} not present in function catalog")
            file_exec_set.add(va)

        if len(file_exec_set) != file_exec_count:
            raise ContractError(
                f"{cf}: executed_functions ({file_exec_count}) != len(executed_vas) ({len(file_exec_set)})"
            )
        if not allow_zero_executed and file_exec_count == 0:
            raise ContractError(f"{cf}: zero executed functions recorded (missing runtime execution evidence)")

        executed_set |= file_exec_set

        file_counts: dict[str, int] | None = None
        if "call_counts" in d and d["call_counts"] is not None:
            cc = d["call_counts"]
            if not isinstance(cc, dict):
                raise ContractError(f"{cf}: 'call_counts' must be an object")
            file_counts = {}
            for raw_k, raw_v in cc.items():
                va = parse_hex_va_str(raw_k, f"call_counts.{raw_k}", cf)
                if va in file_counts:
                    raise ContractError(f"{cf}: duplicate normalized VA {va} in 'call_counts'")
                if va not in funcs:
                    raise ContractError(f"{cf}: unknown VA {va} in 'call_counts'")
                cnt = require_nonneg_int(raw_v, f"call_counts[{raw_k}]", cf, min_value=1)
                file_counts[va] = cnt
                merged_calls[va] = merged_calls.get(va, 0) + cnt
            if set(file_counts.keys()) != file_exec_set:
                raise ContractError(f"{cf}: 'call_counts' key set does not match 'executed_vas'")
        else:
            if require_complete_counts:
                raise ContractError(f"{cf}: missing required complete 'call_counts' map")
            all_counts_complete = False

        if "top_hot_functions" in d and d["top_hot_functions"] is not None:
            th = d["top_hot_functions"]
            if not isinstance(th, list):
                raise ContractError(f"{cf}: 'top_hot_functions' must be a list")
            seen_hot: set[str] = set()
            for idx, row in enumerate(th):
                if not isinstance(row, dict):
                    raise ContractError(f"{cf}: top_hot_functions[{idx}] must be an object")
                va = parse_hex_va_str(row.get("va"), f"top_hot_functions[{idx}].va", cf)
                if va in seen_hot:
                    raise ContractError(f"{cf}: duplicate VA {va} in 'top_hot_functions'")
                if va not in file_exec_set:
                    raise ContractError(f"{cf}: top_hot_functions[{idx}] VA {va} is not in 'executed_vas'")
                cnt = require_nonneg_int(row.get("calls"), f"top_hot_functions[{idx}].calls", cf, min_value=1)
                if file_counts is not None and file_counts.get(va) != cnt:
                    raise ContractError(
                        f"{cf}: top_hot_functions[{idx}] calls ({cnt}) != call_counts[{va}] ({file_counts.get(va)})"
                    )
                if file_counts is None:
                    merged_calls[va] = merged_calls.get(va, 0) + cnt
                seen_hot.add(va)

        if "total_calls" in d and d["total_calls"] is not None:
            tot_c = require_nonneg_int(d["total_calls"], "total_calls", cf, min_value=0)
            if file_counts is not None and tot_c != sum(file_counts.values()):
                raise ContractError(
                    f"{cf}: total_calls ({tot_c}) != sum(call_counts) ({sum(file_counts.values())})"
                )

        if "trap_site_hits" in d and d["trap_site_hits"] is not None:
            tsh = d["trap_site_hits"]
            if not isinstance(tsh, list):
                raise ContractError(f"{cf}: 'trap_site_hits' must be a list")
            for idx, item in enumerate(tsh):
                raw_va = item.get("site_va") if isinstance(item, dict) else item
                trap_site_hits.append(parse_hex_va_str(raw_va, f"trap_site_hits[{idx}]", cf))

    if not allow_zero_executed and not executed_set:
        raise ContractError(f"Target '{label}': merged coverage contains zero executed functions")

    verified_build_id = next(iter(observed_build_ids)) if (all_build_ids_present and len(observed_build_ids) == 1) else None

    all_intervals = [
        (int(va, 16), int(va, 16) + int(meta.get("size", 0)))
        for va, meta in funcs.items()
        if int(meta.get("size", 0)) > 0
    ]
    exec_intervals = [
        (int(va, 16), int(va, 16) + int(funcs[va].get("size", 0)))
        for va in executed_set
        if int(funcs[va].get("size", 0)) > 0
    ]
    total_bytes = union_span_bytes(all_intervals)
    exec_bytes = union_span_bytes(exec_intervals)

    waivers_fn = set(waived_vas or set())
    sites_by_fn = dict(audited_sites_by_fn or {})
    for wva in waivers_fn | set(sites_by_fn.keys()):
        if wva not in funcs:
            raise ContractError(f"Target '{label}': waiver references unknown function VA {wva} not in catalog")

    # Verify site_va falls within [func_va, func_va + size) whenever catalog carries size > 0
    for fva, site_rows in sites_by_fn.items():
        f_start = int(fva, 16)
        f_sz = int(funcs[fva].get("size") or 0)
        for row in site_rows:
            s_va = int(row["site_va"], 16)
            if f_sz > 0 and not (f_start <= s_va < f_start + f_sz):
                raise ContractError(
                    f"Target '{label}': waiver site_va {row['site_va']} lies outside function {fva} span [0x{f_start:08X}, 0x{f_start + f_sz:08X})"
                )

    unimpl_funcs: set[str] = set()
    trap_sites_by_fn: dict[str, set[str]] = {}
    if traps_report is not None:
        for idx, fn in enumerate(traps_report.get("affected_functions", [])):
            if not isinstance(fn, str):
                raise ContractError(f"Trap report '{label}': affected_functions[{idx}] must be string")
            m = RE_SUB_FN.fullmatch(fn.strip())
            if m:
                va = f"0x{int(m.group(1), 16):08X}"
            else:
                va = parse_hex_va_str(fn, f"affected_functions[{idx}]", functions_json)
            if va not in funcs:
                raise ContractError(
                    f"Trap report '{label}': affected function {va} ({fn}) does not exist in catalog '{functions_json}'"
                )
            unimpl_funcs.add(va)

        for site in traps_report.get("non_3dnow_sites", []) + traps_report.get("all_sites", []):
            if isinstance(site, dict) and "va" in site and isinstance(site.get("functions"), list):
                sva = f"0x{int(str(site['va']), 16):08X}"
                for fn in site["functions"]:
                    m = RE_SUB_FN.fullmatch(str(fn).strip())
                    if m:
                        fva = f"0x{int(m.group(1), 16):08X}"
                        trap_sites_by_fn.setdefault(fva, set()).add(sva)

    # Verify site-level waivers match known trap sites for that function and cover all of them
    applied_unreachable_sites: list[dict] = []
    for fva, site_rows in sites_by_fn.items():
        waived_site_vas = {r["site_va"] for r in site_rows}
        known_sites = trap_sites_by_fn.get(fva)
        if known_sites is not None:
            unknown_waived = sorted(waived_site_vas - known_sites)
            if unknown_waived:
                raise ContractError(
                    f"Target '{label}': waiver lists site(s) {unknown_waived} not recorded as trap sites in {fva}"
                )
            if known_sites <= waived_site_vas:
                waivers_fn.add(fva)
        elif traps_report is None and site_rows:
            waivers_fn.add(fva)
        if fva in executed_set:
            applied_unreachable_sites.extend(site_rows)

    entered_with_traps = sorted(executed_set & unimpl_funcs)
    entered_waived = sorted(va for va in entered_with_traps if va in waivers_fn)
    entered_unaudited = sorted(va for va in entered_with_traps if va not in waivers_fn)
    unique_trap_hits = sorted(set(trap_site_hits))

    total_counted_calls = sum(merged_calls.values()) or 1
    top_hot = []
    for va, calls in sorted(merged_calls.items(), key=lambda kv: (-kv[1], kv[0]))[:25]:
        meta = funcs.get(va, {})
        top_hot.append({
            "va": va,
            "name": f"sub_{va[2:]}",
            "calls": calls,
            "size_bytes": int(meta.get("size", 0)),
            "num_instructions": int(meta.get("num_instructions", 0)),
            "is_thunk": bool(meta.get("is_thunk", False)),
            "share_of_counted_calls_pct": round(100.0 * calls / total_counted_calls, 2),
        })

    hot_ranking_truncated = (not all_counts_complete) and (len(cov_files) > 1 or len(executed_set) > len(merged_calls))

    return {
        "schema_version": 2,
        "target": label,
        "build_id": verified_build_id,
        "build_id_verified": verified_build_id is not None,
        "functions_catalog_sha256": sha256_file(functions_json),
        "run_ids": run_ids,
        "coverage_granularity": "function_entry_associated_span_union",
        "call_counts_complete": all_counts_complete,
        "hot_ranking_truncated": hot_ranking_truncated,
        "total_functions": catalog_count,
        "executed_functions": len(executed_set),
        "function_coverage_pct": round(100.0 * len(executed_set) / catalog_count, 2) if catalog_count else 0.0,
        "associated_function_span_bytes": exec_bytes,
        "total_catalog_span_bytes": total_bytes,
        "function_span_coverage_pct": round(100.0 * exec_bytes / total_bytes, 2) if total_bytes else 0.0,
        "executed_code_bytes": exec_bytes,
        "total_catalog_bytes": total_bytes,
        "byte_coverage_pct": round(100.0 * exec_bytes / total_bytes, 2) if total_bytes else 0.0,
        "trap_audit_status": "checked" if traps_report is not None else "not_checked",
        "functions_with_traps_total": len(unimpl_funcs),
        "entered_functions_with_traps": entered_with_traps,
        "entered_functions_with_traps_waived": entered_waived,
        "entered_functions_with_traps_unaudited": entered_unaudited,
        "trap_site_hits": unique_trap_hits,
        "audited_unreachable_sites": applied_unreachable_sites,
        "unimpl_funcs_total": len(unimpl_funcs),
        "unimpl_funcs_executed": entered_with_traps,
        "unimpl_funcs_waived": entered_waived,
        "unimpl_funcs_unaudited": entered_unaudited,
        "top_hot_functions": top_hot,
    }


def parse_specs(args: argparse.Namespace) -> list[tuple[str, Path, list[Path]]]:
    specs: list[tuple[str, Path, list[Path]]] = []
    if args.config:
        cfg_path = args.config.resolve()
        base = args.root.resolve() if args.root else cfg_path.parent
        raw = load_json_strict(cfg_path)
        entries = raw["targets"] if isinstance(raw, dict) and "targets" in raw else raw
        if not isinstance(entries, list) or not entries:
            raise ContractError(f"{cfg_path}: expected non-empty list or object with 'targets' list")
        seen_names: set[str] = set()
        for idx, item in enumerate(entries):
            if not isinstance(item, dict):
                raise ContractError(f"{cfg_path}: target entry #{idx} must be an object")

            def _res(p: str) -> Path:
                pp = Path(p)
                return pp if pp.is_absolute() else (base / pp)

            tname = item.get("name")
            if not isinstance(tname, str) or not tname.strip():
                raise ContractError(f"{cfg_path}: target entry #{idx} missing valid 'name'")
            if tname in seen_names:
                raise ContractError(f"{cfg_path}: duplicate target '{tname}'")
            seen_names.add(tname)
            cfiles = item.get("cov_files")
            if not isinstance(cfiles, list) or not cfiles:
                raise ContractError(f"{cfg_path}: target '{tname}' requires non-empty 'cov_files' list")
            specs.append((tname, _res(item["functions_json"]), [_res(c) for c in cfiles]))
    if args.funcs or args.cov:
        if not (args.funcs and args.cov):
            raise SystemExit("ERROR: --funcs and --cov must be provided together")
        name = args.name or args.funcs.parent.name
        specs.append((name, args.funcs, args.cov))
    if not specs:
        raise SystemExit("ERROR: provide --config COVERAGE.json or --funcs + --cov")
    return specs


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--config", type=Path, help="JSON listing targets [{name, functions_json, cov_files:[...]}]")
    ap.add_argument("--root", type=Path, help="Base dir for relative paths in --config")
    ap.add_argument("--name", help="Target label (single-target mode)")
    ap.add_argument("--funcs", type=Path, help="Path to functions.json (single-target mode)")
    ap.add_argument("--cov", nargs="+", type=Path, help="One or more runtime coverage JSONs")
    ap.add_argument("--traps", type=Path, help="Optional audit_traps.json to verify zero trap-function execution")
    ap.add_argument("--waivers", type=Path, help="Optional JSON file with audited dead-block waivers")
    ap.add_argument("--modules-json", type=Path, help="Optional modules.json for module_sha256 & site_rva verification")
    ap.add_argument("--build-id", help="Expected build_id to verify across coverage, traps, and waivers")
    ap.add_argument("--require-build-id", action="store_true", help="Fail if coverage/waiver artifacts omit build_id")
    ap.add_argument("--run-id", help="Expected run_id to verify in coverage JSONs")
    ap.add_argument("--require-run-id", action="store_true", help="Fail if coverage artifacts omit run_id")
    ap.add_argument("--run-nonce", help="Expected per-run cryptographic nonce to verify in coverage JSONs")
    ap.add_argument("--require-v2-schema", action="store_true", help="Require schema_version == 2 in coverage JSONs")
    ap.add_argument("--require-complete-counts", action="store_true", help="Require complete call_counts map in every coverage JSON")
    ap.add_argument("--strict-waivers", action="store_true", help="Enforce schema v2, target, build_id, and modules.json verification on waivers")
    ap.add_argument("--allow-legacy-import", action="store_true", help="Offline analysis only: allow missing build_id or legacy audited_functions")
    ap.add_argument("--allow-zero-executed", action="store_true", help="Allow coverage reports with 0 executed functions")
    ap.add_argument("--allow-unimpl-exec", action="store_true", help="Do not fail if an unaudited trap-containing function executed")
    ap.add_argument("--json-out", type=Path, help="Optional combined output JSON path")
    args = ap.parse_args()

    try:
        traps_by_name = load_traps_map(args.traps) if args.traps else {}
        specs = parse_specs(args)
    except ContractError as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1

    reports = []
    failed = False
    for label, fjson, cfiles in specs:
        if args.traps and label not in traps_by_name:
            print(
                f"FAIL: target '{label}' not found in --traps {args.traps} (available: {sorted(traps_by_name.keys())})",
                file=sys.stderr,
            )
            failed = True
            continue
        try:
            modules_by_sha = (
                load_modules_index(args.modules_json, fjson if len(specs) == 1 else None)
                if args.modules_json
                else None
            )
            waived_vas: set[str] = set()
            audited_sites: dict[str, list[dict]] = {}
            expected_bid = args.build_id
            if args.waivers:
                waived_vas, audited_sites, w_bid = load_waivers_contract(
                    args.waivers,
                    expected_target=label if len(specs) == 1 else None,
                    expected_build_id=expected_bid,
                    require_build_id=args.require_build_id,
                    strict_waivers=args.strict_waivers,
                    allow_legacy_import=args.allow_legacy_import,
                    modules_by_sha=modules_by_sha,
                )
                if expected_bid is None and w_bid is not None:
                    expected_bid = w_bid
            rep = analyze_target(
                label,
                cfiles,
                fjson,
                traps_by_name.get(label),
                waived_vas=waived_vas,
                audited_sites_by_fn=audited_sites,
                expected_build_id=expected_bid,
                require_build_id=args.require_build_id,
                expected_run_id=args.run_id,
                require_run_id=args.require_run_id,
                expected_run_nonce=args.run_nonce,
                require_v2_schema=args.require_v2_schema,
                require_complete_counts=args.require_complete_counts,
                allow_legacy_import=args.allow_legacy_import,
                allow_zero_executed=args.allow_zero_executed,
                modules_by_sha=modules_by_sha,
            )
        except ContractError as exc:
            print(f"FAIL: {exc}", file=sys.stderr)
            failed = True
            continue

        reports.append(rep)
        if label in traps_by_name:
            trap_note = (
                f", entered_funcs_with_traps={len(rep['entered_functions_with_traps'])}/{rep['functions_with_traps_total']}"
                f" (waived={len(rep['entered_functions_with_traps_waived'])},"
                f" unaudited={len(rep['entered_functions_with_traps_unaudited'])},"
                f" trap_site_hits={len(rep['trap_site_hits'])})"
            )
        else:
            trap_note = ", trap_check=NOT_CHECKED"

        trunc_note = " [TRUNCATED_TOP_N]" if rep["hot_ranking_truncated"] else ""
        print(
            f"ok    coverage[{rep['target']}]: "
            f"{rep['executed_functions']}/{rep['total_functions']} funcs ({rep['function_coverage_pct']}%), "
            f"span_union={rep['associated_function_span_bytes']}/{rep['total_catalog_span_bytes']} B "
            f"({rep['function_span_coverage_pct']}%)"
            f"{trap_note}{trunc_note}"
        )
        if rep["top_hot_functions"]:
            print(f"      Top 10 hot functions ({rep['target']}):")
            for h in rep["top_hot_functions"][:10]:
                print(
                    f"        {h['name']}  calls={h['calls']:10d}  size={h['size_bytes']:4d}B  "
                    f"insns={h['num_instructions']:4d}  thunk={int(h['is_thunk'])}"
                )
        if rep["trap_site_hits"] and not args.allow_unimpl_exec:
            print(f"FAIL: runtime hit unimplemented trap site(s) in {label}: {rep['trap_site_hits']}", file=sys.stderr)
            failed = True
        if rep["entered_functions_with_traps_unaudited"] and not args.allow_unimpl_exec:
            print(
                f"FAIL: entered unaudited function(s) containing trap sites in {label}: "
                f"{rep['entered_functions_with_traps_unaudited']}",
                file=sys.stderr,
            )
            failed = True

    if args.json_out and not failed:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(reports, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
