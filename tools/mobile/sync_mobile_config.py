#!/usr/bin/env python3
"""Single-source-of-truth mobile & desktop UX configuration generator/verifier (v2.1.1 / T06.3).

Reads `<project_root>/game.toml` and deterministically generates (or `--verify` checks zero drift):
  1. `config/generated_ux_config.h` — C/ObjC header consumed identically by:
       - `src/<slug>_runtime/games/gp_game_config.c`
       - `ports/android/android_entry.c`
       - `ports/ios/Launcher.m`
  2. `ports/android/app/src/main/res/values/gp_ux_generated.xml` — Android resource values
     for swipe bindings, 9-action quick-bar key bindings, and honest capability flags.
  3. Synchronizes optional `original_ja_exe`, `save_subpath`, `save_roots`, `save_root_files`, and `archive_encoding`
     into `ports/android/app/src/main/assets/profiles/<game_id>.json` and
     `ports/ios/Resources/gp_profile.json` without clobbering populated `files` manifests.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import sys
import tomllib
import unicodedata

# Must match hle_quick_action_t in tools/pcrecomp/runtime/win32hle/win32hle.h
ACTION_NAME_TO_ID: dict[str, int] = {
    "none": 0,
    "auto": 1,
    "skip": 2,
    "skip_toggle": 2,
    "confirm": 3,
    "context_menu": 4,
    "menu": 4,
    "rmb": 4,
    "save": 5,
    "load": 6,
    "return_title": 7,
    "title": 7,
    "quit_game": 8,
    "quit": 8,
    "settings": 10,
    "options": 10,
    "config": 10,
}

ACTION_ID_TO_LABEL_ZH: dict[int, str] = {
    0: "无操作",
    1: "自动播放",
    2: "快进切换",
    3: "确认推进",
    4: "右键菜单",
    5: "存档界面",
    6: "读档界面",
    7: "返回标题",
    8: "退出游戏",
    10: "设置界面",
}

CANONICAL_9_ACTIONS = [
    "auto",
    "skip",
    "confirm",
    "context_menu",
    "save",
    "load",
    "settings",
    "return_title",
    "quit_game",
]


def _esc_c_str(s: str) -> str:
    out: list[str] = []
    for ch in s:
        code = ord(ch)
        if ch == "\\":
            out.append("\\\\")
        elif ch == '"':
            out.append('\\"')
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\t":
            out.append("\\t")
        elif code < 32 or code == 127:
            out.append(f"\\{code:03o}")
        else:
            out.append(ch)
    return "".join(out)


def _esc_xml_str(s: str) -> str:
    out: list[str] = []
    for idx, ch in enumerate(s):
        if idx == 0 and ch in ("@", "?"):
            out.append("\\" + ch)
        elif ch == "\\":
            out.append("\\\\")
        elif ch == "'":
            out.append("\\'")
        elif ch == '"':
            out.append('\\"')
        elif ch == "&":
            out.append("&amp;")
        elif ch == "<":
            out.append("&lt;")
        elif ch == ">":
            out.append("&gt;")
        else:
            out.append(ch)
    return "".join(out)


def resolve_action_id(raw: object, default_id: int) -> int:
    if isinstance(raw, int) and raw in ACTION_ID_TO_LABEL_ZH:
        return raw
    if isinstance(raw, str):
        key = raw.strip().lower()
        if key in ACTION_NAME_TO_ID:
            return ACTION_NAME_TO_ID[key]
        if key.isdigit() and int(key) in ACTION_ID_TO_LABEL_ZH:
            return int(key)
        raise ValueError(f"Unknown quick/swipe action {raw!r} (valid: {sorted(ACTION_NAME_TO_ID)})")
    return default_id


def parse_ux_model(game_toml_data: dict, project_root: Path) -> dict:
    game_id = str(game_toml_data.get("game_id") or "").strip()
    save_subpath = str(game_toml_data.get("save_subpath") or "Save").replace("\\", "/").strip("/") or "Save"

    caps = game_toml_data.get("capabilities") or {}
    launcher = game_toml_data.get("launcher") or {}
    touch = game_toml_data.get("touch") or {}
    qb = game_toml_data.get("quick_bar") or {}
    sb = game_toml_data.get("save_backup") or {}

    has_mobile_ports = (project_root / "ports/android").is_dir() or (project_root / "ports/ios").is_dir()
    has_mobile_launcher = bool(caps.get("has_mobile_launcher", has_mobile_ports))
    dialogue_font_scale = bool(caps.get("dialogue_font_scale", False))
    gdi_dialogue_scale = bool(caps.get("gdi_dialogue_scale", dialogue_font_scale))
    gdi_min_h = int(caps.get("gdi_dialogue_min_px", 16))
    gdi_max_h = int(caps.get("gdi_dialogue_max_px", 42))
    urgent_save_flush = bool(caps.get("urgent_save_flush", False))

    declared_actions = qb.get("actions")
    if isinstance(declared_actions, list) and declared_actions:
        active_set = {str(a).strip().lower() for a in declared_actions}
    else:
        active_set = set(CANONICAL_9_ACTIONS)

    def _qa_cap(cap_key: str, action_name: str) -> bool:
        if cap_key in caps:
            return bool(caps[cap_key])
        return action_name in active_set

    swipe_left_id = resolve_action_id(touch.get("swipe_left_action", "save"), 5)
    swipe_right_id = resolve_action_id(touch.get("swipe_right_action", "load"), 6)

    raw_roots = sb.get("save_roots")
    if isinstance(raw_roots, list) and raw_roots:
        save_roots = [str(x).replace("\\", "/").strip("/") for x in raw_roots if str(x).strip("/")]
    else:
        save_roots = [save_subpath]

    raw_root_files = sb.get("save_root_files", sb.get("config_files", []))
    save_root_files = [str(x).strip() for x in (raw_root_files or []) if str(x).strip()]
    archive_encoding = str(sb.get("archive_encoding", launcher.get("archive_encoding", "auto"))).strip() or "auto"

    original = launcher.get("original_ja_exe", "")
    if not isinstance(original, str):
        raise ValueError("launcher.original_ja_exe must be a filename or an empty string")
    original = unicodedata.normalize("NFC", original)
    primary = unicodedata.normalize("NFC", str((game_toml_data.get("entry") or {}).get("exe_name", "")))
    if original and (original.strip() != original or len(original) <= 4 or not original.lower().endswith(".exe")
                     or any(c in '/\\:*?"<>|' or unicodedata.category(c) == "Cc" for c in original)
                     or not primary or primary.casefold() == original.casefold()):
        raise ValueError("launcher.original_ja_exe must be a separate .exe in the game folder")
    return {
        "original_ja_exe": original,
        "entry_exe": primary,
        "game_id": game_id,
        "save_subpath": save_subpath,
        "show_quick_bar_default": bool(launcher.get("show_quick_bar_default", True)),
        "swipe_left_action": swipe_left_id,
        "swipe_right_action": swipe_right_id,
        "swipe_left_label": ACTION_ID_TO_LABEL_ZH.get(swipe_left_id, "自定义操作"),
        "swipe_right_label": ACTION_ID_TO_LABEL_ZH.get(swipe_right_id, "自定义操作"),
        "auto_key": str(qb.get("auto_key") or "A"),
        "skip_key": str(qb.get("skip_key") or "Left Ctrl"),
        "confirm_key": str(qb.get("confirm_key") or "Return"),
        "save_key": str(qb.get("save_key") or "S"),
        "load_key": str(qb.get("load_key") or "L"),
        "settings_key": str(qb.get("settings_key") or "O"),
        "return_title_key": str(qb.get("return_title_key") or "T"),
        "has_mobile_launcher": has_mobile_launcher,
        "dialogue_font_scale": dialogue_font_scale,
        "gdi_dialogue_scale": gdi_dialogue_scale,
        "gdi_min_h": gdi_min_h,
        "gdi_max_h": gdi_max_h,
        "urgent_save_flush": urgent_save_flush,
        "qa_auto": _qa_cap("qa_auto", "auto"),
        "qa_skip": _qa_cap("qa_skip", "skip"),
        "qa_confirm": _qa_cap("qa_confirm", "confirm"),
        "qa_context_menu": _qa_cap("qa_context_menu", "context_menu"),
        "qa_save": _qa_cap("qa_save", "save"),
        "qa_load": _qa_cap("qa_load", "load"),
        "qa_settings": _qa_cap("qa_settings", "settings"),
        "qa_return_title": _qa_cap("qa_return_title", "return_title"),
        "qa_quit_game": _qa_cap("qa_quit_game", "quit_game"),
        "save_roots": save_roots,
        "save_root_files": save_root_files,
        "archive_encoding": archive_encoding,
    }


def render_generated_ux_header(m: dict) -> str:
    b = lambda v: 1 if v else 0
    return f"""/* Auto-generated from game.toml by tools/mobile/sync_mobile_config.py — DO NOT EDIT BY HAND. */
#ifndef GP_GENERATED_UX_CONFIG_H
#define GP_GENERATED_UX_CONFIG_H 1

#define GP_UX_SHOW_QUICK_BAR_DEFAULT {b(m['show_quick_bar_default'])}
#define GP_UX_SWIPE_LEFT_ACTION      {m['swipe_left_action']}
#define GP_UX_SWIPE_RIGHT_ACTION     {m['swipe_right_action']}
#define GP_UX_AUTO_KEY               "{_esc_c_str(m['auto_key'])}"
#define GP_UX_SKIP_KEY               "{_esc_c_str(m['skip_key'])}"
#define GP_UX_CONFIRM_KEY            "{_esc_c_str(m['confirm_key'])}"
#define GP_UX_SAVE_KEY               "{_esc_c_str(m['save_key'])}"
#define GP_UX_LOAD_KEY               "{_esc_c_str(m['load_key'])}"
#define GP_UX_SETTINGS_KEY           "{_esc_c_str(m['settings_key'])}"
#define GP_UX_RETURN_TITLE_KEY       "{_esc_c_str(m['return_title_key'])}"

#define GP_CAP_HAS_MOBILE_LAUNCHER   {b(m['has_mobile_launcher'])}
#define GP_CAP_DIALOGUE_FONT_SCALE   {b(m['dialogue_font_scale'])}
#define GP_CAP_GDI_DIALOGUE_SCALE    {b(m['gdi_dialogue_scale'])}
#define GP_CAP_GDI_DIALOGUE_MIN_PX   {m['gdi_min_h']}
#define GP_CAP_GDI_DIALOGUE_MAX_PX   {m['gdi_max_h']}
#define GP_CAP_URGENT_SAVE_FLUSH     {b(m['urgent_save_flush'])}
#define GP_CAP_QA_AUTO               {b(m['qa_auto'])}
#define GP_CAP_QA_SKIP               {b(m['qa_skip'])}
#define GP_CAP_QA_CONFIRM            {b(m['qa_confirm'])}
#define GP_CAP_QA_CONTEXT_MENU       {b(m['qa_context_menu'])}
#define GP_CAP_QA_SAVE               {b(m['qa_save'])}
#define GP_CAP_QA_LOAD               {b(m['qa_load'])}
#define GP_CAP_QA_SETTINGS           {b(m['qa_settings'])}
#define GP_CAP_QA_RETURN_TITLE       {b(m['qa_return_title'])}
#define GP_CAP_QA_QUIT_GAME          {b(m['qa_quit_game'])}

#ifdef WIN32HLE_H
static inline void gp_apply_generated_ux_config(void)
{{
    int sc = 0;
    hle_present_set_swipe_actions(GP_UX_SWIPE_LEFT_ACTION, GP_UX_SWIPE_RIGHT_ACTION);
    if ((sc = hle_present_scancode_from_name(GP_UX_AUTO_KEY)) > 0)
        hle_present_set_quick_scancode(HLE_QA_AUTO, sc);
    if ((sc = hle_present_scancode_from_name(GP_UX_SKIP_KEY)) > 0)
        hle_present_set_quick_scancode(HLE_QA_SKIP_TOGGLE, sc);
    if ((sc = hle_present_scancode_from_name(GP_UX_CONFIRM_KEY)) > 0)
        hle_present_set_quick_scancode(HLE_QA_CONFIRM, sc);
    if ((sc = hle_present_scancode_from_name(GP_UX_SAVE_KEY)) > 0)
        hle_present_set_quick_scancode(HLE_QA_SAVE, sc);
    if ((sc = hle_present_scancode_from_name(GP_UX_LOAD_KEY)) > 0)
        hle_present_set_quick_scancode(HLE_QA_LOAD, sc);
    if ((sc = hle_present_scancode_from_name(GP_UX_SETTINGS_KEY)) > 0)
        hle_present_set_quick_scancode(HLE_QA_SETTINGS, sc);
    if ((sc = hle_present_scancode_from_name(GP_UX_RETURN_TITLE_KEY)) > 0)
        hle_present_set_quick_scancode(HLE_QA_RETURN_TITLE, sc);

    hle_present_set_action_supported(HLE_QA_AUTO, GP_CAP_QA_AUTO);
    hle_present_set_action_supported(HLE_QA_SKIP_TOGGLE, GP_CAP_QA_SKIP);
    hle_present_set_action_supported(HLE_QA_CONFIRM, GP_CAP_QA_CONFIRM);
    hle_present_set_action_supported(HLE_QA_CONTEXT_MENU, GP_CAP_QA_CONTEXT_MENU);
    hle_present_set_action_supported(HLE_QA_SAVE, GP_CAP_QA_SAVE);
    hle_present_set_action_supported(HLE_QA_LOAD, GP_CAP_QA_LOAD);
    hle_present_set_action_supported(HLE_QA_SETTINGS, GP_CAP_QA_SETTINGS);
    hle_present_set_action_supported(HLE_QA_RETURN_TITLE, GP_CAP_QA_RETURN_TITLE);
    hle_present_set_action_supported(HLE_QA_QUIT_GAME, GP_CAP_QA_QUIT_GAME);

    if (GP_CAP_DIALOGUE_FONT_SCALE && GP_CAP_GDI_DIALOGUE_SCALE) {{
        hle_gdi_enable_dialogue_scale(1, GP_CAP_GDI_DIALOGUE_MIN_PX, GP_CAP_GDI_DIALOGUE_MAX_PX);
    }}
}}
#endif /* WIN32HLE_H */

#endif /* GP_GENERATED_UX_CONFIG_H */
"""


def render_generated_android_xml(m: dict) -> str:
    b = lambda v: 1 if v else 0
    qb_bool = "true" if m["show_quick_bar_default"] else "false"
    return f"""<?xml version="1.0" encoding="utf-8"?>
<!-- Auto-generated from game.toml by tools/mobile/sync_mobile_config.py — DO NOT EDIT BY HAND. -->
<resources>
    <bool name="gp_show_quick_bar_default">{qb_bool}</bool>
    <integer name="gp_swipe_left_action">{m['swipe_left_action']}</integer>
    <integer name="gp_swipe_right_action">{m['swipe_right_action']}</integer>
    <string name="gp_swipe_left_label">{_esc_xml_str(m['swipe_left_label'])}</string>
    <string name="gp_swipe_right_label">{_esc_xml_str(m['swipe_right_label'])}</string>
    <string name="gp_qa_auto_key">{_esc_xml_str(m['auto_key'])}</string>
    <string name="gp_qa_skip_key">{_esc_xml_str(m['skip_key'])}</string>
    <string name="gp_qa_confirm_key">{_esc_xml_str(m['confirm_key'])}</string>
    <string name="gp_qa_save_key">{_esc_xml_str(m['save_key'])}</string>
    <string name="gp_qa_load_key">{_esc_xml_str(m['load_key'])}</string>
    <string name="gp_qa_settings_key">{_esc_xml_str(m['settings_key'])}</string>
    <string name="gp_qa_title_key">{_esc_xml_str(m['return_title_key'])}</string>
    <integer name="gp_cap_dialogue_font_scale">{b(m['dialogue_font_scale'])}</integer>
    <integer name="gp_cap_urgent_save_flush">{b(m['urgent_save_flush'])}</integer>
    <integer name="gp_cap_qa_auto">{b(m['qa_auto'])}</integer>
    <integer name="gp_cap_qa_skip">{b(m['qa_skip'])}</integer>
    <integer name="gp_cap_qa_confirm">{b(m['qa_confirm'])}</integer>
    <integer name="gp_cap_qa_context_menu">{b(m['qa_context_menu'])}</integer>
    <integer name="gp_cap_qa_save">{b(m['qa_save'])}</integer>
    <integer name="gp_cap_qa_load">{b(m['qa_load'])}</integer>
    <integer name="gp_cap_qa_settings">{b(m['qa_settings'])}</integer>
    <integer name="gp_cap_qa_return_title">{b(m['qa_return_title'])}</integer>
    <integer name="gp_cap_qa_quit_game">{b(m['qa_quit_game'])}</integer>
</resources>
"""


def _updated_profile_json(profile_path: Path, m: dict, entry_pins: dict) -> str | None:
    if not profile_path.is_file():
        if m["original_ja_exe"]:
            raise ValueError(f"Missing dual-entry profile: {profile_path}")
        return None
    raw_text = profile_path.read_text(encoding="utf-8")
    doc = json.loads(raw_text)
    original = m["original_ja_exe"]
    if original:
        # Only allow opt-in entries pinned by the existing import contract. Never guess from filenames.
        if (unicodedata.normalize("NFC", str(doc.get("entry_exe", ""))) != m["entry_exe"]
                or not isinstance(doc.get("files"), list)):
            raise ValueError(f"{profile_path}: dual-entry profile does not match entry.exe_name")
        for name in (m["entry_exe"], original):
            rows = [row for row in doc["files"] if isinstance(row, dict) and isinstance(row.get("name"), str)
                    and unicodedata.normalize("NFC", row["name"]).casefold() == name.casefold()]
            if (len(rows) != 1 or unicodedata.normalize("NFC", rows[0]["name"]) != name
                    or type(rows[0].get("bytes")) is not int or rows[0]["bytes"] <= 0
                    or not isinstance(rows[0].get("sha256"), str)
                    or not re.fullmatch("[0-9a-fA-F]{64}", rows[0]["sha256"])
                    or (name == m["entry_exe"] and rows[0].get("required", True) is not True)):
                raise ValueError(f"{profile_path}: pin one unambiguous size/SHA-256 row for {name!r}; primary must be required")
            pin = (rows[0]["bytes"], rows[0]["sha256"].lower())
            if entry_pins.setdefault(name, pin) != pin:
                raise ValueError(f"{profile_path}: inconsistent mobile entry pin for {name!r}")
    want_enc = m["archive_encoding"] if (m["archive_encoding"] and m["archive_encoding"].lower() != "auto") else None
    cur_enc_raw = doc.get("archive_encoding")
    cur_enc = str(cur_enc_raw).strip() if (isinstance(cur_enc_raw, str) and cur_enc_raw.strip().lower() != "auto") else None
    if (
        doc.get("save_subpath") == m["save_subpath"]
        and doc.get("save_roots") == m["save_roots"]
        and doc.get("save_root_files") == m["save_root_files"]
        and cur_enc == want_enc
        and doc.get("original_ja_exe", "") == original
    ):
        # Preserve exact user formatting / trailing newline when semantic fields already match
        return raw_text
    if original:
        doc["original_ja_exe"] = original
    else:
        doc.pop("original_ja_exe", None)
    doc["save_subpath"] = m["save_subpath"]
    doc["save_roots"] = m["save_roots"]
    doc["save_root_files"] = m["save_root_files"]
    if want_enc is not None:
        doc["archive_encoding"] = want_enc
    else:
        doc.pop("archive_encoding", None)
    return json.dumps(doc, indent=2, ensure_ascii=False) + "\n"


def sync_project(project_root: Path, *, verify_only: bool = False) -> tuple[bool, list[str]]:
    gt_path = project_root / "game.toml"
    if not gt_path.is_file():
        return False, [f"Missing authoritative game.toml at {gt_path}"]

    gt_data = tomllib.loads(gt_path.read_text(encoding="utf-8"))
    model = parse_ux_model(gt_data, project_root)

    entry_pins: dict[str, tuple[int, str]] = {}
    expected_files: dict[Path, str] = {
        project_root / "config/generated_ux_config.h": render_generated_ux_header(model),
    }
    if (project_root / "ports/android").is_dir():
        expected_files[project_root / "ports/android/app/src/main/res/values/gp_ux_generated.xml"] = (
            render_generated_android_xml(model)
        )
        and_prof = project_root / f"ports/android/app/src/main/assets/profiles/{model['game_id']}.json"
        upd_and = _updated_profile_json(and_prof, model, entry_pins)
        if upd_and is not None:
            expected_files[and_prof] = upd_and

    if (project_root / "ports/ios").is_dir():
        ios_prof = project_root / "ports/ios/Resources/gp_profile.json"
        upd_ios = _updated_profile_json(ios_prof, model, entry_pins)
        if upd_ios is not None:
            expected_files[ios_prof] = upd_ios

    drifts: list[str] = []
    for path, content in expected_files.items():
        rel = path.relative_to(project_root).as_posix()
        if not path.is_file():
            if verify_only:
                drifts.append(f"Missing generated UX config file: {rel} (run tools/mobile/sync_mobile_config.py)")
            else:
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(content, encoding="utf-8")
        else:
            cur = path.read_text(encoding="utf-8")
            if cur != content:
                if verify_only:
                    drifts.append(
                        f"Generated UX config drifted from game.toml: {rel} (run tools/mobile/sync_mobile_config.py)"
                    )
                else:
                    path.write_text(content, encoding="utf-8")

    return len(drifts) == 0, drifts


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--project-root", type=Path, default=Path.cwd(), help="Target Galgame port project root")
    ap.add_argument("--verify", action="store_true", help="Fail closed if generated files are missing or out of sync")
    args = ap.parse_args()

    root = args.project_root.resolve()
    try:
        ok, drifts = sync_project(root, verify_only=args.verify)
    except (ValueError, OSError, json.JSONDecodeError, tomllib.TOMLDecodeError) as exc:
        print(f"FAIL: sync_mobile_config: {exc}", file=sys.stderr)
        return 1

    if not ok:
        for d in drifts:
            print(f"FAIL: {d}", file=sys.stderr)
        return 1

    mode_str = "verified zero drift" if args.verify else "synchronized generated UX config"
    print(f"ok    sync_mobile_config: {mode_str} from {root / 'game.toml'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
