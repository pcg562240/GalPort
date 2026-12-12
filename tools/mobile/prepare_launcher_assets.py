#!/usr/bin/env python3
"""Extract or stage a high-definition (HD) game main visual for the Cute Scrapbook Launcher (v2.1.1 / T07).

Strictly READ-ONLY on `--source-image` and `--game-dir`:
  - Never modifies original game files.
  - Never bundles copyrighted assets inside the universal porting toolkit itself; runs inside
    a target port project (`--project-root`).
  - Verifies true HD pixel dimensions (`>= 800x450` by default; rejects blurry thumbnails unless
    `--allow-low-res` is explicitly passed) and stages a single canonical copy per mobile platform:
      * `ports/android/app/src/main/assets/launcher_hero.<ext>` (removes duplicate `drawable-nodpi` copies)
      * `ports/ios/Resources/launcher_hero@3x.<ext>`
  - Writes `config/launcher_art_manifest.json` (`schema_version = 2`) recording `art_origin`,
    format, dimensions, and exact SHA-256, and synchronizes `config/apk_verify_rules.json` so
    `verify_engine_apk.py` and `package_ios_ipa.sh` allow ONLY this exact SHA-256-verified hero
    visual while rejecting all unlisted assets.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

HERO_KEYWORDS = ("title", "main", "hero", "key", "visual", "cover", "bg00", "cg00", "opening", "top")
SUPPORTED_EXTS = {".png", ".webp", ".jpg", ".jpeg", ".bmp"}


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fp:
        while chunk := fp.read(1024 * 1024):
            h.update(chunk)
    return h.hexdigest()


def probe_image_dimensions(path: Path) -> tuple[int, int, str] | None:
    """Pure-Python header probe for PNG, BMP, JPEG, and WebP dimensions."""
    try:
        with path.open("rb") as fp:
            hdr = fp.read(64)
            if len(hdr) < 16:
                return None
            # PNG
            if hdr[:8] == b"\x89PNG\r\n\x1a\n" and hdr[12:16] == b"IHDR" and len(hdr) >= 24:
                w, h = struct.unpack(">II", hdr[16:24])
                return (int(w), int(h), "png") if w > 0 and h > 0 else None
            # BMP
            if hdr[:2] == b"BM" and len(hdr) >= 26:
                w, h = struct.unpack("<ii", hdr[18:26])
                h = abs(h)
                return (int(w), int(h), "bmp") if w > 0 and h > 0 else None
            # WebP (RIFF....WEBP)
            if hdr[:4] == b"RIFF" and hdr[8:12] == b"WEBP" and len(hdr) >= 30:
                chunk_type = hdr[12:16]
                if chunk_type == b"VP8 " and len(hdr) >= 30:
                    w, h = struct.unpack("<HH", hdr[26:30])
                    return (w & 0x3FFF, h & 0x3FFF, "webp")
                if chunk_type == b"VP8L" and len(hdr) >= 25:
                    bits = struct.unpack("<I", hdr[21:25])[0]
                    w = (bits & 0x3FFF) + 1
                    h = ((bits >> 14) & 0x3FFF) + 1
                    return (int(w), int(h), "webp")
                if chunk_type == b"VP8X" and len(hdr) >= 30:
                    w = int.from_bytes(hdr[24:27], "little") + 1
                    h = int.from_bytes(hdr[27:30], "little") + 1
                    return (w, h, "webp")
            # JPEG
            if hdr[:2] == b"\xff\xd8":
                fp.seek(2)
                while True:
                    marker_prefix = fp.read(1)
                    if not marker_prefix:
                        break
                    if marker_prefix != b"\xff":
                        continue
                    marker = fp.read(1)
                    while marker == b"\xff":
                        marker = fp.read(1)
                    if not marker:
                        break
                    m = marker[0]
                    if m in (0xD8, 0xD9) or (0xD0 <= m <= 0xD7):
                        continue
                    seg_len_raw = fp.read(2)
                    if len(seg_len_raw) != 2:
                        break
                    seg_len = struct.unpack(">H", seg_len_raw)[0]
                    if seg_len < 2:
                        break
                    if m in (0xC0, 0xC1, 0xC2, 0xC3, 0xC5, 0xC6, 0xC7, 0xC9, 0xCA, 0xCB, 0xCD, 0xCE, 0xCF):
                        sof = fp.read(5)
                        if len(sof) == 5:
                            h, w = struct.unpack(">HH", sof[1:5])
                            return (int(w), int(h), "jpg") if w > 0 and h > 0 else None
                        break
                    fp.seek(seg_len - 2, 1)
    except OSError:
        return None
    return None


def discover_best_hero_image(game_dir: Path) -> tuple[Path, int, int, str] | None:
    best: tuple[float, Path, int, int, str] | None = None
    for fp in sorted(game_dir.rglob("*")):
        if not fp.is_file() or fp.suffix.lower() not in SUPPORTED_EXTS:
            continue
        info = probe_image_dimensions(fp)
        if not info:
            continue
        w, h, fmt = info
        if w < 320 or h < 200:
            continue
        aspect = w / float(h)
        if aspect < 1.10 or aspect > 2.45:
            continue
        lower_name = fp.stem.lower()
        kw_bonus = 1.6 if any(k in lower_name for k in HERO_KEYWORDS) else 1.0
        aspect_bonus = 1.25 if (1.30 <= aspect <= 1.85) else 1.0
        score = float(w * h) * kw_bonus * aspect_bonus
        if best is None or score > best[0]:
            best = (score, fp, w, h, fmt)
    return (best[1], best[2], best[3], best[4]) if best else None


def convert_bmp_to_png_if_possible(src_bmp: Path, dst_png: Path) -> bool:
    sips = shutil.which("sips")
    if sips:
        r = subprocess.run([sips, "-s", "format", "png", str(src_bmp), "--out", str(dst_png)],
                           capture_output=True, text=True)
        return r.returncode == 0 and dst_png.is_file()
    return False


def _sync_apk_verify_rules(root: Path, android_asset: str | None, asset_sha: str | None, art_origin: str | None) -> None:
    rules_path = root / "config/apk_verify_rules.json"
    if not rules_path.is_file():
        return
    rules = json.loads(rules_path.read_text(encoding="utf-8"))
    if android_asset and asset_sha:
        rules["launcher_art_manifest"] = "config/launcher_art_manifest.json"
    else:
        rules.pop("launcher_art_manifest", None)

    flavors = rules.get("flavors")
    if isinstance(flavors, dict):
        for fcfg in flavors.values():
            if not isinstance(fcfg, dict):
                continue
            exp = [
                a for a in fcfg.get("expected_assets", [])
                if not (isinstance(a, str) and a.startswith("assets/launcher_hero."))
            ]
            sha_map = {
                k: v for k, v in (fcfg.get("expected_asset_sha256") or {}).items()
                if not k.startswith("assets/launcher_hero.")
            }
            if android_asset and asset_sha:
                exp.append(android_asset)
                sha_map[android_asset] = asset_sha
                fcfg["expected_asset_sha256"] = sha_map
                fcfg["art_origin"] = art_origin or "original"
            else:
                if sha_map:
                    fcfg["expected_asset_sha256"] = sha_map
                else:
                    fcfg.pop("expected_asset_sha256", None)
                fcfg.pop("art_origin", None)
            fcfg["expected_assets"] = exp

    rules_path.write_text(json.dumps(rules, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def _clean_all_staged_hero_files(root: Path) -> None:
    for ext in ("png", "webp", "jpg", "jpeg"):
        for cand in (
            root / f"ports/android/app/src/main/assets/launcher_hero.{ext}",
            root / f"ports/android/app/src/main/res/drawable-nodpi/gp_launcher_hero.{ext}",
            root / f"ports/ios/Resources/launcher_hero@3x.{ext}",
        ):
            if cand.is_file():
                cand.unlink()


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--project-root", type=Path, required=True, help="Target Galgame port project root")
    ap.add_argument("--source-image", type=Path, help="Explicit HD key visual (.png/.webp/.jpg/.bmp)")
    ap.add_argument("--game-dir", type=Path, help="Read-only original game directory for automatic HD hero discovery")
    ap.add_argument(
        "--origin",
        choices=("original", "local-game"),
        default=None,
        help="Provenance of hero image ('original' for authored/licensed art, 'local-game' for local build art)",
    )
    ap.add_argument("--clear", action="store_true", help="Remove staged hero assets and revert to procedural fallback")
    ap.add_argument("--min-width", type=int, default=800, help="Minimum HD width in pixels (default: 800)")
    ap.add_argument("--min-height", type=int, default=450, help="Minimum HD height in pixels (default: 450)")
    ap.add_argument("--allow-low-res", action="store_true", help="Allow <800x450 source art for retro 640x480 titles")
    args = ap.parse_args()

    root = args.project_root.resolve()
    if not root.is_dir():
        raise SystemExit(f"ERROR: --project-root does not exist: {root}")

    manifest_path = root / "config/launcher_art_manifest.json"
    if args.clear:
        _clean_all_staged_hero_files(root)
        disabled_manifest = {
            "schema_version": 2,
            "has_hero": False,
            "art_origin": "procedural_fallback",
        }
        manifest_path.parent.mkdir(parents=True, exist_ok=True)
        manifest_path.write_text(json.dumps(disabled_manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        _sync_apk_verify_rules(root, None, None, None)
        print(f"ok    cleared staged launcher hero assets (explicit has_hero=false) at {root}")
        return 0

    if not args.source_image and not args.game_dir:
        raise SystemExit("ERROR: pass --source-image <FILE>, --game-dir <READONLY_GAME_DIR>, or --clear")

    if args.source_image:
        src = args.source_image.resolve()
        if not src.is_file():
            raise SystemExit(f"ERROR: --source-image not found: {src}")
        info = probe_image_dimensions(src)
        if not info:
            raise SystemExit(f"ERROR: unsupported or corrupt image header: {src}")
        w, h, fmt = info
        art_origin = args.origin or "original"
    else:
        gdir = args.game_dir.resolve()
        if not gdir.is_dir():
            raise SystemExit(f"ERROR: --game-dir not found: {gdir}")
        found = discover_best_hero_image(gdir)
        if not found:
            raise SystemExit(
                f"ERROR: no standalone landscape image (.png/.webp/.jpg/.bmp) found in {gdir}; "
                f"extract a title/key-visual CG to a scratch file and pass --source-image"
            )
        src, w, h, fmt = found
        art_origin = args.origin or "local-game"

    if not args.allow_low_res and (w < args.min_width or h < args.min_height):
        raise SystemExit(
            f"ERROR: hero image {src.name} is {w}x{h}, below HD minimum {args.min_width}x{args.min_height} "
            f"(pass --allow-low-res for classic 640x480 titles)"
        )

    out_ext = "png" if fmt == "bmp" else fmt
    staged_outputs: list[str] = []

    with tempfile.TemporaryDirectory(prefix="gp-hero-") as td:
        stage_src = src
        if fmt == "bmp":
            tmp_png = Path(td) / "hero.png"
            if convert_bmp_to_png_if_possible(src, tmp_png):
                stage_src = tmp_png
                info2 = probe_image_dimensions(stage_src)
                if info2:
                    w, h, out_ext = info2
            else:
                raise SystemExit("ERROR: BMP conversion requires macOS `sips` or a pre-converted PNG/WebP")

        _clean_all_staged_hero_files(root)
        targets = [
            root / f"ports/android/app/src/main/assets/launcher_hero.{out_ext}",
            root / f"ports/ios/Resources/launcher_hero@3x.{out_ext}",
        ]
        for dst in targets:
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(stage_src, dst)
            staged_outputs.append(dst.relative_to(root).as_posix())

        final_sha = sha256_file(stage_src)

    android_asset = f"assets/launcher_hero.{out_ext}"
    ios_resource = f"launcher_hero@3x.{out_ext}"
    manifest = {
        "schema_version": 2,
        "has_hero": True,
        "art_origin": art_origin,
        "source_basename": src.name,
        "width": w,
        "height": h,
        "aspect_ratio": round(w / float(h), 4),
        "format": out_ext,
        "sha256": final_sha,
        "android_asset": android_asset,
        "ios_bundle_resource": ios_resource,
        "staged_files": staged_outputs,
    }
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    manifest_path.write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    _sync_apk_verify_rules(root, android_asset, final_sha, art_origin)
    print(
        f"ok    staged HD launcher hero ({w}x{h} {out_ext.upper()}, origin={art_origin}, sha256={final_sha[:12]}…) "
        f"-> {len(staged_outputs)} mobile targets"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
