#!/usr/bin/env python3
"""Check an unpacked GalPort snapshot. Compare the archive to an independent checksum first."""
import hashlib
import json
import os
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
INDEX = "release-manifest.json"


def unique(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("duplicate manifest key")
    return obj


def inventory(root):
    files = {}
    for base, dirs, names in os.walk(root, onerror=raise_error):
        folder = Path(base)
        for name in list(dirs):
            path = folder / name
            if path.is_symlink():
                raise ValueError(f"linked directory: {path.relative_to(root)}")
            if folder == root and name in (".git", ".venv"):
                dirs.remove(name)
        for name in names:
            path = folder / name
            if path.is_symlink() or not path.is_file():
                raise ValueError("unexpected link or special file")
            if (name.endswith(".pyc") and folder.name == "__pycache__") or name == ".DS_Store":
                continue
            rel = path.relative_to(root).as_posix()
            if rel != INDEX:
                files[rel] = hashlib.sha256(path.read_bytes()).hexdigest()
    return files


def raise_error(error):
    raise error


def verify(root):
    index = root / INDEX
    if index.is_symlink():
        raise ValueError("linked manifest")
    doc = json.loads(index.read_bytes(), object_pairs_hook=unique)
    if not isinstance(doc, dict) or doc.get("schema") != 1 or doc.get("name") != "GalPort":
        raise ValueError("invalid release identity")
    rows = doc.get("sha256")
    if not isinstance(rows, dict) or not rows:
        raise ValueError("missing file inventory")
    live = inventory(root)
    diff = sorted(k for k in rows.keys() | live.keys() if k not in rows or k not in live or rows[k] != live[k])
    if diff:
        raise ValueError(f"unexpected, changed or missing files ({len(diff)}): {diff[:4]}")
    evidence = json.loads((root / "docs/evidence/public_host.json").read_bytes())
    if (doc["version"] != evidence["distribution_version"]
            or doc["core"] != evidence["scaffold_version"] or doc["core"] != evidence["shared_runtime_version"]):
        raise ValueError("version mismatch")
    return len(live)


if __name__ == "__main__":
    try:
        print(f"PASS: {verify(ROOT)} GalPort files match the release manifest (integrity, not authorship)")
    except (ValueError, OSError, KeyError, TypeError) as exc:
        sys.exit(f"FAIL: {exc}")
