#!/usr/bin/env python3
"""Verify that a generic host layer contains no hardcoded game-specific names, macros, or VAs.

Configurable, game-agnostic purity gate modeled on Plastiquewind/android-win32-d3d9-host.
Comments are ignored so explanatory comments mentioning which title revealed an engine
quirk remain allowed. All title-specific strings, target switches, and lifted function
addresses must live strictly under your per-game config folder (e.g. games/).
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import sys

DEFAULT_FORBIDDEN = [
    ("lifted VA symbol in generic host", re.compile(r"\b(?:__wrap_|__real_)?sub_[0-9A-Fa-f]{8}\b")),
]


def strip_comments(text: str) -> str:
    out, i, n = [], 0, len(text)
    while i < n:
        c = text[i]
        if c in "\"'":
            j = i + 1
            while j < n and text[j] != c and text[j] != "\n":
                j += 2 if text[j] == "\\" else 1
            out.append(text[i : j + 1])
            i = j + 1
        elif text.startswith("//", i):
            j = text.find("\n", i)
            i = n if j < 0 else j
        elif text.startswith("/*", i):
            j = text.find("*/", i + 2)
            if j < 0:
                out.append(re.sub(r"[^\n]", " ", text[i:]))
                i = n
            else:
                out.append(re.sub(r"[^\n]", " ", text[i : j + 2]))
                i = j + 2
        else:
            out.append(c)
            i += 1
    return "".join(out)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("files", nargs="*", type=Path, help="Explicit source files to check")
    ap.add_argument("--config", type=Path, help="JSON rules file {files: [...], forbidden_patterns: [{label, regex}]}")
    ap.add_argument("--root", type=Path, help="Base directory for relative paths in --config")
    ap.add_argument(
        "--forbid",
        action="append",
        default=[],
        metavar="LABEL=REGEX",
        help="Additional forbidden code regex (repeatable)",
    )
    args = ap.parse_args()

    patterns: list[tuple[str, re.Pattern[str]]] = list(DEFAULT_FORBIDDEN)
    targets: list[Path] = []
    base_dir = args.root.resolve() if args.root else Path.cwd()

    if args.config:
        cfg_path = args.config.resolve()
        cfg_base = args.root.resolve() if args.root else cfg_path.parent
        base_dir = cfg_base
        cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
        for f in cfg.get("files", []):
            p = Path(f)
            targets.append(p if p.is_absolute() else (cfg_base / p))
        for item in cfg.get("forbidden_patterns", []):
            patterns.append((item["label"], re.compile(item["regex"])))

    for f in args.files:
        targets.append(f)

    for raw in args.forbid:
        if "=" not in raw:
            raise SystemExit(f"ERROR: --forbid must be LABEL=REGEX, got: {raw}")
        label, rx = raw.split("=", 1)
        patterns.append((label.strip(), re.compile(rx)))

    if not targets:
        raise SystemExit("ERROR: provide files via positional args or --config host_generic_rules.json")

    findings = []
    checked = 0
    for path in targets:
        if not path.is_file():
            raise SystemExit(f"ERROR: file not found: {path}")
        checked += 1
        cleaned = strip_comments(path.read_text(encoding="utf-8", errors="replace"))
        for lineno, line in enumerate(cleaned.splitlines(), 1):
            for label, pat in patterns:
                if pat.search(line):
                    findings.append((path, lineno, label, line.strip()))

    if findings:
        for path, lineno, label, text in findings:
            rel = path.relative_to(base_dir) if path.resolve().is_relative_to(base_dir.resolve()) else path
            print(f"FAIL {rel}:{lineno}: [{label}] {text}", file=sys.stderr)
        return 1

    print(f"ok    check_host_generic ({checked} generic host file(s) verified free of title-specific code)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
