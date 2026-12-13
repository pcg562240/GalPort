"""Explicit local preparation only. Never called by the CLI or the MCP server."""

import argparse
import json
from pathlib import Path

from tools.audit.function_catalog import sha

FIX = Path(__file__).with_name("fixtures")


def prepare(path, edition="public", extras=()):
    reports = path / "reports"
    reports.mkdir(mode=0o700, parents=True, exist_ok=False)
    doc = dict(
        schema_version=1,
        project_id="demo",
        engine="Sample",
        edition=edition,
        baseline_sha256=sha(b"synthetic baseline"),
        reports=[],
    )
    for key, kind, source in [
        ("gates", "gates", FIX / "gates.json"),
        ("fixture", "fixture", FIX / "fixture.json"),
        ("catalog", "catalog", FIX / "generate.json"),
        *extras,
    ]:
        raw = source.read_bytes()
        entry = dict(key=key, kind=kind, historical=False, sha256=sha(raw))
        if kind == "gates":
            entry.update(build_inputs_id="demo-build", platform="android-arm64", run_id="sample-1")
        doc["reports"].append(entry)
        (reports / (key + ".json")).write_bytes(raw)
    with (path / "manifest.json").open("x") as f:
        json.dump(doc, f, indent=2)
    return doc


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("destination", type=Path)
    p.add_argument("--edition", choices=("public",), default="public")
    p.add_argument("--fixture-pass", type=Path)
    p.add_argument("--fixture-fail", type=Path)
    a = p.parse_args()
    if a.destination.exists():
        p.error("use a new directory")
    extras = [
        (key, "fixture", src)
        for key, src in (("positive", a.fixture_pass), ("negative", a.fixture_fail))
        if src
    ]
    prepare(a.destination, a.edition, extras)
