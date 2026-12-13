"""Regression for actual host reports. Explicit test only, requires existing lifter toolchain."""

import json
import subprocess
import sys
from pathlib import Path

from query.core import HUB, Session

from .prepare_sample import prepare


def verify(dest):
    dest.mkdir(mode=0o700, exist_ok=False)
    source = HUB / "scaffold/tests/fixtures/x86_regression_fixtures.json"
    variant = json.loads(source.read_bytes())["fixtures"][0]
    # Same one-input counterexample as host self_check F07. Never change the original.
    variant["raw_x86_hex"] = "B8 00000000 83C001 C1E002 C3"
    negative = dest / "negative-input.json"
    negative.write_text(json.dumps({"fixtures": [variant]}))
    extras = []
    for key, data, expected_rc in [("positive", source, 0), ("negative", negative, 1)]:
        report = dest / (key + ".json")
        cmd = [
            sys.executable,
            "-B",
            "tools/audit/verify_lifted_fixture.py",
            str(data),
            "--require-real-lifter",
            "--json-out",
            str(report),
        ]
        p = subprocess.run(cmd, cwd=HUB, capture_output=True, timeout=90)
        print(json.dumps({"command": cmd, "exit_code": p.returncode}))
        (dest / (key + ".stdout")).write_bytes(p.stdout)
        (dest / (key + ".stderr")).write_bytes(p.stderr)
        if p.returncode != expected_rc:
            raise ValueError(key + " unexpected exit")
        extras.append((key, "fixture", report))
    prepare(dest / "demo", extras=extras)
    s = Session(dest / "demo")
    for oid, (summary, _) in s.reports.items():
        if summary["key"] not in ("positive", "negative"):
            continue
        base = summary["key"]
        for view in ("summary", "fold", "full"):
            result = s.query("evidence_get", dict(object_id=oid, view=view, limit=24))
            if result["report"] != summary:
                raise ValueError("inconsistent " + view)
            (dest / (base + "-" + view + ".json")).write_text(json.dumps(result, indent=2))
        if base == "positive":
            if (
                summary["observed"] != {"MATCH": 7, "MISMATCH": 1}
                or summary["expected_negative"] != 1
                or summary["counts"]["PASS"] < 8
                or summary["unexpected_failures"]
            ):
                raise ValueError("lost expected negative")
        elif summary["failure_classes"] != {"SEMANTIC_MISMATCH": 1}:
            raise ValueError("lost unexpected failure")
        print(base, summary["observed"], summary.get("oracle_counts"), summary["failure_classes"])


if __name__ == "__main__":
    verify(Path(sys.argv[1]).resolve())
