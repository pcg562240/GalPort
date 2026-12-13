"""Replay pinned CLI questions against one or more real local stdio clients."""

import argparse
import asyncio
import json
import subprocess as sp
import sys
from pathlib import Path

from query.core import HUB
from tools.audit.function_catalog import digest

from . import clients


def questions(root, pit, previous=None):
    items = []
    snap = None

    def ask(tool, error=None, **args):
        cmd = [sys.executable, "-B", "-m", "query.cli", str(root), tool, json.dumps(args)]
        if snap:
            cmd += ["--snapshot", snap]
        p = sp.run(cmd, cwd=HUB, capture_output=True, timeout=20)
        if p.returncode != (2 if error else 0):
            raise AssertionError((tool, p.returncode, p.stderr[:100]))
        result = json.loads(p.stderr if error else p.stdout)
        if error:
            if result != {"error": error}:
                raise AssertionError(result)
        else:
            if (
                digest({k: v for k, v in result.items() if k != "projection_sha256"})
                != result["projection_sha256"]
            ):
                raise AssertionError("projection mismatch")
            if snap and result["scope"]["snapshot"] != snap:
                raise AssertionError("snapshot drift")
        items.append(dict(tool=tool, arguments=args, rc=p.returncode, response=result))
        return result

    project = ask("project_get")
    snap = project["scope"]["snapshot"]
    hits = ask("kb_search", query=pit, limit=3)["page"]["items"]
    if not hits or hits[0]["code"] != pit:
        raise AssertionError("expected PIT absent in selected edition")
    ask("kb_get", object_id=hits[0]["object_id"], limit=2)
    for report in project["reports"]:
        oid = report["object_id"]
        summary = ask("evidence_get", object_id=oid, limit=3)
        fold = ask("evidence_get", object_id=oid, view="fold", limit=3)
        if summary["report"] != fold["report"]:
            raise AssertionError("report drift")
        params = dict(object_id=oid, view="full", limit=3)
        seen = set()
        while True:
            out = ask("evidence_get", **params)
            page = out["page"]
            if out["report"] != summary["report"] or page["offset"] != len(seen):
                raise AssertionError("page drift")
            seen.update(r["id"] for r in page["items"])
            if not page["next_cursor"]:
                break
            params["cursor"] = page["next_cursor"]
        if len(seen) != summary["report"]["item_count"]:
            raise AssertionError("missing rows")

    if previous:
        old = json.loads(previous.read_bytes())["cli"]
        if old[0]["response"]["scope"]["snapshot"] == snap:
            raise ValueError("expected a different snapshot")
        ask("evidence_get", error="UNKNOWN_OBJECT", object_id=old[0]["response"]["reports"][0]["object_id"])
        ask("kb_get", error="UNKNOWN_OBJECT", object_id=old[1]["response"]["page"]["items"][0]["object_id"])
        cursor = next(
            q["response"]["page"]["next_cursor"]
            for q in old
            if q["arguments"].get("view") == "full" and q["response"]["page"]["next_cursor"]
        )
        ask(
            "evidence_get",
            error="STALE_OR_WRONG_CURSOR",
            object_id=project["reports"][0]["object_id"],
            view="full",
            cursor=cursor,
        )
    else:
        ask("evidence_get", error="UNKNOWN_OBJECT", object_id="r-" + "0" * 64)
    return items


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("project", type=Path)
    p.add_argument("--pit", required=True)
    p.add_argument("--previous", type=Path, help="a prior cli.json from another project or snapshot")
    p.add_argument("--output", required=True, type=Path, help="new local test directory (not served)")
    p.add_argument(
        "--clients", nargs="+", choices=("legacy", "auto", "codex", "dsh"), default=["legacy", "auto"]
    )
    args = p.parse_args()
    root = args.project.absolute()
    if args.output.resolve().is_relative_to(root.resolve()):
        p.error("keep outputs outside inputs")
    args.output.mkdir(mode=0o700, exist_ok=False)
    samples = questions(root, args.pit, args.previous)
    snap = samples[0]["response"]["scope"]["snapshot"]
    requests = [dict(tool=q["tool"], arguments=q["arguments"]) for q in samples]
    print("snapshot", snap, "questions", len(samples), "negative", sum(q["rc"] == 2 for q in samples))
    (args.output / "cli.json").write_text(json.dumps({"cli": samples}, ensure_ascii=False, indent=2) + "\n")
    failed = []
    for name in args.clients:
        try:
            if name in ("auto", "legacy"):
                result = asyncio.run(clients.sdk(name, root, snap, requests))
            else:
                result = getattr(clients, name)(root, snap, requests)
            (args.output / (name + ".json")).write_text(
                json.dumps(result, ensure_ascii=False, indent=2) + "\n"
            )
            clients.compare(result, samples)
            print(name, result["version"], result["protocol"], len(samples), "MATCH", flush=True)
        except Exception as exc:
            failed.append(name)
            print(name, "ERROR", type(exc).__name__, str(exc)[:160], file=sys.stderr)
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
