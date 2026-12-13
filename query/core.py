"""The four read-only operations. Standard library only, no client or server dependency."""

from __future__ import annotations

import os
import stat
from copy import deepcopy
from pathlib import Path

from tools.audit.function_catalog import digest, sha, strict_json

from . import knowledge
from .evidence import (
    KINDS,
    Problem,
    fingerprint,
    ident,
    marked,
    normalize_report,
    require,
)

VERSION = "2.2.0"
CONTRACT = "galport.query/1"
HUB = Path(__file__).resolve().parents[1]
TOOLS = ("project_get", "kb_search", "kb_get", "evidence_get")
LIMIT = 16 * 1024**2


def read_file(root, name, optional=False):
    """No links at any level. root is a local startup setting, never a tool argument."""
    p = root / name
    require(p.is_absolute() and ".." not in p.parts and not Path(name).is_absolute(), "UNSAFE_SOURCE")
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    fd = os.open("/", flags | os.O_DIRECTORY)
    try:
        for part in p.parts[1:-1]:
            child = os.open(part, flags | os.O_DIRECTORY, dir_fd=fd)
            os.close(fd)
            fd = child
        item = os.open(p.name, flags, dir_fd=fd)
        with os.fdopen(item, "rb") as f:
            info = os.fstat(item)
            require(stat.S_ISREG(info.st_mode) and info.st_size <= LIMIT, "UNSAFE_SOURCE")
            raw = f.read(LIMIT + 1)
            require(len(raw) == info.st_size, "UNSTABLE_SOURCE")
            return raw
    except FileNotFoundError:
        if optional:
            return None
        raise Problem("UNSAFE_OR_UNAVAILABLE_SOURCE") from None
    except OSError:
        raise Problem("UNSAFE_OR_UNAVAILABLE_SOURCE") from None
    finally:
        os.close(fd)


def page(rows, limit, cursor, key):
    require(type(limit) is int and 1 <= limit <= 24, "BAD_LIMIT")
    start = 0
    if cursor is not None:
        require(isinstance(cursor, str) and len(cursor) <= 80, "BAD_CURSOR")
        pos, _, tag = cursor.partition(".")
        require(pos.isascii() and pos.isdigit() and len(pos) <= 8, "BAD_CURSOR")
        start = int(pos)
        require(tag == digest([key, start]) and 0 < start < len(rows), "STALE_OR_WRONG_CURSOR")
    end = min(len(rows), start + limit)
    return dict(
        total=len(rows),
        offset=start,
        shown=end - start,
        omitted_ranges=[[i, j] for i, j in ((0, start), (end, len(rows))) if j > i],
        next_cursor=f"{end}.{digest([key, end])}" if end < len(rows) else None,
        items=rows[start:end],
    )


def validate_manifest(doc):
    require(
        isinstance(doc, dict)
        and set(doc)
        <= {
            "schema_version",
            "project_id",
            "engine",
            "edition",
            "baseline_sha256",
            "reports",
            "build_inputs_id",
        },
        "BAD_MANIFEST",
    )
    require(type(doc.get("schema_version")) is int and doc["schema_version"] == 1, "BAD_MANIFEST")
    require(doc.get("edition") == "public", "BAD_EDITION")
    ident(doc["project_id"])
    ident(doc["engine"])
    fingerprint(doc["baseline_sha256"])
    if "build_inputs_id" in doc:
        ident(doc["build_inputs_id"])
    entries = doc["reports"]
    require(isinstance(entries, list) and len(entries) <= 32, "BAD_MANIFEST")
    names = set()
    for e in entries:
        require(
            isinstance(e, dict)
            and set(e)
            <= {
                "key",
                "kind",
                "sha256",
                "historical",
                "build_inputs_id",
                "artifact_sha256",
                "run_id",
                "platform",
                "source_mtime_utc",
            },
            "BAD_MANIFEST",
        )
        key = ident(e["key"])
        require(key.casefold() not in names and len(key) <= 48, "DUPLICATE_REPORT")
        names.add(key.casefold())
        require(e["kind"] in KINDS and type(e["historical"]) is bool, "BAD_MANIFEST")
        fingerprint(e["sha256"])
        for k in ("build_inputs_id", "run_id", "platform", "source_mtime_utc"):
            if k in e:
                ident(e[k])
        if "artifact_sha256" in e:
            fingerprint(e["artifact_sha256"])


class Session:
    def __init__(self, root: Path, expected=None):
        self.files = {}
        self.total = 0

        def read(parent, name, optional=False):
            data = read_file(parent, name, optional)
            self.total += len(data) if data is not None else 0
            require(self.total <= 64 * 1024**2, "BUNDLE_TOO_LARGE")
            self.files[parent, name, optional] = sha(data) if data is not None else None
            return data

        manifest = read(root, "manifest.json")
        try:
            doc = strict_json(manifest)
            validate_manifest(doc)
        except (ValueError, TypeError, KeyError, RecursionError):
            raise Problem("BAD_MANIFEST") from None
        edition = doc["edition"]
        kb_root = HUB
        kb, cards = knowledge.build(kb_root, read)
        reports = []
        for entry in doc["reports"]:
            data = read(root, "reports/" + entry["key"] + ".json", True)
            reports.append(normalize_report(doc, entry, data))
        self.scope = dict(
            project_id=doc["project_id"],
            engine=doc["engine"],
            edition=edition,
            baseline_sha256=doc["baseline_sha256"],
            build_inputs_id=doc.get("build_inputs_id"),
            manifest_sha256=sha(manifest),
            knowledge_sha256=kb,
        )
        self.snapshot = digest(
            [CONTRACT, VERSION, self.scope, digest(cards), [s["content_sha256"] for s, _ in reports]]
        )
        if expected is not None:
            require(self.snapshot == expected, "SNAPSHOT_MISMATCH")
        self.scope["snapshot"] = self.snapshot
        self.reports = {"r-" + digest([self.snapshot, s["key"]]): (s, rows) for s, rows in reports}
        self.cards = {"k-" + digest([self.snapshot, c["document"], c["anchor"]]): c for c in cards}
        self.fresh()

    def fresh(self):
        for (parent, name, optional), expected in self.files.items():
            data = read_file(parent, name, optional)
            require((sha(data) if data is not None else None) == expected, "SNAPSHOT_CHANGED_REOPEN")

    def query(self, tool, args):
        self.fresh()
        require(tool in TOOLS and isinstance(args, dict), "BAD_REQUEST")
        allowed = {
            "project_get": set(),
            "kb_search": {"query"},
            "kb_get": {"object_id"},
            "evidence_get": {"object_id", "view"},
        }[tool]
        if tool != "project_get":
            allowed |= {"limit", "cursor"}
        require(set(args) <= allowed, "UNKNOWN_ARGUMENT")
        oid = args.get("object_id")
        if tool in ("kb_get", "evidence_get"):
            require(isinstance(oid, str) and len(oid) == 66, "UNKNOWN_OBJECT")
        limit, cursor = args.get("limit", 6), args.get("cursor")
        view = args.get("view", "summary")

        def paginate(rows):
            return page(rows, limit, cursor, [self.snapshot, tool, oid, view, args.get("query")])

        result = {"contract": CONTRACT, "version": VERSION, "scope": self.scope, "tool": tool}
        if tool == "project_get":
            result["knowledge_count"] = len(self.cards)
            result["reports"] = [
                dict(
                    object_id=k,
                    **{
                        f: r[f]
                        for f in (
                            "key",
                            "kind",
                            "issues",
                            "content_sha256",
                            "counts",
                            "reported_release_ready",
                            "validity",
                            "source_identity",
                            "source_schema",
                            "historical",
                            "raw_sha256",
                        )
                    },
                )
                for k, (r, _) in self.reports.items()
            ]
        elif tool == "kb_search":
            result["page"] = paginate(knowledge.search(self.cards, args.get("query")))
        elif tool == "kb_get":
            require(oid in self.cards, "UNKNOWN_OBJECT")
            card = self.cards[oid]
            result.update(
                object_id=oid,
                article={k: v for k, v in card.items() if k != "paragraphs"},
                page=paginate(card["paragraphs"]),
            )
        else:
            require(oid in self.reports, "UNKNOWN_OBJECT")
            require(view in ("summary", "fold", "full"), "BAD_VIEW")
            summary, rows = self.reports[oid]
            if view == "summary":
                rows = [r for r in rows if marked(r)]
            if view != "full":
                rows = [
                    {
                        k: v
                        for k, v in r.items()
                        if k not in ("lines", "artifact_sha256", "exit_code", "mismatch_fields")
                    }
                    for r in rows
                ]
            result.update(object_id=oid, view=view, report=summary, page=paginate(rows))
        result["projection_sha256"] = digest(result)
        return deepcopy(result)
