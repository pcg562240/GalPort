#!/usr/bin/env python3
"""Read-only candidate inventory and offline documentation/decision checks. Never import a packet."""
from __future__ import annotations

import argparse
import datetime
import hashlib
import json
from pathlib import Path
import re
import sys
import unicodedata

HUB = Path(__file__).resolve().parents[1]
TEXT = {".md", ".txt", ".json", ".csv", ".diff", ".patch", ".log", ".toml", ".yaml", ".yml", ".jsonl"}
DECISIONS = {"adopted", "partial", "duplicate", "hold", "rejected"}
LINK = re.compile(r"\]\(([^()\s]+)\)")
PIT = "docs/PITFALLS_KB.md"


def require(ok, msg):
    if not ok:
        raise ValueError(msg)


def key(name):
    return unicodedata.normalize("NFC", name)


def children(folder):
    seen = set()
    for path in sorted(folder.iterdir(), key=lambda x: key(x.name)):
        if path.name == ".DS_Store":
            continue
        name = key(path.name)
        require(not path.is_symlink() and not name.startswith(".") and "\\" not in name
                and all(ord(c) >= 32 for c in name), f"linked/hidden/invalid entry: {path!r}")
        require(name.casefold() not in seen, f"ambiguous name: {name}")
        seen.add(name.casefold())
        yield path


def members(root, path, legacy, depth=0):
    require(depth <= 12, f"packet tree too deep: {path}")
    if path.is_dir():
        for child in children(path):
            rel = child.relative_to(root)
            if (legacy and rel.parts[0] == "tests" and child.parent.name == "__pycache__"
                    and child.is_file() and child.suffix == ".pyc"):
                continue
            yield from members(root, child, legacy, depth + 1)
    else:
        # Old packets carry test sources. Treat them as inert UTF-8 text, never import or run them.
        attachment = (legacy and path.relative_to(root).parts[0] in {"tests", "patches"}
                      and path.suffix.lower() in {".c", ".h", ".py", ".sh"})
        require(path.is_file() and (path.suffix.lower() in TEXT or attachment), f"non-document: {path}")
        meta = path.stat()
        require(meta.st_size <= 8 * 1024 * 1024, f"document too large: {path}")
        data = path.read_bytes()
        after = path.stat()
        require(meta.st_ino == after.st_ino and meta.st_mtime_ns == after.st_mtime_ns
                and not path.is_symlink() and len(data) == meta.st_size == after.st_size
                and b"\0" not in data, f"changed or binary file: {path}")
        data.decode("utf-8-sig")
        rel = key(path.relative_to(root).as_posix())
        yield [rel, len(data), hashlib.sha256(data).hexdigest()], (data if rel == "manifest.json" else None)


def declared_files(node):
    """Read only paired declarations used by the nine legacy manifest dialects."""
    if isinstance(node, dict):
        for sha, name, size in (("sha256", "path", "bytes"), ("sha256", "file", "bytes"),
                                ("sha256", "patch_file", "bytes"), ("patch_sha256", "patch_file", "patch_bytes"),
                                ("test_sha256", "test_file", "test_bytes")):
            if sha in node and isinstance(node.get(name), str):
                yield key(node[name]), node[sha], node.get(size)
        for value in node.values():
            yield from declared_files(value)
    elif isinstance(node, list):
        for value in node:
            yield from declared_files(value)


def no_repeated_keys(pairs):
    obj = dict(pairs)
    require(len(obj) == len(pairs), "duplicate JSON keys")
    return obj


def manifest_checks(raw, rows):
    doc = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=no_repeated_keys)
    require(isinstance(doc, dict), "invalid manifest")
    files = {rel: (size, sha) for rel, size, sha in rows}
    verified = set()
    for name, sha, size in declared_files(doc):
        # The manifest supplies comparison keys only, never filenames for I/O.
        require(name in files and files[name][1] == sha and
                (size is None or (type(size) is int and files[name][0] == size)),
                f"manifest mismatch: {name!r}")
        verified.add(name)
    patches = {name for name in files if name.endswith(".patch")}
    require(patches <= verified, f"patch without matching digest: {sorted(patches - verified)}")
    return {"declared_files": len(verified), "patches": len(patches),
            "unlisted": len(set(files) - verified - {"manifest.json"})}


def inventory(inbox: Path):
    require(inbox.is_dir() and not inbox.is_symlink(), f"invalid inbox: {inbox}")
    for packet in children(inbox):
        legacy = (packet.is_dir() and (packet / "manifest.json").is_file() and (packet / "REVIEW.md").is_file())
        rows, raw = [], None
        for row, manifest in members(packet, packet, legacy):
            rows.append(row)
            if manifest is not None:
                raw = manifest
        rows.sort()
        stats = manifest_checks(raw, rows) if raw is not None else {}
        require(rows and any(row[1] for row in rows), f"empty packet: {packet}")
        material = json.dumps(rows, ensure_ascii=False, separators=(",", ":")).encode()
        yield {**stats, "packet": key(packet.name), "files": len(rows), "sha256": hashlib.sha256(material).hexdigest()}


def read_ledger(hub):
    doc = json.loads((hub / "docs/retro/ledger.json").read_text(encoding="utf-8"), object_pairs_hook=no_repeated_keys)
    require(isinstance(doc, dict) and doc.get("schema_version") == 1 and isinstance(doc.get("entries"), list),
            "invalid ledger")
    return doc["entries"]


def check_ledger(entries, docs):
    known = {}
    for entry in entries:
        require(isinstance(entry, dict), "ledger row must be an object")
        for field in ("date", "packet", "sha256", "decision", "reason"):
            require(isinstance(entry.get(field), str) and entry[field].strip(), f"missing {field}")
        name, sha, state = entry["packet"], entry["sha256"], entry["decision"]
        datetime.date.fromisoformat(entry["date"])
        require(name == key(name) and "/" not in name and "\\" not in name and not name.startswith(".")
                and re.fullmatch("[a-f0-9]{64}", sha) and sha != "0" * 64
                and type(entry.get("files")) is int and entry["files"] > 0, f"invalid packet identity: {name}")
        require(state in DECISIONS and sha not in known, f"bad decision or repeated packet digest: {name}")
        refs = entry.get("targets")
        require(isinstance(refs, list) and refs, f"no review/landing point: {name}")
        for ref in refs:
            require(isinstance(ref, str), f"invalid reference: {name}")
            path, _, anchor = ref.partition("#")
            require(path in docs and (not anchor or f'id="{anchor}"' in docs[path]), f"broken target: {ref}")
        known[sha] = entry
    return known


def check_docs(hub):
    files = [hub / name for name in ("README.md", "README.zh-CN.md", "CHANGELOG.md", "AGENTS.md",
                                    "LICENSE.md", "CONTRIBUTING.md", "THIRD_PARTY_NOTICES.md",
                                    "docs/ROUTES.md", "docs/RETRO_GROWTH_PROTOCOL.md", "docs/CANDIDATE_TEMPLATE.md")]
    for sub in ("cases", "docs"):
        files.extend((hub / sub).rglob("*.md"))
    docs = {path.relative_to(hub).as_posix(): path.read_text(encoding="utf-8") for path in files}
    for name, text in docs.items():
        require(text.strip(), f"empty: {name}")
        for ref in LINK.findall(text):
            if ref.startswith(("http:", "https:", "mailto:")):
                continue
            target, _, anchor = ref.partition("#")
            src = hub / name
            dst = (src.parent / target).resolve() if target else src
            require(dst.is_relative_to(hub) and dst.exists(), f"{name}: invalid local link {ref}")
            if anchor:
                require(f'id="{anchor}"' in docs.get(dst.relative_to(hub).as_posix(), ""),
                        f"{name}: missing anchor {ref}")
    body = docs[PIT]
    index = re.findall(r"^\| \[PIT-(\d+)\]\(#pit-\1\) \|", body, re.M)
    details = re.findall(r'^### <a id="pit-(\d+)"></a>PIT-\1：', body, re.M)
    sequence = [f"{i:03}" for i in range(1, len(details)+1)]
    require(len(details) >= 16 and details == sequence == index, "PIT index/details out of sync")
    cases = sorted(name for name in docs if re.match(r"cases/\d+-", name))
    require(len(cases) >= 3 and all(name.startswith(f"cases/{i:03}-") and
            f"(../{name})" in docs["docs/ROUTES.md"] for i, name in enumerate(cases, 1)),
            "case number gap, duplicate or missing route")
    return docs


def scan(inbox, known):
    seen = set()
    for item in inventory(inbox):
        digest = item["sha256"]
        old = known.get(digest)
        if old:
            for field in ("files", "patches", "declared_files", "unlisted"):
                require(old.get(field) == item.get(field), f"ledger {field} mismatch")
        item["state"] = ("same_content" if digest in seen else old["decision"] if old else "unreviewed")
        seen.add(digest)
        yield item


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    commands = ap.add_subparsers(dest="cmd", required=True)
    commands.add_parser("scan", help="print JSON only; no ingestion").add_argument("inbox", type=Path)
    commands.add_parser("check", help="offline unless --inbox supplied").add_argument("--inbox", type=Path)
    args = ap.parse_args()
    try:
        docs = check_docs(HUB)
        known = check_ledger(read_ledger(HUB), docs)
        if args.inbox is not None:
            packets = list(scan(args.inbox, known))
            if args.cmd == "scan":
                print(json.dumps(packets, indent=2, ensure_ascii=False))
                return 0
            require(packets, "empty inbox")
            for row in packets:
                require(row["sha256"] in known, f"unreviewed or changed packet: {row['packet']}")
            print(f"ok    {len(packets)} current packets have review decisions (not device validation)")
        print(f"ok    {len(docs)} documents, links, PIT index, case routes, {len(known)} review decisions")
        return 0
    except (ValueError, OSError, KeyError, RecursionError) as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
