"""Index reviewed sections, not the surrounding directory or external references."""

import re
import unicodedata
from collections import defaultdict

from tools.audit.function_catalog import digest, sha

from .evidence import require

PIT = re.compile(r'^### <a id="(pit-\d+)"></a>(PIT-\d+)：(.+)$', re.M)
CASE = re.compile(r"\[([^\]]+)\]\(\.\./cases/(\d{3}-[\w-]+\.md)\)")
ALIASES = (
    ("闪退", "崩溃", "crash"),
    ("快进", "fast-forward"),
    ("快捷栏", "九宫格", "quick menu"),
    ("字号", "字体大小", "text control"),
    ("转场", "transition"),
    ("存档", "save"),
    ("卡顿", "卡顿感", "stutter"),
    ("苹果", "ios"),
    ("安卓", "android"),
)


def clean(s):
    # Only reviewed prose; discard operational locations, long opaque strings and fences.
    s = re.sub(r"\[([^]]+)\]\([^)]*\)", r"\1", s)
    s = re.sub(r"(?:file://|/(?:Users|private|home|var|Volumes|tmp)/|[A-Za-z]:[\\/])\S+", "[local]", s)
    s = re.sub(r"\b(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?\b|\b[0-9a-fA-F]{32,}\b", "[redacted]", s)
    return s.strip()


def fold(s):
    return unicodedata.normalize("NFKC", s).casefold()


def build(root, read):
    pit = read(root, "docs/PITFALLS_KB.md")
    routes = read(root, "docs/ROUTES.md")
    sources = {"docs/PITFALLS_KB.md": sha(pit), "docs/ROUTES.md": sha(routes)}
    engines = defaultdict(list)
    records = []
    for line in routes.decode().splitlines():
        cells = [c.strip() for c in line.strip("|").split("|")]
        engine = cells[0] if len(cells) >= 3 else None
        if engine:
            for code in re.findall(r"#(pit-\d+)", line):
                engines[code].append(engine)
        for title, filename in CASE.findall(line):
            path = "cases/" + filename
            source = read(root, path)
            sources[path] = sha(source)
            # Case cards reference reviewed routes; don't re-export the case's raw logs.
            content = source.decode().splitlines()[0].lstrip("# ").strip()
            if engine:
                content += "\n" + cells[1]
            records.append(
                card("CASE-" + filename[:3], title, path, "top", [engine] if engine else [], content)
            )
    text = pit.decode()
    matches = list(PIT.finditer(text))
    require(matches, "KNOWLEDGE_FORMAT")
    for i, m in enumerate(matches):
        anchor, code, title = m.groups()
        require(code.lower() == anchor, "KNOWLEDGE_FORMAT")
        end = matches[i + 1].start() if i + 1 < len(matches) else len(text)
        body = text[m.end() : end]
        records.append(card(code, title, "docs/PITFALLS_KB.md", anchor, engines[anchor], body))
    require(len({r["code"] for r in records}) == len(records), "DUPLICATE_KNOWLEDGE_ID")
    for record in records:
        record["document_sha256"] = sources[record["document"]]
    return digest(sources), records


def card(code, title, path, anchor, engines, body):
    lines = []
    for line in re.sub(r"(?ms)^```.*?^```[^\n]*", "", body).splitlines():
        if not line.strip() or re.search(r"(?i)(?:password|private.key|access.token|bearer\s)", line):
            continue
        line = clean(line)
        lines.extend(line[i : i + 600] for i in range(0, len(line), 600))
    return dict(
        code=code,
        title=clean(title),
        document=path,
        anchor=anchor,
        engine_routes=engines,
        platforms_mentioned=[
            p for p in ("Android", "iOS", "macOS", "Windows") if fold(p) in fold(title + body)
        ],
        symptoms=[i for i, line in enumerate(lines) if re.search(r"现象|症状|symptom", line, re.I)],
        qualifications=[
            i
            for i, line in enumerate(lines)
            if re.search(
                r"反例|例外|不能|不得|未测|不代表|对照|验证|回归|防复发|边界|验收|NOT_RUN|not |never ",
                line,
                re.I,
            )
        ],
        paragraphs=lines,
    )


def search(cards, query):
    require(isinstance(query, str) and 0 < len(query.strip()) <= 160, "BAD_QUERY")
    terms = fold(query).split()
    require(len(terms) <= 16, "BAD_QUERY")
    groups = [next((g for g in ALIASES if t in g), (t,)) for t in terms]
    results = []
    for obj, row in cards.items():
        if re.fullmatch(r"(?:pit|case)-\d+", terms[0]) and terms[0] != fold(row["code"]):
            continue
        title = fold(row["code"] + " " + row["title"])
        labels = fold(" ".join(row["engine_routes"]))
        lines = row["paragraphs"] or [row["title"]]

        def hits(text):
            return sum(any(w in text for w in g) for g in groups)

        best, i = max((hits(fold(s)), -i) for i, s in enumerate(lines))
        score = 5 * hits(title) + 3 * hits(labels) + best
        if score:
            line = lines[-i]
            pos = min((fold(line).find(w) for g in groups for w in g if w in fold(line)), default=0)
            start = max(0, pos - 55)
            results.append(
                dict(
                    object_id=obj,
                    score=score,
                    code=row["code"],
                    title=row["title"],
                    engine_routes=row["engine_routes"],
                    document=row["document"],
                    anchor=row["anchor"],
                    paragraph=-i,
                    snippet=line[start : start + 180],
                )
            )
    return sorted(results, key=lambda r: (-r["score"], r["code"]))
