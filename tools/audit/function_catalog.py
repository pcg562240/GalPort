"""GalPort function catalog v1. No I/O except the explicitly supplied catalog.
A source may omit context for absolute VA-only use, but never for RVA conversion.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re

VERSION = "galport.function-catalog/1"
HEX = re.compile(r"0[xX][0-9a-fA-F]{1,8}")


def unique(pairs):
    obj = {}
    for k, v in pairs:
        if k in obj:
            raise ValueError(f"duplicate field {k!r}")
        obj[k] = v
    return obj


def invalid_constant(s):
    raise ValueError("non-finite number")


def strict_json(data: bytes):
    return json.loads(data.decode("utf-8"), object_pairs_hook=unique, parse_constant=invalid_constant)


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def digest(obj) -> str:
    return sha(json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"),
                          allow_nan=False).encode())


def u32(v, field, *, integer=False):
    if not integer and isinstance(v, str) and HEX.fullmatch(v.strip()):
        v = int(v.strip(), 16)
    if type(v) is not int or not 0 <= v <= 0xFFFFFFFF:
        raise ValueError(f"invalid {field}: expected uint32" + ("" if integer else " or 0x hex"))
    return v


def address(row, base=None):
    if not isinstance(row, dict):
        raise ValueError("function must be an object")
    values = set()
    for key in ("address", "va", "address_int", "address_hex"):
        if key in row:
            if key == "address_hex" and not isinstance(row[key], str):
                raise ValueError("address_hex must be hexadecimal text")
            values.add(u32(row[key], key, integer=key == "address_int"))
    if "rva" in row:
        if base is None:
            raise ValueError("RVA requires an image base")
        values.add(u32(base + u32(row["rva"], "rva"), "base + rva"))
    if len(values) != 1 or 0 in values:
        raise ValueError("missing, zero or conflicting function address")
    va = values.pop()
    if base is not None and va < base:
        raise ValueError("function precedes image base")
    return va


def _identity(value):
    if not isinstance(value, str) or not re.fullmatch("[0-9a-fA-F]{64}", value) or int(value, 16) == 0:
        raise ValueError("invalid module_sha256")
    return value.lower()


def _text(value, field):
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"invalid {field}")
    return value


def normalize(data: bytes, *, image_base=None, module_sha256=None, image_size=None, module_index=None):
    src = strict_json(data)
    meta = src if isinstance(src, dict) else {}
    items = meta.get("functions") if isinstance(src, dict) else src
    if not isinstance(items, list) or not items:
        raise ValueError("missing or empty function catalog")
    if "schema_version" in meta and (type(meta["schema_version"]) is not int or meta["schema_version"] not in (1, 2)):
        raise ValueError("unsupported catalog schema_version")
    build = meta.get("build_id")
    if build is not None:
        build = _text(build, "build_id").strip()
    bases = {u32(image_base, "image_base")} if image_base is not None else set()
    modules = {_identity(module_sha256)} if module_sha256 is not None else set()
    for obj in [meta, *items]:
        if not isinstance(obj, dict):
            raise ValueError("invalid function")
        for field in ("image_base", "mapped_base"):
            if field in obj:
                bases.add(u32(obj[field], field))
        if "module_sha256" in obj:
            modules.add(_identity(obj["module_sha256"]))
    if len(bases) > 1 or len(modules) > 1:
        raise ValueError("conflicting module or catalog base")
    module = next(iter(modules), None)
    if module_index is not None and module:
        if module not in module_index:
            raise ValueError("catalog module not in module index")
        context = module_index[module]
        bases.add(u32(context["mapped_base"], "mapped_base"))
        if len(bases) > 1 or image_size not in (None, context["size_of_image"]):
            raise ValueError("conflicting mapped module context")
        image_size = context["size_of_image"]
    base = next(iter(bases), None)
    if image_size is not None:
        if base is None or not u32(image_size, "image_size", integer=True) or base + image_size > 2**32:
            raise ValueError("invalid module extent")
    funcs = {}
    for i, row in enumerate(items):
        va = address(row, base)
        key = f"0x{va:08X}"
        if key in funcs:
            raise ValueError(f"duplicate function definition at record {i}; use aliases[]")
        f = {k: v for k, v in row.items() if k not in (
            "va", "address_hex", "rva", "module_sha256", "image_base", "mapped_base")}
        f.update(address=key, address_int=va)
        if f.get("size") is None:
            f.pop("size", None)
        for attr in ("size", "num_instructions"):
            if attr in f:
                u32(f[attr], attr, integer=True)
        if "end" in f:
            last = u32(f["end"], "end")
            # An empty disasm32 entry may have an uninitialized end=0.
            if not (last == 0 and f.get("size") == 0):
                if last < va or ("size" in f and last != va + f["size"]):
                    raise ValueError(f"conflicting end at record {i}")
                if image_size is not None and last > base + image_size:
                    raise ValueError(f"end outside module at record {i}")
            f["end"] = last
        end = va + max(1, f.get("size", 0))
        if end > 2**32 or (image_size is not None and end > base + image_size):
            raise ValueError(f"function outside module at record {i}")
        if "name" in f and not isinstance(f["name"], str):
            raise ValueError("invalid name")
        if f.get("entry_kind", "start") not in ("start", "alias"):
            raise ValueError("invalid entry_kind")
        if "is_thunk" in f and type(f["is_thunk"]) is not bool:
            raise ValueError("invalid is_thunk")
        if "aliases" in f:
            aliases = f["aliases"]
            if not isinstance(aliases, list) or any(not isinstance(v, str) or not v.strip() for v in aliases):
                raise ValueError("expected aliases[] of names")
            if len(set(aliases)) != len(aliases) or f.get("name") in aliases:
                raise ValueError("duplicate alias")
            f["aliases"] = sorted(aliases)
        funcs[key] = f
    shape = "object" if isinstance(src, dict) else "list"
    provenance = dict(normalization=VERSION, sha256=sha(data), source_shape=shape,
                      source_schema=meta.get("schema_version", "legacy"),
                      producer=_text(meta.get("producer", "unknown"), "producer"),
                      producer_version=_text(meta.get("producer_version", "unknown"), "producer_version"),
                      module_sha256=module, image_base=base, build_id=build,
                      function_count=len(funcs),
                      unknown_sizes=sum("size" not in f for f in funcs.values()),
                      zero_sizes=sum(f.get("size") == 0 for f in funcs.values()))
    # Keep all non-address metadata. Raw hashes are provenance, not semantic input.
    extras = {k: v for k, v in meta.items() if k not in (
        "functions", "image_base", "mapped_base", "module_sha256", "build_id")}
    provenance["normalized_sha256"] = digest([VERSION, module, base, build, extras, funcs])
    if base is not None and module:
        spans = [(f["address_int"] - base, f.get("size")) for _, f in sorted(funcs.items())]
        provenance["module_rva_catalog_sha256"] = digest([VERSION, module, spans])
    return funcs, provenance


def load(path: Path, **context):
    return normalize(path.read_bytes(), **context)
