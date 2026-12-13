"""Adapters, not validators of release eligibility. Never dereference report paths."""

import math
import re
from collections import Counter

from tools.audit.function_catalog import digest, normalize, sha, strict_json


class Problem(ValueError):
    """Safe machine-readable failure; never include arbitrary input text."""


def require(ok, code="INVALID_REPORT"):
    if not ok:
        raise Problem(code)


def ident(value):
    require(isinstance(value, str) and re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._:+-]{0,127}", value))
    return value


def fingerprint(value):
    require(isinstance(value, str) and re.fullmatch("[a-f0-9]{64}", value) and int(value, 16))
    return value


def number(value):
    require(type(value) in (int, float) and 0 <= value < 2**63 and math.isfinite(value))
    return value


STATES = {
    "PASS",
    "FAIL",
    "NOT_RUN",
    "NOT_APPLICABLE",
    "MISSING",
    "BLOCKED",
    "OBSERVED",
    "ERROR",
    "INCOMPLETE",
}
KINDS = ("gates", "fixture", "stages", "coverage", "discovery", "catalog")
FIELDS = (
    "project_id",
    "platform",
    "build_inputs_id",
    "artifact_sha256",
    "run_id",
    "test_kind",
    "gate_mode",
    "recorded_at",
    "source_sha256",
    "source_section",
    "retry_of_run_id",
    "verification_scope",
    "capability_manifest_sha256",
)


def fact(name, status, **extra):
    require(status in STATES)
    return {"id": ident(name), "status": status, **extra}


def checked_list(rows):
    require(isinstance(rows, list) and 0 < len(rows) <= 50000)
    ids = set()
    for row in rows:
        require(isinstance(row, dict))
        name = ident(row["id"])
        require(name not in ids, "DUPLICATE_CHECK")
        ids.add(name)
    return rows


def gates(src):
    rows = []
    for row in checked_list(src["gates"]):
        status = row["status"]
        require(status in ("PASS", "FAIL", "NOT_RUN", "NOT_APPLICABLE"))
        code = row.get("exit_code")
        require(code is None or type(code) is int)
        rows.append(
            fact(row["id"], status, exit_code=code, inconsistent=status == "PASS" and code not in (None, 0))
        )
    return rows


def stages(src):
    # Explicitly reviewed, source-pinned history; not a machine gate result.
    fingerprint(src["source_sha256"])
    ident(src["source_section"])
    rows = []
    for r in checked_list(src["checks"]):
        require(r["platform"] in ("host", "macos", "android", "ios"))
        row = fact(
            r["id"],
            r["status"],
            platform=r["platform"],
            stage=ident(r["stage"]),
            scope=ident(r["scope"]),
            version=ident(r["version"]),
            lines=ident(r["lines"]),
        )
        if "build" in r:
            row["build"] = ident(r["build"])
        if "artifact_sha256" in r:
            row["artifact_sha256"] = fingerprint(r["artifact_sha256"])
        rows.append(row)
    return rows


def fixture(src):
    rows = []
    for r in checked_list(src["results"]):
        expected = r["expect_differential_failure"]
        require(type(expected) is bool and isinstance(r["stages"], dict))
        require(0 < len(r["stages"]) <= 24)
        observed = ident(r["stages"]["semantic_compare"])
        invalid = r["status"] == "PASS" and observed != ("MISMATCH" if expected else "MATCH")
        fields = r.get("mismatch_fields", [])
        require(isinstance(fields, list) and len(fields) <= 64)
        rows.append(
            fact(
                r["id"],
                r["status"],
                expected_negative=expected,
                observed=observed,
                mismatch_fields=[ident(x) for x in fields],
                inconsistent=invalid,
                stages={ident(k): ident(v) for k, v in r["stages"].items()},
                failure_class=ident(r["failure_class"]) if r.get("failure_class") else None,
            )
        )
    require(len(rows) == src["total_fixtures"] and type(src["total_fixtures"]) is int)
    if "unicorn_oracle_status" in src:
        require(not any(r["id"] == "unicorn_oracle" for r in rows))
        rows.append(fact("unicorn_oracle", src["unicorn_oracle_status"]))
    return rows


def observations(src, kind, summary):
    """Audit outputs (untagged lists and coverage v2). No inferred platform or acceptance."""
    require(isinstance(src, list) and src)
    names = set()
    rows = []
    fields = (
        (
            "total_functions",
            "executed_functions",
            "function_coverage_pct",
            "executed_code_bytes",
            "total_catalog_bytes",
            "byte_coverage_pct",
        )
        if kind == "coverage"
        else (
            "catalog_functions",
            "dispatch_functions",
            "text_coverage_pct",
            "vtables_detected",
            "vtable_targets_total",
            "vtable_targets_in_dispatch",
            "vtable_targets_missing_count",
            "gap_seed_candidates_count",
        )
    )
    require(len(src) <= 128 and all(isinstance(t, dict) for t in src))
    version = src[0].get("schema_version", "untagged-list")
    if any("schema_version" in t for t in src):
        require(
            kind == "coverage"
            and all(type(t.get("schema_version")) is int and t["schema_version"] == 2 for t in src),
            "UNSUPPORTED_SCHEMA",
        )
    summary["source_schema"] = version
    for target in src:
        label = ident(target["target"])
        require(label not in names)
        names.add(label)
        context = {}
        if version == 2:
            if target.get("build_id"):
                context["build_id"] = ident(target["build_id"])
            run_ids = target.get("run_ids", [])
            require(isinstance(run_ids, list) and len(run_ids) <= 256)
            context["run_ids"] = [ident(run) for run in run_ids]
            context["functions_catalog_sha256"] = fingerprint(target["functions_catalog_sha256"])
            context["coverage_granularity"] = ident(target["coverage_granularity"])
        for field in fields:
            value = number(target[field])
            require(value <= 100 if field.endswith("_pct") else type(value) is int)
            rows.append(
                fact(label + "." + field, "OBSERVED", metric=field, target=label, value=value, **context)
            )
        if kind == "coverage":
            require(target["executed_functions"] <= target["total_functions"])
    return rows


def parse(kind, raw, src, summary):
    if kind == "catalog":
        if isinstance(src, dict) and "schema_version" in src:
            require(
                type(src["schema_version"]) is int and src["schema_version"] in (1, 2), "UNSUPPORTED_SCHEMA"
            )
        _, meta = normalize(raw)
        summary["catalog"] = {
            k: meta[k]
            for k in (
                "normalization",
                "normalized_sha256",
                "module_sha256",
                "function_count",
                "unknown_sizes",
                "zero_sizes",
            )
        }
        for key in ("producer", "producer_version"):
            summary["catalog"][key] = ident(meta[key])
        return [fact("catalog", "OBSERVED", count=meta["function_count"])]
    if kind in ("coverage", "discovery"):
        return observations(src, kind, summary)
    require(isinstance(src, dict))
    version = src.get("schema_version")
    require(
        type(version) is int and version in {"stages": (1,), "fixture": (2,), "gates": (1, 2)}[kind],
        "UNSUPPORTED_SCHEMA",
    )
    if kind == "gates":
        require(type(src.get("release_ready")) is bool)
        return gates(src)
    if kind == "fixture":
        if "unicorn_oracle_summary" in src:
            totals = src["unicorn_oracle_summary"]
            keys = ("required", "passed", "skipped", "not_run", "error")
            require(
                isinstance(totals, dict) and all(type(totals[k]) is int and totals[k] >= 0 for k in keys)
            )
            summary["oracle_counts"] = {k: totals[k] for k in keys}
        if "production_lifter_verified" in src:
            require(type(src["production_lifter_verified"]) is bool)
            summary["reported_production_lifter_verified"] = src["production_lifter_verified"]
        return fixture(src)
    return stages(src)


def marked(r):
    return (
        r["status"] not in ("PASS", "OBSERVED")
        or r.get("expected_negative")
        or r.get("inconsistent")
        or any(
            s in ("FAIL", "NOT_RUN", "BLOCKED", "MISMATCH", "ERROR", "INCOMPLETE")
            for s in r.get("stages", {}).values()
        )
    )


def normalize_report(project, entry, raw):
    kind = entry["kind"]
    issues = []
    rows = []
    summary = dict(
        key=entry["key"],
        kind=kind,
        expected_sha256=entry["sha256"],
        raw_sha256=sha(raw) if raw is not None else None,
        source_schema=None,
        historical=entry["historical"],
        source_mtime_utc=entry.get("source_mtime_utc"),
        reported_release_ready=None,
        reported_status=None,
        source_identity={},
        issues=issues,
        usable_for_current_acceptance=False,
    )
    if entry["historical"]:
        issues.append("HISTORICAL")
    if raw is None:
        issues.append("MISSING")
    else:
        if sha(raw) != entry["sha256"]:
            issues.append("DIGEST_MISMATCH")
        try:
            src = strict_json(raw)
            obj = src if isinstance(src, dict) else {}
            version = obj.get("schema_version")
            summary["source_schema"] = version if type(version) is int else "legacy-or-unknown"
            if type(obj.get("release_ready")) is bool:
                summary["reported_release_ready"] = obj["release_ready"]
            if isinstance(obj.get("status"), str) and obj["status"] in STATES:
                summary["reported_status"] = obj["status"]
            identity = summary["source_identity"]
            for key in FIELDS:
                if obj.get(key) not in (None, ""):
                    identity[key] = (fingerprint if key.endswith("sha256") else ident)(obj[key])
            if obj.get("run_nonce"):
                identity["run_nonce_sha256"] = sha(ident(obj["run_nonce"]).encode())
            if obj.get("build_id"):
                bid = ident(obj["build_id"])
                if identity.setdefault("build_inputs_id", bid) != bid:
                    issues.append("BUILD_ID_CONFLICT")
            if identity.get("project_id", project["project_id"]) != project["project_id"]:
                issues.append("PROJECT_MISMATCH")
            for key in ("build_inputs_id", "run_id", "artifact_sha256", "platform"):
                want = entry.get(key, project.get(key))
                if want and identity.get(key) != want:
                    issues.append(key.upper() + ("_MISMATCH" if key in identity else "_MISSING"))
            if entry.get("build_inputs_id") and project.get("build_inputs_id") not in (
                None,
                entry["build_inputs_id"],
            ):
                issues.append("MANIFEST_BUILD_CONFLICT")
            if kind == "gates":
                if not all(identity.get(k) for k in ("build_inputs_id", "run_id", "platform")):
                    issues.append("INCOMPLETE_IDENTITY")
                if not entry.get("build_inputs_id", project.get("build_inputs_id")):
                    issues.append("UNBOUND_BUILD")
            elif not entry["historical"]:
                issues.append("NON_GATE_EVIDENCE")
            rows = parse(kind, raw, src, summary)
            if any(r.get("inconsistent") for r in rows):
                issues.append("INCONSISTENT_OBSERVATION")
            if summary["reported_release_ready"] and (
                kind != "gates"
                or identity.get("gate_mode") != "release"
                or identity.get("test_kind") not in ("game", "device")
                or not identity.get("artifact_sha256")
                or any(r["status"] in ("FAIL", "NOT_RUN") for r in rows)
            ):
                issues.append("INCONSISTENT_RELEASE_CLAIM")
        except Problem as e:
            issues.append(str(e))
        except (ValueError, TypeError, KeyError, OverflowError, RecursionError):
            issues.append("INVALID_REPORT")
    summary["validity"] = "SOURCE_ONLY" if not issues else "NOT_CURRENT"
    summary["item_count"] = len(rows)
    summary["counts"] = dict(Counter(r["status"] for r in rows))
    summary["expected_negative"] = sum(bool(r.get("expected_negative")) for r in rows)
    summary["unexpected_failures"] = sum(
        r["status"] in ("FAIL", "ERROR") or bool(r.get("inconsistent")) for r in rows
    )
    summary["failure_classes"] = dict(
        Counter(
            r.get("failure_class") or "UNCLASSIFIED"
            for r in rows
            if r["status"] in ("FAIL", "ERROR") or r.get("inconsistent")
        )
    )
    summary["stage_outcomes"] = dict(Counter(s for r in rows for s in r.get("stages", {}).values()))
    summary["observed"] = dict(Counter(r["observed"] for r in rows if "observed" in r))
    summary["exception_count"] = sum(bool(marked(r)) for r in rows)
    summary["content_sha256"] = digest([summary, rows])
    return summary, rows
