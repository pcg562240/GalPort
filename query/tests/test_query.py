import json
import tempfile
import unittest
from pathlib import Path

from query.core import Problem, Session
from query.evidence import normalize_report
from tools.audit.function_catalog import digest, normalize

from .prepare_sample import FIX, prepare


class Query(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.base = Path(tmp.name).resolve()
        cls.root = cls.base / "demo"
        cls.doc = prepare(cls.root)
        cls.session = Session(cls.root)
        cls.ids = {report["key"]: obj for obj, (report, _) in cls.session.reports.items()}

    def test_public_kb_and_scope(self):
        def search(query):
            return self.session.query("kb_search", dict(query=query, limit=3))["page"]

        self.assertEqual(self.session.scope["edition"], "public")
        self.assertEqual(len(self.session.cards), 19)
        for query, code in (("quick menu","005"), ("转场","008"), ("voices crackle","010"),
                            ("merge overwrites","012"), ("faster build","016")):
            self.assertIn("PIT-"+code, [hit["code"] for hit in search(query)["items"]])
        self.assertEqual(search("PIT-999")["total"], 0)
        self.assertEqual(search("not_a_keyword_220xyz")["total"], 0)
        case = search("CASE-003")["items"][0]
        self.assertEqual(case["document"], "cases/003-frame-time.md")
        oid = search("PIT-008")["items"][0]["object_id"]
        article = self.session.query("kb_get", {"object_id":oid})
        self.assertEqual(article["article"]["anchor"], "pit-008")
        self.assertIn("decoder", article["page"]["items"][0])
        other = self.base / "other"
        doc = prepare(other)
        doc["project_id"] = "another-demo"
        manifest = other / "manifest.json"
        manifest.write_text(json.dumps(doc))
        with self.assertRaisesRegex(Problem,"UNKNOWN_OBJECT"):
            Session(other).query("kb_get", {"object_id":oid})
        doc["edition"] = "internal"
        manifest.write_text(json.dumps(doc))
        with self.assertRaisesRegex(Problem,"BAD_MANIFEST"):
            Session(other)

    def test_summary_not_a_verdict(self):
        oid = self.ids["gates"]

        def get(**args):
            return self.session.query("evidence_get", dict(object_id=oid, limit=2, **args))

        s, f, full = get(), get(view="fold"), get(view="full")
        for value in (s, f, full):
            self.assertEqual(value["report"], s["report"])
            self.assertEqual(
                value["projection_sha256"],
                digest({k: v for k, v in value.items() if k != "projection_sha256"}),
            )
        self.assertEqual(s["report"]["unexpected_failures"], 2)
        self.assertEqual(s["report"]["counts"]["NOT_RUN"], 3)
        self.assertFalse(s["report"]["reported_release_ready"])
        self.assertFalse(s["report"]["usable_for_current_acceptance"])
        self.assertNotIn("exit_code", f["page"]["items"][1])
        self.assertEqual(full["page"]["items"][1]["exit_code"], 1)
        page = s["page"]
        self.assertEqual((page["total"], page["shown"], page["omitted_ranges"]), (6, 2, [[2, 6]]))
        with self.assertRaisesRegex(Problem, "STALE_OR_WRONG_CURSOR"):
            get(view="full", cursor=page["next_cursor"])
        rows = []
        while True:
            self.assertEqual(page["offset"], len(rows))
            rows.extend(page["items"])
            if not page["next_cursor"]:
                break
            page = get(cursor=page["next_cursor"])["page"]
        self.assertEqual(len({r["id"] for r in rows}), 6)
        self.assertEqual(rows[-1]["status"], "FAIL")
        s["report"]["counts"]["FAIL"] = 0
        self.assertEqual(get()["report"]["counts"]["FAIL"], 2)

    def test_fixture_counterexample_and_catalog(self):
        res = self.session.query("evidence_get", dict(object_id=self.ids["fixture"]))
        self.assertEqual(res["report"]["observed"], {"MATCH": 1, "MISMATCH": 2})
        self.assertEqual(res["report"]["expected_negative"], 1)
        self.assertEqual(res["report"]["unexpected_failures"], 1)
        self.assertEqual(
            [(r["status"], r.get("observed")) for r in res["page"]["items"]],
            [("PASS", "MISMATCH"), ("FAIL", "MISMATCH"), ("NOT_RUN", None)],
        )
        report = self.session.query("evidence_get", dict(object_id=self.ids["catalog"]))["report"]
        meta = normalize((FIX / "generate.json").read_bytes())[1]
        self.assertEqual(report["catalog"]["normalized_sha256"], meta["normalized_sha256"])

    def test_registration_invalidation_and_foreign_ids(self):
        root = self.base / "mutation"
        doc = prepare(root)
        old = Session(root)
        first = old.query("evidence_get", dict(object_id=self.ids["gates"], limit=2))
        cursor = first["page"]["next_cursor"]
        path = root / "reports" / "gates.json"
        path.write_bytes(path.read_bytes() + b"\n")
        with self.assertRaisesRegex(Problem, "SNAPSHOT_CHANGED_REOPEN"):
            old.query("project_get", {})
        with self.assertRaisesRegex(Problem, "SNAPSHOT_MISMATCH"):
            Session(root, old.snapshot)
        fresh = Session(root)
        report = fresh.query("project_get", {})["reports"][0]
        self.assertIn("DIGEST_MISMATCH", report["issues"])
        with self.assertRaisesRegex(Problem, "UNKNOWN_OBJECT"):
            fresh.query("evidence_get", dict(object_id=self.ids["gates"]))
        with self.assertRaisesRegex(Problem, "STALE_OR_WRONG_CURSOR"):
            fresh.query("evidence_get", dict(object_id=report["object_id"], cursor=cursor))
        doc["project_id"] = "other"
        (root / "manifest.json").write_text(json.dumps(doc))
        self.assertIn("PROJECT_MISMATCH", Session(root).query("project_get", {})["reports"][0]["issues"])
        path.unlink()
        missing = Session(root)
        self.assertEqual(missing.query("project_get", {})["reports"][0]["issues"], ["MISSING"])
        path.symlink_to(FIX / "gates.json")
        with self.assertRaises(Problem):
            Session(root)
        doc["reports"][0]["key"] = "../outside"
        (root / "manifest.json").write_text(json.dumps(doc))
        with self.assertRaisesRegex(Problem, "BAD_MANIFEST"):
            Session(root)

    def test_untrusted_or_stale_claims(self):
        entry = dict(self.doc["reports"][0], historical=True)
        bad = dict(
            json.loads((FIX / "gates.json").read_bytes()),
            release_ready=True,
            status="PASS",
            platform="wrong",
            build_id="old",
            run_id="old",
            run_nonce="keep-this-private",
            command="not-authorized",
            evidence_paths=["/home/private"],
        )
        report, rows = normalize_report(self.doc, entry, json.dumps(bad).encode())
        self.assertEqual((report["reported_release_ready"], report["reported_status"]), (True, "PASS"))
        self.assertFalse(report["usable_for_current_acceptance"])
        self.assertTrue(
            {
                "HISTORICAL",
                "DIGEST_MISMATCH",
                "PLATFORM_MISMATCH",
                "BUILD_ID_CONFLICT",
                "RUN_ID_MISMATCH",
                "INCONSISTENT_RELEASE_CLAIM",
            }
            <= set(report["issues"])
        )
        for forbidden in ("not-authorized", "/home/private", "keep-this-private"):
            self.assertNotIn(forbidden, json.dumps([report, rows]))
        bad["schema_version"] = 77
        report, rows = normalize_report(self.doc, entry, json.dumps(bad).encode())
        self.assertIn("UNSUPPORTED_SCHEMA", report["issues"])
        self.assertTrue(report["reported_release_ready"])
        self.assertFalse(rows)
        for raw in (b"{", b'{"status":"FAIL","status":"PASS"}'):
            self.assertIn("INVALID_REPORT", normalize_report(self.doc, entry, raw)[0]["issues"])

    def test_deny_tool_paths_and_unknown_options(self):
        for tool, args in [
            ("project_get", {"edition": "internal"}),
            ("kb_get", {"path": "/tmp"}),
            ("kb_search", {"query": "x", "limit": True}),
            ("build", {}),
            ("evidence_get", {"object_id": self.ids["gates"], "view": "raw"}),
            ("evidence_get", {"object_id": self.ids["gates"], "cursor": "1.invalid"}),
        ]:
            with self.subTest(tool=tool, args=args), self.assertRaises(Problem):
                self.session.query(tool, args)
