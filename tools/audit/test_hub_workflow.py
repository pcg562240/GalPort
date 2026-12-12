"""Isolated workflow tests. No old game, real inbox or existing proof required."""
import copy
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

HUB = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(HUB / "tools"))
import retro
import check_backflow_status as status


def write(path, obj):
    path.write_text(json.dumps(obj), encoding="utf-8")
    return status.sha256_file(path)


class HubWorkflow(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name).resolve()

    def test_packet_id_and_review(self):
        inbox = self.base / "候选"
        a = inbox / "第一份"
        a.mkdir(parents=True)
        doc = a / "RETRO.md"
        doc.write_text("经验甲", encoding="utf-8")
        (a / ".DS_Store").write_bytes(b"\0")
        first, = retro.inventory(inbox)
        shutil.copytree(a, inbox / "第二份")
        self.assertEqual([row["state"] for row in retro.scan(inbox, {})], ["unreviewed", "same_content"])
        row = dict(first, decision="partial", reason="synthetic", date="2026-12-12",
                   targets=["docs/topic.md#unit"])
        docs = {"docs/topic.md": '<a id="unit"></a>'}
        known = retro.check_ledger([row], docs)
        with self.assertRaises(ValueError):
            retro.check_ledger([row, row], docs)
        for field, value in (("decision", "PASS"), ("targets", ["docs/topic.md#bad"]), ("reason", "")):
            with self.assertRaises(ValueError):
                retro.check_ledger([{**row, field: value}], docs)
        doc.write_text("经验乙", encoding="utf-8")
        self.assertEqual(sorted(x["state"] for x in retro.scan(inbox, known)), ["partial", "unreviewed"])

    def test_legacy_attachments(self):
        folder = self.base / "legacy"
        (folder / "tests/__pycache__").mkdir(parents=True)
        (folder / "patches").mkdir()
        (folder / "REVIEW.md").write_text("notes")
        src = folder / "tests/tool.py"
        src.write_text('raise AssertionError("never run candidate code")')
        diff = folder / "patches/01.patch"
        diff.write_text("inert")
        sha = status.sha256_file(diff)
        manifest = folder / "manifest.json"
        write(manifest, {"patches": [{"patch_file": "patches/01.patch", "patch_sha256": sha}]})
        row, = retro.inventory(self.base)
        self.assertEqual((row["files"], row["patches"], row["declared_files"], row["unlisted"]), (4, 1, 1, 2))
        (folder / "tests/__pycache__/tool.pyc").write_bytes(b"\\0")
        self.assertEqual(list(retro.inventory(self.base)), [row])
        diff.write_text("changed")
        with self.assertRaisesRegex(ValueError, "manifest mismatch"):
            list(retro.inventory(self.base))
        write(manifest, {"item": {"path": "../external", "sha256": sha}})
        with self.assertRaisesRegex(ValueError, "manifest mismatch"):
            list(retro.inventory(self.base))
        write(manifest, {})
        with self.assertRaisesRegex(ValueError, "patch without"):
            list(retro.inventory(self.base))

    def test_packet_filter(self):
        for name in ("asset.bin", "binary.md", "run.py", "link.md"):
            path = self.base / name
            if name == "link.md":
                path.symlink_to(self.base)
            else:
                path.write_bytes(b"\0" if name == "binary.md" else b"do not execute")
            with self.assertRaises(ValueError):
                list(retro.inventory(self.base))
            path.unlink()

    def test_independent_bootstrap(self):
        original = self.base / "原盘副本"
        original.mkdir()
        (original / "marker").write_bytes(b"unchanged")
        port = self.base / "new port"
        cmd = [sys.executable, "-B", str(HUB / "tools/init_port_project.py"), "--original-dir", str(original),
               "--game-id", "smoke", "--project-slug", "engine", "--display-title", "测试",
               "--exe-name", "Game.exe", "--with-pcrecomp", "--dest"]
        for bad in (original, original / "new", self.base, HUB / "no-port-here"):
            result = subprocess.run([*cmd, str(bad), "--force", "--dry-run"], capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("separate", result.stderr)
        subprocess.run([*cmd, str(port)], capture_output=True, check=True)
        cl = (port / "docs/PORTING_CHECKLIST.md").read_text(encoding="utf-8")
        self.assertIn("$GALPORT_ROOT", cl)
        self.assertNotIn(str(HUB), cl)
        self.assertIn("CONTRIBUTING.md", cl)
        for name in (".gitignore", "docs/GALPORT_LICENSE.md", "docs/GALPORT_THIRD_PARTY.md"):
            self.assertTrue((port / name).is_file())
        self.assertIn("*.p12", (port / ".gitignore").read_text())
        self.assertIn("不得直接修改通用库", cl)
        self.assertNotIn("沉淀回通用库", cl)
        for src in status.source_files(HUB / "tools/pcrecomp"):
            self.assertEqual((port / src.relative_to(HUB)).read_bytes(), src.read_bytes())
        manifest = port / "re_out/smoke/baseline_manifest.json"
        guard = [sys.executable, "-B", "tools/distribution/baseline_guard.py"]
        subprocess.run([*guard, "create", str(original), "--out", str(manifest)], cwd=port, check=True, capture_output=True)
        gate = subprocess.run(["bash", "scripts/test_runtime.sh", "--bootstrap", str(original), str(manifest)],
                              cwd=port, capture_output=True)
        self.assertEqual(gate.returncode, 3, gate.stderr[-500:])
        proof, = (port / "re_out/smoke/evidence").glob("*/result.json")
        report = json.loads(proof.read_bytes())
        self.assertFalse(report["release_ready"])
        self.assertEqual(report["test_kind"], "bootstrap")
        subprocess.run([*guard, "verify", str(original), "--baseline", str(manifest), "--strict-release"],
                       cwd=port, check=True, capture_output=True)

    def test_workspace_and_migration_binding(self):
        root = self.base
        (root / "scaffold").mkdir()
        folder = root / "tools/pcrecomp/tools/pe"
        folder.mkdir(parents=True)
        path = folder / "catalog.py"
        path.write_bytes(b"# fixture")
        rel = path.relative_to(root).as_posix()
        base = dict(host_platform="fixture", run_id="migration-run")
        migration = dict(base, project="cases/000-fixture", artifact_sha256="1"*64,
                         migrated_version="1.0.0", build_inputs_id="input")
        m_sha = write(root / "m.json", migration)
        versions = dict(scaffold_version="2.1.5", shared_runtime_version="2.1.5",
                        workspace_digest=status.compute_workspace_digest(root))
        run = dict(base, run_id="self-check")
        digests = status.collect_hub_core_digests(root)
        self.assertIn(rel, digests)
        proof = dict(run, **versions, verified_hub_digests=digests, verified_platforms=["fixture"])
        runs = {"test": dict(run, evidence_file="t.json", evidence_sha256=write(root / "t.json", proof)),
                "migration": dict(base, evidence_file="m.json", evidence_sha256=m_sha)}
        item = dict(id="fixture", status="migrated_to_other_games", hub_files=[rel],
                    hub_files_sha256=digests, regression_test=rel, pending_migration_projects=[],
                    scaffold_version="2.1.5", verified_platforms=["fixture"], verification_run_ref="test",
                    migrated_projects=[dict(migration, verification_run_ref="migration", evidence_sha256=m_sha)])
        doc = dict(versions, verification_runs=runs, schema_version=2, items=[item],
                   allowed_states=list(status.CANONICAL_STATES))

        def validate(obj):
            write(root / "status.json", obj)
            return status.validate_backflow_status(root / "status.json", root)

        self.assertEqual(validate(doc), [])
        for field in ("artifact_sha256", "evidence_sha256", "migrated_version", "project", "run_id",
                      "build_inputs_id", "verified_platforms", "host_platform"):
            variant = copy.deepcopy(doc)
            row = variant["items"][0]
            if field == "verified_platforms":
                row[field] = ["not-tested"]
            elif field == "host_platform":
                variant["verification_runs"]["test"][field] = "not-tested"
            else:
                row["migrated_projects"][0][field] = "2"*64
            self.assertIn(field, str(validate(variant)))
        path.write_bytes(b"# changed")
        self.assertIn("STALE_VERIFICATION", str(validate(doc)))
        updated = status.compute_workspace_digest(root)
        self.assertNotEqual(updated, versions["workspace_digest"])
        doc["workspace_digest"] = updated
        self.assertIn("STALE_VERIFICATION", str(validate(doc)))


if __name__ == "__main__":
    unittest.main()
