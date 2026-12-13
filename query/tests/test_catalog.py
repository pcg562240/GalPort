"""Run at repo root: python3 -B -m unittest query.tests.test_catalog -v"""

import json
import struct
import subprocess
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from query.evidence import normalize_report
from tools.audit import audit_discovery as ad
from tools.audit import build_identity as bi
from tools.audit import coverage_report as cov
from tools.audit import function_catalog as fc
from tools.pcrecomp.tools.disasm.disasm32 import Function, _func_to_dict

FIX = Path(__file__).parent / "fixtures"
BASE, VA = 4194304, 4198400


def data_fixture():
    # Only a .data section: no machine instructions or entry point.
    data = bytearray(1024)

    def put(at, fmt, *args):
        struct.pack_into("<" + fmt, data, at, *args)

    put(0, "2s", b"MZ")
    put(60, "I", 128)
    put(128, "4sHHIIIHH", b"PE\0\0", 332, 1, 1, 0, 0, 224, 258)
    put(152, "H", 267)
    put(160, "I", 512)
    put(180, "III", BASE, 4096, 512)
    put(208, "II", 8192, 512)
    put(220, "H", 2)
    put(244, "I", 16)
    put(376, "8sIIIIIIHHI", b".data", 4, 4096, 512, 512, 0, 0, 0, 0, 1073741888)
    return bytes(data)


class Contract(unittest.TestCase):
    def setUp(self):
        d = TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.module = Path(d.name) / "container.bin"
        self.module.write_bytes(data_fixture())
        self.path = Path(d.name) / "catalog.json"

    def identity(self):
        return bi.inspect_pe32_module(self.module, functions_json=self.path)["functions_catalog"]

    def good(self, obj):
        self.path.write_text(json.dumps(obj))
        disc = ad.load_functions_catalog(self.path)
        coverage, _, _ = cov.load_funcs_catalog(self.path)
        self.assertEqual(list(coverage.values()), disc)
        self.assertEqual(ad.parse_func_address(disc[0]), VA)
        report = self.identity()
        self.assertEqual(report["function_count"], len(disc))
        self.assertEqual(report["sha256"], fc.sha(self.path.read_bytes()))
        return report

    def test_producer_shapes(self):
        src = json.loads((FIX / "disasm32.json").read_bytes())
        self.assertEqual(src["functions"][0], _func_to_dict(Function(VA, end=VA + 4, size=4, name="demo")))
        d = self.good(src)
        g = self.good(json.loads((FIX / "generate.json").read_bytes()))
        self.assertEqual(g["unknown_sizes"], 1)
        self.assertNotEqual(g["module_rva_catalog_sha256"], d["module_rva_catalog_sha256"])
        row = src["functions"][0]
        row["address"] = row.pop("address_hex")
        self.assertEqual(d["normalized_sha256"], self.good(src)["normalized_sha256"])
        explicit = self.good([dict(address=VA, size=0, aliases=["also_demo"])])
        self.assertEqual(explicit["zero_sizes"], 1)
        self.assertNotEqual(g["module_rva_catalog_sha256"], explicit["module_rva_catalog_sha256"])

    def test_real_coverage_cli_preserves_unknown_size(self):
        coverage = self.path.with_name("entry.json")
        output = self.path.with_name("coverage.json")
        coverage.write_text(
            json.dumps(
                dict(
                    schema_version=2,
                    target="demo",
                    total_functions=1,
                    executed_functions=1,
                    executed_vas=[hex(VA)],
                    call_counts={hex(VA): 2},
                )
            )
        )
        for name, size in (("generate", None), ("disasm32", 4)):
            cmd = [
                sys.executable,
                "-B",
                str(Path(cov.__file__)),
                "--name",
                "demo",
                "--funcs",
                str(FIX / (name + ".json")),
                "--cov",
                str(coverage),
                "--json-out",
                str(output),
            ]
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
            self.assertEqual(result.returncode, 0, result.stderr)
            rep = json.loads(output.read_bytes())[0]
            self.assertEqual(rep["top_hot_functions"][0]["size_bytes"], size)
            raw = output.read_bytes()
            header, rows = normalize_report(
                {"project_id": "demo"},
                dict(kind="coverage", key="generated", sha256=fc.sha(raw), historical=False),
                raw,
            )
            self.assertEqual(header["source_schema"], 2)
            self.assertEqual(header["issues"], ["NON_GATE_EVIDENCE"])
            self.assertEqual(
                rows[0]["functions_catalog_sha256"], fc.sha((FIX / (name + ".json")).read_bytes())
            )
            self.assertEqual(
                {row["metric"]: row["value"] for row in rows}["total_catalog_bytes"], size or 0
            )
            self.assertIn("unknown" if size is None else "4B", result.stdout)

    def test_rva_and_alias(self):
        self.good(
            dict(
                schema_version=2,
                image_base=BASE,
                functions=[dict(rva=4096, va=VA), dict(address=VA + 1, entry_kind="alias")],
            )
        )

    def test_index_requires_matching_context(self):
        module = "d" * 64
        index = {module: dict(mapped_base=BASE, size_of_image=8192)}
        src = dict(module_sha256=module, functions=[dict(rva=4096)])
        _, meta = fc.normalize(json.dumps(src).encode(), module_index=index)
        self.assertEqual(meta["image_base"], BASE)
        for bad in (
            dict(src, image_base=BASE + 1),
            dict(src, functions=[dict(rva=8192)]),
            dict(src, module_sha256="a" * 64),
        ):
            with self.assertRaises(ValueError):
                fc.normalize(json.dumps(bad).encode(), module_index=index)

    def test_reject_ambiguous_and_malformed(self):
        a = dict(address=VA)
        for item in (
            [],
            [a, a],
            [a, dict(address=VA, size=2)],
            [dict(address=True)],
            [dict(a, address_hex=hex(VA + 1))],
            [dict(a, address_int=VA + 2)],
            [dict(va="401000")],
            [dict(a, aliases=["x", "x"])],
            [dict(a, size=-1)],
            [dict(address_hex=VA)],
            [dict(a, rva=3)],
            [dict(a, size=1, end=VA + 2)],
            [dict(a, size=True)],
            dict(schema_version=20, functions=[a]),
            dict(image_base=BASE, functions=[dict(a, rva=1)]),
            dict(module_sha256="a" * 64, functions=[dict(a, module_sha256="b" * 64)]),
        ):
            with self.subTest(item=item):
                self.path.write_text(json.dumps(item))
                for reader in (
                    lambda: ad.load_functions_catalog(self.path),
                    self.identity,
                    lambda: cov.load_funcs_catalog(self.path),
                ):
                    with self.assertRaises(ValueError):
                        reader()
        for raw in (b'[{"address":1,"address":1}]', b'[{"rva":1}]', b'[{"va":4294967295,"size":2}]'):
            with self.assertRaises(ValueError):
                fc.normalize(raw)
        for obj in (dict(image_base=1, functions=[a]), dict(module_sha256="d" * 64, functions=[a])):
            self.path.write_text(json.dumps(obj))
            with self.assertRaises(ValueError):
                self.identity()
