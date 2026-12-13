"""Optional protocol tests in the pinned SDK environment."""

import asyncio
import importlib.util
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from .clients import compare, sdk, server_args
from .prepare_sample import prepare
from .replay import questions


@unittest.skipUnless(importlib.util.find_spec("mcp"), "install query/requirements-mcp.txt")
class Transport(unittest.TestCase):
    def test_stdio_legacy_modern_and_cli(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            prepare(root)
            samples = questions(root, "PIT-008")
            snapshot = samples[0]["response"]["scope"]["snapshot"]
            for mode, protocol in (("legacy", "2025-11-25"), ("auto", "2026-07-28")):
                reqs = [dict(tool=q["tool"], arguments=q["arguments"]) for q in samples]
                with self.subTest(mode=mode):
                    client = asyncio.run(sdk(mode, root, snapshot, reqs))
                    self.assertEqual(client["protocol"], protocol)
                    compare(client, samples)

    def test_real_session_detects_changed_inputs(self):
        import sys

        from mcp import Client, StdioServerParameters

        from query.core import Session

        with TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            prepare(root)
            snapshot = Session(root).snapshot

            async def check():
                params = StdioServerParameters(command=sys.executable, args=server_args(root, snapshot))
                async with Client(params, mode="auto", read_timeout_seconds=15) as c:
                    self.assertFalse((await c.call_tool("project_get", {})).is_error)
                    (root / "reports" / "gates.json").unlink()
                    result = await c.call_tool("project_get", {})
                    self.assertTrue(result.is_error)
                    self.assertIn("SNAPSHOT_CHANGED_REOPEN", result.content[0].text)

            asyncio.run(check())

    def test_versioned_list_negative_controls(self):
        # SDK 2.3.0 wire schemas, separate from the real stdio tests.
        from mcp_types import _v2025_11_25 as legacy
        from mcp_types import _v2026_07_28 as modern
        from pydantic import ValidationError

        example = {"tools": [], "ttlMs": 0, "cacheScope": "private", "resultType": "complete"}
        modern.ListToolsResult.model_validate(example)
        for missing in (("resultType",), ("ttlMs", "cacheScope")):
            payload = {k: v for k, v in example.items() if k not in missing}
            legacy.ListToolsResult.model_validate(payload)
            with self.assertRaises(ValidationError):
                modern.ListToolsResult.model_validate(payload)
