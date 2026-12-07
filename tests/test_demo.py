import tempfile
import json
import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import demo_serve_scan  # noqa: E402

JOB = "0b7e2a3c-1d4f-4a5b-9c6d-7e8f9a0b1c2d"
SUMMARY = {"schema_version": "2", "scan_id": "x", "findings": {"total": 1, "high": 1, "medium": 0, "low": 0}}


class ServeScanTest(unittest.TestCase):
    def test_summary_from_nyx_serve(self):
        result = {
            "nyx_version": "0.9.0",
            "scan": {"id": "3dce0307-1111-4222-8333-444455556666", "duration_secs": 0.6234, "files_scanned": 102, "languages": ["javascript"]},
            "summary": {"total": 27, "by_severity": {"HIGH": 9, "MEDIUM": 12, "LOW": 6}},
        }
        doc = demo_serve_scan.summarize(result)
        self.assertEqual(doc["findings"], {"total": 27, "high": 9, "medium": 12, "low": 6})
        self.assertEqual(doc["duration_s"], 0.623)
        self.assertEqual(doc["schema_version"], "2")

    def test_checkout_name_matches_the_website(self):
        self.assertEqual(demo_serve_scan.checkout_name("OWASP/NodeGoat"), "NodeGoat")
        self.assertEqual(demo_serve_scan.checkout_name("a/.hidden"), "hidden")
        for bad in ("a", "a/b/c", "../x", "a/b c", "-a/b"):
            with self.assertRaises(ValueError):
                demo_serve_scan.checkout_name(bad)

    def test_state_env_pins_every_directory(self):
        env = demo_serve_scan.state_env(Path("/tmp/nyxbench-test-state"))
        for k, sub in (("XDG_CONFIG_HOME", "config"), ("XDG_DATA_HOME", "data"), ("XDG_CACHE_HOME", "cache"), ("HOME", "home")):
            self.assertEqual(env[k], f"/tmp/nyxbench-test-state/{sub}")


class WorkflowTest(unittest.TestCase):
    def test_inputs_are_validated_before_use(self):
        wf = (ROOT / ".github/workflows/demo-scan.yml").read_text()
        self.assertIn("repository:", wf)
        self.assertIn("commit:", wf)
        # The scan job holds no secrets and cannot write.
        scan = wf.split("\n  callback:")[0]
        self.assertNotIn("secrets.", scan)
        self.assertRegex(scan, r"permissions:\s*\n\s*contents: read")
        # Nyx is the pinned release, checked by digest.
        self.assertIn("92c7c4f694db3a52aa9f5d817b20f6502d7bab68298fa4c50ad685bdb0371ce8", wf)
        self.assertTrue(re.search(r"\^\[0-9a-f\]\{40\}\$", wf))


if __name__ == "__main__":
    unittest.main()


class SnapshotTest(unittest.TestCase):
    def test_round_trip(self):
        w = demo_serve_scan.SnapshotWriter()
        w.add("overview", 200, "application/json", b'{"a":1}')
        w.add("overview", 200, "application/json", b'{"a":2}')  # first answer wins
        w.add("scans/active", 404, "application/json", b"")
        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / "snapshot.bin"
            w.write(out, {"nyx_version": "0.9.0", "scan_root": "/tmp/x", "summary": SUMMARY, "omitted": {}})
            header, bodies = demo_serve_scan.read_snapshot(out)
        self.assertEqual(header["schema"], 1)
        self.assertEqual(header["nyx_version"], "0.9.0")
        self.assertEqual(demo_serve_scan.snapshot_entry(header, bodies, "overview"), b'{"a":1}')
        self.assertEqual(header["entries"]["scans/active"][0], 404)

    def test_entry_key_sorts_query(self):
        self.assertEqual(demo_serve_scan.entry_key("explorer/tree"), "explorer/tree")
        self.assertEqual(demo_serve_scan.entry_key("x", {"b": 2, "a": "p/q"}), "x?a=p%2Fq&b=2")
