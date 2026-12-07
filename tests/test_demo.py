import hashlib
import hmac
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import demo_callback  # noqa: E402
import demo_normalize  # noqa: E402

JOB = "0b7e2a3c-1d4f-4a5b-9c6d-7e8f9a0b1c2d"


class NormalizeTest(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp())
        (self.root / "app").mkdir()
        (self.root / "app" / "v.php").write_text("\n".join(f"line {i}" for i in range(1, 21)))

    def raw(self, path):
        return {"chains": [], "findings": [{
            "id": "taint-sqli (source 3:1)", "path": path, "line": 10, "col": 2, "severity": "High",
            "category": "Security", "confidence": "High", "message": "m", "rank_score": 80,
            "finding_id": "abc",
            "evidence": {"flow_steps": [
                {"kind": "source", "file": str(self.root / "app/v.php"), "line": 3, "col": 1, "snippet": "x"},
                {"kind": "sink", "file": "/etc/passwd", "line": 1}]},
        }]}

    def test_relative_paths_excerpts_and_escape(self):
        fs, summary = demo_normalize.normalize(self.raw(str(self.root / "app/v.php")), self.root, 10)
        self.assertEqual(fs[0]["path"], "app/v.php")
        self.assertEqual(fs[0]["rule"], "taint-sqli")
        self.assertEqual(len(fs[0]["flow"]), 1)  # step outside the root is dropped
        self.assertEqual(fs[0]["excerpt"]["start_line"], 7)
        self.assertEqual(fs[0]["excerpt"]["lines"][3], "line 10")
        self.assertEqual(summary["total"], 1)

    def test_package_prefixed_paths_are_repaired(self):
        raw = self.raw(str(self.root / "pkg::app/v.php"))
        fs, summary = demo_normalize.normalize(raw, self.root, 10)
        self.assertEqual(fs[0]["path"], "app/v.php")
        self.assertEqual(summary["paths_repaired"], 1)

    def test_findings_outside_root_are_dropped(self):
        fs, summary = demo_normalize.normalize(self.raw("/etc/passwd"), self.root, 10)
        self.assertEqual(fs, [])
        self.assertEqual(summary["dropped_outside_root"], 1)

    def test_cap(self):
        raw = self.raw(str(self.root / "app/v.php"))
        raw["findings"] = raw["findings"] * 5
        fs, summary = demo_normalize.normalize(raw, self.root, 2)
        self.assertEqual(len(fs), 2)
        self.assertTrue(summary["truncated"])

    def test_rejects_non_nyx(self):
        with self.assertRaises(demo_normalize.Invalid):
            demo_normalize.normalize({"results": []}, self.root, 10)

    def test_cli_rejects_unlisted_target(self):
        raw = self.root / "r.json"
        raw.write_text(json.dumps(self.raw("app/v.php")))
        with self.assertRaises(demo_normalize.Invalid):
            demo_normalize.main(["--raw", str(raw), "--root", str(self.root), "--target", "evil",
                                 "--allowlist", str(ROOT / "demo/allowlist.json"), "--out", str(self.root / "o.json")])


class AllowlistTest(unittest.TestCase):
    def test_targets_are_pinned(self):
        allow = json.loads((ROOT / "demo/allowlist.json").read_text())
        wf = (ROOT / ".github/workflows/demo-scan.yml").read_text()
        for t in allow["targets"]:
            self.assertRegex(t["commit"], r"^[0-9a-f]{40}$")
            self.assertRegex(t["repository"], r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
            self.assertTrue(t["license"])
            self.assertIn(t["id"], wf)


class CallbackTest(unittest.TestCase):
    def test_signature_matches_spec(self):
        body = demo_callback.build_body(JOB, "success", {"job_id": JOB}, env={"GITHUB_RUN_ID": "5"})
        sig = demo_callback.sign("k", "100", body)
        want = hmac.new(b"k", b"100." + body, hashlib.sha256).hexdigest()
        self.assertEqual(sig, "sha256=" + want)
        self.assertEqual(json.loads(body)["kind"], "demo.completed")

    def test_success_without_result_is_failure(self):
        body = json.loads(demo_callback.build_body(JOB, "success", None, env={}))
        self.assertEqual(body["kind"], "demo.failed")
        self.assertEqual(body["status"], "failure")

    def test_rejects_mismatched_result(self):
        with self.assertRaises(ValueError):
            demo_callback.build_body(JOB, "success", {"job_id": "other"}, env={})
        with self.assertRaises(ValueError):
            demo_callback.build_body("not-a-uuid", "failure", None, env={})


if __name__ == "__main__":
    unittest.main()
