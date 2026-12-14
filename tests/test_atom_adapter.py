import json
import unittest
from pathlib import Path

from nyxbench.adapters import ADAPTERS, MalformedOutput, ScannerArtifact
from nyxbench.model import Suite


class AtomTest(unittest.TestCase):
    def setUp(self):
        self.adapter = ADAPTERS["atom"]
        self.suite = Suite("juliet/cpp", "/scan/staged", None, support_dirs=("/dataset/testcasesupport",))

    def test_parse_maps_staged_path_and_cwe(self):
        raw = json.dumps([{
            "rule": "MS-TEST",
            "file": "staged/sub/case.cpp",
            "line": 12,
            "cwe": "CWE-416",
            "severity": "high",
            "confidence": "low",
            "message": "Memory accessed after release",
        }]).encode()
        (finding,) = self.adapter.parse(raw, self.suite)
        self.assertEqual(finding.path, "sub/case.cpp")
        self.assertEqual((finding.line, finding.rule_id, finding.cwes), (12, "MS-TEST", (416,)))
        self.assertEqual((finding.severity, finding.confidence, finding.security), ("high", "low", True))
        self.assertEqual(finding.classes, ("use_after_free",))

    def test_empty_scan_is_distinct_from_malformed_output(self):
        self.assertEqual(self.adapter.parse(b"[]", self.suite), [])
        for raw in (b"", b"{}", b"[null]", b"[{}]"):
            with self.subTest(raw=raw), self.assertRaises(MalformedOutput):
                self.adapter.parse(raw, self.suite)

    def test_invocation_uses_cold_cdt_and_dataset_headers(self):
        artifact = ScannerArtifact("atom", "4.0.7", "stable", "/opt/atom-amd64", "x")
        invocation = self.adapter.invocation(artifact, self.suite, Path("/out"), 4)
        self.assertEqual(invocation.argv[:6], ["/opt/atom-amd64", "memory-safety", "-l", "c", "--c-frontend", "cdt"])
        self.assertEqual(invocation.argv[-3:], ["--include-path", "/dataset/testcasesupport", "/scan/staged"])
        self.assertEqual(invocation.argv[invocation.argv.index("--cache") + 1], "none")
        self.assertIn("--no-ast-cache", invocation.argv)
        self.assertEqual(invocation.argv[invocation.argv.index("-s") + 1], invocation.output_file)
        self.assertEqual(self.adapter.success_exit_codes(), {0})
