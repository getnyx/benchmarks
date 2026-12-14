import json
import unittest
from pathlib import Path

from nyxbench.adapters import ADAPTERS, MalformedOutput, ScannerArtifact
from nyxbench.model import Case, Suite


class AtomTest(unittest.TestCase):
    def setUp(self):
        self.adapter = ADAPTERS["atom"]
        self.suite = Suite("juliet/cpp", "/scan/staged", None, support_dirs=("/dataset/testcasesupport",))

    def test_parse_maps_staged_path_and_cwe(self):
        raw = json.dumps({"reachables": [], "memory_safety": [{
            "rule": "MS-TEST",
            "file": "staged/sub/case.cpp",
            "line": 12,
            "cwe": "CWE-416",
            "severity": "high",
            "confidence": "low",
            "message": "Memory accessed after release",
        }]}).encode()
        (finding,) = self.adapter.parse(raw, self.suite)
        self.assertEqual(finding.path, "sub/case.cpp")
        self.assertEqual((finding.line, finding.rule_id, finding.cwes), (12, "MS-TEST", (416,)))
        self.assertEqual((finding.severity, finding.confidence, finding.security), ("high", "low", True))
        self.assertEqual(finding.classes, ("use_after_free",))

    def test_empty_scan_is_distinct_from_malformed_output(self):
        self.assertEqual(self.adapter.parse(b'{"reachables":[],"memory_safety":[]}', self.suite), [])
        for raw in (b"", b"{}", b"[null]", b'{"reachables":[],"memory_safety":[{}]}'):
            with self.subTest(raw=raw), self.assertRaises(MalformedOutput):
                self.adapter.parse(raw, self.suite)

    def test_invocation_combines_language_aliases_and_uses_pinned_frontends(self):
        for language in ("c", "cpp", "java", "javascript", "typescript", "python", "go"):
            self.suite.cases.append(Case(language, self.suite.suite_id, "sample", language, False, None))
        artifact = ScannerArtifact(
            "atom", "4.0.7", "stable", "/opt/atom-amd64", "x",
            extra={"extras": {"edga": "/opt/edga", "atom-jvm": "/opt/jvm/bin/atom"}},
        )
        invocation = self.adapter.invocation(artifact, self.suite, Path("/out"), 4)
        argv = invocation.argv
        self.assertEqual([argv[i + 1] for i, arg in enumerate(argv) if arg == "--language"], ["c", "java", "js", "python"])
        self.assertEqual(argv[argv.index("--edga") + 1], "/opt/edga")
        self.assertEqual(argv[argv.index("--java-atom") + 1], "/opt/jvm/bin/atom")
        self.assertEqual(argv[-3:], ["--include", "/dataset/testcasesupport", "/scan/staged"])
        self.assertEqual(invocation.config["c_frontend"], "edg-fallback")
        self.assertEqual(invocation.config["cache"], "none")
        self.assertEqual(self.adapter.success_exit_codes(), {0})

    def test_parse_deduplicates_security_sinks_and_excludes_inventory_tags(self):
        source = {"tags": "framework-input, sql", "parentFileName": "app.py", "lineNumber": 5}
        sink = {"tags": "path-traversal, file-io", "parentFileName": "app.py", "lineNumber": 10}
        rows = [{"flows": [source, sink]}, {"flows": [source, sink]}, {"flows": [source, dict(sink, tags="http-client")]}]
        raw = json.dumps({"reachables": rows, "memory_safety": []}).encode()
        (finding,) = self.adapter.parse(raw, self.suite)
        self.assertEqual((finding.path, finding.line, finding.cwes, finding.classes), ("app.py", 10, (22,), ("path_traversal",)))

    def test_refuses_silent_frontend_failure(self):
        self.suite.cases.append(Case("java", self.suite.suite_id, "org/App.java", "java", False, None))
        report = {"records": [{"file": "org/App.java", "outcome": "dropped"}]}
        raw = json.dumps({"reachables": [], "memory_safety": [], "parse_reports": {"java": report}}).encode()
        with self.assertRaisesRegex(MalformedOutput, "java frontend dropped all 1 labelled files"):
            self.adapter.parse(raw, self.suite)

    def test_general_execution_tag_uses_reported_api_for_specific_class(self):
        sink = {"tags": "code-execution", "parentFileName": "A.java", "lineNumber": 9}
        rows = [
            {"flows": [dict(sink, fullName="java.lang.Runtime.exec:java.lang.Process(java.lang.String)")]},
            {"flows": [dict(sink, lineNumber=10, fullName="dynamic-call")]},
        ]
        raw = json.dumps({"reachables": rows, "memory_safety": []}).encode()
        command, generic = self.adapter.parse(raw, self.suite)
        self.assertEqual((command.cwes, command.classes), ((78,), ("cmdi",)))
        self.assertEqual((generic.cwes, generic.classes), ((), ()))
