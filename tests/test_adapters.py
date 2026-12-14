import json
import unittest

from nyxbench.adapters.base import MalformedOutput
from nyxbench.adapters.nyx import NyxAdapter, classes_for
from nyxbench.adapters.semgrep_family import OpenGrepAdapter, SemgrepAdapter, short_rule_id
from nyxbench.model import Suite, rel_posix

SUITE = Suite(suite_id="s", scan_root="/scan/root", language="python")


class NyxParseTest(unittest.TestCase):
    def test_parse_object_form(self):
        raw = json.dumps({"chains": [], "findings": [{
            "id": "taint-unsanitised-flow (source 3:1)", "path": "/scan/root/app/x.py", "line": 7,
            "severity": "High", "category": "Security", "confidence": "High", "message": "m",
            "evidence": {"sink_caps": 1 << 7},
        }, {
            "id": "quality.unused", "path": "app/y.py", "line": 1, "severity": "Low", "category": "Quality",
        }]}).encode()
        fs = NyxAdapter().parse(raw, SUITE)
        self.assertEqual(fs[0].path, "app/x.py")
        self.assertIn("sqli", fs[0].classes)
        self.assertTrue(fs[0].security)
        self.assertEqual(fs[0].severity, "high")
        self.assertEqual(fs[1].path, "app/y.py")
        self.assertFalse(fs[1].security)

    def test_malformed(self):
        for raw in (b"not json", b"{}", json.dumps({"findings": [{"line": 1}]}).encode()):
            with self.assertRaises(MalformedOutput):
                NyxAdapter().parse(raw, SUITE)

    def test_classes_from_caps_and_rule(self):
        self.assertIn("cmdi", classes_for("x", 1 << 2))
        self.assertIn("xss", classes_for("x", 1 << 1))
        self.assertEqual(classes_for("cfg-unguarded-sink", 0), classes_for("cfg-unguarded-sink", None))


class SemgrepParseTest(unittest.TestCase):
    def test_parse(self):
        raw = json.dumps({"results": [{
            "check_id": "home.user.rules.python.lang.security.sqli.raw-query",
            "path": "/scan/root/db.py", "start": {"line": 4},
            "extra": {"severity": "ERROR", "message": "sql", "metadata": {
                "cwe": ["CWE-89: SQL Injection"], "category": "security", "confidence": "LOW"}},
        }], "errors": [{"message": "e"}]}).encode()
        for adapter in (SemgrepAdapter(), OpenGrepAdapter()):
            fs = adapter.parse(raw, SUITE)
            self.assertEqual(fs[0].path, "db.py")
            self.assertEqual(fs[0].cwes, (89,))
            self.assertEqual(fs[0].classes, ("sqli",))
            self.assertTrue(fs[0].security)
            self.assertEqual(fs[0].confidence, "Low")
            self.assertEqual(len(adapter.scan_errors(raw)), 1)

    def test_non_security_and_malformed(self):
        raw = json.dumps({"results": [{"check_id": "a", "path": "x.py", "extra": {"metadata": {"category": "best-practice"}}}]}).encode()
        self.assertFalse(SemgrepAdapter().parse(raw, SUITE)[0].security)
        with self.assertRaises(MalformedOutput):
            SemgrepAdapter().parse(b"[]", SUITE)

    def test_opengrep_runs_interfile_taint_without_metrics_flag(self):
        flags = OpenGrepAdapter().extra_flags()
        self.assertEqual(flags, ["--taint-intrafile", "--enable-interfile", "--interfile-depth=-1"])
        self.assertNotIn("--metrics=off", flags)
        self.assertIn("--metrics=off", SemgrepAdapter().extra_flags())
        # Semgrep CE has no cross-function or cross-file taint mode to turn on.
        self.assertNotIn("--enable-interfile", SemgrepAdapter().extra_flags())

    def test_short_rule_id_keeps_plain_ids(self):
        self.assertEqual(short_rule_id("python.lang.security.x"), "python.lang.security.x")

    def test_c_rules_do_not_provide_cpp_coverage(self):
        for adapter in (SemgrepAdapter(), OpenGrepAdapter()):
            self.assertIn("c", adapter.languages)
            self.assertNotIn("cpp", adapter.languages)


class RelPosixTest(unittest.TestCase):
    def test_forms(self):
        self.assertEqual(rel_posix("/a/b/c.py", "/a/b"), "c.py")
        self.assertEqual(rel_posix("file:///a/b/c.py", "/a/b"), "c.py")
        self.assertEqual(rel_posix("c.py", "/a/b"), "c.py")
        self.assertEqual(rel_posix("C:\\a\\b\\c.py", "C:\\a\\b"), "c.py")
        self.assertEqual(rel_posix("/elsewhere/c.py", "/a/b"), "/elsewhere/c.py")
        self.assertEqual(rel_posix("../c.py", "/a/b"), "../c.py")


if __name__ == "__main__":
    unittest.main()
