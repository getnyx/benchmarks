import json
import unittest

from nyxbench.adapters import ADAPTERS
from nyxbench.adapters.base import MalformedOutput
from nyxbench.model import Case, Suite
from nyxbench.scoring import aggregate, score_suite

SUITE = Suite(suite_id="s", scan_root="/scan/root", language=None)


class BanditTest(unittest.TestCase):
    def test_parse(self):
        raw = json.dumps({"results": [{"filename": "/scan/root/app/views.py", "line_number": 12, "test_id": "B608", "test_name": "hardcoded_sql_expressions", "issue_cwe": {"id": 89}, "issue_severity": "MEDIUM", "issue_text": "sql"}]}).encode()
        (f,) = ADAPTERS["bandit"].parse(raw, SUITE)
        self.assertEqual((f.path, f.line, f.rule_id, f.cwes, f.severity), ("app/views.py", 12, "B608:hardcoded_sql_expressions", (89,), "medium"))
        self.assertIn("sqli", f.classes)

    def test_malformed(self):
        with self.assertRaises(MalformedOutput):
            ADAPTERS["bandit"].parse(b"{}", SUITE)


class GosecTest(unittest.TestCase):
    def test_parse(self):
        raw = json.dumps({"Issues": [{"rule_id": "G204", "file": "/scan/root/cmd/run.go", "line": "33", "cwe": {"id": "78"}, "severity": "HIGH", "details": "exec"}]}).encode()
        (f,) = ADAPTERS["gosec"].parse(raw, SUITE)
        self.assertEqual((f.path, f.line, f.cwes), ("cmd/run.go", 33, (78,)))
        self.assertIn("cmdi", f.classes)


class NjsscanTest(unittest.TestCase):
    def test_parse_and_errors(self):
        doc = {"nodejs": {"node_sqli_injection": {"files": [{"file_path": "/scan/root/a.js", "match_lines": [4, 5]}], "metadata": {"cwe": "CWE-89: SQL Injection", "severity": "ERROR"}}}, "templates": {}, "errors": []}
        (f,) = ADAPTERS["njsscan"].parse(json.dumps(doc).encode(), SUITE)
        self.assertEqual((f.path, f.line, f.rule_id, f.cwes), ("a.js", 4, "node_sqli_injection", (89,)))
        doc["errors"] = ["semgrep crashed"]
        with self.assertRaises(MalformedOutput):
            ADAPTERS["njsscan"].parse(json.dumps(doc).encode(), SUITE)


class SighthoundTest(unittest.TestCase):
    def test_relative_paths_join_the_scan_root(self):
        raw = json.dumps([{"file": "./src/x.py", "line": 7, "finding_type": "command-injection", "cwe_id": "cwe-78", "severity": "high", "confidence": "HIGH"}]).encode()
        (f,) = ADAPTERS["sighthound"].parse(raw, SUITE)
        self.assertEqual((f.path, f.line, f.cwes, f.confidence), ("src/x.py", 7, (78,), "high"))

    def test_not_a_list(self):
        with self.assertRaises(MalformedOutput):
            ADAPTERS["sighthound"].parse(b"{}", SUITE)


class FindSecBugsTest(unittest.TestCase):
    XML = b"""<BugCollection><Project/>
      <BugInstance type="SQL_INJECTION_JDBC" priority="2" category="SECURITY" cweid="89">
        <ShortMessage>sqli</ShortMessage>
        <Class><SourceLine sourcepath="org/a/T1.java" start="1"/></Class>
        <SourceLine sourcepath="org/a/T1.java" start="40" primary="true"/>
      </BugInstance>
      <BugInstance type="NP_NULL" priority="1" category="CORRECTNESS">
        <SourceLine sourcepath="org/a/T2.java" start="3"/>
      </BugInstance>
    </BugCollection>"""

    def test_parse(self):
        sec, other = ADAPTERS["findsecbugs"].parse(self.XML, SUITE)
        self.assertEqual((sec.path, sec.line, sec.rule_id, sec.severity, sec.security), ("org/a/T1.java", 40, "SQL_INJECTION_JDBC", "medium", True))
        self.assertIn("sqli", sec.classes)
        self.assertFalse(other.security)

    def test_needs_bytecode(self):
        self.assertTrue(ADAPTERS["findsecbugs"].needs_bytecode)


class CoverageTest(unittest.TestCase):
    def test_uncovered_cases_are_skipped_not_missed(self):
        cases = [
            Case("p1", "s", "a.py", "python", True, None),
            Case("p2", "s", "b.py", "python", False, None),
            Case("j1", "s", "C.java", "java", True, None),
        ]
        outcomes, _ = score_suite(cases, [], "file", ("python",))
        self.assertEqual([o["outcome"] for o in outcomes], ["FN", "TN", "SKIP"])
        m = aggregate(cases, outcomes)
        self.assertEqual((m["overall"]["cases"], m["overall"]["skipped"], m["overall"]["fn"]), (2, 1, 1))
        self.assertNotIn("java", m["by_language"])

    def test_everyone_covered_by_default(self):
        cases = [Case("j1", "s", "C.java", "java", True, None)]
        outcomes, _ = score_suite(cases, [], "file")
        self.assertEqual(outcomes[0]["outcome"], "FN")
