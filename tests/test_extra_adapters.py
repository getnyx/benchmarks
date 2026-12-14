import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from nyxbench.adapters import ADAPTERS
from nyxbench.adapters.base import MalformedOutput, ScannerArtifact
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
    def test_invocation_enables_javascript_modules_and_typescript_files(self):
        adapter = ADAPTERS["njsscan"]
        artifact = ScannerArtifact("njsscan", "1.0.2", "stable", "/opt/bin/njsscan", "test")
        with TemporaryDirectory() as tmp:
            invocation = adapter.invocation(artifact, SUITE, Path(tmp), 1)
            config_path = Path(invocation.argv[invocation.argv.index("--config") + 1])
            config = json.loads(config_path.read_text())
            self.assertEqual(config["nodejs-extensions"], [".cjs", ".jsx", ".mjs", ".ts", ".tsx"])
            self.assertEqual(invocation.config["nodejs-extensions"], config["nodejs-extensions"])

    def test_invocation_records_and_sets_semgrep_timeout(self):
        adapter = ADAPTERS["njsscan"]
        artifact = ScannerArtifact("njsscan", "1.0.2", "stable", "/opt/bin/njsscan", "test")
        with TemporaryDirectory() as tmp:
            invocation = adapter.invocation(artifact, SUITE, Path(tmp), 1)
        self.assertEqual(invocation.config["semgrep_timeout_seconds"], 30)
        self.assertEqual(invocation.env["SEMGREP_TIMEOUT"], str(invocation.config["semgrep_timeout_seconds"]))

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

    def test_maven_project_paths_are_relative_to_the_scan_root(self):
        adapter = ADAPTERS["findsecbugs"]
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            sources = root / "src/main/java"
            (sources / "org/a").mkdir(parents=True)
            (sources / "org/a/T1.java").touch()
            (sources / "org/a/T2.java").touch()
            (root / "classpath.txt").write_text("")
            suite = Suite("vulnbench/maven", str(root), None)
            artifact = ScannerArtifact(
                "findsecbugs", "4.10.5", "stable", "/opt/bin/spotbugs", "test",
                extra={"bytecode": tmp, "plugin": "/opt/findsecbugs.jar"},
            )
            invocation = adapter.invocation(artifact, suite, root, 1)
            self.assertEqual(invocation.argv[invocation.argv.index("-sourcepath") + 1], str(sources))
            findings = adapter.parse(self.XML, suite)
            self.assertEqual([finding.path for finding in findings], ["src/main/java/org/a/T1.java", "src/main/java/org/a/T2.java"])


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


class CppcheckTest(unittest.TestCase):
    def test_parse(self):
        raw = b"""<?xml version="1.0" encoding="UTF-8"?>
<results version="2"><cppcheck version="2.22.0"/><errors>
<error id="nullPointer" severity="error" msg="Null pointer dereference: p" verbose="v" cwe="476" file0="/scan/root/a.c"><location file="/scan/root/a.c" line="12" column="5"/></error>
<error id="variableScope" severity="style" msg="scope" verbose="v" cwe="398"><location file="/scan/root/a.c" line="3" column="1"/></error>
<error id="toomanyconfigs" severity="information" msg="cfgs" verbose="v"/>
</errors></results>"""
        a, b = ADAPTERS["cppcheck"].parse(raw, SUITE)
        self.assertEqual((a.path, a.line, a.cwes, a.security), ("a.c", 12, (476,), True))
        self.assertIn("null_deref", a.classes)
        self.assertFalse(b.security)

    def test_malformed(self):
        with self.assertRaises(MalformedOutput):
            ADAPTERS["cppcheck"].parse(b"not xml", SUITE)


class FlawfinderTest(unittest.TestCase):
    def test_parse(self):
        raw = (
            "File,Line,Column,DefaultLevel,Level,Category,Name,Warning,Suggestion,Note,CWEs,Context,Fingerprint,ToolVersion,RuleId,HelpUri\n"
            '/scan/root/b.c,7,5,4,4,format,printf,"If format strings can be influenced",Use a constant,,CWE-134,"printf(s);",abc,2.0.20,FF1016,https://x\n'
        ).encode()
        (f,) = ADAPTERS["flawfinder"].parse(raw, SUITE)
        self.assertEqual((f.path, f.line, f.cwes, f.severity, f.rule_id), ("b.c", 7, (134,), "high", "FF1016"))
        self.assertIn("format_string", f.classes)

    def test_empty_and_malformed(self):
        self.assertEqual(ADAPTERS["flawfinder"].parse(b"", SUITE), [])
        with self.assertRaises(MalformedOutput):
            ADAPTERS["flawfinder"].parse(b"garbage,here\n1,2\n", SUITE)
