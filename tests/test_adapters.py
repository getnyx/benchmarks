import json
import unittest
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from zipfile import ZipFile

from nyxbench.adapters.base import MalformedOutput
from nyxbench.adapters.nyx import NyxAdapter, classes_for
from nyxbench.adapters.semgrep_family import C_RULESET, OpenGrepAdapter, SemgrepAdapter, short_rule_id
from nyxbench.artifacts import ArtifactError, _unzip_tree, attach_ruleset, obtain
from nyxbench.classes import class_for_cwe
from nyxbench.model import Case, Suite, rel_posix
from nyxbench.scoring import score_suite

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

    def test_known_rules_match_their_specific_weakness(self):
        examples = {
            "c.memory.printf_no_fmt": 134,
            "cpp.memory.printf_no_fmt": 134,
            "php.crypto.rand": 338,
            "js.config.insecure_session_secure": 614,
            "ts.config.insecure_session_secure": 614,
            "py.xss.jinja_from_string": 1336,
            "taint-nosql-injection (source 1:2)": 943,
            "taint-sql-injection (source 1:2)": 89,
        }
        for rule_id, cwe in examples.items():
            with self.subTest(rule_id=rule_id):
                expected = class_for_cwe(cwe)
                self.assertIsNotNone(expected)
                self.assertEqual(classes_for(rule_id, None), (expected,))

    def test_unmapped_rules_do_not_get_credit_for_unrelated_classes(self):
        for lang in ("js", "ts"):
            self.assertEqual(classes_for(f"{lang}.config.reject_unauthorized", None), ())
            self.assertEqual(classes_for(f"{lang}.crypto.hardcoded_key", None), ())
        self.assertEqual(classes_for("c.memory.generic", None), ("memory_safety",))
        self.assertNotIn(class_for_cwe(121), classes_for("c.memory.generic", None))
        self.assertEqual(classes_for("cfg-unguarded-sink", 1 << 18), (class_for_cwe(1336),))
        self.assertNotIn(class_for_cwe(94), classes_for("cfg-unguarded-sink", 1 << 18))

    def test_format_string_rule_scores_against_the_labelled_file(self):
        suite = Suite(suite_id="pair", scan_root="/scan/root", language="c")
        cases = [
            Case(case_id="original", suite="pair", path="original.c", language="c",
                 vulnerable=True, category=class_for_cwe(134)),
            Case(case_id="patched", suite="pair", path="patched.c", language="c",
                 vulnerable=False, category=class_for_cwe(134)),
        ]
        report = json.dumps({"findings": [{
            "id": "c.memory.printf_no_fmt", "path": "/scan/root/original.c",
            "line": 12, "severity": "High", "category": "Security",
        }, {
            "id": "c.memory.generic", "path": "/scan/root/patched.c",
            "line": 12, "severity": "High", "category": "Security",
        }]}).encode()
        outcomes, _ = score_suite(cases, NyxAdapter().parse(report, suite), "class")
        self.assertEqual([result["outcome"] for result in outcomes], ["TP", "TN"])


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

    def test_supplemental_rules_apply_to_c_and_cpp_suites(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            upstream = root / "upstream"
            for language in ("c", "python"):
                (upstream / language).mkdir(parents=True)
                (upstream / language / "rules.yaml").write_text("rules: []\n")
            executable = root / "scanner"
            executable.touch()
            for adapter in (SemgrepAdapter(), OpenGrepAdapter()):
                with self.subTest(scanner=adapter.id):
                    cache = root / adapter.id / "1.0"
                    cache.mkdir(parents=True)
                    archive = cache / "cpp.zip"
                    with ZipFile(archive, "w") as zf:
                        zf.writestr("checkout/rules/c/rules.yaml", "rules: []\n")
                    archive_digest = sha256(archive.read_bytes()).hexdigest()
                    entry = {
                        "version": "1.0",
                        "ruleset": {"id": "upstream", "repo": "upstream/rules", "commit": "native"},
                        "extras": [{
                            "name": C_RULESET,
                            "url": "https://example.org/cpp.zip",
                            "sha256": archive_digest,
                            "directory": "checkout/rules/c",
                            "supplemental_ruleset": {"commit": "cpp-commit"},
                        }],
                    }
                    artifact, _ = obtain(adapter.id, entry, "stable", root, str(executable))
                    attach_ruleset(artifact, entry, str(upstream), allow_unpinned=True)
                    cpp_rules = artifact.extra["extras"][C_RULESET]
                    self.assertNotEqual(artifact.ruleset["digest"], artifact.ruleset["upstream_digest"])
                    self.assertIn("cpp", adapter.languages)
                    mixed = Case("cpp", "mixed", "main.cpp", "cpp", True, None)
                    cases = [
                        (Suite("c", "/scan", "c"), [str(upstream / "c"), cpp_rules]),
                        (Suite("cpp", "/scan", "cpp"), [cpp_rules]),
                        (Suite("mixed", "/scan", None, [mixed]), [str(upstream / "python"), str(upstream / "c"), cpp_rules]),
                        (SUITE, [str(upstream / "python")]),
                    ]
                    for suite, expected in cases:
                        invocation = adapter.invocation(artifact, suite, root, 1)
                        configs = [path for flag, path in zip(invocation.argv, invocation.argv[1:]) if flag == "--config"]
                        self.assertEqual(configs, expected)
                        if cpp_rules in expected:
                            self.assertEqual(invocation.config["supplemental_ruleset"], {
                                "commit": "cpp-commit", "digest": f"sha256:{archive_digest}",
                            })
                        else:
                            self.assertNotIn("supplemental_ruleset", invocation.config)

    def test_zip_directory_rejects_escaping_entries(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            archive = root / "cpp.zip"
            with ZipFile(archive, "w") as zf:
                zf.writestr("checkout/rules/c/rules.yaml", "rules: []\n")
                zf.writestr("../escaped.yaml", "rules: []\n")
            with self.assertRaisesRegex(ArtifactError, "escapes the archive"):
                _unzip_tree(archive, root / "extract", {"name": archive.name, "directory": "checkout/rules/c"})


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
