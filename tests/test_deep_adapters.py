import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from nyxbench.adapters import ADAPTERS
from nyxbench.adapters.base import MalformedOutput, ScannerArtifact
from nyxbench.adapters.deep import CLANG_CHECKERS, DRIVERS, JOERN_QUERY_CWES
from nyxbench.datasets import REGISTRY
from nyxbench.drivers import joern_scan
from nyxbench.model import Case, Suite
from nyxbench.scoring import covers

SUITE = Suite(suite_id="s", scan_root="/scan/root", language=None)


class CodeQLTest(unittest.TestCase):
    def test_parse_security_tag_and_cwes(self):
        doc = {
            "languages": {"java": "ok"},
            "results": [
                {"file": "/scan/root/src/A.java", "line": 7, "rule": "java/sql-injection", "message": "q", "tags": ["security", "external/cwe/cwe-089", "external/cwe/cwe-564"], "severity": "8.8"},
                {"file": "/scan/root/src/A.java", "line": 9, "rule": "java/unused", "message": "u", "tags": ["maintainability"], "severity": "warning"},
            ],
        }
        sqli, quality = ADAPTERS["codeql"].parse(json.dumps(doc).encode(), SUITE)
        self.assertEqual((sqli.path, sqli.line, sqli.cwes, sqli.severity, sqli.security), ("src/A.java", 7, (89, 564), "high", True))
        self.assertIn("sqli", sqli.classes)
        self.assertFalse(quality.security)
        self.assertEqual(quality.severity, "medium")

    def test_malformed(self):
        with self.assertRaises(MalformedOutput):
            ADAPTERS["codeql"].parse(b"[]", SUITE)

    def test_not_run_on_juliet(self):
        self.assertIn("juliet-c-cpp", ADAPTERS["codeql"].excluded_datasets)
        for sid, a in ADAPTERS.items():
            if sid != "codeql":
                self.assertEqual(a.excluded_datasets, {}, sid)

    def test_java_build_uses_classpath_when_given(self):
        with tempfile.TemporaryDirectory() as td:
            (Path(td) / "classpath.txt").write_text("/m2/a.jar:/m2/b.jar\n")
            art = ScannerArtifact("codeql", "2.27.6", "stable", "/opt/codeql/codeql", "x", extra={"bytecode": td})
            inv = ADAPTERS["codeql"].invocation(art, SUITE, Path(td), 4)
            self.assertIn("--java-classpath", inv.argv)
            self.assertEqual(inv.argv[inv.argv.index("--java-classpath") + 1], "/m2/a.jar:/m2/b.jar")
            self.assertEqual(inv.argv[1], "-I")
            art.extra.pop("bytecode")
            inv = ADAPTERS["codeql"].invocation(art, SUITE, Path(td), 4)
            self.assertNotIn("--java-classpath", inv.argv)
            self.assertEqual(inv.config["build_mode"]["java"], "build-mode none")


class JoernTest(unittest.TestCase):
    def test_parse(self):
        doc = {"languages": ["c"], "results": [{"file": "/scan/root/a.c", "line": 12, "query": "call-to-strcpy", "title": "Dangerous", "score": 4.0, "method": "bad"}]}
        (f,) = ADAPTERS["joern"].parse(json.dumps(doc).encode(), SUITE)
        self.assertEqual((f.path, f.line, f.rule_id, f.cwes, f.severity), ("a.c", 12, "call-to-strcpy", (120,), "medium"))

    def test_query_table_names_real_cwes(self):
        for name, cwes in JOERN_QUERY_CWES.items():
            self.assertTrue(cwes, name)
        self.assertIn("xss", ADAPTERS["joern"].parse(json.dumps({"results": [{"file": "a.java", "line": 1, "query": "xss-servlet", "score": 8}]}).encode(), SUITE)[0].classes)

    def test_needs_querydb(self):
        art = ScannerArtifact("joern", "4.0.705", "stable", "/opt/joern-cli/joern", "x")
        with self.assertRaises(ValueError):
            ADAPTERS["joern"].invocation(art, SUITE, Path("/tmp"), 4)
        art.extra["extras"] = {"querydb": "/cache/querydb.zip"}
        inv = ADAPTERS["joern"].invocation(art, SUITE, Path("/tmp"), 4)
        self.assertEqual(inv.argv[inv.argv.index("--depth") + 1], "2")

    def test_result_line_format(self):
        m = joern_scan.RESULT.match("Result: 4.0 : Dangerous functions `strcpy` or `strncpy` used: sub/f.c:31:bad<duplicate>2")
        self.assertEqual((m.group("title"), m.group("file"), m.group("line"), m.group("method")), ("Dangerous functions `strcpy` or `strncpy` used", "sub/f.c", "31", "bad<duplicate>2"))

    def test_c_includes_reach_only_the_c_frontend_in_suite_order(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            home = root / "joern-cli"
            (home / "lib").mkdir(parents=True)
            (home / "lib" / "joernext-querydb.jar").touch()
            src = root / "src"
            src.mkdir()
            for file in ("header.tcc", "Test.java", "test.php"):
                (src / file).touch()
            includes = (str(root / "support headers"), str(root / "fallback"))
            suite = Suite("mixed", str(src), None, support_dirs=includes)
            jars = [str(root / "dependency-a.jar"), str(root / "dependency-b.jar")]
            (root / "classpath.txt").write_text(os.pathsep.join(jars))
            art = ScannerArtifact("joern", "4.0.705", "stable", str(home / "joern"), "x", extra={
                "extras": {"querydb": str(root / "querydb.zip")},
                "bytecode": str(root),
            })
            inv = ADAPTERS["joern"].invocation(art, suite, root, 4)

            def run(argv, **kwargs):
                if "--dump-to" in argv:
                    dump = Path(argv[-1])
                    dump.write_text(json.dumps([
                        {"language": lang, "tags": [], "name": f"check-{lang}", "title": f"Check {lang}"}
                        for lang in ("c", "java", "php")
                    ] + [{"language": "c", "tags": ["metrics"], "name": "size", "title": "Size"}]))
                return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")

            with patch.object(sys, "argv", inv.argv[2:]), patch.object(subprocess, "run", side_effect=run) as launched:
                self.assertEqual(joern_scan.main(), 0)
            c_scan, java_scan, php_scan = [call.args[0] for call in launched.call_args_list[1:]]
            self.assertEqual(c_scan[c_scan.index("--names") + 1:], [
                "check-c", "--frontend-args", "--with-include-auto-discovery",
                "--include", includes[0], "--include", includes[1],
            ])
            self.assertEqual(java_scan[java_scan.index("--names") + 1:], [
                "check-java", "--frontend-args", "--inference-jar-paths", ",".join(jars),
            ])
            self.assertEqual(php_scan[-2:], ["--names", "check-php"])
            self.assertEqual(json.loads(Path(inv.output_file).read_text())["languages"], ["c", "java", "php"])


class ClangSATest(unittest.TestCase):
    def test_parse_marks_quality_checkers(self):
        doc = {"files": 1, "failed": [], "results": [
            {"file": "/scan/root/a.c", "line": 3, "rule": "core.NullDereference", "message": "n"},
            {"file": "/scan/root/a.c", "line": 4, "rule": "deadcode.DeadStores", "message": "d"},
        ]}
        null, dead = ADAPTERS["clang-sa"].parse(json.dumps(doc).encode(), SUITE)
        self.assertEqual((null.path, null.cwes, null.security), ("a.c", (476,), True))
        self.assertFalse(dead.security)

    def test_no_experimental_checkers(self):
        pkgs = CLANG_CHECKERS.split(",")
        self.assertNotIn("alpha", pkgs)
        self.assertNotIn("debug", pkgs)
        self.assertIn("optin", pkgs)  # taint checkers live under optin.taint

    def test_support_dirs_are_on_the_include_path(self):
        suite = Suite("juliet/x", "/scan/root", None, support_dirs=("/ds/testcasesupport",))
        art = ScannerArtifact("clang-sa", "23.1.7", "stable", "/opt/llvm/bin/clang", "x")
        inv = ADAPTERS["clang-sa"].invocation(art, suite, Path("/tmp"), 4)
        self.assertEqual(inv.argv[inv.argv.index("--include") + 1], "/ds/testcasesupport")
        self.assertEqual(inv.argv[-1], "/scan/root")

    @unittest.skipUnless(shutil.which("clang") or shutil.which("cc"), "needs a C compiler driver")
    def test_driver_merges_results(self):
        cc = shutil.which("clang")
        if not cc:
            self.skipTest("needs clang")
        with tempfile.TemporaryDirectory() as td:
            src = Path(td) / "src"
            src.mkdir()
            (src / "a.c").write_text("int f(int *p) { p = 0; return *p; }\n")
            (src / "b.c").write_text('#include "missing.h"\n')
            out = Path(td) / "out.json"
            subprocess.run([sys.executable, "-I", str(DRIVERS / "clang_sa.py"), "--clang", cc, "--checkers", "core", "--out", str(out), str(src)], check=True, capture_output=True)
            doc = json.loads(out.read_text())
            self.assertEqual(doc["files"], 2)
            self.assertEqual(doc["failed"], ["b.c"])
            self.assertTrue(any(r["rule"] == "core.NullDereference" for r in doc["results"]))


class RegistryTest(unittest.TestCase):
    def test_new_scanners_are_registered_and_pinned(self):
        manifest = json.loads((Path(__file__).resolve().parent.parent / "manifests" / "scanners.json").read_text())
        for sid in ("codeql", "joern", "clang-sa"):
            self.assertIn(sid, ADAPTERS)
            self.assertIn(sid, manifest["channels"]["stable"])
        self.assertEqual(manifest["channels"]["stable"]["joern"]["extras"][0]["name"], "querydb")

    def test_joern_skips_languages_without_queries(self):
        case = Case("c1", "s", "a.py", "python", True, "sqli")
        self.assertFalse(covers(ADAPTERS["joern"].languages, case))

    def test_juliet_suites_carry_support_headers(self):
        _info, _loader, mode = REGISTRY["juliet-c-cpp"]
        self.assertEqual(mode, "file")


if __name__ == "__main__":
    unittest.main()
