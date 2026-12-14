"""Offline regression tests for ruleset checkout and publication staging."""
import gzip
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from nyxbench import cli
from nyxbench.adapters.base import Invocation, ScannerArtifact
from nyxbench.model import Case, Suite
from nyxbench.pins import external_rulesets, scanner_entry

ROOT = Path(__file__).resolve().parents[1]


def run(*args, **kwargs):
    return subprocess.run(args, text=True, capture_output=True, **kwargs)


class RulesetTests(unittest.TestCase):
    def test_real_manifest(self):
        manifest = json.loads((ROOT / "manifests/scanners.json").read_text())
        for channel in ("stable", "nightly"):
            self.assertEqual(external_rulesets(manifest, channel, "all"), ["opengrep", "semgrep"])
            self.assertEqual(external_rulesets(manifest, channel, "nyx"), [])
        for scanner in ("opengrep", "semgrep"):
            stable, _ = scanner_entry(manifest, "stable", scanner)
            effective, channel = scanner_entry(manifest, "nightly", scanner)
            self.assertEqual((effective, channel), (stable, "stable"))

    def test_exact_checkout_and_channel_selection(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "upstream"
            repo.mkdir()
            def git(*args):
                return subprocess.check_output(["git", "-C", str(repo), *args], text=True).strip()
            git("init", "-q")
            git("config", "user.name", "Test")
            git("config", "user.email", "test@example.invalid")
            (repo / "rule.yml").write_text("stable\n")
            git("add", ".")
            git("commit", "-qm", "stable")
            stable = git("rev-parse", "HEAD")
            (repo / "rule.yml").write_text("nightly\n")
            git("commit", "-qam", "nightly")
            nightly = git("rev-parse", "HEAD")
            def entry(commit):
                return {"ruleset": {"repo": "fixture/rules", "commit": commit}}
            manifest = {"channels": {"stable": {"opengrep": entry(stable), "nyx": entry(stable)},
                                     "nightly": {"opengrep": None, "nyx": None,
                                                 "semgrep": entry(nightly)}}}
            self.assertEqual(external_rulesets(manifest, "nightly", "all"), ["opengrep", "semgrep"])
            self.assertEqual(scanner_entry(manifest, "nightly", "nyx"), (None, "nightly"))
            self.assertEqual(external_rulesets(manifest, "nightly", "semgrep,nyx"), ["semgrep"])
            for directory in ("scripts", "nyxbench", "manifests"):
                (root / directory).mkdir()
            for path in ("scripts/fetch-dataset.sh", "nyxbench/pins.py"):
                shutil.copy2(ROOT / path, root / path)
            (root / "manifests/scanners.json").write_text(json.dumps(manifest))
            env = dict(os.environ, CHANNEL="nightly", GIT_CONFIG_COUNT="1",
                       GIT_CONFIG_KEY_0=f"url.{repo.as_uri()}.insteadOf",
                       GIT_CONFIG_VALUE_0="https://github.com/fixture/rules.git")
            for scanner, commit in (("opengrep", stable), ("semgrep", nightly)):
                dest = root / scanner
                result = run("bash", str(root / "scripts/fetch-dataset.sh"), "ruleset", scanner, str(dest), env=env, cwd=root)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(subprocess.check_output(["git", "-C", str(dest), "rev-parse", "HEAD"], text=True).strip(), commit)
            result = run("bash", str(root / "scripts/fetch-dataset.sh"), "ruleset", "nyx", str(root / "missing"), env=env)
            self.assertNotEqual(result.returncode, 0)
            self.assertFalse((root / "missing").exists())


class BytecodeTests(unittest.TestCase):
    def test_uses_suite_bytecode_and_reports_missing_inputs(self):
        dataset = "snyk-vulnbench"
        info, _, mode = cli.REGISTRY[dataset]
        adapter = cli.ADAPTERS["findsecbugs"]
        commit = json.loads((ROOT / "manifests/datasets.json").read_text())["datasets"][dataset]["commit"]
        observed = {}

        def obtain(sid, entry, channel, cache, override):
            art = ScannerArtifact(sid, entry["version"], channel, "spotbugs", "test")
            return art, 0

        def invoke(art, suite, out_dir, threads):
            observed[suite.suite_id] = art.extra["bytecode"]
            return Invocation([sys.executable, "-c", "print('[]')"], {}, str(out_dir / "output.json"), True, {})

        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            scopes = ("first", "second")
            suites = []
            for scope in scopes:
                src = root / scope
                src.mkdir()
                (src / "A.java").write_text("class A {}\n")
                suites.append(Suite(scope, str(src), "java", [Case(scope, scope, "A.java", "java", True, "xss")]))
            default = root / "default-bytecode"
            override = root / "suite-bytecode"
            for bc in (default, override):
                (bc / "classes").mkdir(parents=True)
                (bc / "classpath.txt").touch()
            args = ["run", "--dataset", dataset, "--dataset-root", str(root), "--scanners", "findsecbugs"]
            manifest = json.loads((ROOT / "manifests/scanners.json").read_text())
            entry, _ = scanner_entry(manifest, "stable", "findsecbugs")
            version = entry.get("reported_version", entry["version"])

            with (
                patch.dict(cli.REGISTRY, {dataset: (info, lambda _: suites, mode)}),
                patch.object(cli, "git_head", return_value=commit),
                patch.object(cli, "obtain", side_effect=obtain) as downloads,
                patch.object(cli, "attach_ruleset"),
                patch.object(adapter, "probe_version", return_value=version),
                patch.object(adapter, "invocation", side_effect=invoke),
                patch.object(adapter, "parse", return_value=[]),
            ):
                omit = root / "omit"
                self.assertEqual(cli.main([*args, "--out", str(omit)]), 0)
                downloads.assert_not_called()
                omitted = json.loads(next(omit.glob("*/run.json")).read_text())
                self.assertEqual(omitted["excluded_scanners"][0]["id"], "findsecbugs")
                self.assertIn("Compiled Java input", omitted["excluded_scanners"][0]["reason"])

                partial = root / "partial"
                scoped = ["--suite-bytecode", f"second={override}"]
                self.assertEqual(cli.main([*args, "--out", str(partial), *scoped]), 1)
                self.assertEqual(observed, {"second": str(override)})
                scanner = json.loads(next(partial.glob("*/run.json")).read_text())["scanners"][0]
                self.assertEqual(scanner["status"], "partial")
                self.assertEqual(scanner["failures"][0]["suite"], "first")
                self.assertEqual(scanner["metrics"]["overall"]["errors"], 1)

                full = root / "full"
                self.assertEqual(cli.main([*args, "--out", str(full), *scoped, "--bytecode", str(default)]), 0)
                self.assertEqual(observed, {"first": str(default), "second": str(override)})


class PublicationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.incoming = self.root / "incoming"
        self.dest = self.root / "results/runs"
        self.dest.mkdir(parents=True)
        self.historical = self.dest / "20261201-000000-stable-owasp-java-12345678"
        self.historical.mkdir()
        (self.historical / "run.json").write_text("historical bytes\n")
        self.output = self.root / "output"

    def stage(self):
        self.output.unlink(missing_ok=True)
        return run(sys.executable, "-I", str(ROOT / "scripts/stage_bundles.py"), str(self.incoming), str(self.dest),
                   env=dict(os.environ, GITHUB_OUTPUT=str(self.output)))

    def assert_history(self):
        self.assertEqual((self.historical / "run.json").read_text(), "historical bytes\n")

    def test_missing_and_empty_inputs(self):
        for empty in (False, True):
            if empty:
                self.incoming.mkdir()
            result = self.stage()
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(self.output.read_text(), "has_bundles=false\n")
            self.assertEqual(list(self.dest.iterdir()), [self.historical])
            self.assert_history()

    def bundle(self, run_id, partial=False, scanner_id="nyx"):
        bundle = self.incoming / run_id
        bundle.mkdir(parents=True)
        scanner = dict(id=scanner_id, version="test", status="failed" if partial else "ok", artifact={}, config={},
                       timing={"scan_seconds_median": None if partial else 1}, memory={}, findings={}, metrics={},
                       failures=[{"status": "crashed"}] if partial else [])
        doc = dict(schema_version="1", run_id=run_id, created_at="2026-12-12T00:00:00Z", channel="nightly",
                   status="partial" if partial else "complete", harness={}, environment={}, measurement={}, scanners=[scanner],
                   dataset=dict(id="owasp-java", commit="a" * 40, case_count=1, vulnerable=1, safe=0, first_party=False, scoring_mode="file"))
        outcome = "ERROR" if partial else "TP"
        cases = dict(run_id=run_id, scanners=[scanner_id],
                     cases=[dict(id="case", vulnerable=True, results={scanner_id: [outcome, outcome, []]})])
        (bundle / "run.json").write_text(json.dumps(doc))
        (bundle / "cases.json").write_text(json.dumps(cases))
        return bundle

    def test_valid_partial_and_duplicate(self):
        bundle = self.bundle("20261212-000000-nightly-owasp-java-12345678", partial=True)
        original = (bundle / "run.json").read_bytes()
        result = self.stage()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.output.read_text(), "has_bundles=true\n")
        self.assertEqual((self.dest / bundle.name / "run.json").read_bytes(), original)
        (bundle / "run.json").write_text(original.decode() + "\n")
        result = self.stage()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("already published", result.stdout)
        self.assertEqual(self.output.read_text(), "has_bundles=true\n")
        self.assertEqual((self.dest / bundle.name / "run.json").read_bytes(), original)
        self.assert_history()

    def test_hyphenated_scanner_files_are_accepted(self):
        bundle = self.bundle("20261212-000000-nightly-juliet-c-cpp-12345678", scanner_id="clang-sa")
        files = {
            "findings/clang-sa.json.gz": gzip.compress(b"[]"),
            "raw/clang-sa/suite.json.gz": gzip.compress(b"{}"),
            "logs/clang-sa/suite.stderr.txt": b"",
        }
        for name, data in files.items():
            path = bundle / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)

        result = self.stage()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(self.output.read_text(), "has_bundles=true\n")
        for name, data in files.items():
            self.assertEqual((self.dest / bundle.name / name).read_bytes(), data)

    def test_rejected_bundle_still_fails(self):
        bundle = self.bundle("20261212-000000-nightly-owasp-java-12345678")
        (bundle / "unexpected.txt").touch()
        result = self.stage()
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("rejected", result.stdout)
        self.assertFalse((self.dest / bundle.name).exists())
        self.assert_history()

    def test_file_not_directory_is_not_a_noop(self):
        self.incoming.touch()
        self.assertNotEqual(self.stage().returncode, 0)
        self.assert_history()
