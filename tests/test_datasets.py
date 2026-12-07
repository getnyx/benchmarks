"""Loaders for Juliet and Snyk VulnBench, region scoring and recall-only metrics."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from nyxbench.datasets import DatasetError, _jsonc, _juliet_regions, load_vulnbench
from nyxbench.model import Case, Finding
from nyxbench.scoring import Counts, score_suite

JULIET_FILE = """\
#include "std_testcase.h"
#ifndef OMITBAD
void bad()
{
    char buf[10];
}
#endif /* OMITBAD */
#ifndef OMITGOOD
static void goodG2B()
{
}
#endif /* OMITGOOD */
#ifdef INCLUDEMAIN
int main()
{
#ifndef OMITGOOD
    good();
#endif
#ifndef OMITBAD
    bad();
#endif
}
#endif
"""


class JulietRegionsTest(unittest.TestCase):
    def test_bad_and_good_blocks_outside_main(self):
        r = _juliet_regions(JULIET_FILE)
        self.assertEqual(r["bad"], [(2, 7)])
        self.assertEqual(r["good"], [(8, 12)])


def _case(cid, vulnerable, regions, cls="cmdi"):
    return Case(cid, "s", regions[0][0], "c", vulnerable, cls, regions=tuple(regions))


def _finding(line, path="a.c", classes=("cmdi",)):
    return Finding("x", "r", path, line, "high", classes=classes)


class RegionScoringTest(unittest.TestCase):
    def test_finding_decides_only_its_region(self):
        bad = _case("t/bad", True, [("a.c", 2, 7)])
        good = _case("t/good", False, [("a.c", 8, 12)])
        out, stats = score_suite([bad, good], [_finding(5)], "class")
        self.assertEqual([o["outcome"] for o in out], ["TP", "TN"])
        out, _ = score_suite([bad, good], [_finding(10)], "class")
        self.assertEqual([o["outcome"] for o in out], ["FN", "FP"])
        # A finding on the case file but outside every region decides nothing
        # and is not counted as a finding on a helper file either.
        out, stats = score_suite([bad, good], [_finding(20)], "class")
        self.assertEqual([o["outcome"] for o in out], ["FN", "TN"])
        self.assertEqual(stats["unscored_findings"], 0)


class RecallOnlyMetricsTest(unittest.TestCase):
    def test_precision_is_undefined_without_safe_cases(self):
        c = Counts(tp=3, fn=1)
        m = c.metrics()
        self.assertEqual(m["recall"], 0.75)
        self.assertIsNone(m["precision"])
        self.assertIsNone(m["f1"])
        self.assertIsNone(m["fpr"])

    def test_precision_with_safe_cases(self):
        self.assertEqual(Counts(tp=3, fp=1, tn=2).metrics()["precision"], 0.75)


class JsoncTest(unittest.TestCase):
    def test_comments_and_trailing_commas(self):
        text = '{"a": "http://x//y", // note\n "b": [1, 2,], /* c */ "c": "\\"//"\n}'
        self.assertEqual(_jsonc(text), {"a": "http://x//y", "b": [1, 2], "c": '"//'})


def _vb_fixture(root: Path, vulns: list[dict]) -> None:
    fx = root / "fixtures" / "app-project-demo"
    (fx / "project" / "src").mkdir(parents=True)
    (fx / "project" / "src" / "app.py").write_text("\n" * 40)
    (fx / "project" / "src" / "page.html").write_text("\n" * 40)
    (fx / "findings-attacker-reachable.json").write_text(json.dumps({"vulnerabilities": vulns}))


class VulnBenchLoaderTest(unittest.TestCase):
    def test_sink_regions_and_language_from_source(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            _vb_fixture(
                root,
                [
                    {
                        "id": "demo-xss-1",
                        "type": "xss",
                        "filesRelated": [
                            {"file": "src/app.py", "line": 10, "type": "source"},
                            {"file": "src/app.py", "line": 12},
                            {"file": "src/page.html", "line": 1, "type": "sink"},
                        ],
                    },
                    {"id": "demo-ma-1", "type": "mass-assignment", "filesRelated": [{"file": "src/app.py", "line": 3}]},
                ],
            )
            [suite] = load_vulnbench(root)
            [case] = suite.cases
            self.assertEqual(suite.suite_id, "vulnbench/app-project-demo")
            self.assertEqual(case.language, "python")
            self.assertEqual(case.category, "xss")
            self.assertTrue(case.vulnerable)
            self.assertEqual(case.regions, (("src/page.html", 1, 3),))

    def test_unknown_type_is_an_error(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            _vb_fixture(root, [{"id": "x", "type": "made-up", "filesRelated": [{"file": "src/app.py", "line": 1}]}])
            with self.assertRaises(DatasetError):
                load_vulnbench(root)

    def test_missing_file_is_an_error(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            _vb_fixture(root, [{"id": "x", "type": "xss", "filesRelated": [{"file": "src/gone.py", "line": 1}]}])
            with self.assertRaises(DatasetError):
                load_vulnbench(root)


if __name__ == "__main__":
    unittest.main()
