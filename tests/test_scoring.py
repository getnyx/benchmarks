import unittest

from nyxbench.model import Case, Finding
from nyxbench.scoring import Counts, aggregate, score_suite


def case(i, vuln, cat="sqli", lang="java", suite="s"):
    return Case(case_id=f"c{i}", suite=suite, path=f"f{i}.java", language=lang, vulnerable=vuln, category=cat)


def finding(path, classes=("sqli",), security=True, rule="r"):
    return Finding(scanner="x", rule_id=rule, path=path, line=1, severity="high", classes=tuple(classes), security=security)


class CountsTest(unittest.TestCase):
    def test_undefined_rates_are_none(self):
        m = Counts().metrics()
        for k in ("precision", "recall", "f1", "fpr", "youden_j"):
            self.assertIsNone(m[k], k)

    def test_known_values(self):
        c = Counts(tp=8, fp=2, tn=6, fn=4)
        m = c.metrics()
        self.assertEqual(m["precision"], 0.8)
        self.assertEqual(m["recall"], 0.6667)
        self.assertEqual(m["fpr"], 0.25)
        self.assertEqual(m["f1"], round(2 * 0.8 * (8 / 12) / (0.8 + 8 / 12), 4))
        self.assertEqual(m["youden_j"], round(8 / 12 - 0.25, 4))
        self.assertEqual(m["cases"], 20)

    def test_zero_precision_and_recall_gives_zero_f1(self):
        self.assertEqual(Counts(fp=3, fn=2).metrics()["f1"], 0.0)


class ScoreSuiteTest(unittest.TestCase):
    def setUp(self):
        self.cases = [case(1, True), case(2, True), case(3, False), case(4, False)]

    def test_class_mode(self):
        fs = [
            finding("f1.java"),                       # TP
            finding("f2.java", classes=("xss",)),     # wrong class -> FN
            finding("f3.java"),                       # FP
            finding("f4.java", classes=("xss",)),     # wrong class on safe -> TN
            finding("lib/helper.java"),               # unscored
            finding("f1.java", security=False),       # not security, ignored
        ]
        out, stats = score_suite(self.cases, fs, "class")
        self.assertEqual([o["outcome"] for o in out], ["TP", "FN", "FP", "TN"])
        self.assertEqual([o["file_outcome"] for o in out], ["TP", "TP", "FP", "FP"])
        self.assertEqual(stats, {"findings_total": 6, "security_findings": 5, "unscored_findings": 1, "unclassified_on_cases": 0})

    def test_duplicates_count_once(self):
        out, _ = score_suite(self.cases, [finding("f1.java")] * 10, "class")
        agg = aggregate(self.cases, out)
        self.assertEqual(agg["overall"]["tp"], 1)

    def test_failed_scan_is_error_not_negative(self):
        out, _ = score_suite(self.cases, None, "class")
        self.assertTrue(all(o["outcome"] == "ERROR" for o in out))
        agg = aggregate(self.cases, out)
        self.assertEqual(agg["overall"]["cases"], 0)
        self.assertEqual(agg["overall"]["errors"], 4)
        self.assertIsNone(agg["overall"]["recall"])

    def test_class_mode_requires_category(self):
        with self.assertRaises(ValueError):
            score_suite([case(1, False, cat=None)], [], "class")

    def test_file_mode_safe_without_category(self):
        out, _ = score_suite([case(1, False, cat=None)], [finding("f1.java", classes=())], "file")
        self.assertEqual(out[0]["outcome"], "FP")

    def test_aggregate_groups(self):
        cases = [case(1, True, lang="java", suite="a"), case(2, True, cat="xss", lang="js", suite="b")]
        out, _ = score_suite(cases, [finding("f1.java")], "class")
        agg = aggregate(cases, out)
        self.assertEqual(set(agg["by_language"]), {"java", "js"})
        self.assertEqual(agg["by_category"]["sqli"]["recall"], 1.0)
        self.assertEqual(agg["by_category"]["xss"]["recall"], 0.0)


if __name__ == "__main__":
    unittest.main()
