"""Score normalized findings against ground truth.

Rules (also published in METHODOLOGY.md):

* Only findings the scanner marks as security findings are scored.
* A finding belongs to a case when its path equals the case file's path,
  relative to the suite's scan root. Findings on other files (helpers,
  libraries, fixtures) are counted as ``unscored_findings`` and do not affect
  any metric.
* Regions: where a case lists line ranges (Juliet), only findings inside those
  ranges decide it; the rest of the file is like a helper file.
* Duplicates: a case is one decision. Ten findings on one file count once.
* ``class`` mode: a vulnerable case is a TP when a finding on its file names the
  case's class; otherwise FN. A safe case is an FP when a finding on its file
  names the case's class; otherwise TN. A finding that names no class can
  never be a TP in this mode.
* ``file`` mode: any security finding on the file decides the case.
* A suite whose scan failed, timed out or produced malformed output is not
  scored. Its cases are reported as ``ERROR`` and excluded from every rate, and
  the result says so: missing output is never read as "no findings".
* Coverage: a scanner that only analyses some languages is scored only on cases
  in those languages. Other cases are ``SKIP`` and are left out of its counts
  (reported as ``skipped``), so a Python-only tool is not charged with misses
  on Java files it never claims to read. Its row says how much it covered.
* Undefined rates are ``None``, not 0: precision with no positive predictions,
  precision and FPR with no safe cases, and so on. A dataset with no safe
  cases (Snyk VulnBench) therefore reports recall alone.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from typing import Iterable

from .model import Case, Finding


@dataclass
class Counts:
    tp: int = 0
    fp: int = 0
    tn: int = 0
    fn: int = 0
    errors: int = 0
    skipped: int = 0

    def add(self, outcome: str) -> None:
        if outcome == "ERROR":
            self.errors += 1
        elif outcome == "SKIP":
            self.skipped += 1
        else:
            setattr(self, outcome.lower(), getattr(self, outcome.lower()) + 1)

    def metrics(self) -> dict:
        tp, fp, tn, fn = self.tp, self.fp, self.tn, self.fn
        # Without safe cases there is nothing to be wrong about, so precision
        # would read 1.0 for any scanner that finds anything. Leave it undefined.
        precision = tp / (tp + fp) if tp + fp and fp + tn else None
        recall = tp / (tp + fn) if tp + fn else None
        if precision is None or recall is None:
            f1 = None
        elif precision + recall == 0:
            f1 = 0.0
        else:
            f1 = 2 * precision * recall / (precision + recall)
        fpr = fp / (fp + tn) if fp + tn else None
        youden = (recall - fpr) if recall is not None and fpr is not None else None
        r = lambda x: None if x is None else round(x, 4)  # noqa: E731
        return {
            "tp": tp,
            "fp": fp,
            "tn": tn,
            "fn": fn,
            "errors": self.errors,
            "skipped": self.skipped,
            "cases": tp + fp + tn + fn,
            "precision": r(precision),
            "recall": r(recall),
            "f1": r(f1),
            "fpr": r(fpr),
            "youden_j": r(youden),
        }


def _decide(case: Case, hits: list[Finding], mode: str) -> tuple[str, list[str]]:
    if mode == "class":
        if case.category is None:
            raise ValueError(f"class mode needs a category on case {case.case_id}")
        relevant = [f for f in hits if case.category in f.classes]
    elif mode == "file":
        relevant = hits
    else:
        raise ValueError(f"unknown scoring mode {mode!r}")
    rules = sorted({f.rule_id for f in relevant})
    if case.vulnerable:
        return ("TP" if relevant else "FN"), rules
    return ("FP" if relevant else "TN"), rules


def covers(languages: tuple[str, ...] | None, case: Case) -> bool:
    return languages is None or case.language in languages


def score_suite(
    cases: list[Case], findings: Iterable[Finding] | None, mode: str, languages: tuple[str, ...] | None = None
) -> tuple[list[dict], dict]:
    """Score one suite. ``findings=None`` means the scan failed.

    ``languages`` is the scanner's coverage; cases outside it are ``SKIP``.
    """
    by_path: dict[str, list[Finding]] = defaultdict(list)
    stats = {"findings_total": 0, "security_findings": 0, "unscored_findings": 0, "unclassified_on_cases": 0}
    case_paths = {c.path for c in cases} | {r[0] for c in cases for r in c.regions}
    if findings is not None:
        for f in findings:
            stats["findings_total"] += 1
            if not f.security:
                continue
            stats["security_findings"] += 1
            if f.path in case_paths:
                by_path[f.path].append(f)
                if not f.classes:
                    stats["unclassified_on_cases"] += 1
            else:
                stats["unscored_findings"] += 1
    outcomes = []
    for c in cases:
        if not covers(languages, c):
            outcomes.append({"case_id": c.case_id, "outcome": "SKIP", "file_outcome": "SKIP", "rules": []})
            continue
        if findings is None:
            outcomes.append({"case_id": c.case_id, "outcome": "ERROR", "file_outcome": "ERROR", "rules": []})
            continue
        if c.regions:
            hits = [f for (path, first, last) in c.regions for f in by_path.get(path, []) if first <= f.line <= last]
        else:
            hits = by_path.get(c.path, [])
        outcome, rules = _decide(c, hits, mode)
        file_outcome, _ = _decide(c, hits, "file")
        outcomes.append({"case_id": c.case_id, "outcome": outcome, "file_outcome": file_outcome, "rules": rules[:5]})
    return outcomes, stats


def aggregate(cases: list[Case], outcomes: list[dict], key: str = "outcome") -> dict:
    total = Counts()
    by_cat: dict[str, Counts] = defaultdict(Counts)
    by_lang: dict[str, Counts] = defaultdict(Counts)
    by_suite: dict[str, Counts] = defaultdict(Counts)
    index = {c.case_id: c for c in cases}
    for o in outcomes:
        c = index[o["case_id"]]
        total.add(o[key])
        by_cat[c.category or "safe-control"].add(o[key])
        by_lang[c.language].add(o[key])
        by_suite[c.suite].add(o[key])
    # A group the scanner skipped entirely (a language it does not read) says
    # nothing about it, so it is left out of the breakdowns.
    seen = lambda d: {k: v.metrics() for k, v in sorted(d.items()) if v.skipped < sum((v.tp, v.fp, v.tn, v.fn, v.errors, v.skipped))}  # noqa: E731
    return {
        "overall": total.metrics(),
        "by_category": seen(by_cat),
        "by_language": seen(by_lang),
        "by_suite": seen(by_suite),
    }
