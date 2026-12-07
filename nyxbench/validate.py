"""Structural and arithmetic checks for result bundles.

The JSON Schemas in ``schemas/`` describe the shape for other tools; this
module enforces the shape *and* the invariants a schema cannot express, such
as "TP + FN equals the number of scored vulnerable cases". The website runs
the same invariants through its Zod schemas before it publishes a bundle.
"""

from __future__ import annotations

from typing import Any

RUN_STATUSES = {"complete", "partial"}
SCANNER_STATUSES = {"ok", "partial", "failed"}
FAILURE_STATUSES = {"failed", "timeout", "crashed", "malformed_output"}
OUTCOMES = {"TP", "FP", "TN", "FN", "ERROR", "SKIP"}
METRIC_KEYS = {"tp", "fp", "tn", "fn", "errors", "cases", "precision", "recall", "f1", "fpr", "youden_j"}


def _need(doc: dict, keys: list[str], where: str, problems: list[str]) -> None:
    for k in keys:
        if k not in doc:
            problems.append(f"{where}: missing '{k}'")


def _rate(x: Any) -> bool:
    return x is None or (isinstance(x, (int, float)) and 0.0 <= x <= 1.0)


def _check_metrics(m: dict, where: str, problems: list[str]) -> None:
    missing = METRIC_KEYS - set(m)
    if missing:
        problems.append(f"{where}: metrics missing {sorted(missing)}")
        return
    # "skipped" arrived with per-language coverage; older bundles omit it (= 0).
    for k in ("tp", "fp", "tn", "fn", "errors", "skipped", "cases"):
        if not isinstance(m.get(k, 0), int) or m.get(k, 0) < 0:
            problems.append(f"{where}: {k} must be a non-negative integer")
    if m["tp"] + m["fp"] + m["tn"] + m["fn"] != m["cases"]:
        problems.append(f"{where}: tp+fp+tn+fn != cases")
    for k in ("precision", "recall", "f1", "fpr"):
        if not _rate(m[k]):
            problems.append(f"{where}: {k} out of range")
    if m["tp"] + m["fp"] == 0 and m["precision"] is not None:
        problems.append(f"{where}: precision must be null with no positive predictions")
    if m["fp"] + m["tn"] == 0 and m["fpr"] is not None:
        problems.append(f"{where}: fpr must be null with no safe cases")
    if m["fp"] + m["tn"] > 0 and m["tp"] + m["fp"] > 0 and m["precision"] is None:
        problems.append(f"{where}: precision missing")
    if m["tp"] + m["fp"] > 0 and m["precision"] is not None and abs(m["precision"] - m["tp"] / (m["tp"] + m["fp"])) > 1e-3:
        problems.append(f"{where}: precision does not match counts")
    if m["tp"] + m["fn"] > 0 and m["recall"] is not None and abs(m["recall"] - m["tp"] / (m["tp"] + m["fn"])) > 1e-3:
        problems.append(f"{where}: recall does not match counts")


def validate_bundle(run: dict, cases: dict) -> list[str]:
    problems: list[str] = []
    _need(run, ["schema_version", "run_id", "created_at", "channel", "status", "harness", "environment", "dataset", "measurement", "scanners"], "run", problems)
    if problems:
        return problems
    if run["schema_version"] != "1":
        problems.append("run: unsupported schema_version")
    if run["status"] not in RUN_STATUSES:
        problems.append(f"run: bad status {run['status']!r}")
    if run["channel"] not in {"stable", "nightly"}:
        problems.append("run: bad channel")
    ds = run["dataset"]
    _need(ds, ["id", "commit", "case_count", "vulnerable", "safe", "first_party", "scoring_mode"], "dataset", problems)
    if ds.get("vulnerable", 0) + ds.get("safe", 0) != ds.get("case_count", -1):
        problems.append("dataset: vulnerable + safe != case_count")
    if cases.get("run_id") != run["run_id"]:
        problems.append("cases: run_id does not match run.json")
    case_list = cases.get("cases") or []
    if len(case_list) != ds.get("case_count"):
        problems.append(f"cases: {len(case_list)} cases, run.json says {ds.get('case_count')}")
    ids = [s.get("id") for s in run["scanners"]]
    if len(set(ids)) != len(ids):
        problems.append("run: duplicate scanner ids")
    for s in run["scanners"]:
        where = f"scanner {s.get('id')}"
        _need(s, ["id", "version", "status", "artifact", "config", "timing", "memory", "findings", "metrics", "failures"], where, problems)
        if s.get("status") not in SCANNER_STATUSES:
            problems.append(f"{where}: bad status")
        for f in s.get("failures", []):
            if f.get("status") not in FAILURE_STATUSES:
                problems.append(f"{where}: bad failure status {f.get('status')!r}")
        if s.get("status") == "ok" and s.get("failures"):
            problems.append(f"{where}: status ok but failures recorded")
        if s.get("status") != "ok" and not s.get("failures"):
            problems.append(f"{where}: status {s.get('status')} without failures")
        if s.get("status") != "ok" and s.get("timing", {}).get("scan_seconds_median") is not None:
            problems.append(f"{where}: a failed scan must not report a scan time")
        m = s.get("metrics", {})
        if "overall" in m:
            _check_metrics(m["overall"], f"{where} overall", problems)
            o = m["overall"]
            if o["cases"] + o["errors"] + o.get("skipped", 0) != ds.get("case_count"):
                problems.append(f"{where}: scored + errored + skipped cases != case_count")
            if o["cases"] + o["errors"] == 0:
                problems.append(f"{where}: covers none of the dataset's cases")
        for group in ("by_category", "by_language", "by_suite"):
            for k, v in (m.get(group) or {}).items():
                _check_metrics(v, f"{where} {group}.{k}", problems)
    scanners = set(cases.get("scanners") or [])
    if scanners != set(ids):
        problems.append("cases: scanner list does not match run.json")
    for c in case_list[:100000]:
        res = c.get("results") or {}
        for sid in scanners:
            r = res.get(sid)
            if not r or r[0] not in OUTCOMES:
                problems.append(f"case {c.get('id')}: missing or bad outcome for {sid}")
                break
            if c.get("vulnerable") and r[0] in {"FP", "TN"} or (not c.get("vulnerable") and r[0] in {"TP", "FN"}):
                problems.append(f"case {c.get('id')}: outcome {r[0]} contradicts label")
                break
        if len(problems) > 50:
            problems.append("too many problems; stopping")
            break
    return problems
