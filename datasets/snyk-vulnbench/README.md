# Snyk VulnBench

* Upstream: snyk-labs/snyk-vulnbench at a pinned commit. Licence Apache-2.0; the
  application code under each fixture keeps its upstream licence.
* Fixtures: the 20 that carry VulnBench 2.0 ground truth
  (`findings-attacker-reachable.json`), real open-source web applications in Go,
  Python, TypeScript, JavaScript and Java with seeded, exploitable flows. The 14
  fixtures with only VulnBench 1.0 ground truth (a type and a file, no flow) are
  not used. Each fixture's `project/` is one suite.
* Cases: 104 flows. Each lists its source, intermediate steps and sink.
  Mass-assignment (2) and improper-type-validation (2) flows are left out,
  because no CWE family here names them. Template injection is scored as code
  injection (CWE-1336 sits in that family) and IDOR as missing authorization.
  A case's language is its source file's.
* Scoring: recall only. There are no safe cases, so precision, F1 and FPR are
  not reported. A flow is detected when a security finding that names its class
  lands within 2 lines of its sink, VulnBench's own tolerance. VulnBench's scorer
  can also credit a report at the source; scanners here report one location per
  finding, at the sink, so that rule does not change the outcome for them.
* The ground truth is JSONC (comments and trailing commas); the loader accepts both.
