# OWASP Benchmark (Python)

* Upstream: OWASP-Benchmark/BenchmarkPython, v0.1, pinned commit in
  `manifests/datasets.json`. Licence GPL-3.0. The project is the official Python
  port of the OWASP Benchmark and is still marked pre-release.
* Cases: 1230 Flask test cases (452 vulnerable), labelled in
  `expectedresults-0.1.csv` with category, vulnerable flag and CWE.
* Scan root: the repository root, so shared helpers are visible. Only files
  under `testcode/` are scored.
* Scoring: class-aware. Categories map to classes in `OWASP_PYTHON_CATEGORIES`:
  the Java categories plus code injection, deserialization, open redirect and XXE.
