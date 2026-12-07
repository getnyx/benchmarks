# OWASP Benchmark (Java)

* Upstream: OWASP-Benchmark/BenchmarkJava, v1.2, pinned commit in
  `manifests/datasets.json`. Licence GPL-2.0.
* Cases: 2740 servlet test cases (1415 vulnerable), labelled in
  `expectedresults-1.2.csv` with category, vulnerable flag and CWE.
* Scan root: `src/main/java`. One suite.
* Scoring: class-aware. Categories map to classes in
  `OWASP_JAVA_CATEGORIES` (for example `crypto` to weak cipher, `hash` to weak hash,
  `pathtraver` to path traversal).
