# BenchProctor (Python)

* Upstream: TheAuditorTool/BenchProctor, release 2026.12.01, the same pinned
  commit as the JavaScript and TypeScript suites. Licence Apache-2.0. Published
  checksums (`Benchmarks/SHASUMS256.txt`) are verified on fetch.
* Suites: `django`, `django-legacy`, `django-lts`, `fastapi`, `fastapi-legacy`, `flask`, `flask-legacy`. Each suite is scanned on its own, as the whole framework
  folder, because Python cases import shared modules next to `testcode/`.
* Cases: 2160.
* Scoring: class-aware, using the CWE families of BenchProctor's scorer 2.0,
  as for the JavaScript and TypeScript suites.
