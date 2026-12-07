# BenchProctor (Rust)

* Upstream: TheAuditorTool/BenchProctor, release 2026.12.01, the same pinned
  commit as the JavaScript and TypeScript suites. Licence Apache-2.0. Published
  checksums (`Benchmarks/SHASUMS256.txt`) are verified on fetch.
* Suites: `actix_web`, `actix_web-legacy`, `axum`, `axum-legacy`. Each suite is scanned on its own, as the whole framework
  folder, because Rust cases import shared modules next to `testcode/`.
* Cases: 1200 (300 per suite).
* Scoring: class-aware, using the CWE families of BenchProctor's scorer 2.0,
  as for the JavaScript and TypeScript suites.
