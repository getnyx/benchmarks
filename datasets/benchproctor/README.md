# BenchProctor (JavaScript and TypeScript)

* Upstream: TheAuditorTool/BenchProctor, release 2026.12.01, pinned commit.
  Licence Apache-2.0. Published checksums (`Benchmarks/SHASUMS256.txt`) are
  verified on fetch.
* Suites: JavaScript `express`, `express-legacy`, `koa`, `koa-legacy`;
  TypeScript `express_ts`, `express_ts-legacy`, `nestjs`, `nestjs-legacy`. 360
  cases each, 2880 in total. Each suite is scanned on its own.
* Scoring: class-aware, using the CWE families of BenchProctor's scorer 2.0.
  BenchProctor's official scorer reads CWE ids from SARIF; Nyx 0.9.0 does not emit
  them, so this harness scores every scanner with its own published mapping.
