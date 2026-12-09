# gosec adapter

* Code: `nyxbench/adapters/extra.py` (`GosecAdapter`)
* Build: the official `v2.30.0` release binary, verified by SHA-256.
* Rules: built in. Languages scored: Go.
* Invocation: `gosec -fmt json -out F -quiet -no-fail -enable-audit -tests
  -concurrency=N ./...`, run
  from the suite root with `GOPROXY=off` and `GOFLAGS=-mod=mod`, so nothing is
  downloaded during the scan. Packages whose dependencies are missing are still
  analysed as far as gosec can type-check them; its errors are kept in the raw
  output. `-enable-audit` turns on the audit-only rules and `-tests` scans test
  files too, gosec's widest documented configuration.
* Security findings: every finding. Classes come from `cwe.id`.
