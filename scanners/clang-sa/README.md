# Clang Static Analyzer adapter

* Code: `nyxbench/adapters/deep.py` (`ClangSAAdapter`), driven by
  `nyxbench/drivers/clang_sa.py`.
* Build: the official LLVM `llvmorg-23.1.7` release
  (`LLVM-23.1.7-Linux-X64.tar.xz`), verified by SHA-256. Only `clang` and its
  resource headers (`lib/clang/`) are extracted.
* Rules: built-in checkers. Languages scored: C and C++.
* Invocation, for every C and C++ file, N files at a time: `clang --analyze -x
  <c|c++> -w -ferror-limit=0 -I<support dirs> -I<file dir>
  -Xanalyzer -analyzer-checker=core,cplusplus,deadcode,nullability,optin,security,unix
  --analyzer-output sarif -o F <file>`. That enables every stable checker
  package that applies to Linux code, the optional `optin` and `nullability`
  packages included; `alpha` (experimental) checkers stay off. Juliet's
  `testcasesupport/` is on the include path.
* Security findings: every checker except dead-store, performance and
  portability style checks (`deadcode`, `optin.performance`,
  `optin.portability`, `optin.osx`, `optin.mpi`,
  `optin.cplusplus.VirtualCall`). Classes come from a small published table in
  the adapter (`CLANG_RULE_CWES`).
* A file that does not compile on its own is counted as failed in the raw output
  and its cases score as not flagged.
