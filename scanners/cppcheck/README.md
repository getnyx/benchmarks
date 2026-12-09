# Cppcheck adapter

* Code: `nyxbench/adapters/extra.py` (`CppcheckAdapter`)
* Build: CMake build of `danmar/cppcheck` at the commit of release `2.22.0`, GUI
  and tests off, installed with its library configs (`cfg/`). The SHA-256 of the
  built binary is recorded in every result.
* Rules: built in. Languages scored: C and C++.
* Invocation: `cppcheck --enable=warning --check-level=exhaustive --xml
  --xml-version=2 --quiet --max-configs=1 -jN --output-file=F <root>`.
  `--check-level=exhaustive` is Cppcheck's deepest analysis mode (fuller value
  flow; slower).
* Security findings: severity `error` and `warning`. Cppcheck has no security
  category; style, performance, portability and information messages stay in
  the raw output. Classes come from the `cwe` attribute.
