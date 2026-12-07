# Flawfinder adapter

* Code: `nyxbench/adapters/extra.py` (`FlawfinderAdapter`)
* Build: the `flawfinder==2.0.20` wheel from PyPI, verified by SHA-256 and
  installed into a fresh virtualenv. It has no dependencies.
* Rules: built in. Languages scored: C and C++.
* Invocation: `flawfinder --csv --dataonly --quiet <root>`, default minimum risk
  level 1.
* Security findings: every hit. Flawfinder matches risky calls by name and does
  no data-flow analysis. Classes come from the `CWEs` column.
