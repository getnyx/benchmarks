# Bandit adapter

* Code: `nyxbench/adapters/extra.py` (`BanditAdapter`)
* Build: the `bandit==1.9.4` wheel from PyPI with pinned dependencies, verified by
  SHA-256 and installed into a fresh virtualenv.
* Rules: built in. Languages scored: Python.
* Invocation: `bandit -r <root> -f json -o F -q`.
* Security findings: every finding. Classes come from `issue_cwe`.
