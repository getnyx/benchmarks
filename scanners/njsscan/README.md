# njsscan adapter

* Code: `nyxbench/adapters/extra.py` (`NjsscanAdapter`)
* Build: the `njsscan==1.0.2` wheel from PyPI with pinned dependencies (including
  the Semgrep engine it calls), verified by SHA-256 and installed into a fresh
  virtualenv.
* Rules: built in. Languages scored: JavaScript and TypeScript.
* The harness runs `njsscan --json --config <config> -o F <root>`. The
  configuration adds `.cjs`, `.jsx`, `.mjs`, `.ts` and `.tsx` through
  njsscan's `nodejs-extensions` setting so the bundled rules can read them.
* Security findings: every finding. Classes come from `metadata.cwe`.
