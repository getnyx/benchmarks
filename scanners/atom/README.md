# AppThreat Atom adapter

The benchmark pins [AppThreat Atom 4.0.7](https://github.com/AppThreat/atom/releases/tag/v4.0.7), its `edga` 0.4.0 frontend, and the 2.0.3 parser toolchain.

| Cases | Analysis |
| --- | --- |
| C, C++ | `reachables` with EDG and CDT fallback, then `memory-safety --reuse-atom` on the same graph |
| Java | `reachables` in the official JVM distribution, with the suite's resolved dependency jars when available |
| JavaScript, TypeScript | `reachables` with the JavaScript frontend, then an additional query for the built-in `xss` tag |
| PHP, Python, Ruby | `reachables` with the language's source frontend |

Reachability uses Atom's default tagged sources, including web, command-line,
and driver inputs. The adapter scores explicit security sink tags using the
mapping in `nyxbench/adapters/atom.py`. It reads every report chunk and retains
parse diagnostics. Findings with a generic execution tag get a specific class
when the reported method identifies it. C/C++ memory-safety findings use their
reported CWEs and default confidence settings.

The harness disables disk caches and project build tools and measures every
analysis phase. CI pins dependencies in `manifests/scanners.json` and
`manifests/atom-parsetools/package-lock.json`. For local reproduction, use
Java 25 for the JVM launcher. Install the locked parser tools with
`npm ci --prefix manifests/atom-parsetools --ignore-scripts --no-audit --no-fund`
and set `NYXBENCH_ATOM_PARSETOOLS_BIN` to the resulting `node_modules/.bin`
directory. PHP and Ruby also need their language runtime.
