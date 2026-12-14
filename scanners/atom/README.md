# AppThreat Atom adapter

The benchmark uses the official Linux x86-64 native binary (`atom-amd64`)
from [AppThreat Atom v4.0.7](https://github.com/AppThreat/atom/releases/tag/v4.0.7).
The manifest pins its SHA-256. The default Eclipse CDT frontend reads C and
C++ directly from source and requires no auxiliary parser installation.

The [`memory-safety` command](https://github.com/AppThreat/atom#memory-safety)
runs the built-in checks. The benchmark keeps findings at all confidence
levels and maps each reported CWE to the benchmark's vulnerability classes.
Both caches are disabled for each run. Dataset support directories are passed
as include paths when available.

```text
atom memory-safety -l c --c-frontend cdt --cache none --no-ast-cache \
  --remove-atom --format json -o <graph> -s <findings> <root>
```
