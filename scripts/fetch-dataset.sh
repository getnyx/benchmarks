#!/usr/bin/env bash
# Fetch a dataset or rule repository at the commit pinned in a manifest.
#
#   scripts/fetch-dataset.sh dataset owasp-java  .work/datasets/owasp-java
#   scripts/fetch-dataset.sh ruleset semgrep     .work/rules/semgrep
#
# The repository and commit come from manifests/*.json, never from arguments,
# so a workflow input can only choose *which* pinned item to fetch.
set -euo pipefail

kind="$1"
name="$2"
dest="$3"
here="$(cd "$(dirname "$0")/.." && pwd)"

case "$kind" in
  dataset)
    read -r repo commit < <(python3 -I -c '
import json, sys
d = json.load(open(sys.argv[1]))["datasets"][sys.argv[2]]
print(d["repo"], d["commit"])' "$here/manifests/datasets.json" "$name")
    ;;
  ruleset)
    channel="${CHANNEL:-stable}"
    read -r repo commit < <(python3 -I -c '
import json, sys
r = json.load(open(sys.argv[1]))["channels"][sys.argv[3]][sys.argv[2]]["ruleset"]
print(r["repo"], r["commit"])' "$here/manifests/scanners.json" "$name" "$channel")
    ;;
  *)
    echo "usage: $0 dataset|ruleset NAME DEST" >&2
    exit 2
    ;;
esac

[[ "$repo" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]] || { echo "bad repo in manifest: $repo" >&2; exit 2; }
[[ "$commit" =~ ^[0-9a-f]{40}$ ]] || { echo "bad commit in manifest: $commit" >&2; exit 2; }

mkdir -p "$dest"
git -C "$dest" init -q
git -C "$dest" remote remove origin 2>/dev/null || true
git -C "$dest" remote add origin "https://github.com/${repo}.git"
# Fetch exactly the pinned commit; no submodules, no LFS, no hooks.
GIT_LFS_SKIP_SMUDGE=1 git -C "$dest" -c core.hooksPath=/dev/null fetch -q --depth 1 origin "$commit"
GIT_LFS_SKIP_SMUDGE=1 git -C "$dest" -c core.hooksPath=/dev/null checkout -q --detach FETCH_HEAD
actual="$(git -C "$dest" rev-parse HEAD)"
if [[ "$actual" != "$commit" ]]; then
  echo "fetched $actual, expected $commit" >&2
  exit 1
fi
if [[ "$name" == "benchproctor-js-ts" ]]; then
  (cd "$dest/Benchmarks" && sha256sum --quiet -c SHASUMS256.txt)
fi
echo "$kind $name: $repo@$commit -> $dest"
