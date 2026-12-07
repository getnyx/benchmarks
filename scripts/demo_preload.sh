#!/usr/bin/env bash
# Produce the preloaded demo results that demo.getnyx.io shows without running
# anything: the same Nyx command and normalizer as demo-scan.yml, run against
# each allowlisted target at its pinned commit.
#
# Usage: scripts/demo_preload.sh NYX_BINARY TARGETS_DIR OUT_DIR [preset]
#   TARGETS_DIR/<owner>_<repo> must be a checkout at the allowlisted commit.
set -euo pipefail
NYX=$1 TARGETS=$2 OUT=$3 PRESET=${4:-default}
HERE=$(cd "$(dirname "$0")/.." && pwd)
mkdir -p "$OUT"
args=(--quiet --no-verify --index off)
[[ "$PRESET" == full ]] && args+=(--all)
version=$("$NYX" --version | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1)
python3 -I -c 'import json,sys; [print(t["id"], t["repository"], t["commit"]) for t in json.load(open(sys.argv[1]))["targets"]]' "$HERE/demo/allowlist.json" |
while read -r id repo commit; do
  dir="$TARGETS/${repo/\//_}"
  got=$(git -C "$dir" rev-parse HEAD)
  [[ "$got" == "$commit" ]] || { echo "$id: checkout is $got, allowlist pins $commit" >&2; exit 1; }
  tmp=$(mktemp -d)
  started=$(date -u +%Y-%m-%dT%H:%M:%SZ); t0=$(date +%s.%N)
  "$NYX" scan "$dir" --format json "${args[@]}" > "$tmp/nyx.json" || [[ $? -eq 1 ]]
  "$NYX" scan "$dir" --format sarif "${args[@]}" > "$tmp/nyx.sarif" || [[ $? -eq 1 ]]
  finished=$(date -u +%Y-%m-%dT%H:%M:%SZ)
  dur=$(python3 -I -c 'import sys,time; print(round(time.time()-float(sys.argv[1]),2))' "$t0")
  python3 -I "$HERE/scripts/demo_normalize.py" --raw "$tmp/nyx.json" --sarif "$tmp/nyx.sarif" \
    --root "$dir" --target "$id" --allowlist "$HERE/demo/allowlist.json" --out "$OUT/$id.json" \
    --nyx-version "$version" --preset "$PRESET" --started "$started" --finished "$finished" \
    --duration-s "$dur" --origin preloaded
  # SARIF is served for download; rewrite absolute URIs to repository-relative ones.
  python3 -I - "$tmp/nyx.sarif" "$dir" "$OUT/$id.sarif" <<'PY'
import json, sys
src, root, dst = sys.argv[1], sys.argv[2].rstrip("/") + "/", sys.argv[3]
text = open(src, encoding="utf-8").read().replace("file://" + root, "").replace(root, "")
json.loads(text)
open(dst, "w", encoding="utf-8").write(text)
PY
  rm -rf "$tmp"
done
