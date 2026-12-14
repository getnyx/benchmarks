#!/usr/bin/env bash
# Prepare the two Java projects in the pinned Snyk VulnBench dataset.
# Usage: scripts/build-snyk-java-bytecode.sh DATASET_ROOT OUTPUT_ROOT
set -euo pipefail

script_dir=$(cd "$(dirname "$0")" && pwd)
status=0
for fixture in app-project-coffeeshop app-project-vinyl-marketplace; do
  if ! "$script_dir/build-java-bytecode.sh" "$1/fixtures/$fixture/project" "$2/$fixture"; then
    echo "Java bytecode unavailable for $fixture." >&2
    status=1
  fi
done
exit "$status"
