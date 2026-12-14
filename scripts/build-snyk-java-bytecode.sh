#!/usr/bin/env bash
# Prepare the two Java projects in the pinned Snyk VulnBench dataset.
# Usage: scripts/build-snyk-java-bytecode.sh DATASET_ROOT OUTPUT_ROOT
set -euo pipefail

script_dir=$(cd "$(dirname "$0")" && pwd)
for fixture in app-project-coffeeshop app-project-vinyl-marketplace; do
  "$script_dir/build-java-bytecode.sh" "$1/fixtures/$fixture/project" "$2/$fixture"
done
