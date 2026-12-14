#!/usr/bin/env bash
# Promotion and publication may advance the same branch during a run.
set -euo pipefail

branch=$(git symbolic-ref --short HEAD)
for _ in 1 2 3; do
  git pull --rebase origin "$branch"
  if git push origin "HEAD:refs/heads/$branch"; then
    exit 0
  fi
done
exit 1
