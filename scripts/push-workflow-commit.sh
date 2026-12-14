#!/usr/bin/env bash
# Promotion and publication may advance the same branch during a run.
set -euo pipefail

rebase_with_index_rebuild() {
  until "$@"; do
    git rev-parse --verify -q REBASE_HEAD >/dev/null || return 1
    [[ $(git diff --name-only --diff-filter=U --) == results/index.json ]] || return 1

    # The index is derived from the result bundles already combined by Git.
    python3 -E -s -m nyxbench index --results results
    git add -- results/index.json
    if git diff --cached --quiet; then
      set -- git rebase --skip
    else
      set -- env GIT_EDITOR=true git rebase --continue
    fi
  done
}

branch=$(git symbolic-ref --short HEAD)
for _ in 1 2 3; do
  rebase_with_index_rebuild git pull --rebase origin "$branch"
  if git push origin "HEAD:refs/heads/$branch"; then
    exit 0
  fi
done
exit 1
