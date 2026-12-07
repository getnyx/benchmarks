# Security

Report vulnerabilities in this repository or in benchmark.getnyx.io and
demo.getnyx.io privately through GitHub's "Report a vulnerability" on this
repository. Please do not open public issues for them.

## How the workflows are kept safe

* **Pinned dependencies.** Every third-party action is pinned to a full commit
  SHA. Scanner builds and rule repositories are pinned in
  `manifests/scanners.json` and verified by SHA-256 or commit before use.
  Datasets are fetched at a pinned commit with git hooks disabled and LFS
  skipped.
* **Least privilege.** Workflows default to `permissions: {}` or `contents: read`.
  Only the promotion job in `build-scanners.yml` and the commit step in
  `publish-results.yml` can write, and only after the untrusted job has finished.
* **No secrets in scan jobs.** Jobs that run scanners on third-party code hold no
  secrets, use `persist-credentials: false`, and strip `GITHUB_TOKEN`, `GH_TOKEN`
  and `ACTIONS_*` from the scanner environment. Secrets live in GitHub
  environments (`results-publication`) used only by separate
  jobs that never execute scanned code.
* **Validated inputs.** Dispatch inputs are passed through environment variables,
  never interpolated into scripts, and checked against strict patterns. Demo scans
  accept a job id, a public repository and a full commit SHA; the workflow checks
  the repository is public and small enough, and that the downloaded tarball is
  that commit. The website reads the scan's snapshot artifact with its own
  read-only token; the workflow holds no secrets.
* **No code execution.** Nyx runs with `--no-verify`, so its dynamic
  verification never executes scanned code. Submodules and LFS objects are not
  fetched.
* **Validated outputs.** Scanner output is parsed and validated before it is
  scored or published; demo results are normalized, size-limited and stripped of
  absolute paths before they leave the scan job. Callbacks are signed with
  HMAC-SHA256 over the timestamp and body, and the website rejects stale or
  replayed deliveries.
