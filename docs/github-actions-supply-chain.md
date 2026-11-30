# GitHub Actions supply-chain policy

NetWatch workflows pin every third-party action to a full 40-character commit SHA.
A trailing version comment is for reviewer readability only; GitHub executes the
immutable SHA, not the mutable release tag.

## Reviewed Node.js 24 action releases — 2026-11-28

The maintained workflows use these signed upstream release commits, verified
through their official GitHub repositories before pinning:

- `actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1`.
  The release includes safer handling for default pull-request checks,
  ASCII-only branch trimming, and escaped values passed to Git configuration.
- `actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0 # v7.1.0`.
- `actions/setup-node@949feb2413d6458794dcd2491c4babbbce0c15c1 # v7.1.0`.

All three action manifests declare the Node.js 24 action runtime. Python remains
pinned to 3.12 for application tests; the separate Node.js input remains 22 for
frontend syntax validation.

## Security CI Node.js runtime

Security CI pins `actions/setup-node` to the official v7.1.0 release commit
[`949feb2413d6458794dcd2491c4babbbce0c15c1`](https://github.com/actions/setup-node/commit/949feb2413d6458794dcd2491c4babbbce0c15c1).
The action itself runs on Node.js 24; the separate `node-version: "22"` input
keeps Node.js 22 available to the workflow's `node --check` commands.

This job only syntax-checks frontend JavaScript and does not install npm
dependencies. It sets `package-manager-cache: false` so setup-node cannot
implicitly enable package-manager caching for a future package manifest.

## Updating an action

1. Identify the intended upstream release and verify that its release tag resolves
   to the proposed full commit SHA in the action's official repository.
2. Review the upstream release notes and changes to the action implementation.
3. Update the SHA and the human-readable version comment together.
4. Run the workflow contract test and both Python CI and Security CI on the exact
   proposed commit before merging.
5. Keep workflow token permissions minimal; pinning does not make an overprivileged
   workflow safe.

The regression test `tests/test_workflow_action_pinning.py` rejects external action
references that use mutable tags, branches, or abbreviated commit IDs. It also
guards the reviewed checkout, setup-python, and setup-node release pins and the
explicit setup-node cache opt-out. Local actions (`./...`) and Docker actions
(`docker://...`) are not treated as GitHub repository action references by this
check and require their own review.

Dependabot's GitHub Actions ecosystem can propose reviewed SHA updates when its
configuration is enabled; proposals still require human review and CI.

## Python CI coverage upload runtime

Python CI pins Codecov Action **v7.1.1** to the full commit SHA
[`303a32d7a59b442fa8d48b6a1cc6825c09c847a5`](https://github.com/codecov/codecov-action/commit/303a32d7a59b442fa8d48b6a1cc6825c09c847a5),
resolved from the signed upstream v7.1.1 release commit. The exact workflow
reference is `codecov/codecov-action@303a32d7a59b442fa8d48b6a1cc6825c09c847a5 # v7.1.1`.
GitHub reports the upstream commit signature as verified; its release message is
`chore(release): 7.1.1 (#1973)`.

The pinned v7.1.1 composite action obtains its OIDC token through
`actions/github-script@ed597411d8f924073f98dfc5c65a23a2325f34cd # v8.0.0`,
also pinned to a full commit SHA and using the Node.js 24 action runtime. This
replaces the earlier Codecov v5 composite's `actions/github-script@v7`
(Node.js 20) helper without relying on a mutable nested action reference.

## Artifact handoff reliability

The isolated coverage handoff uses signed upstream commits:

- `actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7.0.2`
- `actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333 # v8.0.2`

GitHub reports both upstream release commits as signature-verified. Their release
notes add retries for HTTP 429 responses and honor valid Retry-After headers,
improving reliability when the artifact service applies transient throttling.
Both action manifests declare the Node.js 24 runtime.

## Python CI OIDC boundary

The Python `test` job executes repository code and third-party dependencies. It
has `contents: read` and **does not** receive `id-token: write`. After tests
succeed, it uploads only the generated `coverage.xml` as the required
`python-coverage` Actions artifact. The artifact expires after one day, and a
missing report fails the test job.

A separate `coverage` job depends on the successful test job. It alone receives
`id-token: write`, checks out commit metadata, downloads the named artifact, and
runs the pinned Codecov v7.1.1 uploader with OIDC. The upload remains non-blocking
(`fail_ci_if_error: false`), preserving optional telemetry behavior. This keeps
OIDC token minting out of the test/dependency execution job; the dedicated
coverage job still trusts its pinned checkout, artifact actions, Codecov
uploader, and nested github-script action, so those components require normal
supply-chain review.

## Python CI pull-request coverage

The Python CI `pull_request` trigger intentionally has no `branches` allowlist.
GitHub evaluates a `pull_request.branches` filter against the PR's **base**
branch, not its source branch. A prefix allowlist can silently omit stacked PRs
when a new security, reliability, or maintenance branch prefix is introduced.
All pull requests targeting any base branch therefore receive formatting,
lint, type-check, compilation, and pytest validation. The `push` trigger remains
restricted to `main`.

The test job has only `contents: read` and never receives OIDC permission. The
separate Codecov coverage job runs for pushes and same-repository pull requests;
it is skipped for fork-originated pull requests. Fork PRs still run the full
Python test job, but do not receive an OIDC-backed coverage upload. This keeps
OIDC token minting outside untrusted fork workflows while preserving Python CI
coverage for stacked PR targets.

## Checkout credential persistence

Every maintained `actions/checkout` step sets `persist-credentials: false`. The action still uses its short-lived checkout token to fetch the source, but removes the authentication header from the local Git configuration when checkout finishes. This matters because the CI jobs subsequently execute repository tests and third-party dependencies; later code should not be able to recover the checkout credential from `.git/config`.

The current Python and Security CI jobs do not need authenticated Git operations after checkout. The Codecov job reads local commit metadata and uploads the generated coverage artifact; it does not need a persisted Git credential. If a future workflow genuinely needs authenticated Git access, use a separate narrowly scoped step rather than enabling credential persistence for the entire job.

The regression test `test_checkout_steps_do_not_persist_github_token_credentials` checks every checkout step in both maintained workflows. This reduces credential exposure after fetch; it does not replace least-privilege token permissions, immutable action pins, or careful review of the actions that execute during checkout.
