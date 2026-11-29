# Read-only GitHub branch-protection audit

NetWatch's Python and Security workflows are useful merge evidence only when the
repository requires them. This helper audits a selected GitHub branch without
changing repository settings, creating commits, or triggering workflows.

## Run locally

Use a fine-grained GitHub token with **Metadata: read** and **Administration:
read** for this repository. The token is read only and is read from the
GH_TOKEN or GITHUB_TOKEN environment variable; it is never accepted as a
command-line argument or included in output.

    export GH_TOKEN="$(gh auth token)"
    python scripts/audit_github_branch_protection.py --repo Adam-Ghanem/NetWatch --branch main
    unset GH_TOKEN

The audit checks classic branch protection and active repository rulesets that
match refs/heads/<branch>. Ref matching follows GitHub's `File::FNM_PATHNAME` behavior:
`*` and `?` do not cross `/`, while a complete `**` path component matches zero or
more branch path components. It evaluates active branch rulesets returned by GitHub.
The list endpoint returns ruleset summaries, so the helper fetches each ruleset's
detail before evaluating its target, conditions, and rules. It requests inherited
rulesets as well as repository-level rulesets. The helper supports `~ALL` and
resolves `~DEFAULT_BRANCH` using the repository's `default_branch` metadata; if
that metadata is unavailable, the audit is inconclusive. Unknown special
`~...` patterns remain inconclusive rather than being treated as matches.

GitHub may omit the `bypass_actors` field from ruleset details unless the caller
has write access to that ruleset. A missing field is **not** interpreted as an
empty bypass list: if a matching ruleset's bypass actors are hidden, the audit
returns **inconclusive** (exit code 2). This helper sends GET requests only and
never changes rulesets. Do not broaden token permissions solely to obtain a
green result; if bypass visibility is unavailable, retain the inconclusive
result and have an authorized administrator review the ruleset.

A permission error or incomplete ruleset response is reported as inconclusive
(exit code 2), never as an unprotected branch. The ruleset reader intentionally
fails closed if the first 100-entry page may be truncated.

## Required policy

- GitHub reports the branch as protected, or an active matching repository ruleset
  is present.
- At least one approving pull-request review, with stale approvals dismissed.
- Strict required status checks containing **Python CI** and **Security CI**, each bound to the GitHub Actions app (integration ID `15368`). Context-only or any-source checks are not accepted.
- Required conversation/review-thread resolution.
- Enforcement for administrators, with no ruleset bypass actor used to satisfy
  the policy.
- Force pushes and branch deletion disabled.

Exit code 0 means all checks passed; 1 means the policy is noncompliant;
2 means the audit could not establish the policy. The JSON output lists each
check separately. This is an audit helper, not a branch-settings writer; apply
settings in GitHub repository settings and rerun the audit afterward.

## Status-check identity — 2026-11-22

GitHub's check-runs API reported both existing workflow jobs with the generic name `test`, both from the GitHub Actions app (`15368`). Requiring only that shared context cannot distinguish the Python and Security workflows. Both workflows now assign distinct job display names (`Python CI` and `Security CI`). The audit also requires each classic `checks[].app_id` or ruleset `required_status_checks[].integration_id` to equal `15368`; a context with no source binding, or one bound to another app, does not satisfy the policy. The GitHub Actions app ID was verified from this repository's check-run metadata. GitHub documents that a required status check can be pinned to a specific GitHub App, while ruleset checks expose the optional `integration_id` source binding.

## Review evidence — 2026-11-22

The repository branch listing reported main with protected: false, and the
repository rulesets endpoint returned an empty list. The connected integration
could not read the detailed classic-protection endpoint (HTTP 403), so required
review counts and status-check contexts were not independently inspectable in
that session. Run this helper with a token that has Administration: read
before treating the detailed policy as verified.

No network discovery, application traffic, production changes, or provider API
calls are involved.


## API credential redirect boundary

The audit client accepts requests only for the configured HTTPS GitHub API origin (https://api.github.com) and rejects HTTP redirects instead of following them. This prevents a bearer token supplied through GH_TOKEN or GITHUB_TOKEN from being forwarded to an alternate host through a redirect response. An unexpected 3xx response is reported as an API failure; do not enable redirect following without an explicit same-origin policy and regression coverage.


## Malformed ruleset response handling

Ruleset details are treated as untrusted structured input. The audit validates
nested branch conditions, include/exclude pattern lists, rule objects and
parameters, and bypass-actor collections before evaluating policy. If GitHub
returns an incomplete or malformed nested shape, the result is **inconclusive**
(exit code 2); the helper does not crash or infer that the branch is compliant
or noncompliant from an unreadable policy document.


## Hourly scheduled evidence workflow — 2026-11-29

After this change is merged to the default branch, `.github/workflows/branch-protection-audit.yml`
runs the read-only audit every hour at minute 17 UTC (`17 * * * *`) and supports manual
`workflow_dispatch`. GitHub schedules can be delayed under load; this is periodic
evidence collection, not a real-time guarantee. The job is restricted to
`refs/heads/main` and has no `push`, `pull_request`, or `pull_request_target`
trigger, so untrusted PR code never receives the audit credential.

The workflow's `GITHUB_TOKEN` permission is limited to `contents: read` for
checkout. To inspect classic branch protection and full ruleset details, create
a fine-grained token scoped only to this repository with **Metadata: read** and
**Administration: read**, then store it as the repository Actions secret
`NETWATCH_BRANCH_AUDIT_TOKEN`. Do not grant write permissions. The workflow
passes the secret only through the `GH_TOKEN` environment variable to the
existing API client; the token is not printed or included in the JSON report.
The client continues to enforce the canonical HTTPS GitHub API origin and
reject redirects.

If the secret is absent, the workflow makes no policy API request, uploads a
JSON report with status `skipped`, and emits a warning; a skipped run is not
evidence of compliance. With a token configured, the workflow uploads the
JSON report for 30 days before failing the job on a noncompliant (exit 1) or
inconclusive (exit 2) result. A compliant result exits successfully. No
branch-protection settings, rulesets, refs, deployments, or network targets
are modified.


**Security prerequisite (verified 2026-11-29):** the current `main` branch is
not protected. Do not create or add `NETWATCH_BRANCH_AUDIT_TOKEN` until an
administrator enables and independently verifies required branch protection
and review enforcement. This workflow executes repository code from `main`; a
principal able to change that branch could otherwise alter the audit code to
exfiltrate a repository secret. Until protection is established, leave the secret unset: the workflow records `skipped` and makes no policy API request.
Even after protection is enabled, keep the token repository-scoped and
read-only.
