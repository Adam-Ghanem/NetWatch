#!/usr/bin/env python3
"""Read-only audit of GitHub branch protection for a NetWatch repository."""

from __future__ import annotations

import argparse
import fnmatch
import json
import os
import re
import urllib.error
import urllib.parse
import urllib.request
from functools import lru_cache
from typing import Any

REQUIRED_CHECKS = {"Python CI", "Security CI"}
GITHUB_ACTIONS_APP_ID = 15368
API_ROOT = "https://api.github.com"


class _RejectRedirects(urllib.request.HTTPRedirectHandler):
    """Prevent bearer credentials from being forwarded through HTTP redirects."""

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> None:
        return None


def _validate_repo(value: str) -> str:
    parts = value.split("/")
    if len(parts) != 2 or not all(re.fullmatch(r"[A-Za-z0-9_.-]+", part) for part in parts):
        raise ValueError("Repository must use owner/name format.")
    return value


def _api_get(url: str, token: str | None, *, missing_ok: bool = False) -> Any:
    parsed_url = urllib.parse.urlsplit(url)
    if (
        parsed_url.scheme != "https"
        or parsed_url.netloc != "api.github.com"
        or parsed_url.username is not None
        or parsed_url.password is not None
    ):
        raise ValueError("GitHub API requests must use the configured HTTPS origin.")

    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "NetWatch-branch-protection-audit",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    request = urllib.request.Request(url, headers=headers, method="GET")
    try:
        opener = urllib.request.build_opener(_RejectRedirects())
        with opener.open(request, timeout=10) as response:
            return json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        if missing_ok and exc.code == 404:
            return None
        if exc.code == 403:
            raise PermissionError(
                "GitHub denied policy details; use a token with repository Administration: read."
            ) from None
        raise RuntimeError(f"GitHub API returned HTTP {exc.code}.") from None
    except (urllib.error.URLError, TimeoutError, OSError, UnicodeDecodeError, json.JSONDecodeError):
        raise RuntimeError("Could not read a valid GitHub API response.") from None


def _validate_ruleset_detail(detail: Any) -> dict[str, Any]:
    """Reject malformed nested ruleset data before policy evaluation."""
    required = {"target", "enforcement", "conditions", "rules"}
    if not isinstance(detail, dict) or not required.issubset(detail):
        raise RuntimeError("GitHub returned incomplete ruleset details; audit is inconclusive.")
    if not isinstance(detail["target"], str) or not isinstance(detail["enforcement"], str):
        raise RuntimeError("GitHub returned malformed ruleset metadata; audit is inconclusive.")

    rules = detail["rules"]
    if not isinstance(rules, list):
        raise RuntimeError("GitHub returned malformed ruleset rules; audit is inconclusive.")
    for rule in rules:
        if not isinstance(rule, dict) or not isinstance(rule.get("type"), str) or not rule["type"]:
            raise RuntimeError("GitHub returned malformed ruleset rule; audit is inconclusive.")
        parameters = rule.get("parameters")
        if parameters is not None and not isinstance(parameters, dict):
            raise RuntimeError(
                "GitHub returned malformed ruleset parameters; audit is inconclusive."
            )

    bypass_actors = detail.get("bypass_actors")
    if bypass_actors is not None and (
        not isinstance(bypass_actors, list)
        or any(not isinstance(actor, dict) for actor in bypass_actors)
    ):
        raise RuntimeError(
            "GitHub returned malformed ruleset bypass actors; audit is inconclusive."
        )

    if detail["target"] == "branch":
        conditions = detail["conditions"]
        if not isinstance(conditions, dict):
            raise RuntimeError(
                "GitHub returned malformed branch ruleset conditions; audit is inconclusive."
            )
        ref_name = conditions.get("ref_name")
        if not isinstance(ref_name, dict):
            raise RuntimeError(
                "GitHub returned malformed branch ref conditions; audit is inconclusive."
            )
        for field in ("include", "exclude"):
            patterns = ref_name.get(field)
            if not isinstance(patterns, list) or any(
                not isinstance(pattern, str) or not pattern for pattern in patterns
            ):
                raise RuntimeError(
                    "GitHub returned malformed branch ref patterns; audit is inconclusive."
                )

    return detail


def _load_ruleset_details(
    repo: str, summaries: list[dict[str, Any]], token: str | None
) -> list[dict[str, Any]]:
    """Load full ruleset conditions and rules from GitHub's detail endpoint."""
    details = []
    for summary in summaries:
        ruleset_id = summary.get("id")
        if not isinstance(ruleset_id, int) or isinstance(ruleset_id, bool) or ruleset_id <= 0:
            raise RuntimeError(
                "GitHub returned a ruleset without a valid ID; audit is inconclusive."
            )
        try:
            detail = _api_get(
                f"{API_ROOT}/repos/{repo}/rulesets/{ruleset_id}?includes_parents=true",
                token,
            )
        except PermissionError:
            raise PermissionError(
                "GitHub denied full ruleset details; verify Metadata: read and access to each "
                "applicable ruleset. Audit is inconclusive."
            ) from None
        details.append(_validate_ruleset_detail(detail))
    return details


def _matches_ref(pattern: str, ref: str, default_branch: str | None = None) -> bool:
    if pattern == "~ALL":
        return True
    if pattern == "~DEFAULT_BRANCH":
        if not default_branch:
            raise ValueError("GitHub default branch is unavailable; audit is inconclusive.")
        return ref == f"refs/heads/{default_branch}"
    if pattern.startswith("~"):
        raise ValueError("Unsupported GitHub ruleset ref pattern; audit is inconclusive.")

    pattern_parts = pattern.split("/")
    ref_parts = ref.split("/")

    @lru_cache(maxsize=None)
    def match(pattern_index: int, ref_index: int) -> bool:
        if pattern_index == len(pattern_parts):
            return ref_index == len(ref_parts)

        component = pattern_parts[pattern_index]
        if component == "**":
            return match(pattern_index + 1, ref_index) or (
                ref_index < len(ref_parts) and match(pattern_index, ref_index + 1)
            )

        return (
            ref_index < len(ref_parts)
            and fnmatch.fnmatchcase(ref_parts[ref_index], component)
            and match(pattern_index + 1, ref_index + 1)
        )

    return match(0, 0)


def _matching_rulesets(
    rulesets: list[dict[str, Any]], branch: str, default_branch: str | None = None
) -> list[dict[str, Any]]:
    ref = f"refs/heads/{branch}"
    matched = []
    for ruleset in rulesets:
        if ruleset.get("target") != "branch" or ruleset.get("enforcement") != "active":
            continue
        ref_name = (ruleset.get("conditions") or {}).get("ref_name") or {}
        include = ref_name.get("include") or []
        exclude = ref_name.get("exclude") or []
        if any(_matches_ref(pattern, ref, default_branch) for pattern in include) and not any(
            _matches_ref(pattern, ref, default_branch) for pattern in exclude
        ):
            matched.append(ruleset)
    return matched


def _rules_of_type(rulesets: list[dict[str, Any]], rule_type: str) -> list[dict[str, Any]]:
    return [
        rule.get("parameters") or {}
        for ruleset in rulesets
        for rule in ruleset.get("rules", [])
        if rule.get("type") == rule_type
    ]


def _classic_status_contexts(status: dict[str, Any]) -> set[str]:
    checks = status.get("checks")
    if not isinstance(checks, list):
        return set()
    return {
        check["context"]
        for check in checks
        if isinstance(check, dict)
        and check.get("app_id") == GITHUB_ACTIONS_APP_ID
        and isinstance(check.get("context"), str)
        and check["context"]
    }


def _ruleset_status_contexts(policy: dict[str, Any]) -> set[str]:
    checks = policy.get("required_status_checks")
    if not isinstance(checks, list):
        return set()
    return {
        check["context"]
        for check in checks
        if isinstance(check, dict)
        and check.get("integration_id") == GITHUB_ACTIONS_APP_ID
        and isinstance(check.get("context"), str)
        and check["context"]
    }


def evaluate_policy(
    branch_info: dict[str, Any],
    protection: dict[str, Any] | None,
    rulesets: list[dict[str, Any]],
    branch: str,
    default_branch: str | None = None,
) -> dict[str, Any]:
    """Evaluate classic protection and active rulesets without changing GitHub."""
    try:
        if not isinstance(rulesets, list):
            raise RuntimeError(
                "GitHub returned an invalid ruleset collection; audit is inconclusive."
            )
        rulesets = [_validate_ruleset_detail(ruleset) for ruleset in rulesets]
    except RuntimeError as exc:
        return {
            "ok": None,
            "status": "inconclusive",
            "reason": str(exc),
            "repository_branch_protected_flag": branch_info.get("protected") is True,
            "classic_protection_present": protection is not None,
            "matching_active_rulesets": 0,
            "checks": {},
        }
    matching = _matching_rulesets(rulesets, branch, default_branch)
    if any(
        "bypass_actors" not in ruleset or not isinstance(ruleset["bypass_actors"], list)
        for ruleset in matching
    ):
        return {
            "ok": None,
            "status": "inconclusive",
            "reason": (
                "GitHub did not disclose bypass actors for every matching ruleset; "
                "the audit cannot establish administrator enforcement."
            ),
            "repository_branch_protected_flag": branch_info.get("protected") is True,
            "classic_protection_present": protection is not None,
            "matching_active_rulesets": len(matching),
            "checks": {},
        }
    if branch_info.get("protected") is True and protection is None and not matching:
        return {
            "ok": None,
            "status": "inconclusive",
            "reason": "Protected branch details may come from organization-level rulesets.",
            "repository_branch_protected_flag": True,
            "classic_protection_present": False,
            "matching_active_rulesets": 0,
            "checks": {},
        }
    classic = protection or {}

    review_policies = []
    classic_reviews = classic.get("required_pull_request_reviews")
    if isinstance(classic_reviews, dict):
        review_policies.append(classic_reviews)
    review_policies.extend(_rules_of_type(matching, "pull_request"))
    reviews_ok = any(
        int(policy.get("required_approving_review_count") or 0) >= 1
        and (
            policy.get("dismiss_stale_reviews") is True
            or policy.get("dismiss_stale_reviews_on_push") is True
        )
        for policy in review_policies
    )

    status_policies: list[dict[str, Any]] = []
    classic_status = classic.get("required_status_checks")
    if isinstance(classic_status, dict):
        status_policies.append(
            {
                "strict": classic_status.get("strict"),
                "contexts": _classic_status_contexts(classic_status),
            }
        )
    status_policies.extend(
        {
            "strict": policy.get("strict_required_status_checks_policy"),
            "contexts": _ruleset_status_contexts(policy),
        }
        for policy in _rules_of_type(matching, "required_status_checks")
    )
    strict_contexts: set[str] = set()
    for policy in status_policies:
        if policy.get("strict") is True:
            strict_contexts.update(policy.get("contexts", set()))
    statuses_ok = REQUIRED_CHECKS.issubset(strict_contexts)

    conversation = classic.get("required_conversation_resolution") or {}
    conversation_ok = conversation.get("enabled") is True or any(
        policy.get("required_review_thread_resolution") is True
        for policy in _rules_of_type(matching, "pull_request")
    )

    force_pushes = classic.get("allow_force_pushes") or {}
    force_push_ok = force_pushes.get("enabled") is False or any(
        rule.get("type") == "non_fast_forward"
        for ruleset in matching
        for rule in ruleset.get("rules", [])
    )

    deletions = classic.get("allow_deletions") or {}
    deletion_ok = deletions.get("enabled") is False or any(
        rule.get("type") == "deletion" for ruleset in matching for rule in ruleset.get("rules", [])
    )

    admins = classic.get("enforce_admins") or {}
    no_ruleset_bypass = all(not ruleset.get("bypass_actors") for ruleset in matching)
    admin_ok = no_ruleset_bypass and (admins.get("enabled") is True or bool(matching))

    checks = {
        "branch_protection_or_matching_ruleset": (
            branch_info.get("protected") is True or bool(matching)
        ),
        "pull_request_review_and_stale_dismissal": reviews_ok,
        "strict_python_and_security_checks_from_github_actions": statuses_ok,
        "conversation_resolution": conversation_ok,
        "admins_enforced_without_bypass": admin_ok,
        "force_push_disabled": force_push_ok,
        "branch_deletion_disabled": deletion_ok,
    }
    policy_present = protection is not None or bool(matching)
    ok = policy_present and all(checks.values())
    return {
        "ok": ok,
        "status": "compliant" if ok else "noncompliant",
        "repository_branch_protected_flag": branch_info.get("protected") is True,
        "classic_protection_present": protection is not None,
        "matching_active_rulesets": len(matching),
        "checks": checks,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", required=True, help="GitHub repository in owner/name format")
    parser.add_argument("--branch", default="main", help="Branch to audit (default: main)")
    args = parser.parse_args(argv)

    try:
        repo = _validate_repo(args.repo)
        branch_path = urllib.parse.quote(args.branch, safe="")
        token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN")
        repository_info = _api_get(f"{API_ROOT}/repos/{repo}", token)
        default_branch = (
            repository_info.get("default_branch") if isinstance(repository_info, dict) else None
        )
        if not isinstance(default_branch, str) or not default_branch:
            raise RuntimeError(
                "GitHub did not return the repository default branch; audit is inconclusive."
            )
        branch_info = _api_get(f"{API_ROOT}/repos/{repo}/branches/{branch_path}", token)
        protection = _api_get(
            f"{API_ROOT}/repos/{repo}/branches/{branch_path}/protection",
            token,
            missing_ok=True,
        )
        rulesets = _api_get(f"{API_ROOT}/repos/{repo}/rulesets?per_page=100", token)
        if not isinstance(rulesets, list) or len(rulesets) >= 100:
            raise RuntimeError(
                "Ruleset response is invalid or may be truncated; audit is inconclusive."
            )
        rulesets = _load_ruleset_details(repo, rulesets, token)
        report = {
            "repository": repo,
            "branch": args.branch,
            **evaluate_policy(branch_info, protection, rulesets, args.branch, default_branch),
        }
        print(json.dumps(report, indent=2, sort_keys=True))
        if report["ok"] is True:
            return 0
        return 1 if report["ok"] is False else 2
    except PermissionError as exc:
        print(
            json.dumps(
                {
                    "ok": None,
                    "status": "inconclusive",
                    "repository": args.repo,
                    "branch": args.branch,
                    "error": str(exc),
                },
                indent=2,
                sort_keys=True,
            )
        )
        return 2
    except (RuntimeError, ValueError) as exc:
        print(
            json.dumps(
                {
                    "ok": None,
                    "status": "inconclusive",
                    "repository": args.repo,
                    "branch": args.branch,
                    "error": str(exc),
                },
                indent=2,
                sort_keys=True,
            )
        )
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
