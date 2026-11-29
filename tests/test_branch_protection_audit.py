from __future__ import annotations

import http.client
import io
import json
import urllib.error
import urllib.request
from pathlib import Path

import pytest

from scripts import audit_github_branch_protection as audit


def _classic_protection():
    return {
        "required_pull_request_reviews": {
            "required_approving_review_count": 1,
            "dismiss_stale_reviews": True,
        },
        "required_status_checks": {
            "strict": True,
            "contexts": ["Python CI", "Security CI"],
            "checks": [
                {"context": "Python CI", "app_id": 15368},
                {"context": "Security CI", "app_id": 15368},
            ],
        },
        "required_conversation_resolution": {"enabled": True},
        "enforce_admins": {"enabled": True},
        "allow_force_pushes": {"enabled": False},
        "allow_deletions": {"enabled": False},
    }


def _ruleset(*, bypass_actors=None, branch_pattern="refs/heads/main"):
    return {
        "name": "main-policy",
        "target": "branch",
        "enforcement": "active",
        "conditions": {
            "ref_name": {"include": [branch_pattern], "exclude": []},
        },
        "bypass_actors": bypass_actors or [],
        "rules": [
            {
                "type": "pull_request",
                "parameters": {
                    "required_approving_review_count": 1,
                    "dismiss_stale_reviews_on_push": True,
                    "required_review_thread_resolution": True,
                },
            },
            {
                "type": "required_status_checks",
                "parameters": {
                    "strict_required_status_checks_policy": True,
                    "required_status_checks": [
                        {"context": "Python CI", "integration_id": 15368},
                        {"context": "Security CI", "integration_id": 15368},
                    ],
                },
            },
            {"type": "non_fast_forward"},
            {"type": "deletion"},
        ],
    }


def test_compliant_classic_branch_protection_passes():
    result = audit.evaluate_policy({"protected": True}, _classic_protection(), [], "main")

    assert result["ok"] is True
    assert result["status"] == "compliant"
    assert all(result["checks"].values())


def test_branch_flag_must_report_protected():
    result = audit.evaluate_policy({"protected": False}, _classic_protection(), [], "main")

    assert result["ok"] is False
    assert result["checks"]["branch_protection_or_matching_ruleset"] is False


def test_missing_security_status_check_fails_closed():
    protection = _classic_protection()
    protection["required_status_checks"]["contexts"] = ["Python CI"]
    protection["required_status_checks"]["checks"] = [{"context": "Python CI", "app_id": 15368}]

    result = audit.evaluate_policy({"protected": True}, protection, [], "main")

    assert result["ok"] is False
    assert result["checks"]["strict_python_and_security_checks_from_github_actions"] is False


def test_classic_status_contexts_without_app_binding_are_not_trusted():
    protection = _classic_protection()
    protection["required_status_checks"].pop("checks")

    result = audit.evaluate_policy({"protected": True}, protection, [], "main")

    assert result["ok"] is False
    assert result["checks"]["strict_python_and_security_checks_from_github_actions"] is False


def test_classic_status_checks_must_be_bound_to_github_actions():
    protection = _classic_protection()
    protection["required_status_checks"]["checks"][1]["app_id"] = 4242

    result = audit.evaluate_policy({"protected": True}, protection, [], "main")

    assert result["ok"] is False
    assert result["checks"]["strict_python_and_security_checks_from_github_actions"] is False


@pytest.mark.parametrize("integration_id", [None, 4242])
def test_ruleset_status_checks_must_be_bound_to_github_actions(integration_id):
    ruleset = _ruleset()
    check = ruleset["rules"][1]["parameters"]["required_status_checks"][1]
    if integration_id is None:
        check.pop("integration_id")
    else:
        check["integration_id"] = integration_id

    result = audit.evaluate_policy({"protected": False}, None, [ruleset], "main")

    assert result["ok"] is False
    assert result["checks"]["strict_python_and_security_checks_from_github_actions"] is False


def test_ci_workflow_job_names_are_unique_and_match_audit_policy():
    root = Path(__file__).resolve().parents[1]
    python_workflow = (root / ".github/workflows/python-ci.yml").read_text(encoding="utf-8")
    security_workflow = (root / ".github/workflows/security-ci.yml").read_text(encoding="utf-8")

    assert "jobs:\n  test:\n    name: Python CI\n" in python_workflow
    assert "jobs:\n  test:\n    name: Security CI\n" in security_workflow
    assert audit.REQUIRED_CHECKS == {"Python CI", "Security CI"}


def test_organization_level_protection_without_visible_details_is_inconclusive():
    result = audit.evaluate_policy({"protected": True}, None, [], "main")

    assert result["ok"] is None
    assert result["status"] == "inconclusive"


def test_no_protection_or_matching_ruleset_is_noncompliant():
    result = audit.evaluate_policy({"protected": False}, None, [], "main")

    assert result["ok"] is False
    assert result["status"] == "noncompliant"
    assert not any(result["checks"].values())


def test_compliant_active_ruleset_can_enforce_main_policy():
    result = audit.evaluate_policy({"protected": False}, None, [_ruleset()], "main")

    assert result["ok"] is True
    assert result["matching_active_rulesets"] == 1
    assert result["checks"]["branch_protection_or_matching_ruleset"] is True


def test_missing_ruleset_bypass_actor_visibility_is_inconclusive():
    ruleset = _ruleset()
    ruleset.pop("bypass_actors")

    result = audit.evaluate_policy({"protected": False}, None, [ruleset], "main")

    assert result["ok"] is None
    assert result["status"] == "inconclusive"
    assert "did not disclose bypass actors" in result["reason"]


@pytest.mark.parametrize(
    "malformation",
    [
        "conditions",
        "ref_name",
        "include",
        "exclude",
        "rules",
        "rule",
        "parameters",
        "bypass_actors",
        "bypass_actor_entry",
    ],
)
def test_malformed_nested_ruleset_shapes_are_inconclusive(malformation):
    ruleset = _ruleset()
    if malformation == "conditions":
        ruleset["conditions"] = []
    elif malformation == "ref_name":
        ruleset["conditions"]["ref_name"] = "refs/heads/main"
    elif malformation == "include":
        ruleset["conditions"]["ref_name"]["include"] = "refs/heads/main"
    elif malformation == "exclude":
        ruleset["conditions"]["ref_name"]["exclude"] = None
    elif malformation == "rules":
        ruleset["rules"] = {}
    elif malformation == "rule":
        ruleset["rules"][0] = "not-a-rule-object"
    elif malformation == "parameters":
        ruleset["rules"][0]["parameters"] = []
    elif malformation == "bypass_actors":
        ruleset["bypass_actors"] = {}
    elif malformation == "bypass_actor_entry":
        ruleset["bypass_actors"] = ["not-a-bypass-actor"]

    result = audit.evaluate_policy({"protected": False}, None, [ruleset], "main")

    assert result["ok"] is None
    assert result["status"] == "inconclusive"
    assert "malformed" in result["reason"] or "incomplete" in result["reason"]


def test_cli_malformed_ruleset_detail_is_inconclusive(monkeypatch, capsys):
    def fake_api_get(url, token, *, missing_ok=False):
        if url.endswith("/repos/owner/repo"):
            return {"default_branch": "main"}
        if url.endswith("/branches/main"):
            return {"protected": False}
        if url.endswith("/branches/main/protection"):
            return None
        if url.endswith("/rulesets?per_page=100"):
            return [{"id": 42}]
        if url.endswith("/rulesets/42?includes_parents=true"):
            detail = _ruleset()
            detail["conditions"] = []
            return detail
        raise AssertionError(f"Unexpected API URL: {url}")

    monkeypatch.delenv("GH_TOKEN", raising=False)
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    monkeypatch.setattr(audit, "_api_get", fake_api_get)

    assert audit.main(["--repo", "owner/repo", "--branch", "main"]) == 2
    report = json.loads(capsys.readouterr().out)

    assert report["ok"] is None
    assert report["status"] == "inconclusive"
    assert "branch ruleset conditions" in report["error"]


def test_ruleset_bypass_actor_prevents_admin_enforcement():
    ruleset = _ruleset(bypass_actors=[{"actor_type": "RepositoryRole", "bypass_mode": "always"}])

    result = audit.evaluate_policy({"protected": True}, None, [ruleset], "main")

    assert result["ok"] is False
    assert result["checks"]["admins_enforced_without_bypass"] is False


def test_ruleset_for_another_branch_does_not_protect_main():
    result = audit.evaluate_policy(
        {"protected": False},
        None,
        [_ruleset(branch_pattern="refs/heads/release/*")],
        "main",
    )

    assert result["ok"] is False
    assert result["matching_active_rulesets"] == 0


def test_single_star_does_not_match_nested_branch_path_components():
    result = audit.evaluate_policy(
        {"protected": False},
        None,
        [_ruleset(branch_pattern="refs/heads/release/*")],
        "release/v1/hotfix",
    )

    assert result["matching_active_rulesets"] == 0
    assert result["ok"] is False


@pytest.mark.parametrize("branch", ["release/stable", "release/v1/hotfix/stable"])
def test_double_star_matches_zero_or_more_branch_path_components(branch):
    result = audit.evaluate_policy(
        {"protected": False},
        None,
        [_ruleset(branch_pattern="refs/heads/release/**/stable")],
        branch,
    )

    assert result["matching_active_rulesets"] == 1
    assert result["checks"]["branch_protection_or_matching_ruleset"] is True


def test_default_branch_pattern_matches_only_the_repository_default_branch():
    ruleset = _ruleset(branch_pattern="~DEFAULT_BRANCH")

    default_result = audit.evaluate_policy(
        {"protected": False}, None, [ruleset], "main", default_branch="main"
    )
    other_result = audit.evaluate_policy(
        {"protected": False}, None, [ruleset], "release/v1", default_branch="main"
    )

    assert default_result["matching_active_rulesets"] == 1
    assert default_result["ok"] is True
    assert other_result["matching_active_rulesets"] == 0
    assert other_result["ok"] is False


def test_default_branch_pattern_requires_repository_metadata():
    with pytest.raises(ValueError, match="default branch is unavailable"):
        audit.evaluate_policy(
            {"protected": False},
            None,
            [_ruleset(branch_pattern="~DEFAULT_BRANCH")],
            "main",
        )


def test_default_branch_exclusion_overrides_all_branches_include():
    ruleset = _ruleset(branch_pattern="~ALL")
    ruleset["conditions"]["ref_name"]["exclude"] = ["~DEFAULT_BRANCH"]

    result = audit.evaluate_policy(
        {"protected": False}, None, [ruleset], "main", default_branch="main"
    )

    assert result["matching_active_rulesets"] == 0
    assert result["ok"] is False


def test_unknown_special_ruleset_ref_pattern_is_inconclusive():
    with pytest.raises(ValueError, match="Unsupported GitHub ruleset ref pattern"):
        audit.evaluate_policy(
            {"protected": False},
            None,
            [_ruleset(branch_pattern="~UNSUPPORTED")],
            "main",
            default_branch="main",
        )


def test_cli_resolves_repository_default_branch_before_ruleset_evaluation(monkeypatch, capsys):
    calls = []

    def fake_api_get(url, token, *, missing_ok=False):
        calls.append(url)
        if url.endswith("/repos/owner/repo"):
            return {"default_branch": "main"}
        if url.endswith("/branches/main"):
            return {"protected": False}
        if url.endswith("/branches/main/protection"):
            return None
        if url.endswith("/rulesets?per_page=100"):
            return [{"id": 42}]
        if url.endswith("/rulesets/42?includes_parents=true"):
            return _ruleset(branch_pattern="~DEFAULT_BRANCH")
        raise AssertionError(f"Unexpected API URL: {url}")

    monkeypatch.delenv("GH_TOKEN", raising=False)
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    monkeypatch.setattr(audit, "_api_get", fake_api_get)

    assert audit.main(["--repo", "owner/repo", "--branch", "main"]) == 0
    report = json.loads(capsys.readouterr().out)

    assert report["status"] == "compliant"
    assert calls[0] == "https://api.github.com/repos/owner/repo"
    assert "https://api.github.com/repos/owner/repo/rulesets/42?includes_parents=true" in calls


def test_cli_does_not_assume_hidden_ruleset_bypass_actors_are_empty(monkeypatch, capsys):
    def fake_api_get(url, token, *, missing_ok=False):
        if url.endswith("/repos/owner/repo"):
            return {"default_branch": "main"}
        if url.endswith("/branches/main"):
            return {"protected": False}
        if url.endswith("/branches/main/protection"):
            return None
        if url.endswith("/rulesets?per_page=100"):
            return [{"id": 42}]
        if url.endswith("/rulesets/42?includes_parents=true"):
            detail = _ruleset(branch_pattern="~DEFAULT_BRANCH")
            detail.pop("bypass_actors")
            return detail
        raise AssertionError(f"Unexpected API URL: {url}")

    monkeypatch.delenv("GH_TOKEN", raising=False)
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    monkeypatch.setattr(audit, "_api_get", fake_api_get)

    assert audit.main(["--repo", "owner/repo", "--branch", "main"]) == 2
    report = json.loads(capsys.readouterr().out)

    assert report["ok"] is None
    assert report["status"] == "inconclusive"
    assert "bypass actors" in report["reason"]


def test_permission_denial_is_inconclusive_and_does_not_echo_response_body(monkeypatch):
    class ForbiddenOpener:
        def open(self, request, timeout):
            raise urllib.error.HTTPError(
                request.full_url,
                403,
                "Forbidden",
                hdrs=http.client.HTTPMessage(),
                fp=None,
            )

    monkeypatch.setattr(
        audit.urllib.request,
        "build_opener",
        lambda *_handlers: ForbiddenOpener(),
    )

    with pytest.raises(PermissionError, match="Administration: read") as error:
        audit._api_get("https://api.github.com/private", "synthetic-token")

    assert "synthetic-token" not in str(error.value)


def test_repository_validation_rejects_url_and_extra_path():
    with pytest.raises(ValueError, match="owner/name"):
        audit._validate_repo("https://github.com/owner/repo")
    with pytest.raises(ValueError, match="owner/name"):
        audit._validate_repo("owner/repo/extra")


@pytest.mark.parametrize(
    "url",
    [
        "http://api.github.com/repos/owner/repo",
        "https://api.github.com.evil.example/repos/owner/repo",
        "https://attacker.example/repos/owner/repo",
        "https://synthetic-token@api.github.com/repos/owner/repo",
    ],
)
def test_api_get_rejects_noncanonical_origins_before_opening(url, monkeypatch):
    def unexpected_open(*_args, **_kwargs):
        raise AssertionError("The opener must not be constructed for an untrusted origin.")

    monkeypatch.setattr(audit.urllib.request, "build_opener", unexpected_open)

    with pytest.raises(ValueError, match="configured HTTPS origin"):
        audit._api_get(url, "synthetic-token")


def test_api_get_rejects_redirects_without_following_or_forwarding_credentials(monkeypatch):
    observed_requests = []
    redirect_handlers: list[urllib.request.HTTPRedirectHandler] = []

    class RedirectingOpener:
        def open(self, request, timeout):
            observed_requests.append((request.full_url, request.get_header("Authorization")))
            raise urllib.error.HTTPError(
                request.full_url,
                302,
                "Found",
                http.client.HTTPMessage(),
                None,
            )

    def fake_build_opener(*handlers):
        redirect_handlers.extend(handlers)
        return RedirectingOpener()

    monkeypatch.setattr(audit.urllib.request, "build_opener", fake_build_opener)

    with pytest.raises(RuntimeError, match="HTTP 302"):
        audit._api_get("https://api.github.com/repos/owner/repo", "synthetic-token")

    assert observed_requests == [
        ("https://api.github.com/repos/owner/repo", "Bearer synthetic-token")
    ]
    assert len(redirect_handlers) == 1
    handler: urllib.request.HTTPRedirectHandler = redirect_handlers[0]
    assert type(handler).__name__ == "_RejectRedirects"
    assert (
        handler.redirect_request(
            urllib.request.Request("https://api.github.com/repos/owner/repo"),
            io.BytesIO(),
            302,
            "Found",
            http.client.HTTPMessage(),
            "https://attacker.example/collect",
        )
        is None
    )
