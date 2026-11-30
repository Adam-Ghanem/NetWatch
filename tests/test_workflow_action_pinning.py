"""Supply-chain regression checks for GitHub Actions workflow references."""

from __future__ import annotations

import re
from pathlib import Path

WORKFLOW_DIR = Path(__file__).resolve().parents[1] / ".github" / "workflows"
ACTION_REFERENCE = re.compile(
    r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*@[0-9a-f]{40}$"
)
VERSION_COMMENT = re.compile(r"^v[0-9]+(?:\.[0-9]+(?:\.[0-9]+)?)?$")
USES_LINE = re.compile(r"^\s*uses:\s*(\S+?)(?:\s+#\s*(\S.*))?\s*$")
CHECKOUT_V7_0_1 = "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1"
SETUP_PYTHON_V7_1_0 = "actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0 # v7.1.0"
SETUP_NODE_V7_1_0 = "actions/setup-node@949feb2413d6458794dcd2491c4babbbce0c15c1 # v7.1.0"
CODECOV_ACTION_V7_1_1 = "codecov/codecov-action@303a32d7a59b442fa8d48b6a1cc6825c09c847a5 # v7.1.1"
UPLOAD_ARTIFACT_V7_0_2 = "actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7.0.2"
DOWNLOAD_ARTIFACT_V8_0_2 = (
    "actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333 # v8.0.2"
)
CODECOV_GITHUB_SCRIPT_V8 = "actions/github-script@ed597411d8f924073f98dfc5c65a23a2325f34cd # v8.0.0"


def test_external_workflow_actions_are_pinned_to_full_commit_shas() -> None:
    workflow_files = list(WORKFLOW_DIR.glob("*.yml"))
    workflow_files.extend(WORKFLOW_DIR.glob("*.yaml"))
    if not workflow_files:
        raise AssertionError("Expected at least one GitHub Actions workflow.")

    checked_actions: list[str] = []
    for workflow in sorted(workflow_files):
        lines = workflow.read_text(encoding="utf-8").splitlines()
        for line_number, line in enumerate(lines, 1):
            if not line.lstrip().startswith("uses:"):
                continue

            location = f"{workflow.name}:{line_number}"
            match = USES_LINE.fullmatch(line)
            if match is None:
                raise AssertionError(f"{location}: unsupported uses syntax.")

            reference, version_comment = match.groups()
            if reference.startswith(("./", "docker://")):
                continue
            if not ACTION_REFERENCE.fullmatch(reference):
                raise AssertionError(
                    f"{location}: external actions must use a full 40-character commit SHA."
                )
            if not version_comment or not VERSION_COMMENT.fullmatch(version_comment):
                raise AssertionError(f"{location}: add a version comment such as '# v4'.")
            checked_actions.append(reference)

    if not checked_actions:
        raise AssertionError("Expected at least one external workflow action.")


def test_workflows_use_reviewed_node24_action_releases() -> None:
    python_workflow = (WORKFLOW_DIR / "python-ci.yml").read_text(encoding="utf-8")
    security_workflow = (WORKFLOW_DIR / "security-ci.yml").read_text(encoding="utf-8")

    for workflow in (python_workflow, security_workflow):
        assert f"uses: {CHECKOUT_V7_0_1}" in workflow
        assert f"uses: {SETUP_PYTHON_V7_1_0}" in workflow

    assert f"uses: {SETUP_NODE_V7_1_0}" in security_workflow


def test_security_ci_uses_node24_action_without_implicit_package_cache() -> None:
    workflow = (WORKFLOW_DIR / "security-ci.yml").read_text(encoding="utf-8")

    assert f"uses: {SETUP_NODE_V7_1_0}" in workflow
    assert 'node-version: "22"' in workflow
    assert "package-manager-cache: false" in workflow


def test_python_ci_uses_reviewed_codecov_v7_with_isolated_oidc_and_cleanup() -> None:
    workflow = (WORKFLOW_DIR / "python-ci.yml").read_text(encoding="utf-8")
    assert "\n  coverage:\n" in workflow
    test_job, coverage_job = workflow.split("\n  coverage:\n", maxsplit=1)

    assert "id-token: write" not in test_job
    assert "permissions:\n      contents: read\n      id-token: write" in coverage_job
    assert "needs: test" in coverage_job

    assert f"uses: {UPLOAD_ARTIFACT_V7_0_2}" in test_job
    assert "name: python-coverage" in test_job
    assert "path: coverage.xml" in test_job
    assert "if-no-files-found: error" in test_job
    assert "retention-days: 1" in test_job

    assert f"uses: {DOWNLOAD_ARTIFACT_V8_0_2}" in coverage_job
    assert "name: python-coverage" in coverage_job
    assert f"uses: {CODECOV_ACTION_V7_1_1}" in coverage_job
    assert "use_oidc: true" in coverage_job
    assert "cleanup: true" in coverage_job
    assert "disable_telem: true" in coverage_job
    assert "fail_ci_if_error: false" in coverage_job


def test_supply_chain_documentation_matches_the_pinned_codecov_release() -> None:
    documentation = (
        Path(__file__).resolve().parents[1] / "docs" / "github-actions-supply-chain.md"
    ).read_text(encoding="utf-8")

    assert "Codecov Action **v7.1.1**" in documentation
    assert CODECOV_ACTION_V7_1_1 in documentation
    assert CODECOV_GITHUB_SCRIPT_V8 in documentation
    assert "fb8b3582c8e4def4969c97caa2f19720cb33a72f" not in documentation
    assert "Codecov v6" not in documentation
    assert CHECKOUT_V7_0_1 in documentation
    assert SETUP_PYTHON_V7_1_0 in documentation
    assert SETUP_NODE_V7_1_0 in documentation
    assert UPLOAD_ARTIFACT_V7_0_2 in documentation
    assert DOWNLOAD_ARTIFACT_V8_0_2 in documentation
    assert "HTTP 429" in documentation


def test_python_ci_runs_for_pull_requests_targeting_any_base_branch() -> None:
    workflow = (WORKFLOW_DIR / "python-ci.yml").read_text(encoding="utf-8")
    push_block = workflow.split("\n  push:\n", maxsplit=1)[1].split(
        "\n  pull_request:\n", maxsplit=1
    )[0]
    pull_request_block = workflow.split("\n  pull_request:\n", maxsplit=1)[1].split(
        "\npermissions:\n", maxsplit=1
    )[0]

    assert "branches: [main]" in push_block
    assert "branches:" not in pull_request_block


def test_python_coverage_oidc_job_skips_fork_pull_requests() -> None:
    workflow = (WORKFLOW_DIR / "python-ci.yml").read_text(encoding="utf-8")
    coverage_job = workflow.split("\n  coverage:\n", maxsplit=1)[1]

    assert (
        "if: github.event_name != 'pull_request' || "
        "github.event.pull_request.head.repo.full_name == github.repository"
    ) in coverage_job

def test_checkout_steps_do_not_persist_github_token_credentials() -> None:
    for workflow_name in ("python-ci.yml", "security-ci.yml"):
        lines = (
            (WORKFLOW_DIR / workflow_name)
            .read_text(encoding="utf-8")
            .splitlines()
        )
        checkout_count = 0
        for index, line in enumerate(lines):
            if not re.search(r"\buses:\s*actions/checkout@[0-9a-f]{40}\b", line):
                continue
            checkout_count += 1
            block = []
            for candidate in lines[index + 1 :]:
                if candidate.startswith("      - name:") or re.match(
                    r"^  [A-Za-z0-9_-]+:", candidate
                ):
                    break
                block.append(candidate)
            assert any(
                re.fullmatch(r"\s+persist-credentials:\s*false\s*", candidate)
                for candidate in block
            ), (
                f"{workflow_name}: checkout must not persist its GitHub token "
                "in .git/config"
            )
        assert checkout_count > 0, f"{workflow_name}: expected at least one checkout step"
