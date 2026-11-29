from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / ".github" / "workflows" / "branch-protection-audit.yml"


def test_branch_protection_audit_runs_hourly_and_only_on_main():
    content = WORKFLOW.read_text(encoding="utf-8")

    assert 'cron: "17 * * * *"' in content
    assert "workflow_dispatch:" in content
    assert "if: github.ref == 'refs/heads/main'" in content
    assert re.search(r"(?m)^  (?:pull_request|pull_request_target|push):", content) is None


def test_branch_protection_audit_uses_read_only_permissions_and_pinned_actions():
    content = WORKFLOW.read_text(encoding="utf-8")

    assert re.search(r"(?ms)^permissions:\n  contents: read\n\nconcurrency:", content)
    assert "id-token:" not in content
    assert not re.search(r"(?m)^\s+(?:contents|administration|actions):\s*write\s*$", content)

    actions = re.findall(r"(?m)^\s+uses:\s+(\S+)", content)
    assert actions == [
        "actions/checkout@d23441a48e516b6c34aea4fa41551a30e30af803",
        "actions/setup-python@ece7cb06caefa5fff74198d8649806c4678c61a1",
        "actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9",
    ]
    assert all(re.fullmatch(r"actions/[a-z-]+@[0-9a-f]{40}", action) for action in actions)


def test_branch_protection_audit_uses_optional_secret_without_logging_it():
    content = WORKFLOW.read_text(encoding="utf-8")

    assert "AUDIT_TOKEN: ${{ secrets.NETWATCH_BRANCH_AUDIT_TOKEN }}" in content
    assert 'if [[ -z "${AUDIT_TOKEN}" ]]' in content
    assert 'GH_TOKEN="${AUDIT_TOKEN}" python scripts/audit_github_branch_protection.py' in content
    assert "GITHUB_TOKEN" not in content
    assert 'echo "${AUDIT_TOKEN}"' not in content


def test_branch_protection_audit_uploads_evidence_before_failing():
    content = WORKFLOW.read_text(encoding="utf-8")

    upload = content.index("Upload read-only audit evidence")
    failure = content.index("Fail when compliance is not established")
    assert upload < failure
    assert "if: always() && hashFiles('branch-protection-report.json') != ''" in content
    assert "retention-days: 30" in content
    assert "if: steps.audit.outputs.exit_code != '0'" in content


def test_branch_protection_audit_runbook_documents_schedule_and_secret():
    docs = (ROOT / "docs" / "github-branch-protection-audit.md").read_text(encoding="utf-8")

    assert "17 * * * *" in docs
    assert "NETWATCH_BRANCH_AUDIT_TOKEN" in docs
    assert "Administration: read" in docs
    assert "skipped" in docs
    assert "inconclusive" in docs


def test_runbook_warns_against_adding_audit_secret_before_main_is_protected():
    docs = (ROOT / "docs" / "github-branch-protection-audit.md").read_text(encoding="utf-8")

    assert "current `main` branch is" in docs
    assert "Do not create or add" in docs
    assert "exfiltrate a repository secret" in docs
    assert "leave the secret unset" in docs
