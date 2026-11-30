from pathlib import Path

import config


def test_env_int_applies_lower_and_upper_bounds(monkeypatch):
    monkeypatch.setenv("NETWATCH_TEST_INT", "0")
    assert config._env_int("NETWATCH_TEST_INT", 5, minimum=1, maximum=10) == 1

    monkeypatch.setenv("NETWATCH_TEST_INT", "999")
    assert config._env_int("NETWATCH_TEST_INT", 5, minimum=1, maximum=10) == 10


def test_env_csv_ignores_a_global_wildcard(monkeypatch):
    defaults = ("localhost",)
    monkeypatch.setenv("NETWATCH_TEST_CSV", "*")

    assert config._env_csv("NETWATCH_TEST_CSV", defaults) == defaults


def test_env_bool_accepts_known_values_and_fails_closed(monkeypatch):
    monkeypatch.setenv("NETWATCH_TEST_BOOL", "yes")
    assert config._env_bool("NETWATCH_TEST_BOOL") is True

    monkeypatch.setenv("NETWATCH_TEST_BOOL", "off")
    assert config._env_bool("NETWATCH_TEST_BOOL", True) is False

    monkeypatch.setenv("NETWATCH_TEST_BOOL", "unexpected")
    assert config._env_bool("NETWATCH_TEST_BOOL", True) is False


def test_deployment_guide_lists_provider_specific_ai_model_defaults():
    root = Path(__file__).resolve().parents[1]
    deployment = (root / "docs" / "deployment.md").read_text(encoding="utf-8")
    ai_setup = (root / "docs" / "AI.md").read_text(encoding="utf-8")

    deployment_row = next(
        line for line in deployment.splitlines() if line.startswith("| `NETWATCH_AI_MODEL` |")
    )
    default_model_row = next(
        line for line in ai_setup.splitlines() if line.startswith("| Default model |")
    )
    documented_models = [
        cell.strip().strip("`") for cell in default_model_row.strip("|").split("|")[1:]
    ]

    assert len(documented_models) == 2
    assert all(model in deployment_row for model in documented_models)
