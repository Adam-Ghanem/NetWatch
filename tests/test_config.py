import os
import subprocess
import sys
from pathlib import Path

import pytest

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


def _fresh_auto_config(interval=None):
    env = os.environ.copy()
    env["NETWATCH_AI_AUTO_ANALYSIS_ENABLED"] = "true"
    if interval is None:
        env.pop("NETWATCH_AI_AUTO_INTERVAL_SECONDS", None)
    else:
        env["NETWATCH_AI_AUTO_INTERVAL_SECONDS"] = interval
    command = (
        "import config; print(" "config.AI_AUTO_INTERVAL_SECONDS, config.AI_AUTO_ANALYSIS_ENABLED)"
    )
    completed = subprocess.run(
        [sys.executable, "-c", command],
        cwd=Path(__file__).resolve().parents[1],
        env=env,
        capture_output=True,
        text=True,
        timeout=10,
        check=True,
    )
    return completed.stdout.strip()


def test_env_interval_seconds_uses_default_and_clamps_numeric_values(monkeypatch):
    name = "NETWATCH_TEST_INTERVAL"
    monkeypatch.delenv(name, raising=False)
    parse = config._env_interval_seconds_fail_closed

    assert parse(name, 3600, minimum=3600, maximum=86400) == 3600

    for raw, expected in (
        ("3600", 3600),
        ("86400", 86400),
        ("30", 3600),
        ("90000", 86400),
    ):
        monkeypatch.setenv(name, raw)
        assert parse(name, 3600, minimum=3600, maximum=86400) == expected


@pytest.mark.parametrize("raw", ["", "invalid", "-1", "1.5", "１２"])
def test_env_interval_seconds_fails_closed_on_non_decimal_values(monkeypatch, raw):
    name = "NETWATCH_TEST_INTERVAL"
    monkeypatch.setenv(name, raw)

    assert config._env_interval_seconds_fail_closed(name, 3600, minimum=3600, maximum=86400) == 0


def test_env_interval_seconds_bounds_very_long_decimal_values(monkeypatch):
    name = "NETWATCH_TEST_INTERVAL"
    monkeypatch.setenv(name, "9" * 5000)
    assert (
        config._env_interval_seconds_fail_closed(name, 3600, minimum=3600, maximum=86400) == 86400
    )

    monkeypatch.setenv(name, "0" * 5000 + "3600")
    assert config._env_interval_seconds_fail_closed(name, 3600, minimum=3600, maximum=86400) == 3600


@pytest.mark.parametrize("raw", ["", "invalid", "-1", "1.5", "１２"])
def test_invalid_auto_interval_disables_opt_in_in_fresh_process(raw):
    assert _fresh_auto_config(raw) == "0 False"


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("3600", "3600 True"),
        ("86400", "86400 True"),
        ("30", "3600 True"),
        ("90000", "86400 True"),
    ],
)
def test_valid_auto_interval_preserves_opt_in_in_fresh_process(raw, expected):
    assert _fresh_auto_config(raw) == expected


def test_unset_auto_interval_preserves_hourly_opt_in_in_fresh_process():
    assert _fresh_auto_config() == "3600 True"


def test_compose_preserves_explicit_empty_auto_interval():
    compose_path = Path(__file__).resolve().parents[1] / "docker-compose.yml"
    compose = compose_path.read_text(encoding="utf-8")

    assert (
        'NETWATCH_AI_AUTO_INTERVAL_SECONDS: "${NETWATCH_AI_AUTO_INTERVAL_SECONDS-3600}"' in compose
    )



def test_env_bounded_int_fail_safe_uses_default_and_clamps_numeric_values(monkeypatch):
    name = "NETWATCH_TEST_SAFE_INT"
    monkeypatch.delenv(name, raising=False)
    parse = config._env_bounded_int_fail_safe
    options = {"minimum": 1, "maximum": 10, "invalid_value": 1}

    assert parse(name, 5, **options) == 5
    for raw, expected in (("1", 1), ("7", 7), ("0", 1), ("99", 10)):
        monkeypatch.setenv(name, raw)
        assert parse(name, 5, **options) == expected


@pytest.mark.parametrize("raw", ["", "invalid", "-1", "1.5", "１２"])
def test_env_bounded_int_fail_safe_uses_conservative_value_for_malformed_input(
    monkeypatch, raw
):
    name = "NETWATCH_TEST_SAFE_INT"
    monkeypatch.setenv(name, raw)

    assert (
        config._env_bounded_int_fail_safe(
            name, 5, minimum=1, maximum=10, invalid_value=3
        )
        == 3
    )


def test_env_bounded_int_fail_safe_handles_very_long_decimal_values(monkeypatch):
    name = "NETWATCH_TEST_SAFE_INT"
    parse = config._env_bounded_int_fail_safe
    options = {"minimum": 1, "maximum": 10, "invalid_value": 3}

    monkeypatch.setenv(name, "9" * 5_000)
    assert parse(name, 5, **options) == 10

    monkeypatch.setenv(name, "0" * 5_000 + "7")
    assert parse(name, 5, **options) == 7


def _fresh_ai_provider_limits(overrides=None):
    env = os.environ.copy()
    names = (
        "NETWATCH_AI_TIMEOUT_SECONDS",
        "NETWATCH_AI_MAX_OUTPUT_TOKENS",
        "NETWATCH_AI_MAX_CONCURRENT_REQUESTS",
        "NETWATCH_AI_RATE_LIMIT_REQUESTS",
        "NETWATCH_AI_RATE_LIMIT_WINDOW_SECONDS",
    )
    for name in names:
        env.pop(name, None)
    for name, value in (overrides or {}).items():
        env[name] = value

    command = (
        "import config; print("
        "config.AI_TIMEOUT_SECONDS, "
        "config.AI_MAX_OUTPUT_TOKENS, "
        "config.AI_MAX_CONCURRENT_REQUESTS, "
        "config.AI_RATE_LIMIT_REQUESTS, "
        "config.AI_RATE_LIMIT_WINDOW_SECONDS)"
    )
    completed = subprocess.run(
        [sys.executable, "-c", command],
        cwd=Path(__file__).resolve().parents[1],
        env=env,
        capture_output=True,
        text=True,
        timeout=10,
        check=True,
    )
    return completed.stdout.strip()


def test_unset_ai_provider_limits_keep_existing_defaults():
    assert _fresh_ai_provider_limits() == "25 1200 2 5 600"


def test_malformed_ai_provider_limits_use_conservative_bounds():
    assert _fresh_ai_provider_limits(
        {
            "NETWATCH_AI_TIMEOUT_SECONDS": "",
            "NETWATCH_AI_MAX_OUTPUT_TOKENS": "invalid",
            "NETWATCH_AI_MAX_CONCURRENT_REQUESTS": "-1",
            "NETWATCH_AI_RATE_LIMIT_REQUESTS": "１２",
            "NETWATCH_AI_RATE_LIMIT_WINDOW_SECONDS": "1.5",
        }
    ) == "5 256 1 1 86400"


def test_valid_ai_provider_limits_preserve_numeric_configuration():
    assert _fresh_ai_provider_limits(
        {
            "NETWATCH_AI_TIMEOUT_SECONDS": "30",
            "NETWATCH_AI_MAX_OUTPUT_TOKENS": "900",
            "NETWATCH_AI_MAX_CONCURRENT_REQUESTS": "3",
            "NETWATCH_AI_RATE_LIMIT_REQUESTS": "12",
            "NETWATCH_AI_RATE_LIMIT_WINDOW_SECONDS": "1800",
        }
    ) == "30 900 3 12 1800"


def test_compose_preserves_explicit_empty_ai_provider_limits():
    compose_path = Path(__file__).resolve().parents[1] / "docker-compose.yml"
    compose = compose_path.read_text(encoding="utf-8")

    for expression in (
        'NETWATCH_AI_TIMEOUT_SECONDS: "${NETWATCH_AI_TIMEOUT_SECONDS-25}"',
        'NETWATCH_AI_MAX_OUTPUT_TOKENS: "${NETWATCH_AI_MAX_OUTPUT_TOKENS-1200}"',
        'NETWATCH_AI_MAX_CONCURRENT_REQUESTS: "${NETWATCH_AI_MAX_CONCURRENT_REQUESTS-2}"',
        'NETWATCH_AI_RATE_LIMIT_REQUESTS: "${NETWATCH_AI_RATE_LIMIT_REQUESTS-5}"',
        'NETWATCH_AI_RATE_LIMIT_WINDOW_SECONDS: "${NETWATCH_AI_RATE_LIMIT_WINDOW_SECONDS-600}"',
    ):
        assert expression in compose
