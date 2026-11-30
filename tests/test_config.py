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

    assert config._env_interval_seconds_fail_closed(
        name, 3600, minimum=3600, maximum=86400
    ) == 0


def test_env_interval_seconds_bounds_very_long_decimal_values(monkeypatch):
    name = "NETWATCH_TEST_INTERVAL"
    monkeypatch.setenv(name, "9" * 5000)
    assert config._env_interval_seconds_fail_closed(
        name, 3600, minimum=3600, maximum=86400
    ) == 86400

    monkeypatch.setenv(name, "0" * 5000 + "3600")
    assert config._env_interval_seconds_fail_closed(
        name, 3600, minimum=3600, maximum=86400
    ) == 3600


@pytest.mark.parametrize("raw", ["", "invalid", "-1", "1.5", "１２"])
def test_invalid_auto_interval_disables_opt_in_in_fresh_process(raw):
    env = os.environ.copy()
    env["NETWATCH_AI_AUTO_ANALYSIS_ENABLED"] = "true"
    env["NETWATCH_AI_AUTO_INTERVAL_SECONDS"] = raw
    command = (
        "import config; print("
        "config.AI_AUTO_INTERVAL_SECONDS, config.AI_AUTO_ANALYSIS_ENABLED)"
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

    assert completed.stdout.strip() == "0 False"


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
    env = os.environ.copy()
    env["NETWATCH_AI_AUTO_ANALYSIS_ENABLED"] = "true"
    env["NETWATCH_AI_AUTO_INTERVAL_SECONDS"] = raw
    command = (
        "import config; print("
        "config.AI_AUTO_INTERVAL_SECONDS, config.AI_AUTO_ANALYSIS_ENABLED)"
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

    assert completed.stdout.strip() == expected


def test_compose_preserves_explicit_empty_auto_interval():
    compose_path = Path(__file__).resolve().parents[1] / "docker-compose.yml"
    compose = compose_path.read_text(encoding="utf-8")

    assert (
        'NETWATCH_AI_AUTO_INTERVAL_SECONDS: "${NETWATCH_AI_AUTO_INTERVAL_SECONDS-3600}"'
        in compose
    )


def test_unset_auto_interval_preserves_hourly_opt_in_in_fresh_process():
    env = os.environ.copy()
    env["NETWATCH_AI_AUTO_ANALYSIS_ENABLED"] = "true"
    env.pop("NETWATCH_AI_AUTO_INTERVAL_SECONDS", None)
    command = (
        "import config; print("
        "config.AI_AUTO_INTERVAL_SECONDS, config.AI_AUTO_ANALYSIS_ENABLED)"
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

    assert completed.stdout.strip() == "3600 True"
