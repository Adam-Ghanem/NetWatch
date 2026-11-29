from __future__ import annotations

import pytest

import enterprise_backends
import enterprise_runtime


def test_local_backends_are_ready_by_default(monkeypatch):
    for name in (
        "NETWATCH_ENTERPRISE_MODE",
        "NETWATCH_DATABASE_BACKEND",
        "NETWATCH_COORDINATION_BACKEND",
        "NETWATCH_OBJECT_STORAGE_BACKEND",
        "NETWATCH_EVENT_SINK",
        "NETWATCH_DATABASE_URL",
        "NETWATCH_REDIS_URL",
        "NETWATCH_S3_BUCKET",
        "NETWATCH_EVENT_SINK_URL",
        "NETWATCH_PUBSUB_TOPIC",
    ):
        monkeypatch.delenv(name, raising=False)

    status = enterprise_runtime.enterprise_readiness()

    assert status["status"] == "ready"
    assert status["safe_to_run_current_process"] is True
    assert status["capabilities"]["backend_probes"]["ready"] is True


def test_shared_service_fails_closed_without_external_backend_contract(monkeypatch):
    monkeypatch.setenv("NETWATCH_ENTERPRISE_MODE", "shared_service")
    monkeypatch.setenv("NETWATCH_DATABASE_BACKEND", "postgresql")
    monkeypatch.setenv("NETWATCH_COORDINATION_BACKEND", "redis")
    monkeypatch.setenv("NETWATCH_OBJECT_STORAGE_BACKEND", "s3")
    monkeypatch.setenv("NETWATCH_EVENT_SINK", "https")
    for name in (
        "NETWATCH_DATABASE_URL",
        "NETWATCH_REDIS_URL",
        "NETWATCH_S3_BUCKET",
        "NETWATCH_EVENT_SINK_URL",
        "NETWATCH_PUBSUB_TOPIC",
    ):
        monkeypatch.delenv(name, raising=False)

    status = enterprise_runtime.enterprise_readiness()
    probes = enterprise_backends.probe_enterprise_backends()

    assert status["status"] == "not_ready"
    assert status["safe_to_run_current_process"] is False
    assert "NETWATCH_DATABASE_URL_missing" in probes["blockers"]
    assert "NETWATCH_REDIS_URL_missing" in probes["blockers"]
    assert "NETWATCH_S3_BUCKET_missing" in probes["blockers"]
    assert "NETWATCH_EVENT_SINK_URL_missing" in probes["blockers"]


def test_unknown_backend_selection_fails_configuration(monkeypatch):
    monkeypatch.setenv("NETWATCH_ENTERPRISE_MODE", "compatibility")
    monkeypatch.setenv("NETWATCH_DATABASE_BACKEND", "unknown")
    status = enterprise_runtime.enterprise_readiness()
    assert status["status"] == "not_ready"
    assert "backend_configuration_invalid" in status["capabilities"]["blockers"]


@pytest.mark.parametrize(
    ("name", "field", "probe_name"),
    [
        ("NETWATCH_DATABASE_BACKEND", "database", "postgresql"),
        ("NETWATCH_COORDINATION_BACKEND", "coordination", "redis"),
        ("NETWATCH_OBJECT_STORAGE_BACKEND", "object_storage", "s3"),
        ("NETWATCH_EVENT_SINK", "event_sink", "event_sink"),
    ],
)
@pytest.mark.parametrize("value", ["", " \t "])
def test_explicit_empty_backend_selection_fails_closed(
    monkeypatch, name, field, probe_name, value
):
    selectors = (
        "NETWATCH_DATABASE_BACKEND",
        "NETWATCH_COORDINATION_BACKEND",
        "NETWATCH_OBJECT_STORAGE_BACKEND",
        "NETWATCH_EVENT_SINK",
    )
    for selector in selectors:
        monkeypatch.delenv(selector, raising=False)
    monkeypatch.setenv("NETWATCH_ENTERPRISE_MODE", "single_tenant")
    monkeypatch.setenv(name, value)

    configuration = enterprise_runtime.backend_configuration()
    status = enterprise_runtime.enterprise_readiness()
    probed_selection = status["capabilities"]["backend_probes"]["selected"]

    assert configuration[field] == ""
    assert probed_selection[field] == ""
    assert status["capabilities"]["backend_probes"]["ready"] is False
    assert (
        status["capabilities"]["backend_probes"]["probes"][probe_name]["ready"] is False
    )
    assert status["status"] == "not_ready"
    assert status["capabilities"]["configuration_valid"] is False
    assert "backend_configuration_invalid" in status["capabilities"]["blockers"]


def test_invalid_explicit_enterprise_mode_fails_closed(monkeypatch):
    monkeypatch.setenv("NETWATCH_ENTERPRISE_MODE", "shared_servcie")

    status = enterprise_runtime.enterprise_readiness()

    assert enterprise_runtime.enterprise_mode() == "invalid"
    assert status["status"] == "not_ready"
    assert status["safe_to_run_current_process"] is False
    assert status["capabilities"]["local_single_instance_safe"] is False
    assert "enterprise_mode_invalid" in status["capabilities"]["blockers"]


def test_empty_explicit_enterprise_mode_fails_closed(monkeypatch):
    for value in ("", "   "):
        monkeypatch.setenv("NETWATCH_ENTERPRISE_MODE", value)

        status = enterprise_runtime.enterprise_readiness()

        assert enterprise_runtime.enterprise_mode() == "invalid"
        assert status["status"] == "not_ready"
        assert status["safe_to_run_current_process"] is False
        assert status["capabilities"]["local_single_instance_safe"] is False
        assert "enterprise_mode_invalid" in status["capabilities"]["blockers"]


def test_https_event_sink_does_not_accept_pubsub_topic(monkeypatch):
    monkeypatch.setenv("NETWATCH_EVENT_SINK", "https")
    monkeypatch.delenv("NETWATCH_EVENT_SINK_URL", raising=False)
    monkeypatch.setenv("NETWATCH_PUBSUB_TOPIC", "projects/example/topics/events")

    probe = enterprise_backends.probe_enterprise_backends()["probes"]["event_sink"]

    assert probe["selected"] is True
    assert probe["configured"] is False
    assert probe["ready"] is False
    assert "NETWATCH_EVENT_SINK_URL_missing" in probe["blockers"]


def test_pubsub_event_sink_fails_closed_until_adapter_is_implemented(monkeypatch):
    monkeypatch.setenv("NETWATCH_EVENT_SINK", "pubsub")
    monkeypatch.delenv("NETWATCH_EVENT_SINK_URL", raising=False)
    monkeypatch.setenv("NETWATCH_PUBSUB_TOPIC", "projects/example/topics/events")

    probe = enterprise_backends.probe_enterprise_backends()["probes"]["event_sink"]

    assert probe["selected"] is True
    assert probe["configured"] is True
    assert probe["dependency_present"] is False
    assert probe["ready"] is False
    assert "NETWATCH_PUBSUB_ADAPTER_not_implemented" in probe["blockers"]


def test_pubsub_event_sink_does_not_accept_https_url_as_topic(monkeypatch):
    monkeypatch.setenv("NETWATCH_EVENT_SINK", "pubsub")
    monkeypatch.setenv("NETWATCH_EVENT_SINK_URL", "https://events.example.test/ingest")
    monkeypatch.delenv("NETWATCH_PUBSUB_TOPIC", raising=False)

    probe = enterprise_backends.probe_enterprise_backends()["probes"]["event_sink"]

    assert probe["configured"] is False
    assert probe["ready"] is False
    assert "NETWATCH_PUBSUB_TOPIC_missing" in probe["blockers"]
    assert "NETWATCH_PUBSUB_ADAPTER_not_implemented" in probe["blockers"]


def test_https_event_sink_uses_its_own_url(monkeypatch):
    monkeypatch.setenv("NETWATCH_EVENT_SINK", "https")
    monkeypatch.setenv("NETWATCH_EVENT_SINK_URL", "https://events.example.test/ingest")
    monkeypatch.delenv("NETWATCH_PUBSUB_TOPIC", raising=False)

    probe = enterprise_backends.probe_enterprise_backends()["probes"]["event_sink"]

    assert probe["configured"] is True
    assert probe["ready"] is True
    assert probe["blockers"] == []


def test_local_outbox_ignores_unselected_external_destinations(monkeypatch):
    monkeypatch.setenv("NETWATCH_EVENT_SINK", "local_outbox")
    monkeypatch.setenv("NETWATCH_EVENT_SINK_URL", "https://events.example.test/ingest")
    monkeypatch.setenv("NETWATCH_PUBSUB_TOPIC", "projects/example/topics/events")

    probe = enterprise_backends.probe_enterprise_backends()["probes"]["event_sink"]

    assert probe["selected"] is False
    assert probe["configured"] is False
    assert probe["ready"] is True
    assert probe["blockers"] == []



def test_unimplemented_pubsub_invalidates_local_readiness(monkeypatch):
    monkeypatch.setenv("NETWATCH_ENTERPRISE_MODE", "single_tenant")
    monkeypatch.setenv("NETWATCH_EVENT_SINK", "pubsub")
    monkeypatch.setenv("NETWATCH_PUBSUB_TOPIC", "projects/example/topics/events")

    status = enterprise_runtime.enterprise_readiness()

    assert status["status"] == "not_ready"
    assert status["capabilities"]["configuration_valid"] is False
    assert "backend_configuration_invalid" in status["capabilities"]["blockers"]
    assert (
        "NETWATCH_PUBSUB_ADAPTER_not_implemented"
        in status["capabilities"]["backend_probes"]["blockers"]
    )
