from __future__ import annotations

import pytest

from enterprise_adapters import EnterpriseAdapterUnavailable, build_enterprise_adapters


SELECTORS = (
    "NETWATCH_DATABASE_BACKEND",
    "NETWATCH_COORDINATION_BACKEND",
    "NETWATCH_OBJECT_STORAGE_BACKEND",
    "NETWATCH_EVENT_SINK",
)


def _clear_selectors(monkeypatch):
    for name in SELECTORS:
        monkeypatch.delenv(name, raising=False)


def test_adapter_factory_uses_local_defaults_when_selectors_are_absent(monkeypatch):
    _clear_selectors(monkeypatch)

    assert build_enterprise_adapters() == {}


@pytest.mark.parametrize("name", SELECTORS)
def test_adapter_factory_rejects_explicit_blank_selectors(monkeypatch, name):
    _clear_selectors(monkeypatch)
    monkeypatch.setenv(name, " \t ")

    with pytest.raises(EnterpriseAdapterUnavailable, match=name):
        build_enterprise_adapters()


@pytest.mark.parametrize("name", SELECTORS)
def test_adapter_factory_rejects_unknown_selectors(monkeypatch, name):
    _clear_selectors(monkeypatch)
    monkeypatch.setenv(name, "not-a-supported-backend")

    with pytest.raises(EnterpriseAdapterUnavailable, match=name):
        build_enterprise_adapters()


def test_adapter_factory_rejects_unimplemented_pubsub_even_with_topic(monkeypatch):
    _clear_selectors(monkeypatch)
    monkeypatch.setenv("NETWATCH_EVENT_SINK", "pubsub")
    monkeypatch.setenv("NETWATCH_PUBSUB_TOPIC", "projects/example/topics/events")

    with pytest.raises(
        EnterpriseAdapterUnavailable,
        match="Pub/Sub event sink adapter is not implemented",
    ):
        build_enterprise_adapters()
