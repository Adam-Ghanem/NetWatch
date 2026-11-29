from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

import backend.main as api
import inventory_store

TEST_API_KEY = "test-secret-with-at-least-32-characters"
AUDIT_HMAC_KEY = "test-independent-audit-hmac-key-with-enough-characters"
API_HEADERS = {"X-NetWatch-Key": TEST_API_KEY}


def _client(monkeypatch, tmp_path: Path) -> TestClient:
    monkeypatch.delenv("NETWATCH_OPERATOR_KEY", raising=False)
    monkeypatch.delenv("NETWATCH_VIEWER_KEY", raising=False)
    monkeypatch.setenv("NETWATCH_API_KEY", TEST_API_KEY)
    monkeypatch.setenv("NETWATCH_AUDIT_HMAC_KEY", AUDIT_HMAC_KEY)
    monkeypatch.setenv("NETWATCH_OIDC_ENABLED", "false")
    api._rate_events.clear()
    monkeypatch.setattr(inventory_store, "DATA_DIR", tmp_path)
    monkeypatch.setattr(inventory_store, "DB_FILE", tmp_path / "netwatch.db")
    return TestClient(api.app, base_url="http://127.0.0.1")


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("duration_seconds", 1.5),
        ("duration_seconds", True),
        ("duration_seconds", "1"),
        ("max_packets", 10.0),
        ("max_packets", True),
        ("max_packets", "10"),
        ("port_filter", 443.0),
        ("port_filter", True),
        ("port_filter", "443"),
    ],
)
def test_capture_rejects_coercible_numeric_limits_before_capture(
    monkeypatch, tmp_path, field, value
):
    capture_called = False

    def unexpected_capture(**_):
        nonlocal capture_called
        capture_called = True
        raise AssertionError("Capture must not start for malformed numeric controls.")

    monkeypatch.setattr(api, "capture_traffic", unexpected_capture)
    payload = {"interface": "eth0", "authorized": True, field: value}

    with _client(monkeypatch, tmp_path) as client:
        response = client.post("/api/traffic/capture", headers=API_HEADERS, json=payload)

    assert response.status_code == 422
    assert capture_called is False


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("min_bytes", 1.5),
        ("min_bytes", True),
        ("min_bytes", "1"),
        ("limit", 10.0),
        ("limit", True),
        ("limit", "10"),
    ],
)
def test_flow_controls_reject_coercible_integer_limits_before_capture(
    monkeypatch, tmp_path, field, value
):
    capture_called = False

    def unexpected_capture(**_):
        nonlocal capture_called
        capture_called = True
        raise AssertionError("Capture must not start for malformed flow controls.")

    monkeypatch.setattr(api, "capture_traffic", unexpected_capture)
    payload = {
        "interface": "eth0",
        "authorized": True,
        "flow_controls": {field: value},
    }

    with _client(monkeypatch, tmp_path) as client:
        response = client.post("/api/traffic/capture", headers=API_HEADERS, json=payload)

    assert response.status_code == 422
    assert capture_called is False


@pytest.mark.parametrize("value", [60.5, 60.0, True, "60"])
def test_scan_policy_create_rejects_coercible_interval_before_persistence(
    monkeypatch, tmp_path, value
):
    create_called = False

    def unexpected_create(**_):
        nonlocal create_called
        create_called = True
        raise AssertionError("Malformed interval must not create a scan policy.")

    monkeypatch.setattr(api, "create_scan_policy", unexpected_create)

    with _client(monkeypatch, tmp_path) as client:
        response = client.post(
            "/api/scan-policies",
            headers=API_HEADERS,
            json={
                "name": "Lab baseline",
                "cidr": "10.0.0.0/30",
                "interval_minutes": value,
                "authorized": True,
            },
        )

    assert response.status_code == 422
    assert create_called is False


@pytest.mark.parametrize("value", [60.5, 60.0, True, "60"])
def test_scan_policy_update_rejects_coercible_interval_before_persistence(
    monkeypatch, tmp_path, value
):
    update_called = False

    def unexpected_update(*args, **kwargs):
        nonlocal update_called
        update_called = True
        raise AssertionError("Malformed interval must not update a scan policy.")

    with _client(monkeypatch, tmp_path) as client:
        created = client.post(
            "/api/scan-policies",
            headers=API_HEADERS,
            json={
                "name": "Lab baseline",
                "cidr": "10.0.0.0/30",
                "interval_minutes": 60,
                "authorized": True,
            },
        )
        assert created.status_code == 200
        policy_id = created.json()["policy"]["id"]
        monkeypatch.setattr(api, "update_scan_policy", unexpected_update)
        response = client.patch(
            f"/api/scan-policies/{policy_id}",
            headers=API_HEADERS,
            json={"interval_minutes": value},
        )

    assert response.status_code == 422
    assert update_called is False


@pytest.mark.parametrize("value", [1.5, 1.0, True, "1"])
def test_maintenance_window_rejects_coercible_policy_id_before_persistence(
    monkeypatch, tmp_path, value
):
    create_called = False

    def unexpected_create(**_):
        nonlocal create_called
        create_called = True
        raise AssertionError("Malformed policy ID must not create a maintenance window.")

    monkeypatch.setattr(api, "create_maintenance_window", unexpected_create)
    now = datetime.now(timezone.utc)

    with _client(monkeypatch, tmp_path) as client:
        response = client.post(
            "/api/maintenance-windows",
            headers=API_HEADERS,
            json={
                "name": "Approved maintenance",
                "starts_at": (now - timedelta(minutes=1)).isoformat(),
                "ends_at": (now + timedelta(hours=1)).isoformat(),
                "policy_id": value,
                "enabled": True,
            },
        )

    assert response.status_code == 422
    assert create_called is False


def test_literal_json_integers_remain_valid_for_control_models():
    capture = api.TrafficCaptureRequest(
        duration_seconds=1,
        max_packets=10,
        port_filter=443,
    )
    flow = api.TrafficFlowControlsRequest(min_bytes=0, limit=10)
    policy = api.ScanPolicyCreateRequest(
        name="Lab baseline",
        cidr="10.0.0.0/30",
        interval_minutes=60,
    )
    policy_update = api.ScanPolicyUpdateRequest(interval_minutes=60)
    now = datetime.now(timezone.utc)
    window = api.MaintenanceWindowCreateRequest(
        name="Approved maintenance",
        starts_at=now.isoformat(),
        ends_at=(now + timedelta(hours=1)).isoformat(),
        policy_id=1,
    )

    assert (capture.duration_seconds, capture.max_packets, capture.port_filter) == (1, 10, 443)
    assert (flow.min_bytes, flow.limit) == (0, 10)
    assert policy.interval_minutes == 60
    assert policy_update.interval_minutes == 60
    assert window.policy_id == 1
