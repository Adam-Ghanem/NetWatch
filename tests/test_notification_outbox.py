from __future__ import annotations

import json

import pytest
from fastapi.testclient import TestClient

import backend.main as api
import inventory_store
import notification_outbox as outbox
import notifications
import operations_store


def _db(monkeypatch, tmp_path):
    monkeypatch.setattr(inventory_store, "DATA_DIR", tmp_path)
    monkeypatch.setattr(inventory_store, "DB_FILE", tmp_path / "netwatch.db")
    inventory_store.init_db()


def _enabled(monkeypatch):
    monkeypatch.setenv("NETWATCH_DURABLE_NOTIFICATIONS_ENABLED", "true")
    monkeypatch.setenv("NETWATCH_WEBHOOK_URL", "https://hooks.example.test/private-token")
    monkeypatch.delenv("NETWATCH_SLACK_WEBHOOK_URL", raising=False)
    monkeypatch.setenv("NETWATCH_NOTIFY_MIN_SEVERITY", "High")
    monkeypatch.setenv("NETWATCH_NOTIFY_INCLUDE_RAW_TARGETS", "false")
    notifications._reset_notification_state_for_tests()


def _alert(alert_id=42, severity="Critical"):
    return {
        "id": alert_id,
        "severity": severity,
        "status": "open",
        "category": "asset_not_observed",
        "target": "secret.internal (10.0.0.5)",
        "occurrence_count": 1,
    }


def test_queue_is_idempotent_and_stores_no_urls_or_raw_targets(monkeypatch, tmp_path):
    _db(monkeypatch, tmp_path)
    _enabled(monkeypatch)
    with inventory_store._connect() as conn:
        assert outbox.enqueue_notification_receipts(conn, _alert()) == 1
        assert outbox.enqueue_notification_receipts(conn, _alert()) == 0
        content = conn.execute("SELECT payload FROM notification_deliveries").fetchone()[0]
    assert "secret.internal" not in content
    assert "10.0.0.5" not in content
    assert "private-token" not in content
    assert json.loads(content)["event_id"]


def test_receipt_events_are_allowlisted_idempotent_and_deidentified(monkeypatch, tmp_path):
    _db(monkeypatch, tmp_path)
    _enabled(monkeypatch)
    with inventory_store._connect() as conn:
        sla_receipts_created = outbox.enqueue_notification_receipts(
            conn, _alert(), event="sla_breached"
        )
        assert sla_receipts_created == 1
        assert outbox.enqueue_notification_receipts(conn, _alert(), event="sla_breached") == 0
        assert outbox.enqueue_notification_receipts(conn, _alert()) == 1
        with pytest.raises(ValueError, match="Unsupported notification receipt event"):
            outbox.enqueue_notification_receipts(conn, _alert(), event="arbitrary")

        rows = conn.execute("SELECT payload FROM notification_deliveries ORDER BY id").fetchall()

    payloads = [json.loads(row["payload"]) for row in rows]
    assert [payload["event"] for payload in payloads] == [
        "sla_breached",
        "alert_created",
    ]
    assert payloads[0]["alert"]["overdue"] is True
    assert len({payload["event_id"] for payload in payloads}) == 2
    encoded = json.dumps(payloads, sort_keys=True)
    assert "secret.internal" not in encoded
    assert "10.0.0.5" not in encoded
    assert "private-token" not in encoded


def test_sla_breach_is_durable_and_deduplicated_after_claim_reset(monkeypatch, tmp_path):
    _db(monkeypatch, tmp_path)
    _enabled(monkeypatch)
    operations_store._sla_notified_alert_ids.clear()

    initial = inventory_store.record_network_scan(
        "192.168.71.0/30",
        [{"IP Address": "192.168.71.1", "Status": "Online"}],
    )
    operations_store.create_alerts_for_changes(initial)
    inventory_store.update_asset_context(
        "192.168.71.1",
        owner="Operations",
        department="IT",
        location="HQ",
        criticality="High",
        notes="Service",
        actor_role="admin",
    )
    missing = inventory_store.record_network_scan("192.168.71.0/30", [])
    operations_store.create_alerts_for_changes(missing)
    with inventory_store._connect() as conn:
        conn.execute(
            "UPDATE operation_alerts SET due_at = ? WHERE severity = 'High'",
            ("2026-01-01T00:00:00+00:00",),
        )

    monkeypatch.setattr(
        operations_store,
        "_send_alert_notification_safely",
        lambda *args, **kwargs: pytest.fail("durable SLA events must not use the in-memory sender"),
    )
    first = operations_store.notify_overdue_alert_transitions(now="2026-01-02T00:00:00+00:00")
    assert first == 1

    # Simulate process-local claim loss: the durable event ID still prevents replay.
    operations_store._sla_notified_alert_ids.clear()
    second = operations_store.notify_overdue_alert_transitions(now="2026-01-02T00:01:00+00:00")
    assert second == 0

    with inventory_store._connect() as conn:
        rows = conn.execute("SELECT payload FROM notification_deliveries ORDER BY id").fetchall()
    payloads = [json.loads(row["payload"]) for row in rows]
    assert [payload["event"] for payload in payloads] == [
        "alert_created",
        "sla_breached",
    ]
    encoded = json.dumps(payloads, sort_keys=True)
    assert "192.168.71.1" not in encoded
    assert "hooks.example.test" not in encoded

    delivered_events = []

    def deliver(kind, payload):
        assert kind == "webhook"
        delivered_events.append(payload["event"])
        return notifications.ChannelNotificationResult("webhook", "delivered", 1)

    monkeypatch.setattr(outbox, "deliver_stored_notification", deliver)
    result = outbox.process_notification_receipts_once()
    assert result["delivered"] == 2
    assert set(delivered_events) == {"alert_created", "sla_breached"}

    with inventory_store._connect() as conn:
        receipt_rows = conn.execute(
            "SELECT event_id, payload FROM notification_deliveries"
        ).fetchall()
    sla_event_id = next(
        json.loads(row["payload"])["event_id"]
        for row in receipt_rows
        if json.loads(row["payload"])["event"] == "sla_breached"
    )
    with inventory_store._connect() as conn:
        # Simulate the terminal-receipt retention cleanup after delivery.
        conn.execute("DELETE FROM notification_deliveries WHERE event_id = ?", (sla_event_id,))
        assert (
            conn.execute(
                "SELECT COUNT(*) FROM notification_event_dedup WHERE event_id = ?",
                (sla_event_id,),
            ).fetchone()[0]
            == 1
        )

    # A process restart after receipt retention must not recreate the SLA event.
    operations_store._sla_notified_alert_ids.clear()
    third = operations_store.notify_overdue_alert_transitions(now="2026-01-02T00:02:00+00:00")
    assert third == 0
    with inventory_store._connect() as conn:
        assert (
            conn.execute(
                "SELECT COUNT(*) FROM notification_deliveries WHERE event_id = ?",
                (sla_event_id,),
            ).fetchone()[0]
            == 0
        )
        alert_id = conn.execute(
            "SELECT alert_id FROM notification_event_dedup WHERE event_id = ?",
            (sla_event_id,),
        ).fetchone()[0]
        conn.execute("DELETE FROM operation_alerts WHERE id = ?", (alert_id,))
        operations_store._prune_alerts(conn)
        assert (
            conn.execute(
                "SELECT COUNT(*) FROM notification_event_dedup WHERE event_id = ?",
                (sla_event_id,),
            ).fetchone()[0]
            == 0
        )
    operations_store._sla_notified_alert_ids.clear()


def test_existing_outbox_database_migrates_sla_dedup_without_losing_receipts(
    monkeypatch, tmp_path
):
    _db(monkeypatch, tmp_path)
    _enabled(monkeypatch)

    with inventory_store._connect() as conn:
        assert outbox.enqueue_notification_receipts(conn, _alert()) == 1
        original_receipts = [
            tuple(row)
            for row in conn.execute(
                "SELECT event_id, payload, status, attempts FROM notification_deliveries"
            ).fetchall()
        ]
        assert len(original_receipts) == 1
        conn.execute("DROP TABLE notification_event_dedup")

    # Simulate upgrading a database created before the SLA dedup ledger existed.
    inventory_store.init_db()

    with inventory_store._connect() as conn:
        table = conn.execute(
            "SELECT name FROM sqlite_master "
            "WHERE type = 'table' AND name = 'notification_event_dedup'"
        ).fetchone()
        assert table is not None
        migrated_receipts = [
            tuple(row)
            for row in conn.execute(
                "SELECT event_id, payload, status, attempts FROM notification_deliveries"
            ).fetchall()
        ]
        assert migrated_receipts == original_receipts

        assert outbox.enqueue_notification_receipts(conn, _alert(), event="sla_breached") == 1
        marker = conn.execute(
            "SELECT event_type, channel FROM notification_event_dedup WHERE alert_id = ?",
            (42,),
        ).fetchone()

    assert tuple(marker) == ("sla_breached", "webhook")


def test_delivery_recovers_after_restart_and_records_receipt(monkeypatch, tmp_path):
    _db(monkeypatch, tmp_path)
    _enabled(monkeypatch)
    with inventory_store._connect() as conn:
        outbox.enqueue_notification_receipts(conn, _alert())
    sent = []

    def mock_delivery(kind, payload):
        sent.append((kind, payload))
        return notifications.ChannelNotificationResult("webhook", "delivered", 1)

    monkeypatch.setattr(outbox, "deliver_stored_notification", mock_delivery)
    assert outbox.process_notification_receipts_once()["delivered"] == 1
    assert outbox.process_notification_receipts_once()["claimed"] == 0
    status = outbox.notification_delivery_status()
    assert status["counts"]["delivered"] == 1
    assert status["receipts"][0]["attempts"] == 1
    assert sent[0][1]["event_id"] == status["receipts"][0]["event_id"]


def test_transient_failure_is_delayed_and_does_not_hammer(monkeypatch, tmp_path):
    _db(monkeypatch, tmp_path)
    _enabled(monkeypatch)
    with inventory_store._connect() as conn:
        outbox.enqueue_notification_receipts(conn, _alert())
    monkeypatch.setattr(
        outbox,
        "deliver_stored_notification",
        lambda kind, payload: notifications.ChannelNotificationResult("webhook", "failed", 1),
    )
    assert outbox.process_notification_receipts_once()["retry_pending"] == 1
    assert outbox.process_notification_receipts_once()["claimed"] == 0
    assert outbox.notification_delivery_status()["receipts"][0]["last_result"] == "failed"


def test_deferred_disabled_channel_does_not_consume_retry_budget(monkeypatch, tmp_path):
    _db(monkeypatch, tmp_path)
    _enabled(monkeypatch)
    with inventory_store._connect() as conn:
        outbox.enqueue_notification_receipts(conn, _alert())
    monkeypatch.setattr(
        outbox,
        "deliver_stored_notification",
        lambda kind, payload: notifications.ChannelNotificationResult("webhook", "disabled"),
    )
    assert outbox.process_notification_receipts_once()["retry_pending"] == 1
    assert outbox.notification_delivery_status()["receipts"][0]["attempts"] == 0


def test_threshold_and_unconfigured_channel_do_not_queue(monkeypatch, tmp_path):
    _db(monkeypatch, tmp_path)
    _enabled(monkeypatch)
    with inventory_store._connect() as conn:
        assert outbox.enqueue_notification_receipts(conn, _alert(severity="Low")) == 0
        monkeypatch.delenv("NETWATCH_WEBHOOK_URL")
        assert outbox.enqueue_notification_receipts(conn, _alert()) == 0


def test_case_creation_is_atomic_and_does_not_enqueue_in_memory(monkeypatch, tmp_path):
    _db(monkeypatch, tmp_path)
    _enabled(monkeypatch)
    queued: list[dict[str, object]] = []
    monkeypatch.setattr(operations_store, "enqueue_alert_notification", queued.append)
    inventory_store.record_network_scan(
        "192.168.61.0/30", [{"IP Address": "192.168.61.1", "Status": "Online"}]
    )
    inventory_store.update_asset_context(
        "192.168.61.1",
        owner="IT",
        department="Ops",
        location="Lab",
        criticality="Critical",
        notes="Gateway",
        actor_role="admin",
    )
    missing = inventory_store.record_network_scan("192.168.61.0/30", [])
    summary = operations_store.create_alerts_for_changes(missing)
    assert summary.created == 1
    assert queued == []
    assert outbox.notification_delivery_status()["counts"]["pending"] == 1


def test_admin_status_has_no_raw_payloads_and_viewer_is_denied(monkeypatch, tmp_path):
    _db(monkeypatch, tmp_path)
    _enabled(monkeypatch)
    monkeypatch.setenv("NETWATCH_API_KEY", "admin-outbox-key-with-at-least-32-characters")
    monkeypatch.setenv("NETWATCH_VIEWER_KEY", "viewer-outbox-key-with-at-least-32-characters")
    monkeypatch.setenv(
        "NETWATCH_AUDIT_HMAC_KEY", "independent-audit-key-with-at-least-32-characters"
    )
    monkeypatch.setenv("NETWATCH_OIDC_ENABLED", "false")
    with inventory_store._connect() as conn:
        outbox.enqueue_notification_receipts(conn, _alert())
    client = TestClient(api.app, base_url="http://127.0.0.1")
    viewer = client.get(
        "/api/notifications/status",
        headers={"X-NetWatch-Key": "viewer-outbox-key-with-at-least-32-characters"},
    )
    admin = client.get(
        "/api/notifications/status",
        headers={"X-NetWatch-Key": "admin-outbox-key-with-at-least-32-characters"},
    )
    assert viewer.status_code == 403
    assert admin.status_code == 200
    assert admin.json()["durable_alert_created_enabled"] is True
    assert admin.json()["durable_sla_breach_enabled"] is True
    assert admin.json()["delivery"]["counts"]["pending"] == 1
    assert "private-token" not in admin.text
    assert "10.0.0.5" not in admin.text
