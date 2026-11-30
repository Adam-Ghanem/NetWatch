import pandas as pd
import reportlab.platypus

from report_builder import (
    build_html_report,
    build_markdown_report,
    build_pdf_report,
    summarize_ports,
)


def test_summarize_ports_counts_open_and_risk():
    rows = [
        {"Port": 22, "Status": "Open", "Risk": "Medium"},
        {"Port": 3389, "Status": "Open", "Risk": "High"},
        {"Port": 443, "Status": "Closed", "Risk": "None"},
    ]

    summary = summarize_ports(rows)

    assert summary["checked"] == 3
    assert summary["open"] == 2
    assert summary["high"] == 1
    assert summary["medium"] == 1
    assert summary["score"] == 6


def test_build_markdown_report_contains_summary():
    hosts = pd.DataFrame(
        [{"IP Address": "192.168.1.10", "Status": "Online", "Details": "Host is online"}]
    )
    ports = pd.DataFrame(
        [
            {
                "Port": 22,
                "Service": "SSH",
                "Status": "Open",
                "Risk": "Medium",
                "Recommendation": "Use keys",
            }
        ]
    )

    report = build_markdown_report(hosts, ports)

    assert "NetWatch Local Network Report" in report
    assert "Exposure level" in report
    assert "192.168.1.10" in report
    assert "SSH" in report


def test_build_html_report_contains_sections():
    hosts = pd.DataFrame(
        [{"IP Address": "192.168.1.10", "Status": "Online", "Details": "Host is online"}]
    )
    ports = pd.DataFrame(
        [
            {
                "Port": 22,
                "Service": "SSH",
                "Status": "Open",
                "Risk": "Medium",
                "Recommendation": "Use keys",
            }
        ]
    )

    report = build_html_report(hosts, ports)

    assert "<html" in report
    assert "NetWatch Report" in report
    assert "Top recommendations" in report


def test_markdown_report_escapes_table_delimiters_and_line_breaks():
    hosts = pd.DataFrame([{"IP Address": "192.168.1.10", "Details": "router|gateway\nlocal"}])

    report = build_markdown_report(hosts, pd.DataFrame())

    assert "router\\|gateway local" in report
    assert "router|gateway\nlocal" not in report


def test_reports_include_recent_asset_changes_and_escape_html():
    changes = pd.DataFrame(
        [
            {
                "created_at": "2026-07-13T10:00:00+00:00",
                "ip_address": "192.168.1.20",
                "event_label": "New asset",
                "details": "router <approved>",
            }
        ]
    )

    markdown = build_markdown_report(pd.DataFrame(), pd.DataFrame(), changes)
    html = build_html_report(pd.DataFrame(), pd.DataFrame(), changes)

    assert "Recent asset changes: **1**" in markdown
    assert "192.168.1.20" in markdown
    assert "Recent asset changes" in html
    assert "router &lt;approved&gt;" in html
    assert "router <approved>" not in html


def test_reports_include_operations_audit_log_and_escape_values():
    audit = pd.DataFrame(
        [
            {
                "created_at": "2026-07-14T10:00:00+00:00",
                "actor_role": "operator",
                "action": "network_scan",
                "target": "192.168.1.0/24",
                "outcome": "completed",
                "details": "12 hosts <reviewed>",
            }
        ]
    )

    markdown = build_markdown_report(pd.DataFrame(), pd.DataFrame(), None, audit)
    html = build_html_report(pd.DataFrame(), pd.DataFrame(), None, audit)

    assert "Recent operational events: **1**" in markdown
    assert "Operations audit log" in markdown
    assert "network_scan" in markdown
    assert "Operations audit log" in html
    assert "12 hosts &lt;reviewed&gt;" in html


def test_reports_include_alerts_and_approved_scan_policies():
    alerts = pd.DataFrame(
        [
            {
                "created_at": "2026-07-14T10:00:00+00:00",
                "severity": "High",
                "title": "Asset not observed",
                "target": "192.168.1.20",
                "status": "open",
                "details": "Validate with Operations <team>",
            }
        ]
    )
    policies = pd.DataFrame(
        [
            {
                "name": "HQ baseline",
                "cidr": "192.168.1.0/24",
                "interval_minutes": 60,
                "enabled": True,
                "last_run_at": "",
                "next_run_at": "2026-07-14T11:00:00+00:00",
                "last_status": "scheduled",
            }
        ]
    )

    markdown = build_markdown_report(pd.DataFrame(), pd.DataFrame(), None, None, alerts, policies)
    html = build_html_report(pd.DataFrame(), pd.DataFrame(), None, None, alerts, policies)

    assert "Open operational alerts: **1**" in markdown
    assert "Approved scan policies: **1**" in markdown
    assert "HQ baseline" in markdown
    assert "Operational alerts" in html
    assert "Approved scan policies" in html
    assert "Operations &lt;team&gt;" in html


def test_reports_include_case_sla_and_maintenance_evidence():
    alerts = pd.DataFrame(
        [
            {
                "last_seen_at": "2026-07-15T10:00:00+00:00",
                "severity": "Critical",
                "title": "Core asset not observed",
                "target": "10.0.0.5",
                "occurrence_count": 3,
                "status": "acknowledged",
                "assigned_to": "Network Operations",
                "due_at": "2026-07-15T14:00:00+00:00",
                "sla_state": "within_sla",
                "details": "Validate availability.",
                "resolution_note": "",
            }
        ]
    )
    maintenance = pd.DataFrame(
        [
            {
                "name": "Firewall change",
                "policy_name": "HQ baseline",
                "starts_at": "2026-07-15T10:00:00+00:00",
                "ends_at": "2026-07-15T12:00:00+00:00",
                "reason": "CHG-1042 <approved>",
                "enabled": True,
                "active": True,
                "created_by": "admin",
            }
        ]
    )

    markdown = build_markdown_report(
        pd.DataFrame(), pd.DataFrame(), None, None, alerts, None, maintenance
    )
    html = build_html_report(pd.DataFrame(), pd.DataFrame(), None, None, alerts, None, maintenance)

    assert "Active maintenance windows: **1**" in markdown
    assert "Network Operations" in markdown
    assert "Maintenance windows" in markdown
    assert "Maintenance windows" in html
    assert "CHG-1042 &lt;approved&gt;" in html


def test_reports_label_ipv4_ipv6_and_unknown_without_mutating_inputs():
    hosts = pd.DataFrame(
        [
            {"ip_address": "192.0.2.10", "Status": "Online"},
            {"ip_address": "2001:db8::10", "Status": "Online"},
            {"ip_address": "not-an-ip", "Status": "Unknown"},
        ]
    )
    ports = pd.DataFrame(
        [
            {"IP Address": "192.0.2.11", "Port": 443, "Status": "Open"},
            {"IP Address": "2001:db8::11", "Port": 443, "Status": "Open"},
        ]
    )
    changes = pd.DataFrame(
        [
            {
                "created_at": "2026-11-30T00:00:00+00:00",
                "ip_address": "2001:db8::12",
                "event_label": "New asset",
                "details": "Observed in authorized inventory.",
            }
        ]
    )

    markdown = build_markdown_report(hosts, ports, changes)
    html = build_html_report(hosts, ports, changes)

    assert "| ip_address | address_family | Status |" in markdown
    assert "| 192.0.2.10 | ipv4 | Online |" in markdown
    assert "| 2001:db8::10 | ipv6 | Online |" in markdown
    assert "| not-an-ip | unknown | Unknown |" in markdown
    assert "| IP Address | address_family | Port | Status |" in markdown
    assert "| 192.0.2.11 | ipv4 | 443 | Open |" in markdown
    assert "| 2001:db8::11 | ipv6 | 443 | Open |" in markdown
    assert "| 2001:db8::12 | ipv6 | New asset |" in markdown

    assert "<td>192.0.2.10</td><td>ipv4</td>" in html
    assert "<td>2001:db8::10</td><td>ipv6</td>" in html
    assert "<td>not-an-ip</td><td>unknown</td>" in html
    assert "<td>2001:db8::12</td><td>ipv6</td>" in html

    assert "address_family" not in hosts.columns
    assert "address_family" not in ports.columns
    assert "address_family" not in changes.columns


def test_pdf_report_includes_canonical_address_family(monkeypatch):
    captured_tables = []
    original_table = reportlab.platypus.Table

    def recording_table(data, *args, **kwargs):
        captured_tables.append(data)
        return original_table(data, *args, **kwargs)

    monkeypatch.setattr(reportlab.platypus, "Table", recording_table)

    hosts = pd.DataFrame([{"ip_address": "2001:db8::20"}])
    pdf = build_pdf_report(hosts, pd.DataFrame())

    assert pdf.startswith(b"%PDF")
    assert any(
        any(str(cell) == "address_family" for row in table for cell in row)
        and any(str(cell) == "ipv6" for row in table for cell in row)
        for table in captured_tables
    )
    assert "address_family" not in hosts.columns
