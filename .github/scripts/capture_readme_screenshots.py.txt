"""Capture the real NetWatch frontend using isolated synthetic API fixtures.

No network scanning, backend credentials, or external services are involved.
Run from the repository root with Python Playwright and Chromium installed.
"""

from datetime import datetime, timedelta, timezone
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread
from urllib.parse import urlsplit


def main() -> None:
    from playwright.sync_api import expect, sync_playwright

    root = Path(__file__).resolve().parents[2]
    output = root / "docs" / "screenshots"
    now = datetime.now(timezone.utc)
    assets = [
        {
            "ip_address": f"192.168.10.{index + 10}",
            "exposure_score": score,
            "exposure_level": level,
            "open_port_count": ports,
        }
        for index, (score, level, ports) in enumerate(
            [(76, "High", 4), (65, "Medium", 3), (52, "Medium", 3),
             (20, "Low", 2), (15, "Low", 1)] + [(0, "Clean", 0)] * 19
        )
    ]
    history = [
        {
            "created_at": (now - timedelta(days=day, minutes=index * 3)).isoformat(),
            "scan_type": ("Port audit", "Host check", "Network scan")[index % 3],
            "target": "192.168.10.12",
            "status": "Completed",
        }
        for day, count in enumerate([4, 2, 5, 1, 3, 2, 1])
        for index in range(count)
    ]
    advice = {
        "risk_level": "High",
        "confidence": "Moderate",
        "summary": "Demo evidence: five assets have service exposure requiring review.",
        "priorities": [
            "Review the highest exposure asset.",
            "Confirm service ownership and access restrictions.",
            "Validate recent inventory changes.",
        ],
        "next_steps": [
            "Confirm findings with the asset owner.",
            "Review approved service baselines.",
            "Document evidence and follow-up actions.",
        ],
    }
    ports = [
        {
            "Port": port,
            "Service": service,
            "Service Detection": "Fixture",
            "Service Product": product,
            "Service Version": "—",
            "Service Confidence": "Medium" if opened else "—",
            "Status": "Open" if opened else "Closed",
            "Response Time (ms)": 2 if opened else "—",
            "Risk": "Medium" if opened else "Clean",
            "Recommendation": "Review access" if opened else "No action",
        }
        for port, service, product, opened in [
            (22, "SSH", "OpenSSH", True),
            (80, "HTTP", "nginx", True),
            (443, "HTTPS", "nginx", True),
            (21, "FTP", "—", False),
            (23, "Telnet", "—", False),
            (25, "SMTP", "—", False),
            (445, "SMB", "—", False),
            (3389, "RDP", "—", False),
        ]
    ]
    fixtures = {
        "/api/health": {
            "version": "1.7", "access_enabled": True, "scanning_enabled": True,
            "auth_methods": ["local_key"],
        },
        "/api/session": {
            "role": "operator", "auth_method": "local_key", "actor_id": "demo",
            "capabilities": {
                "read": True, "scan": True, "capture": True,
                "view_audit_identity": False, "use_intelligence": False,
            },
        },
        "/api/inventory": {"assets": assets},
        "/api/history": {"items": history},
        "/api/changes": {"items": [
            {"created_at": now.isoformat(), "ip_address": "192.168.10.12",
             "event_label": "New asset", "details": "Synthetic inventory baseline"},
            {"created_at": now.isoformat(), "ip_address": "192.168.10.14",
             "event_label": "Service changed", "details": "Synthetic service observation"},
        ]},
        "/api/advisor": advice,
        "/api/intelligence/status": {
            "available": False, "model": "—", "daily_requests_remaining": 0,
            "daily_request_limit": 0, "cache_ttl_seconds": 3600,
        },
        "/api/audit/ports": {
            "target": "192.168.10.12",
            "exposure": {
                "level": "Medium", "checked": len(ports), "open_ports": 3,
                "high": 0, "score": 52,
            },
            "ports": ports,
        },
    }

    server = ThreadingHTTPServer(
        ("127.0.0.1", 0),
        partial(SimpleHTTPRequestHandler, directory=str(root / "frontend")),
    )
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    origin = f"http://127.0.0.1:{server.server_port}"
    try:
        with sync_playwright() as pw:
            browser = pw.chromium.launch()
            page = browser.new_page(
                viewport={"width": 1600, "height": 1050},
                device_scale_factor=1,
                locale="en-US",
                timezone_id="UTC",
                reduced_motion="reduce",
            )
            errors = []
            unexpected = []
            page.on("pageerror", lambda error: errors.append(str(error)))

            def handle(route):
                url = urlsplit(route.request.url)
                if f"{url.scheme}://{url.netloc}" != origin:
                    unexpected.append(route.request.url)
                    route.abort()
                elif url.path.startswith("/api/"):
                    if url.path not in fixtures:
                        unexpected.append(url.path)
                        route.fulfill(status=404, json={"detail": "No fixture"})
                    else:
                        route.fulfill(json=fixtures[url.path])
                else:
                    route.continue_()

            page.route("**/*", handle)
            page.add_init_script(
                """localStorage.setItem('netwatch-ui-theme-v1', 'light');
                localStorage.setItem('netwatch-ui-accent-v2', 'emerald');"""
            )
            page.goto(origin, wait_until="networkidle")
            page.locator("#api-key").fill("synthetic-browser-capture-key-only")
            page.locator("#connect-form button[type=submit]").click()
            expect(page.locator("#connect-overlay")).to_be_hidden()
            expect(page.locator("#metric-assets")).to_have_text("24")
            expect(page.locator("#overview-history table")).to_be_visible()
            page.wait_for_function("!document.querySelector('#toast').classList.contains('show')")
            page.screenshot(path=output / "overview.png", full_page=True, animations="disabled")

            page.locator('#nav [data-view="ports"]').click()
            page.locator("#ports-ip").fill("192.168.10.12")
            page.locator("#ports-authorized").check()
            page.locator("#ports-form button[type=submit]").click()
            expect(page.locator("#ports-result-title")).to_have_text("192.168.10.12")
            expect(page.locator("#ports-results tbody tr")).to_have_count(len(ports))
            page.screenshot(path=output / "port-audit.png", full_page=True, animations="disabled")

            page.locator('#nav [data-view="advisor"]').click()
            expect(page.locator("#advisor-summary")).to_have_text(advice["summary"])
            expect(page.locator("#intelligence-state")).to_have_text("Local fallback")
            page.screenshot(path=output / "risk-advisor.png", full_page=True, animations="disabled")
            assert not errors, errors
            assert not unexpected, unexpected
            browser.close()
    finally:
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    main()
