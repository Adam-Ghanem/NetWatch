"""Frontend refresh guards: accessibility and asset integration stay dependency-free."""

import re
from pathlib import Path

FRONTEND = Path("frontend")


def test_soc_refresh_assets_are_loaded_in_order() -> None:
    html = (FRONTEND / "index.html").read_text(encoding="utf-8")
    assert html.index("/styles.css") < html.index("/soc-refresh.css")
    assert html.index("/app.js") < html.index("/ui-polish.js")
    assert 'href="#main-content"' in html
    assert 'id="main-content"' in html
    assert 'id="accent-switch"' in html


def test_soc_refresh_remains_local_and_preserves_keyboard_navigation() -> None:
    javascript = (FRONTEND / "ui-polish.js").read_text(encoding="utf-8")
    stylesheet = (FRONTEND / "soc-refresh.css").read_text(encoding="utf-8")
    assert "localStorage" in javascript
    assert "aria-current" in javascript
    assert "netwatchApiKey" not in javascript
    assert "fetch(" not in javascript
    assert ".skip-link:focus" in stylesheet
    assert "prefers-reduced-motion" in stylesheet
    for accent in ("cyan", "violet", "emerald"):
        assert accent in javascript
        assert accent in stylesheet


def test_api_key_visibility_toggle_exposes_accessible_state() -> None:
    html = (FRONTEND / "index.html").read_text(encoding="utf-8")
    javascript = (FRONTEND / "app-core.js").read_text(encoding="utf-8")

    button = next(line for line in html.splitlines() if '<button id="toggle-key"' in line)
    assert 'aria-label="Toggle API key visibility"' in button
    assert 'aria-controls="api-key"' in button
    assert 'aria-pressed="false"' in button

    marker = "const toggle = $('#toggle-key');"
    assert marker in javascript
    handler = javascript.split(marker, 1)[1].split("$('#disconnect')", 1)[0]
    assert "input.type = revealed ? 'text' : 'password';" in handler
    assert "toggle.setAttribute('aria-pressed', String(revealed));" in handler
    assert "sessionStorage" not in handler
    assert "localStorage" not in handler


def test_form_status_regions_are_announced_to_assistive_technology() -> None:
    html = (FRONTEND / "index.html").read_text(encoding="utf-8")
    regions = re.findall(
        r'<p\\b[^>]*class="[^"]*\\bform-status\\b[^"]*"[^>]*>', html
    )

    assert regions
    for region in regions:
        assert re.search(r'\\brole="status"', region)
        assert re.search(r'\\baria-live="polite"', region)
        assert re.search(r'\\baria-atomic="true"', region)
