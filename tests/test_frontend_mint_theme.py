"""Guards for NetWatch's mint light theme and dark-mode fallback."""

import re
from pathlib import Path

FRONTEND = Path("frontend")


def test_mint_styles_and_theme_toggle_are_loaded_after_soc_assets() -> None:
    html = (FRONTEND / "index.html").read_text(encoding="utf-8")
    assert 'data-theme="light"' in html
    assert html.index("/styles.css") < html.index("/soc-refresh.css")
    assert html.index("/soc-refresh.css") < html.index("/mint-light.css")
    assert html.index("/app.js") < html.index("/ui-polish.js")
    assert html.index("/ui-polish.js") < html.index("/theme-toggle.js")
    assert 'id="theme-switch"' in html
    assert 'aria-label="Switch to dark theme"' in html
    assert 'id="accent-switch"' in html


def test_mint_theme_preserves_data_and_protected_access() -> None:
    js = (FRONTEND / "theme-toggle.js").read_text(encoding="utf-8")
    css = (FRONTEND / "mint-light.css").read_text(encoding="utf-8")
    accent_js = (FRONTEND / "ui-polish.js").read_text(encoding="utf-8")
    assert "netwatch-ui-theme-v1" in js
    assert "aria-pressed" in js
    assert "localStorage" in js
    assert "fetch(" not in js
    assert "netwatchApiKey" not in js
    assert 'data-theme="light"' in css
    assert ".sidebar" in css
    assert ".nav-item.active" in css
    assert ".panel" in css
    assert ".table-wrap" in css
    assert "max-width: 460px" in css
    assert "prefers-reduced-motion" in css
    assert "return accents.includes(saved) ? saved : 'emerald'" in accent_js


def test_command_center_refresh_is_local_and_preserves_existing_themes() -> None:
    light = (FRONTEND / "mint-light.css").read_text(encoding="utf-8")
    dark = (FRONTEND / "soc-refresh.css").read_text(encoding="utf-8")
    tls = (FRONTEND / "tls-investigator.css").read_text(encoding="utf-8")
    assert "Command Center" in light and "Command Center" in dark
    assert 'data-theme="light"' in light and 'data-theme="dark"' in dark
    assert "--page: #f4f6f9" in light and "--page: #0c1420" in dark
    assert ".nav-item:focus-visible" in light
    assert "var(--nw-accent-bright)" in light
    assert "Command Center" in tls
    for stylesheet in (light, dark, tls):
        assert "@import" not in stylesheet


def test_browser_screenshot_workflow_pins_actions_and_scopes_write_access() -> None:
    workflow = Path(".github/workflows/browser-screenshots.yml").read_text(encoding="utf-8")
    action_refs = re.findall(r"uses:\s+[^@\s]+@([^\s]+)", workflow)
    assert len(action_refs) == 5
    assert all(re.fullmatch(r"[0-9a-f]{40}", ref) for ref in action_refs)
    assert "permissions:\n  contents: read" in workflow
    capture = workflow.split("  publish:", 1)[0]
    publish = workflow.split("  publish:", 1)[1]
    assert "contents: read" in capture
    assert "contents: write" not in capture
    assert "contents: write" in publish
