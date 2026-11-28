"""Regression tests for browser Blob URL download cleanup."""

from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def _function_body(source: str, start: str, end: str) -> str:
    assert start in source
    remainder = source.split(start, maxsplit=1)[1]
    return remainder.split(end, maxsplit=1)[0]


def _assert_deferred_cleanup(
    source: str,
    body: str,
    helper_name: str,
    delay_name: str,
) -> None:
    assert f"const {delay_name} = 60_000;" in source
    helper = _function_body(
        source,
        f"function {helper_name}(url) {{",
        "\n}",
    )
    assert "window.setTimeout(" in helper
    assert f"URL.revokeObjectURL(url),\n    {delay_name}," in helper
    assert "URL.revokeObjectURL(url)" not in body
    assert "let anchor;" in body
    assert "if (anchor) anchor.remove();" in body
    cleanup = f"{helper_name}(url);"
    assert "anchor.click();" in body
    assert body.index("anchor.click();") < body.index(cleanup)
    assert body.index("finally {") < body.index(cleanup)


def test_live_and_offline_flow_exports_defer_blob_url_revocation() -> None:
    source = (ROOT / "frontend" / "app.js").read_text(encoding="utf-8")
    live_export = _function_body(
        source,
        "async function downloadTrafficFlows()",
        "function offlineAnalysisUrl()",
    )
    offline_export = _function_body(
        source,
        "async function downloadOfflineFlows()",
        "function buildOfflineLimitControl(",
    )

    _assert_deferred_cleanup(
        source,
        live_export,
        "deferTrafficDownloadUrlRevocation",
        "NETWATCH_TRAFFIC_DOWNLOAD_URL_REVOKE_DELAY_MS",
    )
    _assert_deferred_cleanup(
        source,
        offline_export,
        "deferTrafficDownloadUrlRevocation",
        "NETWATCH_TRAFFIC_DOWNLOAD_URL_REVOKE_DELAY_MS",
    )
    assert source.count("URL.revokeObjectURL(url)") == 1


def test_report_download_defers_blob_url_revocation() -> None:
    source = (ROOT / "frontend" / "app-core.js").read_text(encoding="utf-8")
    download = _function_body(
        source,
        "async function downloadApiFile(",
        "async function downloadReport(",
    )

    _assert_deferred_cleanup(
        source,
        download,
        "deferCoreDownloadUrlRevocation",
        "NETWATCH_CORE_DOWNLOAD_URL_REVOKE_DELAY_MS",
    )
    assert source.count("URL.revokeObjectURL(url)") == 1


def test_download_lifecycle_guide_documents_bounded_cleanup() -> None:
    guide_path = ROOT / "docs" / "frontend-download-lifecycle.md"
    guide = guide_path.read_text(encoding="utf-8")
    assert "60 seconds" in guide
    assert "finally" in guide
    assert "URL.revokeObjectURL" in guide
    assert "Blob" in guide
