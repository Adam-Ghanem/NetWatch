from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread

import pytest

from scripts import benchmark_api


@pytest.mark.parametrize(
    "url",
    [
        "http://127.0.0.1:8000",
        "http://localhost:8000",
        "http://localhost.:8000",
        "http://[::1]:8000",
        "https://127.0.0.2:8443",
    ],
)
def test_loopback_benchmark_targets_are_allowed_without_remote_opt_in(url):
    assert benchmark_api._validate_base_url(url) == url


def test_remote_https_target_requires_explicit_opt_in():
    with pytest.raises(ValueError, match="allow-remote"):
        benchmark_api._validate_base_url("https://staging.example.test")

    assert (
        benchmark_api._validate_base_url(
            "https://staging.example.test", allow_remote=True
        )
        == "https://staging.example.test"
    )


def test_remote_http_target_is_rejected_even_with_opt_in():
    with pytest.raises(ValueError, match="HTTPS"):
        benchmark_api._validate_base_url(
            "http://staging.example.test", allow_remote=True
        )


@pytest.mark.parametrize(
    "url",
    [
        "ftp://127.0.0.1:8000",
        "http://user:password@127.0.0.1:8000",
        "http://127.0.0.1:8000/?token=secret",
        "http://127.0.0.1:8000/#fragment",
        "http://127.0.0.1:bad",
        "http://127.0.0.1:70000",
        "http://example.test",
    ],
)
def test_invalid_or_unapproved_base_urls_fail_closed(url):
    with pytest.raises(ValueError):
        benchmark_api._validate_base_url(url)


@pytest.mark.parametrize(
    "path",
    [
        "",
        "api/health",
        "//other.example/api/health",
        "https://other.example/api/health",
        "/api/health?token=secret",
        "/api/health#fragment",
        "/api/health\\other",
        "/api/\r\nX-Test: injected",
    ],
)
def test_benchmark_path_must_be_a_local_absolute_api_path(path):
    with pytest.raises(ValueError):
        benchmark_api._validate_path(path)


def test_target_url_preserves_only_the_selected_origin_and_path():
    assert (
        benchmark_api._build_target_url(
            "http://127.0.0.1:8000/netwatch/",
            "/api/health",
        )
        == "http://127.0.0.1:8000/netwatch/api/health"
    )


def _start_server(handler):
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread


def _stop_server(server, thread):
    server.shutdown()
    server.server_close()
    thread.join(timeout=2)


def test_request_does_not_follow_redirect_or_forward_api_key():
    sink_headers = []
    redirect_headers = []

    class SinkHandler(BaseHTTPRequestHandler):
        def do_GET(self):
            sink_headers.append(self.headers.get("X-NetWatch-Key"))
            self.send_response(200)
            self.end_headers()

        def log_message(self, *_args):
            return

    sink_server, sink_thread = _start_server(SinkHandler)
    sink_url = f"http://127.0.0.1:{sink_server.server_port}/sink"

    class RedirectHandler(BaseHTTPRequestHandler):
        def do_GET(self):
            redirect_headers.append(self.headers.get("X-NetWatch-Key"))
            self.send_response(302)
            self.send_header("Location", sink_url)
            self.end_headers()

        def log_message(self, *_args):
            return

    redirect_server, redirect_thread = _start_server(RedirectHandler)
    try:
        sample = benchmark_api._request(
            f"http://127.0.0.1:{redirect_server.server_port}/redirect",
            "synthetic-test-key",
        )
    finally:
        _stop_server(redirect_server, redirect_thread)
        _stop_server(sink_server, sink_thread)

    assert sample.status == 302
    assert sample.error == "HTTP 302"
    assert redirect_headers == ["synthetic-test-key"]
    assert sink_headers == []


def test_main_reads_api_key_from_environment_without_printing_it(monkeypatch, capsys):
    observed = []
    secret = "synthetic-benchmark-key"

    def fake_request(url, api_key):
        observed.append((url, api_key))
        return benchmark_api.Sample(latency_ms=1.0, status=200)

    monkeypatch.setenv("NETWATCH_API_KEY", secret)
    monkeypatch.setattr(benchmark_api, "_request", fake_request)

    result = benchmark_api.main(["--requests", "1", "--concurrency", "1"])

    assert result == 0
    assert observed == [("http://127.0.0.1:8000/api/health", secret)]
    assert secret not in capsys.readouterr().out


def test_main_rejects_api_key_command_line_argument(capsys):
    with pytest.raises(SystemExit) as exc_info:
        benchmark_api.main(["--api-key", "synthetic-secret"])

    assert exc_info.value.code == 2
    assert "--api-key" in capsys.readouterr().err


def test_main_rejects_remote_http_before_sending_a_request(monkeypatch):
    def unexpected_request(*_args):
        pytest.fail("An unapproved remote HTTP target must not receive a request")

    monkeypatch.setattr(benchmark_api, "_request", unexpected_request)

    with pytest.raises(SystemExit) as exc_info:
        benchmark_api.main(
            [
                "--base-url",
                "http://staging.example.test",
                "--allow-remote",
                "--requests",
                "1",
            ]
        )

    assert exc_info.value.code == 2


def test_main_treats_redirect_responses_as_benchmark_errors(monkeypatch):
    monkeypatch.setattr(
        benchmark_api,
        "_request",
        lambda *_args: benchmark_api.Sample(1.0, 302, "HTTP 302"),
    )

    assert benchmark_api.main(["--requests", "1", "--concurrency", "1"]) == 2


def test_main_rejects_control_characters_in_environment_api_key(monkeypatch):
    def unexpected_request(*_args):
        pytest.fail("An invalid API key must be rejected before any request")

    monkeypatch.setenv("NETWATCH_API_KEY", "invalid\nkey")
    monkeypatch.setattr(benchmark_api, "_request", unexpected_request)

    with pytest.raises(SystemExit) as exc_info:
        benchmark_api.main(["--requests", "1"])

    assert exc_info.value.code == 2


def test_benchmark_runbook_documents_target_and_credential_boundaries():
    root = Path(__file__).resolve().parents[1]
    guide = (root / "docs" / "api-benchmark.md").read_text(encoding="utf-8")
    local_runbook = (root / "docs" / "k3d-local.md").read_text(encoding="utf-8")

    assert "NETWATCH_API_KEY" in guide
    assert "--allow-remote" in guide
    assert "HTTPS" in guide
    assert "loopback" in guide.lower()
    assert "redirect" in guide.lower()
    assert "GET" in guide
    assert "api-benchmark.md" in local_runbook
