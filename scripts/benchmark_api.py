#!/usr/bin/env python3
"""Run a bounded, authenticated, read-only API benchmark and print a report."""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import statistics
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit, urlunsplit

_MAX_RESPONSE_BYTES = 2_000_000
_REQUEST_TIMEOUT_SECONDS = 10


@dataclass(frozen=True)
class Sample:
    latency_ms: float
    status: int
    error: str = ""


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Do not forward an API key to a redirect destination."""

    def redirect_request(
        self,
        req: Any,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> None:
        return None


def _is_loopback_host(hostname: str) -> bool:
    normalized = hostname.rstrip(".").lower()
    if normalized == "localhost":
        return True
    try:
        return ipaddress.ip_address(normalized).is_loopback
    except ValueError:
        return False


def _validate_base_url(base_url: str, allow_remote: bool = False) -> str:
    if not base_url or any(char.isspace() or ord(char) < 32 for char in base_url):
        raise ValueError(
            "The benchmark base URL must be a non-empty URL without whitespace."
        )
    try:
        parsed = urlsplit(base_url)
        port = parsed.port
    except ValueError as exc:
        raise ValueError("The benchmark base URL is malformed.") from exc

    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ValueError(
            "The benchmark base URL must use HTTP(S) and include a hostname."
        )
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("Credentials must not be embedded in the benchmark base URL.")
    if "?" in base_url or "#" in base_url:
        raise ValueError("The benchmark base URL must not contain a query or fragment.")
    if port is not None and not 1 <= port <= 65_535:
        raise ValueError("The benchmark base URL port must be between 1 and 65535.")

    if not _is_loopback_host(parsed.hostname):
        if not allow_remote:
            raise ValueError(
                "Non-loopback targets require the explicit --allow-remote flag."
            )
        if parsed.scheme != "https":
            raise ValueError("Remote benchmark targets must use HTTPS.")

    return urlunsplit((parsed.scheme, parsed.netloc, parsed.path.rstrip("/"), "", ""))


def _validate_path(path: str) -> str:
    if not path or any(char.isspace() or ord(char) < 32 for char in path) or "\\" in path:
        raise ValueError("The benchmark path must be a non-empty API path without whitespace.")
    parsed = urlsplit(path)
    if (
        parsed.scheme
        or parsed.netloc
        or "?" in path
        or "#" in path
        or not parsed.path.startswith("/")
    ):
        raise ValueError(
            "The benchmark path must be an absolute path without a host, query, or fragment."
        )
    return parsed.path


def _build_target_url(base_url: str, path: str, allow_remote: bool = False) -> str:
    validated_base = _validate_base_url(base_url, allow_remote=allow_remote)
    validated_path = _validate_path(path)
    parsed = urlsplit(validated_base)
    joined_path = f"{parsed.path.rstrip('/')}/{validated_path.lstrip('/')}"
    return urlunsplit((parsed.scheme, parsed.netloc, joined_path, "", ""))


def _percentile(values: list[float], percentile: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    index = min(len(ordered) - 1, max(0, round((percentile / 100) * (len(ordered) - 1))))
    return ordered[index]


def _request(url: str, api_key: str) -> Sample:
    started = time.perf_counter()
    headers = {"Accept": "application/json"}
    if api_key:
        headers["X-NetWatch-Key"] = api_key
    request = urllib.request.Request(url, headers=headers, method="GET")
    opener = urllib.request.build_opener(_NoRedirectHandler)
    try:
        with opener.open(request, timeout=_REQUEST_TIMEOUT_SECONDS) as response:
            response.read(_MAX_RESPONSE_BYTES)
            status = int(response.status)
            error = "" if 200 <= status < 300 else f"HTTP {status}"
    except urllib.error.HTTPError as exc:
        status = int(exc.code)
        error = f"HTTP {status}"
    except (OSError, urllib.error.URLError, TimeoutError) as exc:
        status = 0
        error = type(exc).__name__
    elapsed_ms = (time.perf_counter() - started) * 1_000
    return Sample(latency_ms=elapsed_ms, status=status, error=error)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-url", default="http://127.0.0.1:8000")
    parser.add_argument("--path", default="/api/health")
    parser.add_argument(
        "--allow-remote",
        action="store_true",
        help="explicitly allow an authorized remote staging target over HTTPS",
    )
    parser.add_argument("--requests", type=int, default=40)
    parser.add_argument("--concurrency", type=int, default=4)
    args = parser.parse_args(argv)

    try:
        validated_base = _validate_base_url(
            args.base_url, allow_remote=args.allow_remote
        )
        validated_path = _validate_path(args.path)
        parsed_base = urlsplit(validated_base)
        joined_path = (
            f"{parsed_base.path.rstrip('/')}/{validated_path.lstrip('/')}"
        )
        url = urlunsplit(
            (parsed_base.scheme, parsed_base.netloc, joined_path, "", "")
        )
    except ValueError as exc:
        parser.error(str(exc))

    api_key = os.environ.get("NETWATCH_API_KEY", "")
    if api_key and (
        api_key != api_key.strip()
        or any(ord(char) < 33 or ord(char) > 126 for char in api_key)
    ):
        parser.error("NETWATCH_API_KEY must be a printable, whitespace-free header token.")

    total = max(1, min(args.requests, 500))
    concurrency = max(1, min(args.concurrency, 32))

    started = time.perf_counter()
    samples: list[Sample] = []
    with ThreadPoolExecutor(max_workers=concurrency) as executor:
        futures = [executor.submit(_request, url, api_key) for _ in range(total)]
        for future in as_completed(futures):
            samples.append(future.result())
    elapsed = max(0.001, time.perf_counter() - started)
    latencies = [sample.latency_ms for sample in samples]
    successes = sum(1 for sample in samples if 200 <= sample.status < 300)
    errors = len(samples) - successes
    error_types: dict[str, int] = {}
    for sample in samples:
        if sample.error:
            error_types[sample.error] = error_types.get(sample.error, 0) + 1

    report = {
        "base_url": validated_base,
        "path": validated_path,
        "requests": len(samples),
        "concurrency": concurrency,
        "elapsed_seconds": round(elapsed, 3),
        "throughput_per_second": round(len(samples) / elapsed, 2),
        "successes": successes,
        "errors": errors,
        "error_rate_percent": round(errors * 100 / len(samples), 2),
        "latency_ms": {
            "min": round(min(latencies), 2) if latencies else 0,
            "mean": round(statistics.mean(latencies), 2) if latencies else 0,
            "p50": round(_percentile(latencies, 50), 2),
            "p95": round(_percentile(latencies, 95), 2),
            "p99": round(_percentile(latencies, 99), 2),
            "max": round(max(latencies), 2) if latencies else 0,
        },
        "errors_by_type": error_types,
    }
    print("# NetWatch API Benchmark")
    print()
    print(f"- Target: {report['base_url']}{report['path']}")
    print(f"- Requests: **{report['requests']}** at concurrency **{report['concurrency']}**")
    print(f"- Throughput: **{report['throughput_per_second']} req/s**")
    print(
        f"- Success/error rate: **{successes}/{len(samples)}** / "
        f"**{report['error_rate_percent']}%**"
    )
    print()
    print("| Metric | Value |")
    print("|---|---:|")
    for key, value in report["latency_ms"].items():
        print(f"| Latency {key} (ms) | {value} |")
    print()
    print(chr(96) * 3 + "json")
    print(json.dumps(report, indent=2, sort_keys=True))
    print(chr(96) * 3)
    return 0 if errors == 0 else 2


if __name__ == "__main__":
    raise SystemExit(main())
