"""Fail-closed configuration probes for optional enterprise service adapters.

The probes intentionally avoid opening network connections during import or request handling.
Deployment health checks can call ``probe_enterprise_backends`` before enabling shared-service mode.
"""

from __future__ import annotations

import importlib.util
import os
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class BackendProbe:
    name: str
    selected: bool
    configured: bool
    dependency_present: bool
    ready: bool
    blockers: tuple[str, ...]

    def as_dict(self) -> dict[str, Any]:
        return {
            "selected": self.selected,
            "configured": self.configured,
            "dependency_present": self.dependency_present,
            "ready": self.ready,
            "blockers": list(self.blockers),
        }


def _env(name: str) -> str:
    return os.getenv(name, "").strip()


def _selection(name: str, default: str) -> str:
    """Default only absent backend selectors; preserve explicit blank values."""
    raw = os.getenv(name)
    return default if raw is None else raw.strip().lower()


def _dependency(name: str) -> bool:
    return importlib.util.find_spec(name) is not None


def probe_enterprise_backends() -> dict[str, Any]:
    database = _selection("NETWATCH_DATABASE_BACKEND", "sqlite")
    coordination = _selection("NETWATCH_COORDINATION_BACKEND", "local")
    object_storage = _selection("NETWATCH_OBJECT_STORAGE_BACKEND", "local")
    event_sink = _selection("NETWATCH_EVENT_SINK", "local_outbox")

    database_valid = database in {"sqlite", "postgresql"}
    coordination_valid = coordination in {"local", "redis"}
    object_storage_valid = object_storage in {"local", "s3"}
    event_sink_valid = event_sink in {"local_outbox", "https", "pubsub"}

    database_url = _env("NETWATCH_DATABASE_URL")
    redis_url = _env("NETWATCH_REDIS_URL")
    s3_bucket = _env("NETWATCH_S3_BUCKET")
    event_sink_url = _env("NETWATCH_EVENT_SINK_URL")
    pubsub_topic = _env("NETWATCH_PUBSUB_TOPIC")
    postgres_dependency = _dependency("psycopg")
    redis_dependency = _dependency("redis")
    s3_dependency = _dependency("boto3")

    postgres_blockers: list[str] = []
    if not database_valid:
        postgres_blockers.append("NETWATCH_DATABASE_BACKEND_invalid")
    if database == "postgresql":
        if not database_url:
            postgres_blockers.append("NETWATCH_DATABASE_URL_missing")
        if not postgres_dependency:
            postgres_blockers.append("psycopg_not_installed")
    postgres = BackendProbe(
        name="postgresql",
        selected=database == "postgresql",
        configured=bool(database_url),
        dependency_present=postgres_dependency,
        ready=database_valid and (
            database != "postgresql" or (bool(database_url) and postgres_dependency)
        ),
        blockers=tuple(postgres_blockers),
    )

    redis_blockers: list[str] = []
    if not coordination_valid:
        redis_blockers.append("NETWATCH_COORDINATION_BACKEND_invalid")
    if coordination == "redis":
        if not redis_url:
            redis_blockers.append("NETWATCH_REDIS_URL_missing")
        if not redis_dependency:
            redis_blockers.append("redis_not_installed")
    redis = BackendProbe(
        name="redis",
        selected=coordination == "redis",
        configured=bool(redis_url),
        dependency_present=redis_dependency,
        ready=coordination_valid and (
            coordination != "redis" or (bool(redis_url) and redis_dependency)
        ),
        blockers=tuple(redis_blockers),
    )

    s3_blockers: list[str] = []
    if not object_storage_valid:
        s3_blockers.append("NETWATCH_OBJECT_STORAGE_BACKEND_invalid")
    if object_storage == "s3":
        if not s3_bucket:
            s3_blockers.append("NETWATCH_S3_BUCKET_missing")
        if not s3_dependency:
            s3_blockers.append("boto3_not_installed")
    s3 = BackendProbe(
        name="s3",
        selected=object_storage == "s3",
        configured=bool(s3_bucket),
        dependency_present=s3_dependency,
        ready=object_storage_valid and (
            object_storage != "s3" or (bool(s3_bucket) and s3_dependency)
        ),
        blockers=tuple(s3_blockers),
    )

    event_blockers: list[str] = []
    if not event_sink_valid:
        event_blockers.append("NETWATCH_EVENT_SINK_invalid")
    if event_sink == "https":
        if not event_sink_url:
            event_blockers.append("NETWATCH_EVENT_SINK_URL_missing")
        events = BackendProbe(
            name="event_sink",
            selected=True,
            configured=bool(event_sink_url),
            dependency_present=True,
            ready=event_sink_valid and bool(event_sink_url),
            blockers=tuple(event_blockers),
        )
    elif event_sink == "pubsub":
        if not pubsub_topic:
            event_blockers.append("NETWATCH_PUBSUB_TOPIC_missing")
        event_blockers.append("NETWATCH_PUBSUB_ADAPTER_not_implemented")
        events = BackendProbe(
            name="event_sink",
            selected=True,
            configured=bool(pubsub_topic),
            dependency_present=False,
            ready=False,
            blockers=tuple(event_blockers),
        )
    else:
        events = BackendProbe(
            name="event_sink",
            selected=False,
            configured=False,
            dependency_present=event_sink == "local_outbox",
            ready=event_sink == "local_outbox" and event_sink_valid,
            blockers=tuple(event_blockers),
        )

    probes = {probe.name: probe.as_dict() for probe in (postgres, redis, s3, events)}
    blockers = [blocker for probe in (postgres, redis, s3, events) for blocker in probe.blockers]
    return {
        "selected": {
            "database": database,
            "coordination": coordination,
            "object_storage": object_storage,
            "event_sink": event_sink,
        },
        "ready": not blockers,
        "blockers": blockers,
        "probes": probes,
    }
