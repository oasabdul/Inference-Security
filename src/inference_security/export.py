"""Audit event export to CSV or a documented JSON envelope.

Exports go through ``SecurityService.query_audit`` so tenant scope and
authorization are identical to an interactive audit query. Metadata is
re-redacted immediately before serialization as defense in depth. File output
is written to a private temporary file in the destination directory and then
atomically replaced, so a failed export never leaves a partial file.
"""

from __future__ import annotations

import csv
import json
import os
import sys
import tempfile
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path
from typing import IO, Any

from .audit import redact_string, redact_value
from .errors import InvalidRequest
from .models import AuditEvent, Principal, Resource
from .service import SecurityService
from .utils import ensure_utc, normalize_tenant_id, utcnow

CSV_COLUMNS: tuple[str, ...] = (
    "event_id",
    "timestamp",
    "actor_type",
    "actor_tenant_id",
    "actor_key_id",
    "action",
    "resource_type",
    "resource_id",
    "resource_tenant_id",
    "result",
    "source_ip",
    "request_id",
    "metadata",
)
SUPPORTED_FORMATS: tuple[str, ...] = ("csv", "json")
JSON_SCHEMA_VERSION = 1
JSON_EXPORT_FORMAT = "inference-security.audit-export"
EXPORT_PAGE_SIZE = 1000


def _redacted_metadata(metadata: dict[str, Any]) -> dict[str, Any]:
    cleaned = redact_value(metadata)
    return cleaned if isinstance(cleaned, dict) else {"value": cleaned}


def _redacted_text(value: str | None) -> str | None:
    return redact_string(value) if value is not None else None


def audit_event_payload(event: AuditEvent) -> dict[str, Any]:
    """Return the stable, redacted JSON representation of one event."""
    timestamp = ensure_utc(event.timestamp) or utcnow()
    return {
        "event_id": _redacted_text(event.event_id),
        "timestamp": timestamp.isoformat(),
        "actor_type": _redacted_text(event.actor_type),
        "actor_tenant_id": _redacted_text(event.actor_tenant_id),
        "actor_key_id": _redacted_text(event.actor_key_id),
        "action": _redacted_text(event.action),
        "resource_type": _redacted_text(event.resource_type),
        "resource_id": _redacted_text(event.resource_id),
        "resource_tenant_id": _redacted_text(event.resource_tenant_id),
        "result": _redacted_text(event.result),
        "source_ip": _redacted_text(event.source_ip),
        "request_id": _redacted_text(event.request_id),
        "metadata": _redacted_metadata(event.metadata),
    }


def audit_event_row(event: AuditEvent) -> dict[str, str]:
    """Return one CSV row. ``None`` becomes an empty field; metadata is JSON."""
    payload = audit_event_payload(event)
    row: dict[str, str] = {}
    for column in CSV_COLUMNS:
        value = payload[column]
        if value is None:
            row[column] = ""
        elif column == "metadata":
            row[column] = json.dumps(
                value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), default=str
            )
        else:
            row[column] = str(value)
    return row


def audit_scope(
    service: SecurityService, principal: Principal, tenant_id: str | None
) -> str | None:
    """Return the effective tenant scope using the same fallback as queries."""
    if tenant_id is not None:
        return normalize_tenant_id(tenant_id)
    probe = Resource(type="audit", tenant_id="tenant_probe_other")
    if service.policy.evaluate(principal, "audit:read", probe).allowed:
        return None
    return principal.tenant_id


def iter_audit_events(
    service: SecurityService,
    principal: Principal,
    *,
    tenant_id: str | None = None,
    since: datetime | None = None,
    until: datetime | None = None,
    page_size: int = EXPORT_PAGE_SIZE,
) -> Iterator[AuditEvent]:
    """Yield all matching events using a fixed high-water mark.

    Audit queries record an ``audit:read`` event. A fixed upper bound prevents
    those export bookkeeping events (and concurrent writes) from shifting the
    offset pagination or appearing in the exported window.
    """
    page_size = max(1, min(page_size, 1000))
    high_water = utcnow()
    if until is not None:
        high_water = min(high_water, ensure_utc(until) or high_water)
    offset = 0
    while True:
        page = service.query_audit(
            principal,
            tenant_id=tenant_id,
            since=since,
            until=high_water,
            limit=page_size,
            offset=offset,
        )
        if not page:
            return
        yield from page
        if len(page) < page_size:
            return
        offset += len(page)


def _write_csv(events: Iterable[AuditEvent], handle: IO[str]) -> int:
    writer = csv.writer(handle, lineterminator="\n")
    writer.writerow(CSV_COLUMNS)
    count = 0
    for event in events:
        row = audit_event_row(event)
        writer.writerow([row[column] for column in CSV_COLUMNS])
        count += 1
    return count


def _write_json(
    events: Iterable[AuditEvent],
    handle: IO[str],
    *,
    tenant_scope: str | None,
    since: datetime | None,
) -> int:
    handle.write("{")
    handle.write(f'"schema_version": {JSON_SCHEMA_VERSION}, ')
    handle.write(f'"format": {json.dumps(JSON_EXPORT_FORMAT)}, ')
    handle.write('"redacted": true, ')
    handle.write(f'"tenant_scope": {json.dumps(tenant_scope)}, ')
    handle.write(
        f'"since": {json.dumps((ensure_utc(since) or since).isoformat() if since else None)}, '
    )
    handle.write('"events": [')
    count = 0
    for event in events:
        if count:
            handle.write(",")
        handle.write(
            json.dumps(
                audit_event_payload(event),
                ensure_ascii=False,
                sort_keys=True,
                separators=(",", ":"),
                default=str,
            )
        )
        count += 1
    handle.write(f'], "count": {count}}}\n')
    return count


@contextmanager
def _destination(path: str | Path | None) -> Iterator[IO[str]]:
    if path is None or str(path) == "-":
        yield sys.stdout
        return

    target = Path(path).expanduser()
    target.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary = tempfile.mkstemp(
        dir=str(target.parent), prefix=f".{target.name}.", suffix=".tmp"
    )
    try:
        os.fchmod(descriptor, 0o600)
        with os.fdopen(descriptor, "w", encoding="utf-8", newline="") as handle:
            yield handle
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, target)
        try:
            os.chmod(target, 0o600)
        except OSError:  # pragma: no cover - best effort on unusual filesystems
            pass
    except BaseException:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise


def export_audit(
    service: SecurityService,
    principal: Principal,
    *,
    output_format: str,
    output_path: str | Path | None = None,
    tenant_id: str | None = None,
    since: datetime | None = None,
) -> int:
    """Export audit events and return the number written.

    ``output_path`` may be a file path, ``None``, or ``-`` for stdout. Scope is
    authorized by ``service.query_audit``; administrators may export across
    tenants while tenant-scoped principals are limited to their own tenant.
    """
    if output_format not in SUPPORTED_FORMATS:
        raise InvalidRequest(
            "--format must be csv or json", code="invalid_export_format"
        )
    normalized_since = ensure_utc(since)
    if normalized_since is not None and normalized_since > utcnow():
        raise InvalidRequest(
            "--since must not be in the future", code="invalid_export_window"
        )

    scope = audit_scope(service, principal, tenant_id)
    events = iter_audit_events(
        service, principal, tenant_id=tenant_id, since=normalized_since
    )
    with _destination(output_path) as handle:
        if output_format == "csv":
            return _write_csv(events, handle)
        return _write_json(events, handle, tenant_scope=scope, since=normalized_since)
