"""Append-only audit logging with recursive redaction.

Audit metadata is data, not a debugging dump. Sensitive keys, bearer tokens,
Argon2 hashes, and common credential formats are redacted before persistence.
Prompts and completions are never valid audit metadata. The database backend
does not expose update or delete operations; retention pruning is the only
deliberate deletion path and must be run by an operator.
"""

from __future__ import annotations

import json
import os
import re
import threading
from collections.abc import Callable, Iterable
from datetime import datetime
from pathlib import Path
from typing import Any

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from .config import AuditSettings
from .database import AuditEventRow, Database
from .errors import ConfigurationError, InvalidRequest
from .models import Actor, AuditEvent, Resource
from .utils import ensure_utc, new_event_id, utcnow

try:  # POSIX; the service targets Linux containers and macOS development
    import fcntl as _fcntl
except ImportError:  # pragma: no cover - Windows fallback
    _fcntl = None  # type: ignore[assignment]

REDACTED = "[REDACTED]"
TRUNCATED = "[TRUNCATED]"
_SENSITIVE_KEY_RE = re.compile(
    r"(?:^|_)(?:"
    r"api[_-]?key|apikey|authorization|proxy_authorization|bearer|"
    r"token|access_token|refresh_token|secret|client_secret|"
    r"password|passwd|credential|private_key|key_hash|hash|"
    r"prompt|prompts|completion|completions|messages"
    r")(?:$|_)",
    re.IGNORECASE,
)
_EXACT_SENSITIVE_KEYS = {"auth", "authorization", "cookie", "set-cookie"}
_STRING_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]+"), "Bearer [REDACTED]"),
    (re.compile(r"\$argon2(?:id|i|d)\$[^\s,;]+"), "[REDACTED_ARGON2_HASH]"),
    (
        re.compile(r"(?i)\b(api[_-]?key|token|secret|password)\s*[=:]\s*[^\s,;&]+"),
        r"\1=[REDACTED]",
    ),
    (
        re.compile(r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b"),
        "[REDACTED_JWT]",
    ),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED_AWS_ACCESS_KEY_ID]"),
    (re.compile(r"\bghp_[A-Za-z0-9]{20,}\b"), "[REDACTED_GITHUB_TOKEN]"),
    (re.compile(r"\bsk-[A-Za-z0-9]{16,}\b"), "[REDACTED_API_KEY]"),
)
_RESULT_VALUES = {"allow", "deny", "success", "failure"}
_MAX_DEPTH = 8
_MAX_LIST_ITEMS = 100
_MAX_STRING = 1024


def _is_sensitive_key(key: str) -> bool:
    lowered = key.lower().replace("-", "_")
    return lowered in _EXACT_SENSITIVE_KEYS or bool(_SENSITIVE_KEY_RE.search(lowered))


def redact_string(value: str) -> str:
    result = value
    for pattern, replacement in _STRING_PATTERNS:
        result = pattern.sub(replacement, result)
    if len(result) > _MAX_STRING:
        result = result[:_MAX_STRING] + "…" + TRUNCATED
    return result


def redact_value(value: Any, *, depth: int = 0) -> Any:
    if depth > _MAX_DEPTH:
        return TRUNCATED
    if isinstance(value, dict):
        cleaned: dict[str, Any] = {}
        for index, (key, item) in enumerate(value.items()):
            if index >= _MAX_LIST_ITEMS:
                cleaned["_truncated_keys"] = True
                break
            key_text = str(key)[:128]
            if _is_sensitive_key(key_text):
                cleaned[key_text] = REDACTED
            else:
                cleaned[key_text] = redact_value(item, depth=depth + 1)
        return cleaned
    if isinstance(value, (list, tuple, set)):
        return [
            redact_value(item, depth=depth + 1)
            for index, item in enumerate(value)
            if index < _MAX_LIST_ITEMS
        ]
    if isinstance(value, str):
        return redact_string(value)
    if isinstance(value, bytes):
        return "[REDACTED_BINARY]"
    return value


def sanitize_metadata(metadata: dict[str, Any] | None, max_bytes: int = 8192) -> dict[str, Any]:
    if not metadata:
        return {}
    cleaned = redact_value(metadata)
    if not isinstance(cleaned, dict):
        cleaned = {"value": cleaned}
    encoded = json.dumps(cleaned, ensure_ascii=False, default=str).encode("utf-8")
    if len(encoded) > max_bytes:
        return {"truncated": True, "reason": "metadata_size_limit"}
    return cleaned


def _row_to_event(row: AuditEventRow) -> AuditEvent:
    return AuditEvent(
        event_id=row.event_id,
        timestamp=ensure_utc(row.timestamp) or utcnow(),
        actor_type=row.actor_type,
        actor_tenant_id=row.actor_tenant_id,
        actor_key_id=row.actor_key_id,
        action=row.action,
        resource_type=row.resource_type,
        resource_id=row.resource_id,
        resource_tenant_id=row.resource_tenant_id,
        result=row.result,
        source_ip=row.source_ip,
        request_id=row.request_id,
        metadata=row.event_metadata or {},
    )


class AuditService:
    def __init__(
        self,
        settings: AuditSettings,
        *,
        database: Database | None = None,
    ) -> None:
        self.settings = settings
        self.database = database
        self._jsonl_lock = threading.Lock()
        self.on_event: Callable[[AuditEvent], None] | None = None
        if settings.backend == "database" and database is None:
            raise ConfigurationError(
                "Database audit backend requires a database", code="invalid_audit_config"
            )

    def record(
        self,
        *,
        actor: Actor,
        action: str,
        resource: Resource | None,
        result: str,
        source_ip: str | None = None,
        request_id: str | None = None,
        metadata: dict[str, Any] | None = None,
        session: Session | None = None,
    ) -> AuditEvent:
        if result not in _RESULT_VALUES:
            raise InvalidRequest(f"Invalid audit result: {result}", code="invalid_audit_result")
        if not action or len(action) > 64:
            raise InvalidRequest("Invalid audit action", code="invalid_audit_action")
        event = AuditEvent(
            event_id=new_event_id(),
            timestamp=utcnow(),
            actor_type=(actor.type or "unknown")[:32],
            actor_tenant_id=actor.tenant_id,
            actor_key_id=actor.key_id,
            action=action,
            resource_type=resource.type if resource else None,
            resource_id=(resource.id or None) if resource else None,
            resource_tenant_id=(resource.tenant_id or None) if resource else None,
            result=result,
            source_ip=(source_ip or None) and source_ip[:64],
            request_id=(request_id or None) and request_id[:64],
            metadata=sanitize_metadata(metadata, self.settings.max_metadata_bytes),
        )
        if self.settings.backend == "jsonl":
            self._append_jsonl(event)
            self._notify(event)
            return event

        row = AuditEventRow(
            event_id=event.event_id,
            timestamp=event.timestamp,
            actor_type=event.actor_type,
            actor_tenant_id=event.actor_tenant_id,
            actor_key_id=event.actor_key_id,
            action=event.action,
            resource_type=event.resource_type,
            resource_id=event.resource_id,
            resource_tenant_id=event.resource_tenant_id,
            result=event.result,
            source_ip=event.source_ip,
            request_id=event.request_id,
            event_metadata=event.metadata,
        )
        if session is not None:
            session.add(row)
            session.flush()
        else:
            assert self.database is not None
            with self.database.session() as own_session:
                own_session.add(row)
                own_session.flush()
        self._notify(event)
        return event

    def _notify(self, event: AuditEvent) -> None:
        if self.on_event is not None:
            self.on_event(event)

    def _jsonl_path(self) -> Path:
        if not self.settings.jsonl_path:
            raise ConfigurationError("audit.jsonl_path is not configured")
        return Path(self.settings.jsonl_path).expanduser()

    def _append_jsonl(self, event: AuditEvent) -> None:
        path = self._jsonl_path()
        path.parent.mkdir(parents=True, exist_ok=True)
        line = json.dumps(event.model_dump(mode="json"), ensure_ascii=False, separators=(",", ":"))
        with self._jsonl_lock:
            descriptor = os.open(
                path,
                os.O_APPEND | os.O_CREAT | os.O_WRONLY,
                0o600,
            )
            try:
                try:
                    os.chmod(path, 0o600)
                except OSError:
                    pass
                with os.fdopen(descriptor, "a", encoding="utf-8") as handle:
                    descriptor = -1
                    if _fcntl is not None:
                        _fcntl.flock(handle.fileno(), _fcntl.LOCK_EX)
                    try:
                        handle.write(line + "\n")
                        handle.flush()
                        os.fsync(handle.fileno())
                    finally:
                        if _fcntl is not None:
                            _fcntl.flock(handle.fileno(), _fcntl.LOCK_UN)
            finally:
                if descriptor >= 0:
                    os.close(descriptor)

    def query(
        self,
        *,
        tenant_id: str | None = None,
        action: str | None = None,
        result: str | None = None,
        since: datetime | None = None,
        until: datetime | None = None,
        limit: int = 100,
        offset: int = 0,
        session: Session | None = None,
    ) -> list[AuditEvent]:
        limit = max(1, min(limit, 1000))
        offset = max(0, offset)
        if self.settings.backend == "jsonl":
            return self._query_jsonl(
                tenant_id=tenant_id,
                action=action,
                result=result,
                since=since,
                until=until,
                limit=limit,
                offset=offset,
            )
        if session is None:
            assert self.database is not None
            with self.database.session() as own_session:
                return self._query_database(
                    own_session,
                    tenant_id=tenant_id,
                    action=action,
                    result=result,
                    since=since,
                    until=until,
                    limit=limit,
                    offset=offset,
                )
        return self._query_database(
            session,
            tenant_id=tenant_id,
            action=action,
            result=result,
            since=since,
            until=until,
            limit=limit,
            offset=offset,
        )

    @staticmethod
    def _query_database(
        session: Session,
        *,
        tenant_id: str | None,
        action: str | None,
        result: str | None,
        since: datetime | None,
        until: datetime | None,
        limit: int,
        offset: int,
    ) -> list[AuditEvent]:
        statement = select(AuditEventRow)
        if tenant_id:
            statement = statement.where(AuditEventRow.resource_tenant_id == tenant_id)
        if action:
            statement = statement.where(AuditEventRow.action == action)
        if result:
            statement = statement.where(AuditEventRow.result == result)
        if since:
            statement = statement.where(AuditEventRow.timestamp >= since)
        if until:
            statement = statement.where(AuditEventRow.timestamp <= until)
        statement = (
            statement.order_by(AuditEventRow.timestamp.desc(), AuditEventRow.event_id.desc())
            .limit(limit)
            .offset(offset)
        )
        return [_row_to_event(row) for row in session.scalars(statement).all()]

    def _query_jsonl(
        self,
        *,
        tenant_id: str | None,
        action: str | None,
        result: str | None,
        since: datetime | None,
        until: datetime | None,
        limit: int,
        offset: int,
    ) -> list[AuditEvent]:
        path = self._jsonl_path()
        if not path.exists():
            return []
        events: list[AuditEvent] = []
        with path.open("r", encoding="utf-8") as handle:
            for line in handle:
                line = line.strip()
                if not line:
                    continue
                try:
                    event = AuditEvent.model_validate_json(line)
                except Exception:
                    continue
                event.timestamp = ensure_utc(event.timestamp) or utcnow()
                if tenant_id and event.resource_tenant_id != tenant_id:
                    continue
                if action and event.action != action:
                    continue
                if result and event.result != result:
                    continue
                if since and event.timestamp < since:
                    continue
                if until and event.timestamp > until:
                    continue
                events.append(event)
        events.sort(key=lambda item: (item.timestamp, item.event_id), reverse=True)
        return events[offset : offset + limit]

    def purge_before(self, before: datetime, *, session: Session | None = None) -> int:
        """Delete audit events older than a cutoff (retention maintenance only)."""
        if self.settings.backend != "database":
            raise ConfigurationError(
                "Retention purge is only implemented for the database audit backend",
                code="unsupported_audit_backend",
            )
        assert self.database is not None
        statement = delete(AuditEventRow).where(AuditEventRow.timestamp < before)
        if session is not None:
            result = session.execute(statement)
            return int(getattr(result, "rowcount", 0) or 0)
        with self.database.session() as own_session:
            result = own_session.execute(statement)
            return int(getattr(result, "rowcount", 0) or 0)

    def retention_cutoff(self, *, now: datetime | None = None) -> datetime | None:
        if self.settings.retention_days <= 0:
            return None
        from datetime import timedelta

        current = now or utcnow()
        return current - timedelta(days=self.settings.retention_days)


def iter_events(events: Iterable[AuditEvent]) -> Iterable[dict[str, Any]]:
    for event in events:
        yield event.model_dump(mode="json")