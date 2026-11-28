"""Small shared helpers with no security decisions of their own."""

from __future__ import annotations

import re
import secrets
from datetime import UTC, date, datetime, time
from pathlib import Path
from urllib.parse import urlsplit

from .errors import InvalidRequest

TENANT_SLUG_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{1,61}[a-z0-9])?$")
TENANT_ID_RE = re.compile(r"^tenant_[a-z0-9](?:[a-z0-9-]{1,61}[a-z0-9])?$")
REQUEST_ID_RE = re.compile(r"^req_[0-9a-f]{32}$")
KEY_ID_RE = re.compile(r"^key_[0-9a-f]{32}$")
EVENT_ID_RE = re.compile(r"^evt_[0-9a-f]{32}$")
MODEL_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/@+-]{0,199}$")


def utcnow() -> datetime:
    """Timezone-aware current time in UTC."""
    return datetime.now(UTC)


def ensure_utc(value: datetime | None) -> datetime | None:
    """Attach UTC to naive timestamps returned by SQLite.

    PostgreSQL returns aware timestamps; SQLite does not retain the offset.
    All persisted timestamps in this project are UTC.
    """
    if value is None:
        return None
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def parse_datetime(value: str | date | datetime | None) -> datetime | None:
    """Parse a CLI/API date or datetime into an aware UTC value."""
    if value is None or value == "":
        return None
    if isinstance(value, datetime):
        return ensure_utc(value)
    if isinstance(value, date):
        return datetime.combine(value, time.min, tzinfo=UTC)
    text = value.strip()
    if not text:
        return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError as exc:
        raise InvalidRequest(
            "Expected an ISO 8601 date or datetime", code="invalid_timestamp"
        ) from exc
    return ensure_utc(parsed)


def new_hex_id(prefix: str) -> str:
    return f"{prefix}_{secrets.token_hex(16)}"


def new_request_id() -> str:
    return new_hex_id("req")


def new_event_id() -> str:
    return new_hex_id("evt")


def new_key_id() -> str:
    return new_hex_id("key")


def normalize_tenant_id(value: str) -> str:
    """Validate a tenant identifier and add the `tenant_` prefix when omitted."""
    candidate = value.strip()
    if not candidate:
        raise InvalidRequest("Tenant ID is required", code="invalid_tenant_id")
    if not candidate.startswith("tenant_"):
        candidate = f"tenant_{candidate}"
    if not TENANT_ID_RE.fullmatch(candidate):
        raise InvalidRequest(
            "Tenant ID must be 'tenant_' plus a 3-63 character lowercase slug "
            "(letters, digits, single hyphens, no leading/trailing hyphen)",
            code="invalid_tenant_id",
        )
    return candidate


def validate_action_name(value: str) -> str:
    from .models import ALL_ACTION_VALUES

    if value not in ALL_ACTION_VALUES:
        raise InvalidRequest(f"Unknown action: {value}", code="unknown_action")
    return value


def validate_roles(values: list[str]) -> list[str]:
    from .models import ROLE_VALUES

    unknown = sorted(set(values) - set(ROLE_VALUES))
    if unknown:
        raise InvalidRequest(
            "Unknown role(s): " + ", ".join(unknown), code="unknown_role"
        )
    return list(dict.fromkeys(values))


def validate_permissions(values: list[str]) -> list[str]:
    from .models import ADMIN_ACTION_VALUES, ALL_ACTION_VALUES

    unknown = sorted(set(values) - set(ALL_ACTION_VALUES))
    if unknown:
        raise InvalidRequest(
            "Unknown permission(s): " + ", ".join(unknown), code="unknown_action"
        )
    forbidden = sorted(set(values) & set(ADMIN_ACTION_VALUES))
    if forbidden:
        raise InvalidRequest(
            "Admin actions cannot be granted through tenant permissions; use the "
            "system_admin role: " + ", ".join(forbidden),
            code="admin_permission_not_delegable",
        )
    return list(dict.fromkeys(values))


def redact_url(url: str) -> str:
    """Redact userinfo and likely credentials embedded in a URL."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return url
    if not parts.username and not parts.password and "@" not in url:
        return url
    netloc = parts.hostname or ""
    if parts.port:
        netloc = f"{netloc}:{parts.port}"
    if parts.username:
        netloc = f"{parts.username}:***@{netloc}"
    return parts._replace(netloc=netloc).geturl()


def ensure_sqlite_parent(database_url: str) -> None:
    """Create the parent directory for a file-backed SQLite database URL."""
    if not database_url.startswith("sqlite"):
        return
    try:
        parts = urlsplit(database_url)
    except ValueError:
        return
    path = parts.path
    if not path or path == ":memory:" or "mode=memory" in parts.query:
        return
    parent = Path(path).expanduser().parent
    if parent and not parent.exists():
        parent.mkdir(parents=True, exist_ok=True)