"""TLS server posture read from variables and status counters already fetched (no SQL).

``Ssl_server_not_after`` is an OpenSSL date such as ``Jan  1 00:00:00 2030 GMT``. It is empty when
the server runs without TLS and absent on managed services and some old releases; every reader
here returns None for "unknown" so the rules stay silent instead of guessing.
"""

from __future__ import annotations

import math
from datetime import datetime, timezone
from typing import Any

LOOPBACK_BIND = frozenset({"127.0.0.1", "::1", "localhost"})
LEGACY_PROTOCOLS = frozenset({"tlsv1", "tlsv1.0", "tlsv1.1"})
_FORMATS = ("%b %d %H:%M:%S %Y GMT", "%b %d %H:%M:%S %Y")


def now_utc() -> datetime:
    return datetime.now(timezone.utc)


def parse_cert_date(value: Any) -> datetime | None:
    text = " ".join(str(value or "").split())
    for fmt in _FORMATS:
        try:
            return datetime.strptime(text, fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


def cert_days_left(status: dict[str, Any], now: datetime | None = None) -> int | None:
    """Whole days until the server certificate expires (negative: expired); None if unknown."""
    not_after = parse_cert_date(status.get("Ssl_server_not_after"))
    if not_after is None:
        return None
    seconds = (not_after - (now or now_utc())).total_seconds()
    return math.floor(seconds / 86400)


def legacy_protocols(tls_version: Any) -> list[str]:
    """The enabled protocol names that are TLS 1.0 or 1.1, as written in the variable."""
    names = [p.strip() for p in str(tls_version or "").split(",") if p.strip()]
    return [p for p in names if p.lower() in LEGACY_PROTOCOLS]


def loopback_only(bind_address: Any) -> bool:
    parts = [p.strip().lower() for p in str(bind_address or "").split(",") if p.strip()]
    return bool(parts) and all(p in LOOPBACK_BIND for p in parts)
