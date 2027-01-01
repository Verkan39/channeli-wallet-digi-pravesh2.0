"""Google's Android attestation certificate revocation list.

Google publishes revoked attestation certificates (for example keys leaked
from rooted devices) at ATTESTATION_STATUS_URL as
`{"entries": {"<lowercase hex serial>": {"status": "REVOKED", ...}}}`.
A Celery task refreshes a cached copy; verification reads only the cache, so
no request ever waits on Google.
"""

from __future__ import annotations

import json
import urllib.request
from datetime import UTC, datetime, timedelta

from django.conf import settings
from django.core.cache import cache

_CACHE_KEY = "devices:attestation_status"
_FETCH_TIMEOUT_SECONDS = 15


def refresh_revocation_list() -> int:
    """Downloads the list into the cache and returns the number of entries."""
    request = urllib.request.Request(  # noqa: S310 - fixed https URL from settings
        settings.ATTESTATION_STATUS_URL, headers={"User-Agent": "channel-i-issuer"}
    )
    with urllib.request.urlopen(request, timeout=_FETCH_TIMEOUT_SECONDS) as response:  # noqa: S310
        entries = json.load(response)["entries"]
    store_revocation_list(entries)
    return len(entries)


def store_revocation_list(entries: dict, fetched_at: datetime | None = None) -> None:
    cache.set(
        _CACHE_KEY,
        {
            "fetched_at": (fetched_at or datetime.now(UTC)).isoformat(),
            "serials": sorted(str(serial).lower() for serial in entries),
        },
        timeout=None,
    )


def revoked_serials(now: datetime) -> frozenset[str] | None:
    """Revoked serials (lowercase hex), or None if the list is missing or
    older than ATTESTATION_STATUS_MAX_AGE_HOURS."""
    stored = cache.get(_CACHE_KEY)
    if not stored:
        return None
    age = now - datetime.fromisoformat(stored["fetched_at"])
    if age > timedelta(hours=settings.ATTESTATION_STATUS_MAX_AGE_HOURS):
        return None
    return frozenset(stored["serials"])
