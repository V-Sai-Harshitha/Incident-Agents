"""Per-source evidence collection statuses.

Every evidence source reports an independent outcome for each incident so that
reports show exactly what was collected, what was never configured, and what
failed — and a successful query returning zero items is never confused with a
failed one.

Statuses:
    collected       Evidence was successfully retrieved (item_count may be 0).
    unavailable     The integration is configured but currently unreachable.
    failed          Collection was attempted but returned an error.
    not_configured  The integration has not been configured.
    skipped         Collection was intentionally not attempted.

``detail`` must never contain credentials, tokens, or connection strings.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import re

import requests

STATUSES = ("collected", "unavailable", "not_configured", "failed", "skipped")
SOURCES = ("supplied", "loki", "prometheus", "application_logs", "trace", "repository", "github")

_SECRETISH = re.compile(r"(?i)(bearer\s+\S+|authorization:\s*\S+(?:\s+\S+)?|token=\S+|password=\S+|api[_-]?key=\S+)")


def _safe_detail(exc: BaseException | str) -> str:
    text = str(exc)
    # Strip credentials that a library may embed in error messages.
    text = _SECRETISH.sub("<redacted>", text)
    # Never include full URLs with userinfo or query strings that might carry secrets.
    text = re.sub(r"https?://[^\s)]+", lambda m: m.group(0).split("?")[0], text)
    return text[:300]


@dataclass
class SourceStatus:
    source: str
    status: str
    item_count: int = 0
    detail: str | None = None

    def as_dict(self) -> dict:
        result = {"source": self.source, "status": self.status, "item_count": self.item_count}
        if self.detail:
            result["detail"] = self.detail
        return result


@dataclass
class CollectionTracker:
    """Records the outcome of each evidence source for one incident."""

    entries: dict[str, SourceStatus] = field(default_factory=dict)

    def record(
        self,
        source: str,
        status: str,
        item_count: int = 0,
        detail: BaseException | str | None = None,
    ) -> None:
        if status not in STATUSES:
            raise ValueError(f"Unknown collection status: {status}")
        entry = self.entries.get(source)
        if entry is not None and entry.status == "collected" and status != "collected":
            return  # A partial success is never downgraded by a later probe of the same source.
        self.entries[source] = SourceStatus(
            source=source,
            status=status,
            item_count=(entry.item_count + item_count) if entry and status == "collected" else item_count,
            detail=_safe_detail(detail) if detail else None,
        )

    def outcome(self, source: str, exc: BaseException | None, item_count: int = 0) -> None:
        """Record a collection attempt: success, unavailable (connection), or failed."""
        if exc is None:
            self.record(source, "collected", item_count=item_count)
        elif isinstance(exc, (requests.ConnectionError, requests.Timeout)):
            self.record(source, "unavailable", detail=exc)
        else:
            self.record(source, "failed", detail=exc)

    def as_list(self) -> list[dict]:
        ordered = sorted(self.entries.values(), key=lambda e: SOURCES.index(e.source) if e.source in SOURCES else 99)
        return [entry.as_dict() for entry in ordered]


def classify_exception(exc: BaseException) -> str:
    """unavailable for connectivity problems, failed otherwise."""
    if isinstance(exc, (requests.ConnectionError, requests.Timeout)):
        return "unavailable"
    return "failed"
