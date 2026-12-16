"""Stable failure fingerprints used to group repeated incidents."""

from __future__ import annotations

import hashlib
import re
from typing import Any

_VOLATILE = re.compile(
    r"0x[0-9a-f]+|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|\d+",
    re.IGNORECASE,
)


def _normalize(value: Any) -> str:
    text = str(value or "").strip().lower()
    return _VOLATILE.sub("#", text)


def incident_fingerprint(
    *,
    application_id: str | None,
    component: str | None,
    error_type: str | None,
    error_file: str | None,
    error_function: str | None,
    error_endpoint: str | None,
    incident_type: str | None,
    message: str | None,
) -> str:
    """Hash the parts of a failure that stay the same between occurrences.

    Line numbers, IDs, and other numbers are excluded so that the same defect
    produces the same fingerprint across requests and small code changes.
    """
    if error_type or error_file or error_function:
        parts = [error_type, error_file, error_function, error_endpoint]
    else:
        parts = [incident_type, message]
    material = "|".join(
        _normalize(part) for part in [application_id, component, *parts]
    )
    return hashlib.sha256(material.encode("utf-8")).hexdigest()
