import os
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

import requests


LOKI_URL = os.getenv(
    "LOKI_URL",
    "http://loki:3100",
).rstrip("/")

DEFAULT_TIMEOUT = float(
    os.getenv("LOKI_TIMEOUT", "20")
)


# ============================================================
# Timestamp Helpers
# ============================================================

def _to_nanoseconds(timestamp: datetime) -> int:
    if timestamp.tzinfo is None:

        timestamp = timestamp.replace(
            tzinfo=timezone.utc
        )

    timestamp = timestamp.astimezone(
        timezone.utc
    )

    return int(
        timestamp.timestamp() * 1_000_000_000
    )


def _format_loki_entry(
    value: List[str],
) -> str:
  
    timestamp_ns = int(value[0])

    timestamp = datetime.fromtimestamp(
        timestamp_ns / 1_000_000_000,
        tz=timezone.utc,
    )

    log_line = value[1]

    return (
        f"{timestamp.isoformat()} | "
        f"{log_line}"
    )


# ============================================================
# Loki Query
# ============================================================

def query(
    query: str,
    start: Optional[int] = None,
    end: Optional[int] = None,
    limit: int = 200,
    direction: str = "backward",
    timeout: Optional[float] = None,
) -> Dict[str, Any]:

    if not query:

        return {
            "status": "FAILED",
            "logs": [],
            "error": "Loki query cannot be empty",
        }

    # --------------------------------------------------------
    # Default window
    # --------------------------------------------------------

    if end is None:

        end = int(
            time.time() * 1_000_000_000
        )

    if start is None:

        start = (
            end
            - (10 * 60 * 1_000_000_000)
        )

    try:

        response = requests.get(
            f"{LOKI_URL}/loki/api/v1/query_range",
            params={
                "query": query,
                "start": start,
                "end": end,
                "limit": limit,
                "direction": direction,
            },
            timeout=timeout or DEFAULT_TIMEOUT,
        )

        response.raise_for_status()

        data = response.json()

        logs: List[str] = []

        for stream in (
            data.get("data", {})
            .get("result", [])
        ):

            for value in stream.get(
                "values",
                [],
            ):

                logs.append(
                    _format_loki_entry(value)
                )

        return {
            "status": "SUCCESS",
            "logs": logs,
            "error": None,
            "query": query,
            "start": start,
            "end": end,
        }

    except requests.RequestException as exc:

        return {
            "status": "FAILED",
            "logs": [],
            "error": str(exc),
            "query": query,
            "start": start,
            "end": end,
        }

    except ValueError as exc:

        return {
            "status": "FAILED",
            "logs": [],
            "error": (
                f"Invalid Loki JSON response: {exc}"
            ),
            "query": query,
            "start": start,
            "end": end,
        }

    except Exception as exc:

        return {
            "status": "FAILED",
            "logs": [],
            "error": str(exc),
            "query": query,
            "start": start,
            "end": end,
        }


def query_around_incident(
    query: str,
    incident_timestamp: datetime,
    before_seconds: int = 300,
    after_seconds: int = 120,
    limit: int = 200,
    timeout: Optional[float] = None,
) -> Dict[str, Any]:

    if incident_timestamp is None:

        return {
            "status": "FAILED",
            "logs": [],
            "error": (
                "incident_timestamp is required "
                "for incident-based log collection"
            ),
        }

    incident_ns = _to_nanoseconds(
        incident_timestamp
    )

    start = (
        incident_ns
        - before_seconds * 1_000_000_000
    )

    end = (
        incident_ns
        + after_seconds * 1_000_000_000
    )

    return query(
        query=query,
        start=start,
        end=end,
        limit=limit,
        direction="backward",
        timeout=timeout,
    )


# ============================================================
# Loki Health
# ============================================================

def health(
    timeout: Optional[float] = None,
) -> Dict[str, Any]:
    try:

        response = requests.get(
            f"{LOKI_URL}/ready",
            timeout=timeout or DEFAULT_TIMEOUT,
        )

        if response.status_code == 200:

            return {
                "status": "UP",
                "error": None,
            }

        return {
            "status": "DOWN",
            "error": (
                f"Loki returned HTTP "
                f"{response.status_code}"
            ),
        }

    except requests.RequestException as exc:

        return {
            "status": "DOWN",
            "error": str(exc),
        }

    except Exception as exc:

        return {
            "status": "DOWN",
            "error": str(exc),
        }