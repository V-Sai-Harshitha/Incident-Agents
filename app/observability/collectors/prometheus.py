import os
from typing import Any, Dict, Optional

import requests


PROMETHEUS_URL = os.getenv(
    "PROMETHEUS_URL",
    "http://prometheus:9090",
).rstrip("/")

DEFAULT_TIMEOUT = float(
    os.getenv("PROMETHEUS_TIMEOUT", "10")
)


# ============================================================
# Prometheus Client
# ============================================================

def query(
    metric: str,
    timeout: Optional[float] = None,
) -> Dict[str, Any]:
    if not metric:
        return {
            "status": "FAILED",
            "error": "Prometheus query cannot be empty",
        }

    try:

        response = requests.get(
            f"{PROMETHEUS_URL}/api/v1/query",
            params={
                "query": metric,
            },
            timeout=timeout or DEFAULT_TIMEOUT,
        )

        response.raise_for_status()

        data = response.json()

        if data.get("status") != "success":
            return {
                "status": "FAILED",
                "error": data.get(
                    "error",
                    "Prometheus query failed",
                ),
                "data": data,
            }

        return data

    except requests.RequestException as exc:

        return {
            "status": "FAILED",
            "error": str(exc),
        }

    except ValueError as exc:

        return {
            "status": "FAILED",
            "error": f"Invalid Prometheus JSON response: {exc}",
        }

    except Exception as exc:

        return {
            "status": "FAILED",
            "error": str(exc),
        }


def query_range(
    metric: str,
    start: float,
    end: float,
    step: str = "15s",
    timeout: Optional[float] = None,
) -> Dict[str, Any]:
   

    if not metric:
        return {
            "status": "FAILED",
            "error": "Prometheus query cannot be empty",
        }

    try:

        response = requests.get(
            f"{PROMETHEUS_URL}/api/v1/query_range",
            params={
                "query": metric,
                "start": start,
                "end": end,
                "step": step,
            },
            timeout=timeout or DEFAULT_TIMEOUT,
        )

        response.raise_for_status()

        data = response.json()

        if data.get("status") != "success":
            return {
                "status": "FAILED",
                "error": data.get(
                    "error",
                    "Prometheus range query failed",
                ),
                "data": data,
            }

        return data

    except requests.RequestException as exc:

        return {
            "status": "FAILED",
            "error": str(exc),
        }

    except ValueError as exc:

        return {
            "status": "FAILED",
            "error": f"Invalid Prometheus JSON response: {exc}",
        }

    except Exception as exc:

        return {
            "status": "FAILED",
            "error": str(exc),
        }


# ============================================================
# Prometheus Health
# ============================================================

def health(
    timeout: Optional[float] = None,
) -> Dict[str, Any]:
    try:

        response = requests.get(
            f"{PROMETHEUS_URL}/-/healthy",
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
                f"Prometheus returned HTTP "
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