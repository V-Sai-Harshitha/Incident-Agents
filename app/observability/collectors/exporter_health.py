import os
from typing import Any, Dict, Optional

import requests


# ============================================================
# Configuration
# ============================================================

MYSQL_EXPORTER_URL = os.getenv(
    "MYSQL_EXPORTER_URL",
    "http://mysqld-exporter:9104",
).rstrip("/")

DEFAULT_TIMEOUT = float(
    os.getenv("MYSQL_EXPORTER_TIMEOUT", "5")
)


# ============================================================
# MySQL Exporter Health
# ============================================================

def mysql_exporter_status(
    timeout: Optional[float] = None,
) -> str:
    
    try:

        response = requests.get(
            f"{MYSQL_EXPORTER_URL}/metrics",
            timeout=timeout or DEFAULT_TIMEOUT,
        )

        if response.status_code == 200:
            return "UP"

        return "DOWN"

    except requests.RequestException:

        return "DOWN"

    except Exception:

        return "DOWN"


def mysql_exporter_health(
    timeout: Optional[float] = None,
) -> Dict[str, Any]:
    
    try:

        response = requests.get(
            f"{MYSQL_EXPORTER_URL}/metrics",
            timeout=timeout or DEFAULT_TIMEOUT,
        )

        if response.status_code == 200:

            return {
                "status": "UP",
                "http_status": response.status_code,
                "error": None,
            }

        return {
            "status": "DOWN",
            "http_status": response.status_code,
            "error": (
                f"MySQL exporter returned HTTP "
                f"{response.status_code}"
            ),
        }

    except requests.RequestException as exc:

        return {
            "status": "DOWN",
            "http_status": None,
            "error": str(exc),
        }

    except Exception as exc:

        return {
            "status": "DOWN",
            "http_status": None,
            "error": str(exc),
        }