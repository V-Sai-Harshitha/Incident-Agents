from __future__ import annotations

import os
import subprocess
import sys
import traceback
from datetime import datetime, timezone
from typing import Any

from .sdk import make_event, make_incident_id


def _now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def check_python_module(module: str | None = None) -> dict[str, Any]:
    module = module or os.getenv(
        "TEMPORAL_WORKER_MODULE",
        "incident_agents.temporal.worker",
    )
    try:
        proc = subprocess.run(
            [sys.executable, "-c", f"import importlib; importlib.import_module({module!r})"],
            capture_output=True,
            text=True,
            timeout=float(os.getenv("WORKER_HEALTH_IMPORT_TIMEOUT", "10")),
            env=os.environ.copy(),
        )
        output = (proc.stdout or "") + (proc.stderr or "")
        if proc.returncode == 0:
            return {"status": "UP", "module": module, "output": output}
        return _failure(module, output, proc.returncode)
    except Exception:
        return _failure(module, traceback.format_exc(), -1)


def _failure(module: str, output: str, return_code: int) -> dict[str, Any]:
    lines = [line.strip() for line in output.splitlines() if line.strip()]
    message = lines[-1] if lines else "Worker process failed"
    error_type = None
    for line in reversed(lines):
        candidate = line.split(":", 1)[0].strip()
        if candidate.endswith(("Error", "Exception")):
            error_type = candidate
            break
    incident_timestamp = _now()
    return {
        "status": "DOWN",
        "module": module,
        "error_type": error_type,
        "error_message": message,
        "traceback": output,
        "return_code": return_code,
        "incident_event": make_event(
            incident_id=make_incident_id(
                "Temporal",
                incident_timestamp,
            ),
            incident_timestamp=incident_timestamp,
            source="worker-health",
            event_type="worker_health_failure",
            component="temporal-worker",
            severity="CRITICAL",
            message=message,
            metadata={"worker_module": module, "error_type": error_type, "return_code": return_code},
        ).model_dump(),
    }
