"""Ship application logs to the Incident Platform (``POST /v1/logs``).

Logs are stored in the platform's Loki under your application's identity and
are attached as evidence to your incidents (matched by time and by
trace/request ID).

```python
import logging
from incident_mcp_client import IncidentLogHandler

logging.getLogger().addHandler(IncidentLogHandler(level=logging.WARNING))
```
"""

from __future__ import annotations

from datetime import datetime, timezone
import json
import logging
import queue
import ssl
import threading
import traceback
from typing import Any, Iterable, Mapping
import urllib.request
from urllib.parse import urlparse, urlunparse

from .client import ClientSettings
from .helpers import current_trace_id


def logs_url(server_url: str) -> str:
    """``https://host/mcp`` -> ``https://host/v1/logs``."""
    parsed = urlparse(server_url)
    return urlunparse((parsed.scheme, parsed.netloc, "/v1/logs", "", "", ""))


def _ssl_context(settings: ClientSettings) -> ssl.SSLContext | None:
    if not settings.server_url.startswith("https"):
        return None
    if settings.tls_verify is False:
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        return context
    if isinstance(settings.tls_verify, str):
        return ssl.create_default_context(cafile=settings.tls_verify)
    return ssl.create_default_context()


def send_logs(entries: Iterable[Mapping[str, Any]], settings: ClientSettings | None = None) -> int:
    """Send log entries synchronously. Returns the number accepted by the platform."""
    resolved = settings or ClientSettings.from_env()
    batch = [dict(entry) for entry in entries]
    if not batch:
        return 0
    request = urllib.request.Request(
        logs_url(resolved.server_url),
        data=json.dumps({"logs": batch}, default=str).encode("utf-8"),
        method="POST",
        headers={
            "Content-Type": "application/json",
            **({"Authorization": f"Bearer {resolved.auth_token}"} if resolved.auth_token else {}),
        },
    )
    with urllib.request.urlopen(
        request,
        timeout=min(resolved.timeout, 30),
        context=_ssl_context(resolved),
    ) as response:
        return int(json.loads(response.read() or b"{}").get("accepted", 0))


def record_to_entry(record: logging.LogRecord, formatter: logging.Formatter | None = None) -> dict[str, Any]:
    message = record.getMessage()
    entry: dict[str, Any] = {
        "timestamp": datetime.fromtimestamp(record.created, tz=timezone.utc).isoformat(),
        "level": record.levelname.lower(),
        "message": message,
        "logger": record.name,
        "attributes": {"module": record.module, "function": record.funcName, "line": record.lineno},
    }
    for key in ("trace_id", "request_id", "correlation_id"):
        value = getattr(record, key, None)
        if value:
            entry[key] = str(value)
    entry.setdefault("trace_id", current_trace_id())
    if entry["trace_id"] is None:
        entry.pop("trace_id")
    if record.exc_info and record.exc_info[1] is not None:
        exc = record.exc_info[1]
        frame = traceback.extract_tb(exc.__traceback__)[-1] if exc.__traceback__ else None
        entry["error"] = {
            "type": type(exc).__name__,
            "message": str(exc),
            "file": frame.filename if frame else None,
            "line": frame.lineno if frame else None,
            "function": frame.name if frame else None,
        }
        entry["message"] = f"{message}\n{''.join(traceback.format_exception(*record.exc_info))}"
    labels = getattr(record, "incident_labels", None)
    if isinstance(labels, dict):
        entry["labels"] = labels
    return entry


class IncidentLogHandler(logging.Handler):
    """Batching ``logging`` handler that ships records in a background thread.

    Delivery problems never raise into the application; dropped batches are
    counted in ``dropped``.
    """

    def __init__(
        self,
        settings: ClientSettings | None = None,
        *,
        level: int = logging.INFO,
        labels: Mapping[str, str] | None = None,
        batch_size: int = 100,
        flush_interval: float = 2.0,
        max_queue: int = 10_000,
    ) -> None:
        super().__init__(level=level)
        self.settings = settings or ClientSettings.from_env()
        self.labels = dict(labels or {})
        self.batch_size = batch_size
        self.flush_interval = flush_interval
        self.dropped = 0
        self._queue: queue.Queue[dict[str, Any]] = queue.Queue(maxsize=max_queue)
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, name="incident-log-handler", daemon=True)
        self._thread.start()

    def emit(self, record: logging.LogRecord) -> None:
        if record.name.startswith(("urllib3", "httpx", "incident_mcp_client")):
            return
        try:
            entry = record_to_entry(record)
            if self.labels:
                entry["labels"] = {**self.labels, **entry.get("labels", {})}
            self._queue.put_nowait(entry)
        except queue.Full:
            self.dropped += 1
        except Exception:
            self.handleError(record)

    def _drain(self) -> list[dict[str, Any]]:
        batch: list[dict[str, Any]] = []
        while len(batch) < self.batch_size:
            try:
                batch.append(self._queue.get_nowait())
            except queue.Empty:
                break
        return batch

    def _run(self) -> None:
        while not self._stop.is_set():
            self._stop.wait(self.flush_interval)
            self.flush()

    def flush(self) -> None:
        while True:
            batch = self._drain()
            if not batch:
                return
            try:
                send_logs(batch, self.settings)
            except Exception:
                self.dropped += len(batch)
                return

    def close(self) -> None:
        self._stop.set()
        self.flush()
        super().close()
