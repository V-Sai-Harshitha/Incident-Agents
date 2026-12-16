"""Incident report storage shared by the MCP server, worker, and operator API.

Two backends are supported:

- ``FileReportRepository`` stores ``<report_dir>/<incident_id>.json`` (default).
- ``SQLReportRepository`` stores reports in a SQL table (MySQL in production).
  Enabled with ``INCIDENT_REPORT_STORE=mysql`` or ``INCIDENT_REPORT_DATABASE_URL``.
  JSON files are still written as a backup copy unless
  ``INCIDENT_REPORT_JSON_BACKUP=false``.

Every write checks ownership: a report owned by one application can never be
replaced by a report owned by another application.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
import os
import re
import tempfile
import threading
from pathlib import Path
from typing import Any, Iterable, Protocol

from incident_agents.app_identity import (
    ApplicationIdentity,
    assert_can_access_report,
    infer_application_id,
    require_application,
)
from incident_agents.config import AgentConfig
from incident_agents.database import platform_database_url
from incident_agents.models import IncidentReport

_SAFE_ID = re.compile(r"^INC-[A-Za-z0-9._-]+$")


class ReportOwnershipError(PermissionError):
    """Raised when a write would replace a report owned by another application."""


# ============================================================
# HELPERS
# ============================================================


def _validate_incident_id(incident_id: str) -> None:
    if not _SAFE_ID.match(incident_id):
        raise ValueError("incident_id must match INC-… and use safe characters only")


def _parse_timestamp(value: Any) -> datetime | None:
    if value is None:
        return None
    if isinstance(value, datetime):
        parsed = value
    else:
        text = str(value).strip()
        if not text:
            return None
        try:
            parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
        except ValueError:
            return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _owner(payload: dict[str, Any]) -> str | None:
    incident_id = str(payload.get("incident_id") or "")
    explicit = payload.get("application_id")
    return infer_application_id(
        incident_id=incident_id,
        application_id=str(explicit).strip() if explicit else None,
        source=str(payload.get("source") or "") or None,
    )


def _summary(payload: dict[str, Any], application_id: str | None) -> dict[str, Any]:
    summary = str(payload.get("summary") or "")
    incident_id = str(payload.get("incident_id") or "")
    return {
        "incident_id": incident_id,
        "status": payload.get("status"),
        "summary": summary or None,
        "title": summary or incident_id,
        "source": str(payload.get("source") or ""),
        "application_id": application_id,
        "component": payload.get("component"),
        "severity": payload.get("severity"),
        "confidence": payload.get("confidence"),
        "incident_type": payload.get("incident_type"),
        "error_type": payload.get("error_type"),
        "generated_at": payload.get("generated_at") or payload.get("incident_timestamp"),
        "root_cause": payload.get("root_cause"),
        "fingerprint": payload.get("fingerprint"),
        "occurrence_count": payload.get("occurrence_count") or 1,
    }


class ReportFilters:
    def __init__(
        self,
        *,
        source: str | None = None,
        incident_id_prefix: str | None = None,
        status: str | None = None,
        severity: str | None = None,
        incident_type: str | None = None,
        application_id: str | None = None,
        search: str | None = None,
        created_after: str | None = None,
        created_before: str | None = None,
        fingerprint: str | None = None,
    ) -> None:
        self.source = (source or "").strip().lower() or None
        self.prefix = (incident_id_prefix or "").strip() or None
        self.status = (status or "").strip().upper() or None
        self.severity = (severity or "").strip().upper() or None
        self.incident_type = (incident_type or "").strip().lower() or None
        self.application_id = (application_id or "").strip() or None
        self.search = (search or "").strip().lower() or None
        self.after = _parse_timestamp(created_after)
        self.before = _parse_timestamp(created_before)
        self.fingerprint = (fingerprint or "").strip() or None

    def matches(self, payload: dict[str, Any], owner: str | None) -> bool:
        incident_id = str(payload.get("incident_id") or "")
        if self.application_id and owner != self.application_id:
            return False
        if self.prefix and not incident_id.startswith(self.prefix):
            return False
        if self.source and str(payload.get("source") or "").lower() != self.source:
            return False
        if self.status and str(payload.get("status") or "").upper() != self.status:
            return False
        if self.severity and str(payload.get("severity") or "").upper() != self.severity:
            return False
        if self.incident_type and str(payload.get("incident_type") or "").lower() != self.incident_type:
            return False
        if self.fingerprint and payload.get("fingerprint") != self.fingerprint:
            return False
        generated = _parse_timestamp(payload.get("generated_at") or payload.get("incident_timestamp"))
        if self.after and (generated is None or generated < self.after):
            return False
        if self.before and (generated is None or generated > self.before):
            return False
        if self.search:
            haystack = " ".join(
                str(payload.get(key) or "").lower()
                for key in ("incident_id", "summary", "root_cause", "component")
            )
            if self.search not in haystack:
                return False
        return True


# ============================================================
# REPOSITORIES
# ============================================================


class ReportRepository(Protocol):
    def load(self, incident_id: str) -> dict[str, Any] | None: ...

    def write(self, payload: dict[str, Any], application_id: str | None) -> str: ...

    def iter_payloads(
        self,
        filters: ReportFilters,
        caller: ApplicationIdentity | None,
    ) -> Iterable[tuple[dict[str, Any], str | None]]: ...


class FileReportRepository:
    def __init__(self, config: AgentConfig) -> None:
        self.directory = Path(config.report_dir)

    def _path(self, incident_id: str) -> Path:
        return self.directory / f"{incident_id}.json"

    def load(self, incident_id: str) -> dict[str, Any] | None:
        path = self._path(incident_id)
        if not path.is_file():
            return None
        return _load_json(path)

    def write(self, payload: dict[str, Any], application_id: str | None) -> str:
        self.directory.mkdir(parents=True, exist_ok=True)
        incident_id = str(payload["incident_id"])
        path = self._path(incident_id)
        content = json.dumps(payload, indent=2, default=str)
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=self.directory,
            prefix=f".{incident_id}.",
            suffix=".tmp",
            delete=False,
        ) as temporary:
            temporary.write(content)
            temporary.flush()
            os.fsync(temporary.fileno())
            temporary_path = temporary.name
        os.replace(temporary_path, path)
        # Keep reports readable by the host user after writing from a container.
        os.chmod(path, 0o644)
        return str(path)

    def iter_payloads(
        self,
        filters: ReportFilters,
        caller: ApplicationIdentity | None,
    ) -> Iterable[tuple[dict[str, Any], str | None]]:
        if not self.directory.is_dir():
            return
        files = sorted(
            self.directory.glob("INC-*.json"),
            key=lambda path: path.stat().st_mtime,
            reverse=True,
        )
        for path in files:
            payload = _load_json(path)
            if payload is None:
                continue
            payload.setdefault("incident_id", path.stem)
            owner = _owner(payload)
            if not _caller_can_read(caller, payload, owner):
                continue
            if filters.matches(payload, owner):
                yield payload, owner


def _load_json(path: Path) -> dict[str, Any] | None:
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, UnicodeError):
        return None
    return payload if isinstance(payload, dict) else None


def _caller_can_read(
    caller: ApplicationIdentity | None,
    payload: dict[str, Any],
    owner: str | None,
) -> bool:
    if caller is None or caller.access_all:
        return True
    try:
        assert_can_access_report(
            incident_id=str(payload.get("incident_id") or ""),
            application_id=owner,
            source=str(payload.get("source") or ""),
            application=caller,
        )
    except PermissionError:
        return False
    return True


_ENGINES: dict[str, Any] = {}
_ENGINE_LOCK = threading.Lock()


def _database_url(config: AgentConfig) -> str | None:
    return platform_database_url(config)


class SQLReportRepository:
    """Report storage in a SQL table, created on first use."""

    def __init__(self, url: str) -> None:
        from sqlalchemy import (
            Column,
            DateTime,
            Integer,
            MetaData,
            String,
            Table,
            Text,
            create_engine,
        )
        from sqlalchemy.dialects.mysql import LONGTEXT

        with _ENGINE_LOCK:
            cached = _ENGINES.get(url)
            if cached is None:
                metadata = MetaData()
                table = Table(
                    "incident_reports",
                    metadata,
                    Column("incident_id", String(200), primary_key=True),
                    Column("application_id", String(120), index=True),
                    Column("status", String(64), index=True),
                    Column("severity", String(32)),
                    Column("incident_type", String(255)),
                    Column("category", String(64)),
                    Column("source", String(255)),
                    Column("component", String(255)),
                    Column("summary", Text),
                    Column("root_cause", Text),
                    Column("error_type", String(255)),
                    Column("confidence", String(32)),
                    Column("fingerprint", String(64), index=True),
                    Column("occurrence_count", Integer, nullable=False, default=1),
                    Column("workflow_id", String(255)),
                    Column("generated_at", DateTime, index=True),
                    Column("updated_at", DateTime, index=True),
                    Column("report", Text().with_variant(LONGTEXT(), "mysql"), nullable=False),
                )
                engine = create_engine(url, pool_pre_ping=True, future=True)
                metadata.create_all(engine, checkfirst=True)
                cached = (engine, table)
                _ENGINES[url] = cached
        self.engine, self.table = cached

    @staticmethod
    def _naive(value: datetime | None) -> datetime | None:
        return value.replace(tzinfo=None) if value is not None else None

    def load(self, incident_id: str) -> dict[str, Any] | None:
        from sqlalchemy import select

        with self.engine.connect() as connection:
            row = connection.execute(
                select(self.table.c.report).where(self.table.c.incident_id == incident_id)
            ).first()
        if row is None:
            return None
        try:
            payload = json.loads(row[0])
        except (TypeError, json.JSONDecodeError):
            return None
        return payload if isinstance(payload, dict) else None

    def _row(self, payload: dict[str, Any], application_id: str | None) -> dict[str, Any]:
        def text(key: str, limit: int) -> str | None:
            value = payload.get(key)
            return str(value)[:limit] if value not in (None, "") else None

        return {
            "incident_id": str(payload["incident_id"]),
            "application_id": application_id,
            "status": text("status", 64),
            "severity": text("severity", 32),
            "incident_type": text("incident_type", 255),
            "category": text("category", 64),
            "source": text("source", 255),
            "component": text("component", 255),
            "summary": payload.get("summary") or None,
            "root_cause": payload.get("root_cause") or None,
            "error_type": text("error_type", 255),
            "confidence": text("confidence", 32),
            "fingerprint": text("fingerprint", 64),
            "occurrence_count": int(payload.get("occurrence_count") or 1),
            "workflow_id": text("workflow_id", 255),
            "generated_at": self._naive(
                _parse_timestamp(payload.get("generated_at") or payload.get("incident_timestamp"))
            ),
            "updated_at": datetime.now(timezone.utc).replace(tzinfo=None),
            "report": json.dumps(payload, default=str),
        }

    def write(self, payload: dict[str, Any], application_id: str | None) -> str:
        from sqlalchemy import select

        row = self._row(payload, application_id)
        with self.engine.begin() as connection:
            exists = connection.execute(
                select(self.table.c.incident_id).where(
                    self.table.c.incident_id == row["incident_id"]
                )
            ).first()
            if exists is None:
                connection.execute(self.table.insert().values(**row))
            else:
                connection.execute(
                    self.table.update()
                    .where(self.table.c.incident_id == row["incident_id"])
                    .values(**row)
                )
        return f"sql:incident_reports/{row['incident_id']}"

    def insert_if_missing(self, payload: dict[str, Any], application_id: str | None) -> bool:
        from sqlalchemy import select

        row = self._row(payload, application_id)
        with self.engine.begin() as connection:
            exists = connection.execute(
                select(self.table.c.incident_id).where(
                    self.table.c.incident_id == row["incident_id"]
                )
            ).first()
            if exists is not None:
                return False
            connection.execute(self.table.insert().values(**row))
        return True

    def iter_payloads(
        self,
        filters: ReportFilters,
        caller: ApplicationIdentity | None,
        batch_size: int = 200,
    ) -> Iterable[tuple[dict[str, Any], str | None]]:
        from sqlalchemy import and_, func, or_, select

        table = self.table
        conditions = []
        if caller is not None and not caller.access_all:
            ownership = [table.c.application_id == caller.id]
            if caller.incident_id_prefix:
                ownership.append(
                    and_(
                        table.c.application_id.is_(None),
                        table.c.incident_id.startswith(caller.incident_id_prefix, autoescape=True),
                    )
                )
            conditions.append(or_(*ownership))
        if filters.application_id:
            conditions.append(table.c.application_id == filters.application_id)
        if filters.prefix:
            conditions.append(table.c.incident_id.startswith(filters.prefix, autoescape=True))
        if filters.status:
            conditions.append(func.upper(table.c.status) == filters.status)
        if filters.severity:
            conditions.append(func.upper(table.c.severity) == filters.severity)
        if filters.incident_type:
            conditions.append(func.lower(table.c.incident_type) == filters.incident_type)
        if filters.source:
            conditions.append(func.lower(table.c.source) == filters.source)
        if filters.fingerprint:
            conditions.append(table.c.fingerprint == filters.fingerprint)
        if filters.after:
            conditions.append(table.c.generated_at >= self._naive(filters.after))
        if filters.before:
            conditions.append(table.c.generated_at <= self._naive(filters.before))
        if filters.search:
            pattern = f"%{filters.search}%"
            conditions.append(
                or_(
                    func.lower(table.c.incident_id).like(pattern),
                    func.lower(table.c.summary).like(pattern),
                    func.lower(table.c.root_cause).like(pattern),
                    func.lower(table.c.component).like(pattern),
                )
            )
        query = (
            select(table.c.report, table.c.application_id)
            .where(and_(*conditions))
            .order_by(table.c.updated_at.desc(), table.c.incident_id)
        )
        offset = 0
        while True:
            with self.engine.connect() as connection:
                rows = connection.execute(query.limit(batch_size).offset(offset)).all()
            if not rows:
                return
            for report_text, owner in rows:
                try:
                    payload = json.loads(report_text)
                except (TypeError, json.JSONDecodeError):
                    continue
                if isinstance(payload, dict):
                    yield payload, owner or _owner(payload)
            if len(rows) < batch_size:
                return
            offset += batch_size


def get_repository(config: AgentConfig | None = None) -> ReportRepository:
    settings = config or AgentConfig()
    url = _database_url(settings)
    if url:
        return SQLReportRepository(url)
    return FileReportRepository(settings)


def report_directory(config: AgentConfig | None = None) -> Path:
    settings = config or AgentConfig()
    path = Path(settings.report_dir)
    path.mkdir(parents=True, exist_ok=True)
    return path


# ============================================================
# PUBLIC API
# ============================================================


def save_report(
    report: IncidentReport | dict[str, Any],
    config: AgentConfig | None = None,
) -> str:
    """Persist a report, refusing to overwrite a report owned by another application."""
    settings = config or AgentConfig()
    payload = (
        report.model_dump(mode="json")
        if isinstance(report, IncidentReport)
        else json.loads(json.dumps(report, default=str))
    )
    incident_id = str(payload.get("incident_id") or "")
    _validate_incident_id(incident_id)
    repository = get_repository(settings)

    existing = repository.load(incident_id)
    new_owner = _owner(payload)
    if existing is not None:
        existing_owner = _owner(existing)
        if existing_owner and new_owner and existing_owner != new_owner:
            raise ReportOwnershipError(
                f"Incident {incident_id} belongs to another application"
            )
        new_owner = new_owner or existing_owner
    if new_owner and not payload.get("application_id"):
        payload["application_id"] = new_owner

    location = repository.write(payload, new_owner)
    if isinstance(repository, SQLReportRepository) and settings.report_json_backup:
        try:
            FileReportRepository(settings).write(payload, new_owner)
        except OSError:
            pass
    return location


def get_report(
    incident_id: str,
    config: AgentConfig | None = None,
    *,
    application: ApplicationIdentity | None = None,
    enforce_authorization: bool = True,
) -> IncidentReport | None:
    _validate_incident_id(incident_id)
    payload = get_repository(config).load(incident_id)
    if payload is None:
        return None
    report = IncidentReport.model_validate(payload)
    if report.application_id is None:
        report.application_id = infer_application_id(
            incident_id=report.incident_id,
            source=report.source,
        )
    if enforce_authorization:
        assert_can_access_report(
            incident_id=report.incident_id,
            application_id=report.application_id,
            source=report.source,
            application=application,
        )
    return report


def get_report_payload(
    incident_id: str,
    config: AgentConfig | None = None,
) -> dict[str, Any] | None:
    """Unscoped raw report access for trusted platform components (operator API)."""
    try:
        _validate_incident_id(incident_id)
    except ValueError:
        return None
    return get_repository(config).load(incident_id)


def iter_report_payloads(
    *,
    limit: int = 100,
    config: AgentConfig | None = None,
) -> list[dict[str, Any]]:
    """Unscoped raw report listing for trusted platform components (operator API)."""
    items: list[dict[str, Any]] = []
    for payload, _owner_id in get_repository(config).iter_payloads(ReportFilters(), None):
        items.append(payload)
        if len(items) >= limit:
            break
    return items


def list_reports(
    *,
    limit: int = 50,
    offset: int = 0,
    source: str | None = None,
    incident_id_prefix: str | None = None,
    status: str | None = None,
    severity: str | None = None,
    incident_type: str | None = None,
    application_id: str | None = None,
    search: str | None = None,
    created_after: str | None = None,
    created_before: str | None = None,
    fingerprint: str | None = None,
    config: AgentConfig | None = None,
    application: ApplicationIdentity | None = None,
    enforce_authorization: bool = True,
) -> list[dict[str, Any]]:
    limit = max(1, min(int(limit), 200))
    offset = max(0, int(offset))
    caller = application or (require_application() if enforce_authorization else None)
    if not enforce_authorization:
        caller = None
    if caller is not None and not caller.access_all and application_id and application_id != caller.id:
        return []
    filters = ReportFilters(
        source=source,
        incident_id_prefix=incident_id_prefix,
        status=status,
        severity=severity,
        incident_type=incident_type,
        application_id=application_id,
        search=search,
        created_after=created_after,
        created_before=created_before,
        fingerprint=fingerprint,
    )
    items: list[dict[str, Any]] = []
    skipped = 0
    for payload, owner in get_repository(config).iter_payloads(filters, caller):
        if skipped < offset:
            skipped += 1
            continue
        items.append(_summary(payload, owner))
        if len(items) >= limit:
            break
    return items


def find_recent_duplicate(
    *,
    application_id: str,
    fingerprint: str,
    exclude_incident_id: str,
    window_seconds: int,
    config: AgentConfig | None = None,
) -> IncidentReport | None:
    """Most recent report from the same application with the same failure fingerprint."""
    if window_seconds <= 0 or not fingerprint:
        return None
    since = datetime.now(timezone.utc) - timedelta(seconds=window_seconds)
    filters = ReportFilters(
        application_id=application_id,
        fingerprint=fingerprint,
        created_after=since.isoformat(),
    )
    for payload, _owner_id in get_repository(config).iter_payloads(filters, None):
        if payload.get("incident_id") == exclude_incident_id:
            continue
        return IncidentReport.model_validate(payload)
    return None


def import_json_reports(config: AgentConfig | None = None) -> dict[str, int]:
    """Copy ``<report_dir>/INC-*.json`` into the SQL store, skipping reports already present."""
    settings = config or AgentConfig()
    repository = get_repository(settings)
    if not isinstance(repository, SQLReportRepository):
        return {"imported": 0, "skipped": 0, "invalid": 0}
    counts = {"imported": 0, "skipped": 0, "invalid": 0}
    directory = Path(settings.report_dir)
    if not directory.is_dir():
        return counts
    for path in sorted(directory.glob("INC-*.json")):
        payload = _load_json(path)
        if payload is None or not _SAFE_ID.match(str(payload.get("incident_id") or "")):
            counts["invalid"] += 1
            continue
        try:
            IncidentReport.model_validate(payload)
        except ValueError:
            counts["invalid"] += 1
            continue
        owner = _owner(payload)
        if owner and not payload.get("application_id"):
            payload["application_id"] = owner
        if repository.insert_if_missing(payload, owner):
            counts["imported"] += 1
        else:
            counts["skipped"] += 1
    return counts


def status_phase(status: str | None) -> str:
    normalized = (status or "").upper()
    mapping = {
        "SUBMITTED": "analysis_in_progress",
        "ANALYZING": "analysis_in_progress",
        "NEW": "analysis_in_progress",
        "PENDING_APPROVAL": "awaiting_human_approval",
        "APPROVED": "approved",
        "REJECTED": "rejected",
        "EXPIRED": "approval_expired",
        "EXECUTING": "recovery_executing",
        "EXECUTION_SUCCEEDED": "recovery_executing",
        "EXECUTION_FAILED": "recovery_failed",
        "APPROVED_BUT_NOT_EXECUTABLE": "recovery_failed",
        "VERIFYING": "recovery_executing",
        "VERIFICATION_FAILED": "recovery_failed",
        "RESOLVED": "recovery_verified",
        "COMPLETED": "analysis_completed",
        "OPEN": "analysis_completed",
    }
    if normalized in mapping:
        return mapping[normalized]
    if not normalized:
        return "unknown"
    return "analysis_completed"


def get_incident_status_view(
    incident_id: str,
    config: AgentConfig | None = None,
    *,
    application: ApplicationIdentity | None = None,
) -> dict[str, Any] | None:
    report = get_report(
        incident_id,
        config=config,
        application=application,
        enforce_authorization=True,
    )
    if report is None:
        return None
    approval_status = None
    if report.approval is not None:
        approval_status = report.approval.status
    verification_status = None
    if report.verification_result is not None:
        verification_status = report.verification_result.status
    return {
        "incident_id": report.incident_id,
        "status": report.status,
        "application_id": report.application_id,
        "workflow_id": report.workflow_id,
        "approval_status": approval_status,
        "execution_status": report.execution_status,
        "verification_status": verification_status,
        "generated_at": report.generated_at,
        "updated_at": report.generated_at,
        "phase": status_phase(report.status),
        "occurrence_count": report.occurrence_count,
        "duplicate_incident_ids": list(report.duplicate_incident_ids),
    }
