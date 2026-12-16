from __future__ import annotations

import json
import os
from pathlib import Path
import re
from datetime import datetime, timedelta, timezone
from typing import Any

from .adapters.loki import LokiAdapter
from .adapters.prometheus import PrometheusAdapter
from .collection_status import CollectionTracker, classify_exception
from .config import AgentConfig
from .models import IncidentEvent, RawEvidence


class RepositoryEvidenceCollector:
    _EXCLUDED_DIRECTORIES = {
        ".git",
        ".hg",
        ".svn",
        ".venv",
        "venv",
        "node_modules",
        "dist",
        "build",
        "target",
        "__pycache__",
    }
    _SOURCE_SUFFIXES = {
        ".py",
        ".pyi",
        ".js",
        ".jsx",
        ".ts",
        ".tsx",
        ".java",
        ".go",
        ".cs",
        ".rb",
        ".php",
        ".rs",
        ".kt",
        ".scala",
        ".sql",
        ".graphql",
        ".proto",
        ".yaml",
        ".yml",
        ".json",
        ".toml",
        ".xml",
        ".gradle",
        ".properties",
    }
    _DECLARATION_PATTERN = re.compile(
        r"\b(class|def|function|interface|type|struct|enum|func|record|trait|module)\b"
    )
    _SENSITIVE_PATTERN = re.compile(
        r"(?i)(password|secret|token|api[_-]?key|credential)(\s*[:=]\s*)([^\s,;]+)"
    )

    def __init__(self, config: AgentConfig):
        self.config = config

    def _roots(self) -> list[Path]:
        configured = [
            Path(value).expanduser()
            for value in self.config.source_roots.split(os.pathsep)
            if value.strip()
        ]
        candidates = configured or [Path.cwd(), Path("/app")]
        roots: list[Path] = []
        for candidate in candidates:
            try:
                resolved = candidate.resolve()
                if resolved.is_dir() and resolved not in roots:
                    roots.append(resolved)
            except OSError:
                continue
        return roots

    @classmethod
    def _redact(cls, value: str) -> str:
        return cls._SENSITIVE_PATTERN.sub(r"\1\2<redacted>", value)

    def _resolve(self, value: str, roots: list[Path]) -> Path | None:
        candidates = [Path(value)]
        if value.startswith("/app/"):
            candidates.append(Path(value.removeprefix("/app/")))
        for root in roots:
            candidates.append(root / value.lstrip("/"))
            if value.startswith("/app/"):
                candidates.append(root / value.removeprefix("/app/"))
        for candidate in candidates:
            try:
                resolved = candidate.resolve()
                if (
                    resolved.is_file()
                    and resolved.suffix.lower() in self._SOURCE_SUFFIXES
                    and any(resolved.is_relative_to(root) for root in roots)
                ):
                    return resolved
            except OSError:
                continue
        return None

    @staticmethod
    def _error_metadata(
        event: IncidentEvent,
        items: list[RawEvidence],
    ) -> list[dict[str, Any]]:
        values: list[dict[str, Any]] = []
        event_error = (event.metadata or {}).get("error")
        if isinstance(event_error, dict):
            values.append(event_error)
        for item in items:
            error = (item.metadata or {}).get("error")
            if isinstance(error, dict):
                values.append(error)
        return values

    @staticmethod
    def _symbols(errors: list[dict[str, Any]]) -> list[str]:
        symbols: list[str] = []
        for error in errors:
            function = error.get("function")
            if function:
                symbols.append(str(function).strip())
            code = str(error.get("code") or "")
            symbols.extend(
                token
                for token in re.findall(r"[A-Za-z_$][A-Za-z0-9_$]{2,}", code)
                if token not in {"return", "raise", "throw", "await", "async", "self", "this"}
            )
            message = str(error.get("message") or "")
            quoted = re.findall(r"['\"`]([A-Za-z_$][A-Za-z0-9_.$-]{2,})['\"`]", message)
            declared_types = re.findall(r"\b[A-Z][A-Za-z0-9_$]{2,}\b", message)
            symbols.extend([*quoted, *declared_types])
        return list(dict.fromkeys(symbol for symbol in symbols if symbol))[:12]

    def _source_item(
        self,
        event: IncidentEvent,
        path: Path,
        line: int | None,
        role: str,
        matched_symbols: list[str] | None = None,
    ) -> RawEvidence | None:
        try:
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeError):
            return None
        lines = text.splitlines()
        if line is not None:
            start = max(0, line - 16)
            end = min(len(lines), line + 15)
        else:
            start = 0
            end = min(len(lines), 80)
        content = "\n".join(
            f"{index + 1}: {lines[index]}"
            for index in range(start, end)
        )[: self.config.source_max_chars]
        return RawEvidence(
            source="repository",
            timestamp=event.incident_timestamp,
            message=self._redact(content),
            component=event.component,
            kind="source_code",
            metadata={
                "artifact_role": role,
                "path": str(path),
                "line": line,
                "start_line": start + 1,
                "end_line": end,
                "matched_symbols": matched_symbols or [],
            },
        )

    def _related_items(
        self,
        event: IncidentEvent,
        roots: list[Path],
        source_paths: set[Path],
        symbols: list[str],
    ) -> list[RawEvidence]:
        if not symbols:
            return []
        candidates: list[tuple[int, Path, int, list[str], str]] = []
        scanned = 0
        scan_complete = False
        for root in roots:
            if scan_complete:
                break
            for directory, names, files in os.walk(root):
                names[:] = [
                    name
                    for name in names
                    if name not in self._EXCLUDED_DIRECTORIES and not name.startswith(".")
                ]
                for filename in files:
                    scanned += 1
                    if scanned > self.config.source_scan_max_files:
                        scan_complete = True
                        break
                    path = Path(directory) / filename
                    if path in source_paths or path.suffix.lower() not in self._SOURCE_SUFFIXES:
                        continue
                    try:
                        if path.stat().st_size > self.config.source_max_chars * 8:
                            continue
                        lines = path.read_text(encoding="utf-8").splitlines()
                    except (OSError, UnicodeError):
                        continue
                    matches = [
                        (index, [symbol for symbol in symbols if symbol in line])
                        for index, line in enumerate(lines)
                        if any(symbol in line for symbol in symbols)
                    ]
                    if not matches:
                        continue
                    declaration = next(
                        (
                            match
                            for match in matches
                            if self._DECLARATION_PATTERN.search(lines[match[0]])
                        ),
                        None,
                    )
                    index, matched = declaration or max(
                        matches,
                        key=lambda match: len(set(match[1])),
                    )
                    lowered_parts = {part.lower() for part in path.parts}
                    role = (
                        "test"
                        if "test" in lowered_parts
                        or "tests" in lowered_parts
                        or "spec" in lowered_parts
                        or path.stem.lower().startswith(("test_", "spec_"))
                        else "related_definition"
                    )
                    score = len(set(matched)) * 2
                    if declaration is not None:
                        score += 8
                    if symbols[0] in matched:
                        score += 4
                    if role == "test":
                        score += 2
                    candidates.append((score, path, index + 1, matched, role))
                if scan_complete:
                    break
        limit = max(0, self.config.source_max_files - len(source_paths))
        results: list[RawEvidence] = []
        for _, path, line, matched, role in sorted(
            candidates,
            key=lambda candidate: (-candidate[0], str(candidate[1])),
        )[:limit]:
            item = self._source_item(event, path, line, role, matched)
            if item is not None:
                results.append(item)
        return results

    def collect(
        self,
        event: IncidentEvent,
        items: list[RawEvidence],
    ) -> list[RawEvidence]:
        roots = self._roots()
        if not roots:
            return []
        errors = self._error_metadata(event, items)
        locations: list[tuple[str, int | None]] = []
        for error in errors:
            file_value = error.get("file")
            if not file_value:
                continue
            try:
                line = int(error["line"]) if error.get("line") is not None else None
            except (TypeError, ValueError):
                line = None
            locations.append((str(file_value), line))
        source_paths: set[Path] = set()
        evidence: list[RawEvidence] = []
        for value, line in locations:
            path = self._resolve(value, roots)
            if path is None or path in source_paths:
                continue
            source_paths.add(path)
            item = self._source_item(event, path, line, "failing_source")
            if item is not None:
                evidence.append(item)
            if len(evidence) >= self.config.source_max_files:
                return evidence
        related_roots = roots
        if not self.config.source_roots and source_paths:
            inferred_roots: list[Path] = []
            for root in roots:
                for source_path in source_paths:
                    try:
                        relative = source_path.relative_to(root)
                    except ValueError:
                        continue
                    inferred = root / relative.parts[0] if len(relative.parts) > 1 else root
                    if inferred.is_dir() and inferred not in inferred_roots:
                        inferred_roots.append(inferred)
            if inferred_roots:
                related_roots = inferred_roots
        evidence.extend(
            self._related_items(
                event,
                related_roots,
                source_paths,
                self._symbols(errors),
            )
        )
        return evidence[: self.config.source_max_files]


class EvidenceCollector:

    def __init__(
        self,
        config: AgentConfig | None = None,
    ):
        self.config = config or AgentConfig()

        self.loki = LokiAdapter(
            url=self.config.loki_url
        )

        self.prometheus = PrometheusAdapter(
            url=self.config.prometheus_url
        )

        self.repository = RepositoryEvidenceCollector(
            self.config
        )

    def collect_repository_evidence(
        self,
        event: IncidentEvent,
        items: list[RawEvidence],
    ) -> list[RawEvidence]:
        return self.repository.collect(event, items)

    def collect_trace_evidence(
        self,
        event: IncidentEvent,
        items: list[RawEvidence],
        tracker: CollectionTracker | None = None,
    ) -> list[RawEvidence]:
        """Spans from supplied OTLP/JSON traces and, if configured, the trace backend."""
        from incident_agents.traces import (
            TraceQueryAdapter,
            otlp_to_evidence,
            trace_id_for,
        )

        collected: list[RawEvidence] = []
        supplied = (event.metadata or {}).get("otlp_traces")
        if isinstance(supplied, dict):
            collected.extend(otlp_to_evidence(supplied))
        trace_id = trace_id_for(event)
        if tracker is not None and not isinstance(supplied, dict) and not self.config.trace_query_url:
            tracker.record("trace", "not_configured", detail="TRACE_QUERY_URL is not set and no OTLP trace was supplied.")
        elif tracker is not None and not self.config.trace_query_url and isinstance(supplied, dict):
            tracker.record("trace", "collected", item_count=len(collected))
        if trace_id and self.config.trace_query_url:
            try:
                payload = TraceQueryAdapter(
                    self.config.trace_query_url,
                    timeout=self.config.trace_query_timeout_seconds,
                ).fetch(trace_id)
                spans = otlp_to_evidence(payload)
                collected.extend(spans)
                if tracker is not None:
                    tracker.record("trace", "collected", item_count=len(spans))
            except Exception as exc:
                if tracker is not None:
                    tracker.record("trace", classify_exception(exc), detail=exc)
                collected.append(
                    RawEvidence(
                        source="trace",
                        timestamp=event.incident_timestamp,
                        message=str(exc),
                        component="trace-backend",
                        kind="collector_error",
                        metadata={"collector": "trace", "collector_error": str(exc)},
                    )
                )
        known_spans = {
            (item.metadata or {}).get("span_id")
            for item in items
            if item.source == "trace"
        }
        unique: list[RawEvidence] = []
        for item in collected:
            span_id = (item.metadata or {}).get("span_id")
            if span_id and span_id in known_spans:
                continue
            known_spans.add(span_id)
            unique.append(item)
        return unique

    def collect_application_logs(
        self,
        event: IncidentEvent,
        items: list[RawEvidence],
        limit: int = 100,
        tracker: CollectionTracker | None = None,
    ) -> list[RawEvidence]:
        """Logs the application shipped to the platform (``/v1/logs``), scoped to that application.

        Only the owning application's stream is queried, so evidence never mixes
        tenants. Skipped when Loki evidence is already present or the owner is unknown.
        """
        application_id = str((event.metadata or {}).get("application_id") or "")
        if not application_id or application_id in {"platform-operator", "local-dev"}:
            if tracker is not None:
                tracker.record("application_logs", "skipped", detail="Incident is not owned by a registered application.")
            return []
        if any(item.source == "loki" and item.kind != "collector_error" for item in items):
            if tracker is not None:
                tracker.record("application_logs", "skipped", detail="Loki log evidence was already supplied.")
            return []
        anchor = datetime.fromisoformat(event.incident_timestamp.strip().replace("Z", "+00:00"))
        if anchor.tzinfo is None:
            anchor = anchor.replace(tzinfo=timezone.utc)
        logql = application_logql(event)
        try:
            found = self.loki.query(
                logql=logql,
                start=anchor - timedelta(seconds=self.config.lookback_seconds),
                end=anchor + timedelta(seconds=self.config.lookahead_seconds),
                limit=limit,
            )
        except Exception as exc:
            if tracker is not None:
                tracker.record("application_logs", classify_exception(exc), detail=exc)
            return [
                RawEvidence(
                    source="loki",
                    timestamp=event.incident_timestamp,
                    message=str(exc),
                    component="loki",
                    kind="collector_error",
                    metadata={"collector": "loki", "collector_error": str(exc), "query": logql},
                )
            ]
        if tracker is not None:
            tracker.record("application_logs", "collected", item_count=len(found))
        for item in found:
            self._enrich_error_metadata(item)
        return found

    def collect_supplemental_evidence(
        self,
        event: IncidentEvent,
        items: list[RawEvidence],
        tracker: CollectionTracker | None = None,
    ) -> list[RawEvidence]:
        """Trace, application log, and repository evidence added to supplied or collected items."""
        traces = self.collect_trace_evidence(event, items, tracker)
        logs = self.collect_application_logs(event, [*items, *traces], tracker=tracker)
        repository = self.collect_repository_evidence(event, [*items, *traces, *logs])
        if tracker is not None:
            if not self.config.source_roots:
                tracker.record("repository", "not_configured", detail="INCIDENT_SOURCE_ROOTS is not set.")
            else:
                errors = [item for item in repository if item.kind == "collector_error"]
                if errors:
                    tracker.record("repository", "failed", detail=errors[0].message)
                else:
                    tracker.record("repository", "collected", item_count=len(repository))
        return [*traces, *logs, *repository]


    # ========================================================
    # COLLECT ALL EVIDENCE
    # ========================================================

    def collect(
        self,
        incident_timestamp: datetime,
        logql: str = '{job=~".+"}',
        promql_queries: list[str] | None = None,
        tracker: CollectionTracker | None = None,
    ) -> list[RawEvidence]:

        if incident_timestamp.tzinfo is None:
            incident_timestamp = (
                incident_timestamp.replace(
                    tzinfo=timezone.utc
                )
            )

        incident_timestamp = (
            incident_timestamp.astimezone(
                timezone.utc
            )
        )

        start = (
            incident_timestamp
            - timedelta(
                seconds=self.config.lookback_seconds
            )
        )

        end = (
            incident_timestamp
            + timedelta(
                seconds=self.config.lookahead_seconds
            )
        )

        evidence: list[RawEvidence] = []

        # ====================================================
        # LOKI
        # ====================================================

        try:

            loki_evidence = self.loki.query(
                logql=logql,
                start=start,
                end=end,
                limit=self.config.loki_limit,
            )
            if tracker is not None:
                tracker.record("loki", "collected", item_count=len(loki_evidence))

            for item in loki_evidence:

                self._enrich_error_metadata(
                    item
                )

            evidence.extend(
                loki_evidence
            )

        except Exception as exc:

            if tracker is not None:
                tracker.record("loki", classify_exception(exc), detail=exc)
            evidence.append(
                RawEvidence(
                    source="loki",
                    timestamp=incident_timestamp.isoformat(),
                    message=str(exc),
                    component="loki",
                    kind="collector_error",
                    metadata={
                        "collector": "loki",
                        "collector_error": str(exc),
                    },
                )
            )

        # ====================================================
        # PROMETHEUS
        # ====================================================

        if not promql_queries and tracker is not None:
            tracker.record("prometheus", "skipped", detail="No PromQL queries were supplied.")

        for promql in (
            promql_queries or []
        ):

            try:

                prometheus_evidence = (
                    self.prometheus.query(
                        promql
                    )
                )
                if tracker is not None:
                    tracker.record("prometheus", "collected", item_count=len(prometheus_evidence))

                evidence.extend(
                    prometheus_evidence
                )

            except Exception as exc:

                if tracker is not None:
                    tracker.record("prometheus", classify_exception(exc), detail=exc)
                evidence.append(
                    RawEvidence(
                        source="prometheus",
                        timestamp=(
                            incident_timestamp
                            .isoformat()
                        ),
                        message=str(exc),
                        component="prometheus",
                        kind="collector_error",
                        metadata={
                            "collector": "prometheus",
                            "collector_error": str(exc),
                            "query": promql,
                        },
                    )
                )

        evidence.sort(
            key=self._timestamp_sort_key
        )


        return evidence[
            : self.config.max_evidence
        ]

    # ========================================================
    # ERROR EXTRACTION
    # ========================================================

    def _enrich_error_metadata(
        self,
        evidence: RawEvidence,
    ) -> None:


        message = evidence.message

        if not message:
            return


        log_data = self._parse_json_message(
            message
        )

        traceback_text = ""

        if isinstance(
            log_data,
            dict,
        ):

            exc_info = log_data.get(
                "exc_info"
            )

            if exc_info:
                traceback_text = str(
                    exc_info
                )

            elif log_data.get(
                "exception"
            ):

                traceback_text = str(
                    log_data.get(
                        "exception"
                    )
                )

            elif log_data.get(
                "traceback"
            ):

                traceback_text = str(
                    log_data.get(
                        "traceback"
                    )
                )


        if not traceback_text:

            traceback_text = message

        error = self._parse_exception(
            traceback_text
        )

        if not error:
            return

        metadata = dict(
            evidence.metadata or {}
        )

        metadata["error"] = error

        if isinstance(
            log_data,
            dict,
        ):

            metadata.setdefault(
                "log_record",
                log_data,
            )

        evidence.metadata = metadata


        if evidence.kind in {
            "",
            "unknown",
            "log",
        }:

            evidence.kind = "traceback"

    # ========================================================
    # JSON PARSER
    # ========================================================

    @staticmethod
    def _parse_json_message(
        message: str,
    ) -> dict[str, Any] | None:

        text = message.strip()

        if not (
            text.startswith("{")
            and text.endswith("}")
        ):
            return None

        try:

            value = json.loads(
                text
            )

            if isinstance(
                value,
                dict,
            ):

                return value

        except (
            json.JSONDecodeError,
            TypeError,
            ValueError,
        ):

            pass

        return None

    # ========================================================
    # EXCEPTION PARSER
    # ========================================================

    @staticmethod
    def _parse_exception(
        traceback_text: str,
    ) -> dict[str, Any] | None:

        if not traceback_text:
            return None
        text = (
            traceback_text
            .replace(
                "\\n",
                "\n",
            )
            .replace(
                "\\r",
                "",
            )
        )

        # ====================================================
        # FILE / LINE / FUNCTION
        # ====================================================

        error_file = None
        error_line = None
        error_function = None
        error_code = None

        frame_pattern = re.compile(
            r'File\s+["\'](?P<file>[^"\']+)["\']'
            r',\s*line\s+(?P<line>\d+)'
            r'(?:,\s*in\s+(?P<function>[^\n]+))?',
            re.IGNORECASE,
        )

        frames = list(
            frame_pattern.finditer(
                text
            )
        )

        if frames:
            framework_markers = (
                "site-packages",
                "node_modules",
                "/usr/lib/",
                "/usr/local/lib/",
            )
            selected_index = next(
                (
                    index
                    for index in range(len(frames) - 1, -1, -1)
                    if not any(
                        marker in frames[index].group("file").replace("\\", "/")
                        for marker in framework_markers
                    )
                ),
                len(frames) - 1,
            )
            frame = frames[selected_index]
            error_file = frame.group("file")
            line_text = frame.group("line")
            error_line = int(line_text) if line_text else None
            function = frame.group("function")
            if function:
                error_function = function.strip()

            block_end = (
                frames[selected_index + 1].start()
                if selected_index + 1 < len(frames)
                else len(text)
            )
            lines = [
                line.strip()
                for line in text[frame.end():block_end].splitlines()
            ]
            for line in lines:
                if not line or line.startswith(("Traceback", "During handling")):
                    continue
                if re.match(
                    r"^[A-Za-z_][\w.]*(?:Error|Exception):",
                    line,
                ):
                    continue
                error_code = line
                break



        exception_pattern = re.compile(
            r"(?m)^\s*"
            r"(?P<type>"
            r"[A-Za-z_][\w.]*(?:Error|Exception)"
            r")"
            r"\s*:\s*"
            r"(?P<message>.+?)"
            r"\s*$"
        )

        matches = list(
            exception_pattern.finditer(
                text
            )
        )

        if not matches:

            return None

        exception_match = matches[-1]

        error_type = (
            exception_match.group(
                "type"
            ).strip()
        )

        error_message = (
            exception_match.group(
                "message"
            ).strip()
        )

        # ====================================================
        # RETURN NORMALIZED ERROR
        # ====================================================

        return {
            "type": error_type,

            "message": error_message,

            "file": error_file,

            "line": error_line,

            "function": error_function,

            "code": error_code,

            "layer": "application",

            "endpoint": None,
        }

    # ========================================================
    # TIMESTAMP
    # ========================================================

    @staticmethod
    def _timestamp_sort_key(
        evidence: RawEvidence,
    ) -> datetime:

        if not evidence.timestamp:

            return datetime.min.replace(
                tzinfo=timezone.utc
            )

        try:

            value = (
                evidence.timestamp
                .replace(
                    "Z",
                    "+00:00",
                )
            )

            timestamp = datetime.fromisoformat(
                value
            )

            if timestamp.tzinfo is None:

                timestamp = timestamp.replace(
                    tzinfo=timezone.utc
                )

            return timestamp.astimezone(
                timezone.utc
            )

        except (
            TypeError,
            ValueError,
        ):

            return datetime.min.replace(
                tzinfo=timezone.utc
            )


def synthesize_event_evidence(event: IncidentEvent) -> list[RawEvidence]:
    """Convert the incident event itself into evidence items.

    Applications without observability integrations submit everything they know
    inside the event: the error message, structured error metadata, a traceback,
    and log lines. Those become application-sourced evidence so the Component,
    Evidence, and RAC agents can analyze incidents that arrive with no external
    evidence at all. Provenance is preserved: source and timestamp come from the
    submitting application and the incident time.
    """
    metadata = event.metadata or {}
    error = metadata.get("error") if isinstance(metadata.get("error"), dict) else {}
    # ``event_type`` is an incident classification (for example
    # "application_error"), not an exception type, so it is never used here.
    error_type = str(error.get("type") or "").strip()
    error_message = str(error.get("message") or event.message or "").strip()
    if not error_message and not error_type:
        return []

    timestamp = event.incident_timestamp
    source = (event.source or "").strip()
    if not source or source == "unknown":
        source = "application"
    component = event.component or str(metadata.get("service") or "application")
    items: list[RawEvidence] = []

    traceback_text = str(metadata.get("traceback") or "").strip()
    error_details = {key: value for key, value in error.items() if value is not None}
    if not error_details.get("type"):
        # A plain "KeyError: 'x'" message still states its own type.
        first_line = (traceback_text or error_message).strip().splitlines()[-1] if traceback_text else error_message
        match = re.match(r"^([A-Za-z_][\w.]*?(?:Error|Exception|Warning|Exit))\s*:\s*(.+)$", first_line.strip())
        if match:
            error_details["type"] = error_type or match.group(1)
            if not error_details.get("message"):
                error_details["message"] = match.group(2)[:500]
    if not error_details.get("type") and error_type:
        error_details["type"] = error_type
    if not error_details.get("message") and error_message:
        error_details["message"] = error_message[:500]

    headline = f"{error_type}: {error_message}".strip(": ") if error_type else error_message
    items.append(
        RawEvidence(
            source=source,
            timestamp=timestamp,
            message=traceback_text or headline,
            component=component,
            kind="traceback" if traceback_text else "exception",
            labels={"application": str(metadata.get("application_id") or source)},
            metadata={
                "provenance": "submitted_by_application",
                "error": error_details or None,
            },
        )
    )

    logs = metadata.get("logs")
    if isinstance(logs, list):
        for entry in logs[:20]:
            if isinstance(entry, dict):
                line = str(entry.get("message") or "").strip()
                entry_metadata = {key: value for key, value in entry.items() if key != "message" and value is not None}
            else:
                line = str(entry or "").strip()
                entry_metadata = {}
            if line:
                items.append(
                    RawEvidence(
                        source=source,
                        timestamp=str(entry_metadata.pop("timestamp", None) or timestamp),
                        message=line[:4000],
                        component=component,
                        kind="log",
                        metadata={**entry_metadata, "provenance": "submitted_by_application"},
                    )
                )
    return items


def merge_baseline_evidence(event: IncidentEvent, items: list[RawEvidence]) -> list[RawEvidence]:
    """Prepend synthesized event evidence unless it duplicates supplied evidence."""
    baseline = synthesize_event_evidence(event)
    if not baseline:
        return items
    error = (event.metadata or {}).get("error") if isinstance((event.metadata or {}).get("error"), dict) else {}
    error_message = str(error.get("message") or event.message or "").strip()
    # Synthesis fills voids; it never competes with richer evidence. When any
    # item already carries exception detail (a traceback, an exception, or
    # structured error metadata), the synthesized exception item is dropped.
    has_exception_evidence = any(
        item.kind in {"traceback", "exception"}
        or isinstance((item.metadata or {}).get("error"), dict)
        for item in items
    )
    error_already_present = any(
        error_message
        and error_message in str((item.metadata or {}).get("error", {}).get("message") or "")
        for item in items
        if isinstance((item.metadata or {}).get("error"), dict)
    ) or any(
        error_message and error_message == (item.message or "").strip()
        for item in items
    )
    if has_exception_evidence or error_already_present:
        baseline = [item for item in baseline if item.kind == "log"]
    return [*baseline, *items]


def application_logql(event: IncidentEvent) -> str:
    """LogQL selecting the owning application's shipped logs, filtered by correlation ID when known."""
    metadata = event.metadata or {}
    application_id = str(metadata.get("application_id") or "")
    query = f"{{application={json.dumps(application_id)}, source=\"app\"}}"
    context = metadata.get("request_context") if isinstance(metadata.get("request_context"), dict) else {}
    correlation = next(
        (
            str(value)
            for value in (
                metadata.get("trace_id"),
                metadata.get("request_id"),
                metadata.get("correlation_id"),
                context.get("trace_id"),
                context.get("request_id"),
                context.get("correlation_id"),
            )
            if value
        ),
        None,
    )
    if correlation:
        query += f" |= {json.dumps(correlation)}"
    return query
