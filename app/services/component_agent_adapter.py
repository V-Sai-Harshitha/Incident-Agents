from dataclasses import dataclass, field
from typing import Any

from incident_agents.component import detect_component
from incident_agents.models import IncidentEvent, RawEvidence


@dataclass
class ComponentDetectionCompatibility:
    component: str = "Unknown"
    incident: str = "No Current Incident Detected"
    incident_type: str = "No Current Incident Detected"
    category: str = "unknown"

    severity: str = "NONE"
    confidence: str = "LOW"

    evidence: list[str] = field(
        default_factory=list
    )

    evidence_ids: list[int] = field(
        default_factory=list
    )

    explanation: str = ""

    supporting_findings: list[str] = field(
        default_factory=list
    )

    incident_timestamp: str | None = None

    knowledge_base_entry: dict = field(
        default_factory=dict
    )

    recent_entries: dict = field(
        default_factory=dict
    )

    stale_entries: dict = field(
        default_factory=dict
    )

    primary_evidence: list[dict] = field(
        default_factory=list
    )

    secondary_evidence: list[dict] = field(
        default_factory=list
    )

    correlation: dict = field(
        default_factory=dict
    )

def _build_legacy_compatible_result(
    finding,
    evidence: list[RawEvidence],
    incident_timestamp: str | None,
):
    
    primary_evidence = []

    for evidence_id in finding.evidence_ids:

        if evidence_id >= len(evidence):
            continue

        item = evidence[evidence_id]

        primary_evidence.append(
            {
                "source": item.source,
                "timestamp": item.timestamp,
                "component": item.component,
                "message": item.message,
                "kind": item.kind,
                "labels": item.labels,
                "evidence_id": evidence_id,
                "role": "primary",
            }
        )

    evidence_text = [
        item["message"]
        for item in primary_evidence
        if item.get("message")
    ]

    return ComponentDetectionCompatibility(
        component=finding.component,

        # Old field
        incident=finding.incident_type,

        # New fields
        incident_type=finding.incident_type,
        category=finding.category,

        severity=finding.severity,
        confidence=finding.confidence,

        evidence=evidence_text,
        evidence_ids=finding.evidence_ids,

        explanation=finding.explanation,

        incident_timestamp=incident_timestamp,

        primary_evidence=primary_evidence,

        correlation={
            "incident_timestamp": incident_timestamp,
            "primary_evidence_count": len(
                primary_evidence
            ),
            "method": (
                "new packaged Component Agent"
            ),
        },
    )

def run_component_agent(
    incident_event: dict,
    logs: dict,
    metrics: dict | None = None,
):

    incident_timestamp = logs.get(
        "incident_timestamp"
    )

    incident = IncidentEvent(
        incident_id=str(
            incident_event.get(
                "incident_id",
                "unknown",
            )
        ),
        incident_timestamp=(
            incident_timestamp
            or incident_event.get(
                "incident_timestamp"
            )
            or ""
        ),
        source=incident_event.get(
            "source",
            "unknown",
        ),
        event_type=incident_event.get(
            "event_type",
            "unknown",
        ),
        component=incident_event.get(
            "component"
        ),
        severity=incident_event.get(
            "severity",
            "UNKNOWN",
        ),
        message=incident_event.get(
            "message",
            "",
        ),
        metadata=incident_event.get(
            "metadata",
            {},
        ),
    )

    evidence: list[RawEvidence] = []

    # =========================================================
    # APPLICATION STRUCTURED LOGS
    # =========================================================

    for entry in logs.get(
    "application_structured_logs",
    [],
):

    labels = entry.get(
        "labels",
        {},
    )

    evidence.append(
        RawEvidence(
            source="loki",

            timestamp=entry.get(
                "timestamp"
            ),

            message=entry.get(
                "line",
                entry.get(
                    "message",
                    "",
                ),
            ),

            component=(
                labels.get("service")
                or labels.get("app")
                or entry.get(
                    "component"
                )
            ),

            kind=entry.get(
                "kind",
                "log",
            ),

            labels=labels,

            metadata=entry.get(
                "metadata",
                {},
            ),
        )
    )
    
    # =========================================================
    # FALLBACK APPLICATION LOGS
    # =========================================================

    if not logs.get(
        "application_structured_logs"
    ):

        for entry in logs.get(
            "application_logs",
            [],
        ):

            evidence.append(
                RawEvidence(
                    source="loki",
                    timestamp=None,
                    message=entry,
                    component=incident.component,
                    kind="log",
                    labels={},
                )
            )

    # =========================================================
    # MYSQL ERROR LOGS
    # =========================================================

    for entry in logs.get(
        "mysql_error_logs",
        [],
    ):

        evidence.append(
            RawEvidence(
                source="loki",
                timestamp=None,
                message=entry,
                component="mysql",
                kind="log",
                labels={
                    "service": "mysql",
                },
            )
        )

    # =========================================================
    # MYSQL SLOW LOGS
    # =========================================================

    for entry in logs.get(
        "mysql_slow_logs",
        [],
    ):

        evidence.append(
            RawEvidence(
                source="loki",
                timestamp=None,
                message=entry,
                component="mysql",
                kind="log",
                labels={
                    "service": "mysql",
                },
            )
        )

    # =========================================================
    # PROMETHEUS
    # =========================================================

    prometheus = (
        metrics or {}
    ).get(
        "observability",
        {},
    ).get(
        "prometheus",
        {},
    )

    prometheus_status = prometheus.get(
        "status",
        "UNKNOWN",
    )

    if prometheus_status.upper() not in {
        "UP",
        "SUCCESS",
        "HEALTHY",
    }:

        evidence.append(
            RawEvidence(
                source="prometheus",
                timestamp=incident_timestamp,
                message=(
                    f"Prometheus status="
                    f"{prometheus_status}"
                ),
                component="Prometheus",
                kind="health",
                labels={},
            )
        )

    # =========================================================
    # LOKI
    # =========================================================

    loki = (
        logs.get(
            "observability",
            {},
        ).get(
            "loki",
            {},
        )
    )

    loki_status = loki.get(
        "status",
        "UNKNOWN",
    )

    if loki_status.upper() not in {
        "UP",
        "SUCCESS",
        "HEALTHY",
    }:

        evidence.append(
            RawEvidence(
                source="loki",
                timestamp=incident_timestamp,
                message=(
                    f"Loki status="
                    f"{loki_status}"
                ),
                component="Loki",
                kind="health",
                labels={},
            )
        )

    # =========================================================
    # DEBUG
    # =========================================================

    print(
        "\n======================================"
    )
    print(
        " COMPONENT AGENT ADAPTER"
    )
    print(
        "======================================"
    )
    print(
        f"Incident ID : {incident.incident_id}"
    )
    print(
        f"Incident TS : {incident.incident_timestamp}"
    )
    print(
        f"Evidence    : {len(evidence)}"
    )

    for index, item in enumerate(evidence):
        print(
            f"[{index}] "
            f"{item.source} | "
            f"{item.component} | "
            f"{item.message[:150]}"
        )

    print(
        "======================================\n"
    )

    # =========================================================
    # RUN NEW PACKAGED COMPONENT AGENT
    # =========================================================

    finding = detect_component(
        incident,
        evidence,
    )

    print(
        "======================================"
    )
    print(
        " NEW COMPONENT AGENT RESULT"
    )
    print(
        "======================================"
    )
    print(
        f"Component    : {finding.component}"
    )
    print(
        f"Incident     : {finding.incident_type}"
    )
    print(
        f"Category     : {finding.category}"
    )
    print(
        f"Severity     : {finding.severity}"
    )
    print(
        f"Confidence   : {finding.confidence}"
    )
    print(
        f"Evidence IDs : {finding.evidence_ids}"
    )
    print(
        f"Explanation  : {finding.explanation}"
    )
    print(
        "======================================\n"
    )

    return _build_legacy_compatible_result(
        finding=finding,
        evidence=evidence,
        incident_timestamp=incident_timestamp,
    )