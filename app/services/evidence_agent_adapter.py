from __future__ import annotations

from incident_agents.evidence import EvidenceAgent

from incident_agents.models import (
    ComponentFinding,
    EvidenceBundle,
    IncidentEvent,
    RawEvidence,
)


def _build_incident_event(incident_event: dict,logs: dict,) -> IncidentEvent:

    incident_timestamp = (
        incident_event.get(
            "incident_timestamp"
        )
        or logs.get(
            "incident_timestamp"
        )
    )

    if not incident_timestamp:raise ValueError(
            "incident_timestamp is required "
            "for Evidence Agent correlation."
        )

    return IncidentEvent(
        incident_id=str(
            incident_event.get(
                "incident_id",
                "unknown",
            )
        ),

        incident_timestamp=incident_timestamp,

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


def _build_component_finding(
    component_detection,
) -> ComponentFinding:

    return ComponentFinding(
        component=(
            component_detection.component
            or "Unknown"
        ),

        incident_type=(
            getattr(
                component_detection,
                "incident_type",
                None,
            )
            or getattr(
                component_detection,
                "incident",
                "Unknown incident",
            )
        ),

        category=getattr(
            component_detection,
            "category",
            "unknown",
        ),

        severity=getattr(
            component_detection,
            "severity",
            "UNKNOWN",
        ),

        confidence=getattr(
            component_detection,
            "confidence",
            "LOW",
        ),

        evidence_ids=list(
            getattr(
                component_detection,
                "evidence_ids",
                [],
            )
        ),

        explanation=getattr(
            component_detection,
            "explanation",
            "",
        ),
    )


def _add_application_logs(
    evidence: list[RawEvidence],
    logs: dict,
):

    for entry in logs.get(
        "application_structured_logs",
        [],
    ):

        evidence.append(
            RawEvidence(
                source="loki",

                timestamp=entry.get(
                    "timestamp"
                ),

                message=entry.get(
                    "line",
                    "",
                ),

                component=(
                    entry.get(
                        "labels",
                        {},
                    ).get("service")
                    or
                    entry.get(
                        "labels",
                        {},
                    ).get("app")
                ),

                kind="log",

                labels=entry.get(
                    "labels",
                    {},
                ),
            )
        )


def _add_mysql_logs(
    evidence: list[RawEvidence],
    logs: dict,
):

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
                    "service": "mysql"
                },
            )
        )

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
                    "service": "mysql"
                },
            )
        )


def _add_mysql_general_logs(
    evidence: list[RawEvidence],
    logs: dict,
):

    for entry in logs.get(
        "mysql_general_logs",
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
                    "service": "mysql"
                },
            )
        )


def _add_prometheus_health(
    evidence: list[RawEvidence],
    incident_timestamp: str,
    metrics: dict,
):
    prometheus = (
        metrics
        .get(
            "observability",
            {},
        )
        .get(
            "prometheus",
            {},
        )
    )

    status = prometheus.get(
        "status",
        "UNKNOWN",
    )

    if status.upper() not in {
        "UP",
        "SUCCESS",
        "HEALTHY",
    }:

        evidence.append(
            RawEvidence(
                source="prometheus",

                timestamp=incident_timestamp,

                message=(
                    "Prometheus status="
                    f"{status}"
                ),

                component="Prometheus",

                kind="health",

                labels={},
            )
        )


def _add_loki_health(
    evidence: list[RawEvidence],
    incident_timestamp: str,
    logs: dict,
):
    loki = (
        logs
        .get(
            "observability",
            {},
        )
        .get(
            "loki",
            {},
        )
    )

    status = loki.get(
        "status",
        "UNKNOWN",
    )

    if status.upper() not in {
        "UP",
        "SUCCESS",
        "HEALTHY",
    }:

        evidence.append(
            RawEvidence(
                source="loki",

                timestamp=incident_timestamp,

                message=(
                    "Loki status="
                    f"{status}"
                ),

                component="Loki",

                kind="health",

                labels={},
            )
        )


def _build_evidence_bundle(
    incident_event: dict,
    logs: dict,
    metrics: dict | None,
) -> EvidenceBundle:

    metrics = metrics or {}

    evidence: list[RawEvidence] = []

    _add_application_logs(
        evidence,
        logs,
    )

    _add_mysql_logs(
        evidence,
        logs,
    )

    _add_mysql_general_logs(
        evidence,
        logs,
    )

    incident_timestamp = (
        incident_event.get(
            "incident_timestamp"
        )
        or logs.get(
            "incident_timestamp"
        )
    )

    if incident_timestamp:

        _add_prometheus_health(
            evidence,
            incident_timestamp,
            metrics,
        )

        _add_loki_health(
            evidence,
            incident_timestamp,
            logs,
        )

    return EvidenceBundle(
        items=evidence,

        source_health={
            "loki": (
                logs
                .get(
                    "observability",
                    {},
                )
                .get(
                    "loki",
                    {},
                )
                .get(
                    "status",
                    "UNKNOWN",
                )
            ),

            "prometheus": (
                metrics
                .get(
                    "observability",
                    {},
                )
                .get(
                    "prometheus",
                    {},
                )
                .get(
                    "status",
                    "UNKNOWN",
                )
            ),
        },

        window_start=logs.get(
            "reported_window_start"
        ),

        window_end=logs.get(
            "reported_window_end"
        ),
    )


def run_evidence_agent(
    incident_event: dict,
    logs: dict,
    component_detection,
    metrics: dict | None = None,
):
    
    event = _build_incident_event(
        incident_event=incident_event,
        logs=logs,
    )

    component_finding = (
        _build_component_finding(
            component_detection
        )
    )

    bundle = _build_evidence_bundle(
        incident_event=incident_event,
        logs=logs,
        metrics=metrics,
    )

    agent = EvidenceAgent()

    result = agent.run(
        event=event,
        bundle=bundle,
        component=component_finding,
    )

    print()
    print("=" * 60)
    print("EVIDENCE AGENT ADAPTER")
    print("=" * 60)

    print(
        f"Incident ID : {event.incident_id}"
    )

    print(
        f"Incident TS : "
        f"{event.incident_timestamp}"
    )

    print(
        f"Component   : "
        f"{component_finding.component}"
    )

    print(
        f"Evidence    : "
        f"{len(bundle.items)}"
    )

    print()
    print(
        "Validation  : "
        f"{result.validation}"
    )

    print(
        "Primary     : "
        f"{len(result.primary)}"
    )

    print(
        "Supporting  : "
        f"{len(result.supporting)}"
    )

    print(
        "Stale       : "
        f"{len(result.stale)}"
    )

    print(
        "Unrelated   : "
        f"{len(result.unrelated)}"
    )

    print(
        "Explanation : "
        f"{result.explanation}"
    )

    print("=" * 60)

    return result