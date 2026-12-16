"""Incidents from applications with no observability integrations.

The central pipeline must analyze, report, and persist incidents using only
what the application submits: an error message, optionally a traceback and
logs. Integrations must never be a prerequisite, their absence or failure
must never fail the workflow, and every source must report an honest status.
"""

from __future__ import annotations

import asyncio

import pytest

from incident_agents.collection_status import CollectionTracker, classify_exception
from incident_agents.evidence_collector import (
    merge_baseline_evidence,
    synthesize_event_evidence,
)
from incident_agents.models import EvidenceBundle, IncidentEvent, RawEvidence

import requests


def event(**overrides) -> IncidentEvent:
    base = {
        "incident_id": "INC-NoInt-1",
        "incident_timestamp": "2026-12-02T10:00:00Z",
        "component": "checkout-service",
        "severity": "HIGH",
        "message": "KeyError: 'customer_tier'",
        "metadata": {"application_id": "bare-app"},
    }
    base.update(overrides)
    return IncidentEvent(**base)


def run_pipeline(payload: dict) -> dict:
    from incident_agents.temporal.activities import run_incident_pipeline

    return asyncio.run(run_incident_pipeline(payload))


@pytest.fixture()
def no_integrations(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    """Loki/Prometheus unreachable, GitHub off, no traces, no source roots, file store."""
    monkeypatch.setenv("LOKI_URL", "http://127.0.0.1:1")
    monkeypatch.setenv("PROMETHEUS_URL", "http://127.0.0.1:1")
    monkeypatch.setenv("GITHUB_ENABLED", "false")
    monkeypatch.setenv("TRACE_QUERY_URL", "")
    monkeypatch.setenv("INCIDENT_SOURCE_ROOTS", "")
    monkeypatch.setenv("INCIDENT_REPORT_STORE", "file")
    monkeypatch.setenv("INCIDENT_REPORT_DIR", str(tmp_path))
    monkeypatch.setenv("INCIDENT_LLM_ENABLED", "false")


# ---------------------------------------------------------------------------
# Synthesis
# ---------------------------------------------------------------------------

def test_event_message_becomes_evidence() -> None:
    items = synthesize_event_evidence(event())
    assert items, "the event error must become evidence"
    first = items[0]
    assert first.kind == "exception"
    assert first.metadata["provenance"] == "submitted_by_application"
    assert first.metadata["error"]["type"] == "KeyError"


def test_event_without_error_produces_nothing() -> None:
    empty = event(message="", metadata={"application_id": "bare-app"})
    assert synthesize_event_evidence(empty) == []


def test_submitted_logs_become_evidence() -> None:
    with_logs = event(
        metadata={
            "application_id": "bare-app",
            "logs": [
                "INFO received payload",
                {"message": "ERROR failed to write", "timestamp": "2026-12-02T10:00:01Z"},
            ],
        }
    )
    items = synthesize_event_evidence(with_logs)
    logs = [item for item in items if item.kind == "log"]
    assert len(logs) == 2
    assert logs[0].message == "INFO received payload"


def test_synthesis_does_not_shadow_supplied_traceback() -> None:
    supplied = RawEvidence(
        source="application",
        timestamp="2026-12-02T10:00:00Z",
        message="Traceback ...\nAttributeError: no such attribute",
        component="svc",
        kind="traceback",
        metadata={"error": {"type": "AttributeError", "message": "no such attribute"}},
    )
    merged = merge_baseline_evidence(event(), [supplied])
    exceptions = [item for item in merged if item.metadata.get("provenance") == "submitted_by_application" and item.kind == "exception"]
    assert exceptions == [], "synthesized exception must not compete with real evidence"


# ---------------------------------------------------------------------------
# Collection statuses
# ---------------------------------------------------------------------------

def test_tracker_distinguishes_unavailable_from_failed() -> None:
    assert classify_exception(requests.ConnectionError("refused")) == "unavailable"
    assert classify_exception(requests.Timeout("slow")) == "unavailable"
    assert classify_exception(ValueError("bad response")) == "failed"


def test_tracker_records_zero_result_success_separately() -> None:
    tracker = CollectionTracker()
    tracker.outcome("loki", None, item_count=0)
    entry = tracker.entries["loki"]
    assert entry.status == "collected" and entry.item_count == 0
    tracker.record("github", "not_configured", detail="no repo")
    assert tracker.entries["github"].status == "not_configured"


def test_tracker_never_leaks_credentials() -> None:
    tracker = CollectionTracker()
    tracker.record("loki", "failed", detail="401 authorization: Bearer abc123secret for http://loki:3100/api?token=x")
    detail = tracker.entries["loki"].detail or ""
    assert "abc123secret" not in detail
    assert "token=x" not in detail


# ---------------------------------------------------------------------------
# Pipeline: no integrations at all
# ---------------------------------------------------------------------------

def test_error_message_only_incident_produces_full_report(no_integrations) -> None:
    report = run_pipeline({"event": event().model_dump()})
    assert report["incident_id"] == "INC-NoInt-1"
    assert report["incident_type"] != "No Current Incident Detected"
    assert report["error_type"] == "KeyError"
    assert report["severity"] == "HIGH"
    assert report["primary_evidence"], "synthesized evidence must be analyzed"
    assert report["hypotheses"], "a KeyError hypothesis must be inferred"
    assert "customer_tier" in report["hypotheses"][0]["statement"]
    assert report["analysis_limitations"]
    statuses = {entry["source"]: entry["status"] for entry in report["evidence_collection"]}
    assert statuses["loki"] == "unavailable"
    assert statuses["trace"] == "not_configured"
    assert statuses["github"] == "not_configured"
    assert statuses["prometheus"] in {"skipped", "not_configured"}


def test_error_with_traceback_and_logs(no_integrations) -> None:
    rich = event(
        metadata={
            "application_id": "bare-app",
            "error": {
                "type": "KeyError",
                "message": "'customer_tier'",
                "file": "order_service.py",
                "line": 42,
                "function": "create_order",
            },
            "traceback": (
                "Traceback (most recent call last):\n"
                '  File "order_service.py", line 42, in create_order\n'
                "    tier = data['customer_tier']\n"
                "KeyError: 'customer_tier'"
            ),
            "logs": ["ERROR failed to create order"],
        }
    )
    report = run_pipeline({"event": rich.model_dump()})
    assert report["error_type"] == "KeyError"
    assert report["error_file"] == "order_service.py"
    assert report["error_line"] == 42
    assert report["error_function"] == "create_order"


def test_empty_evidence_bundle_still_works(no_integrations) -> None:
    report = run_pipeline({"event": event().model_dump(), "evidence": EvidenceBundle().model_dump()})
    assert report["incident_type"] != "No Current Incident Detected"
    assert report["error_type"] == "KeyError"


def test_incident_with_nothing_at_all_does_not_crash(no_integrations) -> None:
    bare = event(message="", metadata={"application_id": "bare-app"})
    report = run_pipeline({"event": bare.model_dump()})
    # Honestly unknown, but a report is still generated and persisted.
    assert report["incident_id"] == "INC-NoInt-1"
    assert report["status"] == "NO_INCIDENT"  # honest outcome for content-free input
    assert report["analysis_limitations"]


def test_collection_failure_of_one_source_does_not_stop_others(no_integrations, monkeypatch) -> None:
    # Loki unreachable (env), GitHub configured but failing fast.
    monkeypatch.setenv("GITHUB_ENABLED", "true")
    monkeypatch.setenv("GITHUB_TOKEN", "x")
    monkeypatch.setenv("GITHUB_REPOSITORY", "example/repo")
    monkeypatch.setenv("GITHUB_API_URL", "http://127.0.0.1:1")
    report = run_pipeline({"event": event(incident_id="INC-NoInt-9").model_dump()})
    assert report["incident_type"] != "No Current Incident Detected"
    statuses = {entry["source"]: entry["status"] for entry in report["evidence_collection"]}
    assert statuses["github"] == "failed"
    assert statuses["loki"] == "unavailable"


def test_confirmed_finding_has_no_hypotheses(no_integrations) -> None:
    """A self-explanatory database error establishes its cause; hypotheses stay empty."""
    db_event = event(
        incident_id="INC-NoInt-db",
        message="pymysql.err.ProgrammingError: (1146, \"Table 'order_db.missing' doesn't exist\")",
        metadata={
            "application_id": "bare-app",
            "error": {
                "type": "ProgrammingError",
                "message": "(1146, \"Table 'order_db.missing' doesn't exist\")",
                "file": "order_service.py",
                "line": 55,
                "function": "list_orders",
                "code": "1146",
            },
        },
    )
    report = run_pipeline({"event": db_event.model_dump()})
    assert "does not exist" in report["root_cause"] or "1146" in report["root_cause"]
    assert report["hypotheses"] == [], "established causes must not be diluted with guesses"
