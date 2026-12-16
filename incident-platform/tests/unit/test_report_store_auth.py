from __future__ import annotations

from dataclasses import replace
from pathlib import Path

from incident_agents.app_identity import ApplicationIdentity
from incident_agents.config import AgentConfig
from incident_agents.models import IncidentReport
from incident_agents.pipeline import ReportAgent
from incident_agents.report_store import get_incident_status_view, get_report, list_reports


def _write_report(tmp_path: Path, incident_id: str, application_id: str, status: str = "COMPLETED") -> AgentConfig:
    config = replace(AgentConfig(), report_dir=str(tmp_path))
    report = IncidentReport(
        incident_id=incident_id,
        generated_at="2026-11-26T10:00:00Z",
        status=status,
        incident_type="application_error",
        source="test",
        application_id=application_id,
        component="demo",
        severity="HIGH",
        confidence="HIGH",
        incident_timestamp="2026-11-26T10:00:00Z",
        summary=f"Summary for {incident_id}",
        root_cause="root",
    )
    ReportAgent(config).save(report)
    return config


def test_list_and_get_are_application_scoped(tmp_path):
    config = _write_report(tmp_path, "INC-Travel-1", "travel-booking")
    _write_report(tmp_path, "INC-Backend-1", "order-management", status="PENDING_APPROVAL")

    travel = ApplicationIdentity(id="travel-booking", name="Travel", incident_id_prefix="INC-Travel-")
    order = ApplicationIdentity(id="order-management", name="Order", incident_id_prefix="INC-Backend-")

    travel_items = list_reports(limit=50, config=config, application=travel)
    assert [item["incident_id"] for item in travel_items] == ["INC-Travel-1"]

    order_items = list_reports(limit=50, config=config, application=order)
    assert [item["incident_id"] for item in order_items] == ["INC-Backend-1"]

    report = get_report("INC-Travel-1", config=config, application=travel)
    assert report is not None
    assert report.application_id == "travel-booking"

    status = get_incident_status_view("INC-Backend-1", config=config, application=order)
    assert status is not None
    assert status["phase"] == "awaiting_human_approval"
