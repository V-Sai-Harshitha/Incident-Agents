from pathlib import Path


DASHBOARD_PATH = (
    Path(__file__).parents[2]
    / "api"
    / "incident_platform_api"
    / "static"
    / "incident-dashboard.html"
)


def dashboard_source() -> str:
    return DASHBOARD_PATH.read_text(encoding="utf-8")


def test_hidden_auth_view_does_not_cover_authenticated_dashboard():
    source = dashboard_source()

    assert "#authView:not([hidden]) { display:flex" in source
    assert "#authView { min-height:100vh; display:flex" not in source


def test_approval_requests_use_fixed_contract_and_bearer_token():
    source = dashboard_source()

    assert "TOKEN_KEY = 'incident_demo_access_token'" in source
    assert "localStorage.getItem(TOKEN_KEY)" in source
    assert "Authorization: `Bearer ${token}`" in source
    assert "`${API}/${encodeURIComponent(state.selectedId)}/${decision}`" in source
    assert "action_set_version" in source
    assert "action_set_hash" in source
    assert "approved_action_ids" in source
    assert "approval_id" in source
    assert "body: JSON.stringify(body)" in source


def test_approval_lifecycle_states_render_without_internal_audit_details():
    source = dashboard_source()

    for status in (
        "PENDING_APPROVAL",
        "APPROVED",
        "EXECUTING",
        "VERIFYING",
        "RESOLVED",
        "REJECTED",
        "EXPIRED",
        "EXECUTION_FAILED",
        "VERIFICATION_FAILED",
        "APPROVED_BUT_NOT_EXECUTABLE",
    ):
        assert status in source

    assert "recommended_actions" in source
    assert "Reason for rejection" in source
    assert "Decision audit" not in source
    assert "renderAuditRow" not in source
    assert "Executed actions" not in source
    assert "Action set hash" not in source
    assert "Action set version" not in source


def test_report_presentation_shows_conclusions_without_raw_investigation_data():
    source = dashboard_source()

    for heading in (
        "What happened",
        "Error",
        "Root cause",
        "Recommended actions",
        "Business impact",
        "Verification",
    ):
        assert heading in source

    assert "renderEvidence" not in source
    assert "raw_error" not in source
    assert "Technical explanation" not in source
    assert "renderActions('Recommended actions', recommendedActions, 5)" in source
    assert "renderActions('Verification', verification, 2)" in source


def test_approval_controls_and_polling_are_lifecycle_scoped():
    source = dashboard_source()

    assert "const pending = status === 'PENDING_APPROVAL'" in source
    assert "pending ? `<div class='decision-actions'" in source
    assert "APPROVAL_POLL_STATUSES" in source
    assert "state.selectedId !== id" in source
    assert "loadDetail(id, { silent: true, polling: true })" in source
    assert "/api/approvals" not in source
    assert "location.reload" not in source
