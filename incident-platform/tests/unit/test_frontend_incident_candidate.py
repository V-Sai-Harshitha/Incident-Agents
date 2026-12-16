from incident_platform_api.api.incidents import _is_frontend_incident_candidate


def test_performance_events_remain_telemetry_without_incident_analysis():
    assert _is_frontend_incident_candidate("performance_long_task") is False
    assert _is_frontend_incident_candidate("web_vital") is False
    assert _is_frontend_incident_candidate("javascript_error") is True
