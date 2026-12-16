from __future__ import annotations

import pytest

from incident_agents.app_identity import (
    ApplicationAccessError,
    assert_can_access_report,
    load_application_registry,
    resolve_bearer_application,
    stamp_event_metadata,
)


def test_load_applications_and_resolve_token(tmp_path, monkeypatch):
    config = tmp_path / "apps.json"
    config.write_text(
        """
        {
          "applications": [
            {
              "id": "travel-booking",
              "token": "travel-secret",
              "incident_id_prefix": "INC-Travel-",
              "name": "Travel Booking"
            },
            {
              "id": "order-management",
              "token": "order-secret",
              "incident_id_prefix": "INC-Backend-"
            }
          ]
        }
        """,
        encoding="utf-8",
    )
    monkeypatch.setenv("MCP_APPLICATIONS_FILE", str(config))
    monkeypatch.delenv("MCP_AUTH_TOKEN", raising=False)
    monkeypatch.delenv("MCP_APPLICATIONS", raising=False)
    monkeypatch.delenv("MCP_APPLICATIONS_JSON", raising=False)

    registry = load_application_registry()
    assert len(registry) == 2
    travel = resolve_bearer_application("Bearer travel-secret")
    assert travel is not None
    assert travel.id == "travel-booking"
    assert resolve_bearer_application("Bearer wrong") is None


def test_stamp_overwrites_client_supplied_application_id():
    from incident_agents.app_identity import ApplicationIdentity

    app = ApplicationIdentity(id="travel-booking", name="Travel", incident_id_prefix="INC-Travel-")
    stamped = stamp_event_metadata({"application_id": "evil-app"}, app)
    assert stamped["application_id"] == "travel-booking"


def test_cross_application_access_denied():
    from incident_agents.app_identity import ApplicationIdentity

    travel = ApplicationIdentity(id="travel-booking", name="Travel", incident_id_prefix="INC-Travel-")
    with pytest.raises(ApplicationAccessError):
        assert_can_access_report(
            incident_id="INC-Backend-1",
            application_id="order-management",
            application=travel,
        )
    assert_can_access_report(
        incident_id="INC-Travel-1",
        application_id="travel-booking",
        application=travel,
    )
