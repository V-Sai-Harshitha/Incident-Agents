import pytest

from incident_agents.temporal import client as temporal_client


@pytest.mark.anyio
async def test_execute_incident_workflow_waits_for_temporal_result(monkeypatch):
    calls = {}
    expected = {"incident_id": "INC-LOCAL-FLOW-001", "status": "SUCCESS"}

    class FakeClient:
        async def execute_workflow(self, workflow, payload, **options):
            calls["workflow"] = workflow
            calls["payload"] = payload
            calls["options"] = options
            return expected

    async def fake_connect(endpoint, *, namespace):
        calls["endpoint"] = endpoint
        calls["namespace"] = namespace
        return FakeClient()

    monkeypatch.setenv("TEMPORAL_ENDPOINT", "localhost:7233")
    monkeypatch.setenv("TEMPORAL_NAMESPACE", "default")
    monkeypatch.setenv("TEMPORAL_TASK_QUEUE", "incident-task-queue")
    monkeypatch.setattr(temporal_client.Client, "connect", fake_connect)
    payload = {"event": {"incident_id": "INC-LOCAL-FLOW-001"}}

    result = await temporal_client.execute_incident_workflow(payload)

    assert result == expected
    assert calls["endpoint"] == "localhost:7233"
    assert calls["namespace"] == "default"
    assert calls["payload"] == payload
    assert calls["options"] == {
        "id": "incident-workflow-INC-LOCAL-FLOW-001",
        "task_queue": "incident-task-queue",
        "id_reuse_policy": temporal_client.WorkflowIDReusePolicy.ALLOW_DUPLICATE,
    }
