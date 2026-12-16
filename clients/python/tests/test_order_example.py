from examples.order_management import arguments


def test_order_example_builds_existing_incident_contract():
    payload = arguments(
        "order-service",
        "Order operation failed",
        "POST /api/orders",
        "development",
    )

    assert set(payload) == {"event", "evidence"}
    assert payload["event"]["component"] == "order-service"
    assert payload["event"]["metadata"]["environment"] == "development"
    assert payload["event"]["metadata"]["error"]["endpoint"] == "POST /api/orders"
    assert payload["evidence"]["items"][0]["component"] == "order-service"
