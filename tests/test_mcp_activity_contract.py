"""Owner history schema is part of the executable HTTP/client contract."""

from pathlib import Path

import yaml


ROOT = Path(__file__).resolve().parents[1]


def test_owner_activity_page_contract_is_documented():
    document = yaml.safe_load((ROOT / "repeater/web/openapi.yaml").read_text())
    operation = document["paths"]["/mcp/activity"]["get"]
    assert operation["security"] == [{"BearerAuth": []}]
    params = {row["name"]: row["schema"] for row in operation["parameters"]}
    assert params["limit"]["minimum"] == 1 and params["limit"]["maximum"] == 50
    assert params["before_id"]["type"] == "integer" and params["before_id"]["minimum"] == 1
    schemas = document["components"]["schemas"]
    response = schemas["MCPActivityResponse"]
    data = response["properties"]["data"]
    assert set(data["required"]) == {"entries", "has_more", "next_before_id"}
    assert data["properties"]["entries"]["items"]["$ref"].endswith("/MCPActivityEntry")
    entry = schemas["MCPActivityEntry"]
    assert set(entry["properties"]) == {
        "id",
        "created_at",
        "updated_at",
        "actor_id",
        "actor_name",
        "tool",
        "targets",
        "summary",
        "status",
        "saved",
        "applied",
        "scheduled",
        "restart_required",
        "error_code",
    }
    assert entry["additionalProperties"] is False
    assert entry["properties"]["created_at"]["type"] == "number"
    assert entry["properties"]["updated_at"]["type"] == "number"
    for field in ("saved", "applied", "scheduled"):
        assert entry["properties"][field] == {"type": "boolean", "nullable": True}
    assert entry["properties"]["status"]["enum"] == [
        "applied",
        "saved",
        "accepted",
        "scheduled",
        "rejected",
        "failed",
        "unknown",
    ]
