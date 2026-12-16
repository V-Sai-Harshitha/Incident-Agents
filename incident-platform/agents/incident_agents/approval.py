from __future__ import annotations

import hashlib
import json
from typing import Any, Mapping

from incident_agents.models import RecommendedAction


def recommended_actions(report: Mapping[str, Any]) -> list[dict[str, Any]]:
    existing = report.get("recommended_actions")
    if isinstance(existing, list) and existing:
        return [RecommendedAction.model_validate(item).model_dump() for item in existing]

    severity = str(report.get("severity") or "UNKNOWN").upper()
    risk = "HIGH" if severity in {"HIGH", "CRITICAL"} else "MEDIUM"
    actions: list[dict[str, Any]] = []
    for index, description in enumerate(report.get("recovery_actions") or [], start=1):
        text = str(description).strip()
        if not text:
            continue
        digest = hashlib.sha256(f"{index}:{text}".encode("utf-8")).hexdigest()[:12]
        title = text.split(".", 1)[0].strip()[:120] or "Recovery action"
        actions.append(
            RecommendedAction(
                action_id=f"action-{digest}",
                title=title,
                description=text,
                risk=risk,
                action_type="MANUAL",
                executable=False,
            ).model_dump()
        )
    return actions


def action_set_hash(actions: list[Mapping[str, Any]]) -> str:
    canonical = json.dumps(actions, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def validate_action_set(
    actions: list[Mapping[str, Any]],
    expected_hash: str,
    approved_action_ids: list[str],
) -> None:
    actual_hash = action_set_hash(actions)
    if actual_hash != expected_hash:
        raise ValueError("Recovery action set does not match the approved action set")
    expected_ids = [str(action.get("action_id") or "") for action in actions]
    if approved_action_ids != expected_ids:
        raise ValueError("Approved action IDs do not match the reviewed action set")
