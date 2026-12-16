from __future__ import annotations

import argparse
import asyncio
import json
from incident_agents.models import EvidenceBundle, IncidentEvent
from incident_agents.pipeline import IncidentPipeline


def main() -> int:
    from dotenv import load_dotenv

    load_dotenv()
    parser = argparse.ArgumentParser(description="Run the four incident agents locally")
    parser.add_argument("payload", help="JSON file containing event and evidence")
    args = parser.parse_args()
    payload = json.loads(open(args.payload, encoding="utf-8").read())
    report = asyncio.run(IncidentPipeline().run(IncidentEvent.model_validate(payload["event"]), EvidenceBundle.model_validate(payload.get("evidence", {}))))
    print(json.dumps(report.model_dump(), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
