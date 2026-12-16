"""Copy JSON incident reports into the SQL report store.

Usage (inside a container that has the platform environment)::

    incident-agents-import-reports

Reports already in the database are left unchanged, so the command is safe to
run more than once. The worker also runs this import automatically at startup.
"""

from __future__ import annotations

import json
import sys

from incident_agents.config import AgentConfig
from incident_agents.report_store import SQLReportRepository, get_repository, import_json_reports


def main() -> int:
    config = AgentConfig()
    if not isinstance(get_repository(config), SQLReportRepository):
        print(
            "The SQL report store is not enabled. Set INCIDENT_REPORT_STORE=mysql "
            "or INCIDENT_REPORT_DATABASE_URL.",
            file=sys.stderr,
        )
        return 1
    print(json.dumps(import_json_reports(config)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
