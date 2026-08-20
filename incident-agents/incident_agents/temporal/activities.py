from __future__ import annotations

import traceback

from temporalio import activity

from incident_agents.component import detect_component
from incident_agents.config import AgentConfig
from incident_agents.evidence import EvidenceAgent
from incident_agents.evidence_collector import EvidenceCollector
from incident_agents.models import (
    EvidenceBundle,
    IncidentEvent,
)
from incident_agents.pipeline import ReportAgent
from incident_agents.rac import RACAgent


# ============================================================
# INCIDENT ACTIVITY
# ============================================================

@activity.defn
async def run_incident_pipeline(
    payload: dict,
) -> dict:

    print(
        "\n========== INCIDENT ACTIVITY STARTED =========="
    )

    print(
        "Payload keys:",
        list(payload.keys()),
    )

    try:

        # ====================================================
        # 1. VALIDATE PAYLOAD
        # ====================================================

        if not isinstance(payload, dict):
            raise TypeError(
                "Temporal activity payload must be a dictionary"
            )

        if "event" not in payload:
            raise ValueError(
                "Temporal payload is missing 'event'"
            )

        # ====================================================
        # 2. BUILD INCIDENT EVENT
        # ====================================================

        event = IncidentEvent.model_validate(
            payload["event"]
        )

        print(
            "\n---------- INCIDENT EVENT ----------"
        )

        print(
            "Incident ID:",
            event.incident_id,
        )

        print(
            "Incident timestamp:",
            event.incident_timestamp,
        )

        print(
            "Event type:",
            event.event_type,
        )

        print(
            "Component:",
            event.component,
        )

        print(
            "Severity:",
            event.severity,
        )

        print(
            "Message:",
            event.message,
        )

        print(
            "------------------------------------"
        )

        # ====================================================
        # 3. LOAD CONFIGURATION
        # ====================================================

        config = AgentConfig()

        print(
            "\n---------- CONFIGURATION ----------"
        )

        print(
            "Loki URL:",
            config.loki_url,
        )

        print(
            "Prometheus URL:",
            config.prometheus_url,
        )

        print(
            "Lookback seconds:",
            config.lookback_seconds,
        )

        print(
            "Lookahead seconds:",
            config.lookahead_seconds,
        )

        print(
            "Correlation seconds:",
            config.correlation_seconds,
        )

        print(
            "Report directory:",
            config.report_dir,
        )

        print(
            "LLM enabled:",
            config.llm_enabled,
        )

        print(
            "-----------------------------------"
        )

        # ====================================================
        # 4. COLLECT EVIDENCE
        # ====================================================

        print(
            "\n========== EVIDENCE COLLECTION =========="
        )

        evidence_payload = payload.get(
            "evidence"
        )

        supplied_items = []

        if isinstance(
            evidence_payload,
            dict,
        ):

            supplied_items = (
                evidence_payload.get(
                    "items",
                    []
                )
                or []
            )

        print(
            "Supplied evidence items:",
            len(supplied_items),
        )


        if supplied_items:

            print(
                "Using evidence supplied by caller..."
            )

            bundle = EvidenceBundle.model_validate(
                evidence_payload
            )

        else:

            print(
                "No evidence supplied."
            )

            print(
                "Automatically collecting evidence..."
            )

            collector = EvidenceCollector(
                config=config
            )

              # ====================================================
              # CONVERT THE INCIDENT TIMESTAMP INTO DATETIME
              # ====================================================

            from datetime import datetime, timezone

            timestamp_text = (
                event.incident_timestamp
                .strip()
                .replace(
                    "Z",
                    "+00:00",
                )
            )

            incident_timestamp = (
                datetime.fromisoformat(
                    timestamp_text
                )
            )

            if incident_timestamp.tzinfo is None:
                incident_timestamp = (
                    incident_timestamp.replace(
                        tzinfo=timezone.utc
                    )
                )

            incident_timestamp = (
                incident_timestamp.astimezone(
                    timezone.utc
                )
            )

            # ====================================================
            # COLLECT LOKI+PROMETHEUS EVIDENCE
            # ====================================================

            promql_queries = payload.get(
                "promql_queries",
                [],
            )

            if not isinstance(
                promql_queries,
                list,
            ):
                promql_queries = []

            collected_items = collector.collect(
                incident_timestamp=incident_timestamp,
                logql=payload.get(
                    "logql",
                    '{job=~".+"}',
                ),
                promql_queries=promql_queries,
            )

            print(
                "Automatically collected evidence:",
                len(collected_items),
            )

        
            bundle = EvidenceBundle(
                items=collected_items,
                source_health={
                    "loki": "queried",
                    "prometheus": (
                        "queried"
                        if promql_queries
                        else "not_requested"
                    ),
                },
                window_start=(
                    incident_timestamp
                    .replace(
                        microsecond=0
                    )
                    .isoformat()
                    .replace(
                        "+00:00",
                        "Z",
                    )
                ),
                window_end=(
                    incident_timestamp
                    .replace(
                        microsecond=0
                    )
                    .isoformat()
                    .replace(
                        "+00:00",
                        "Z",
                    )
                ),
            )

        # ====================================================
        # 5. RAW EVIDENCE DEBUG
        # ====================================================

        print(
            "\n========== RAW EVIDENCE DEBUG =========="
        )

        print(
            "EvidenceBundle type:",
            type(bundle).__name__,
        )

        print(
            "Evidence item count:",
            len(bundle.items),
        )

        for index, item in enumerate(
            bundle.items
        ):

            print(
                f"\nEvidence [{index}]"
            )

            print(
                "  source:",
                item.source,
            )

            print(
                "  kind:",
                item.kind,
            )

            print(
                "  timestamp:",
                item.timestamp,
            )

            print(
                "  component:",
                item.component,
            )

            print(
                "  message:",
                item.message,
            )

            print(
                "  labels:",
                item.labels,
            )

            print(
                "  metadata:",
                item.metadata,
            )

        print(
            "\nSource health:",
            bundle.source_health,
        )

        print(
            "Window start:",
            bundle.window_start,
        )

        print(
            "Window end:",
            bundle.window_end,
        )

        print(
            "=========================================\n"
        )

        # ====================================================
        # 6. COMPONENT AGENT
        # ====================================================

        print(
            "\n========== COMPONENT AGENT =========="
        )

        component_finding = detect_component(
            event,
            bundle.items,
        )

        print(
            "Component:",
            component_finding.component,
        )

        print(
            "Incident type:",
            component_finding.incident_type,
        )

        print(
            "Category:",
            component_finding.category,
        )

        print(
            "Severity:",
            component_finding.severity,
        )

        print(
            "Confidence:",
            component_finding.confidence,
        )

        print(
            "Evidence IDs:",
            component_finding.evidence_ids,
        )

        print(
            "Explanation:",
            component_finding.explanation,
        )

        print(
            "========== COMPONENT AGENT END ==========\n"
        )

        # ====================================================
        # 7. EVIDENCE AGENT
        # ====================================================

        print(
            "\n========== EVIDENCE AGENT =========="
        )

        evidence_agent = EvidenceAgent(
            config=config
        )

        evidence_finding = evidence_agent.run(
            event=event,
            bundle=bundle,
            component=component_finding,
        )

        print(
            "Primary evidence:",
            len(
                evidence_finding.primary
            ),
        )

        print(
            "Supporting evidence:",
            len(
                evidence_finding.supporting
            ),
        )

        print(
            "Stale evidence:",
            len(
                evidence_finding.stale
            ),
        )

        print(
            "Unrelated evidence:",
            len(
                evidence_finding.unrelated
            ),
        )

        print(
            "Validation:",
            evidence_finding.validation,
        )

        print(
            "Missing evidence:",
            evidence_finding.missing,
        )

        print(
            "Explanation:",
            evidence_finding.explanation,
        )

        print(
            "========== EVIDENCE AGENT END ==========\n"
        )

        # ====================================================
        # 8. RAC AGENT
        # ====================================================

        print(
            "\n========== RAC AGENT =========="
        )

        rac_agent = RACAgent(
            config=config
        )

        rac_finding = await rac_agent.run(
            event=event,
            component=component_finding,
            evidence=evidence_finding,
        )

        print(
            "Incident type:",
            rac_finding.incident_type,
        )

        print(
            "Component:",
            rac_finding.component,
        )

        print(
            "Severity:",
            rac_finding.severity,
        )

        print(
            "Confidence:",
            rac_finding.confidence,
        )

        print(
            "Root cause:",
            rac_finding.root_cause,
        )

        print(
            "Summary:",
            rac_finding.summary,
        )

        print(
            "Technical explanation:",
            rac_finding.technical_explanation,
        )

        print(
            "Business impact:",
            rac_finding.business_impact,
        )

        print(
            "Missing evidence:",
            rac_finding.missing_evidence,
        )

        print(
            "========== RAC AGENT END ==========\n"
        )

        # ====================================================
        # 9. REPORT AGENT
        # ====================================================

        print(
            "\n========== REPORT AGENT =========="
        )

        report_agent = ReportAgent(
            config=config
        )

        report = report_agent.run(
            event=event,
            component=component_finding,
            evidence=evidence_finding,
            rac=rac_finding,
        )

        print(
            "Report generated:",
            report.incident_id,
        )

        print(
            "Report status:",
            report.status,
        )

        print(
            "Report severity:",
            report.severity,
        )

        print(
            "Report confidence:",
            report.confidence,
        )

        print(
            "Report evidence:",
            len(
                report.evidence
            ),
        )

        print(
            "========== REPORT AGENT END ==========\n"
        )

        # ====================================================
        # 10. SAVE REPORT
        # ====================================================

        print(
            "\n========== SAVING REPORT =========="
        )

        report_path = report_agent.save(
            report
        )

        print(
            "Report saved:",
            report_path,
        )

        print(
            "========== REPORT SAVE END ==========\n"
        )

        # ====================================================
        # 11. RETURN RESULT
        # ====================================================

        result = report.model_dump()

        print(
            "\n========== INCIDENT ACTIVITY COMPLETED =========="
        )

        print(
            "Incident ID:",
            event.incident_id,
        )

        print(
            "Final status:",
            report.status,
        )

        print(
            "Report path:",
            report_path,
        )

        print(
            "==================================================\n"
        )

        return result

    except Exception as exc:

        print(
            "\n========== INCIDENT ACTIVITY FAILED =========="
        )

        print(
            "Exception type:",
            type(exc).__name__,
        )

        print(
            "Exception:",
            repr(exc),
        )

        traceback.print_exc()

        print(
            "===============================================\n"
        )

        raise