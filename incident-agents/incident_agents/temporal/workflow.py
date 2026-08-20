from __future__ import annotations

from datetime import timedelta

from temporalio import workflow
from temporalio.common import RetryPolicy


# ============================================================
# TEMPORAL ACTIVITY IMPORT
# ============================================================

with workflow.unsafe.imports_passed_through():
    from incident_agents.temporal.activities import (
        run_incident_pipeline,
    )


# ============================================================
# INCIDENT WORKFLOW
# ============================================================

@workflow.defn
class IncidentWorkflow:

    @workflow.run
    async def run(
        self,
        payload: dict,
    ) -> dict:

        # ====================================================
        # RUN COMPLETE INCIDENT PIPELINE
        # ====================================================

        result = await workflow.execute_activity(
            run_incident_pipeline,
            payload,

            start_to_close_timeout=timedelta(
                minutes=10
            ),

            retry_policy=RetryPolicy(
                initial_interval=timedelta(
                    seconds=5
                ),

                backoff_coefficient=2.0,

                maximum_interval=timedelta(
                    seconds=60
                ),

                maximum_attempts=3,
            ),
        )

        return result