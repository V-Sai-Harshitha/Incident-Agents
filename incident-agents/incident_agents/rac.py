from __future__ import annotations

import asyncio
import os
from typing import Any

from .config import AgentConfig
from .models import (
    ComponentFinding,
    EvidenceFinding,
    IncidentEvent,
    RACFinding,
)


class RACAgent:

    def __init__(
        self,
        config: AgentConfig | None = None,
    ):

        self.config = config or AgentConfig()
        self._agent = None

        print("\n" + "=" * 70)
        print("RAC AGENT INITIALIZATION")
        print("=" * 70)

        print(
            "LLM enabled:",
            self.config.llm_enabled,
        )

        print(
            "Gemini API key configured:",
            bool(self.config.gemini_api_key),
        )

        print(
            "LLM model:",
            self.config.llm_model,
        )

            # ========================================================
            # INITIALIZE THE LLM
            # ========================================================

        if (
            self.config.llm_enabled
            and self.config.gemini_api_key
        ):

            os.environ.setdefault(
                "GOOGLE_API_KEY",
                self.config.gemini_api_key,
            )

            try:

                from pydantic_ai import Agent

                self._agent = Agent(
                    model=self.config.llm_model,
                    output_type=RACFinding,
                    system_prompt=(
                        "You are a senior SRE performing "
                        "root cause analysis. "
                        "Use only supplied evidence. "
                        "Never invent facts. "
                        "If evidence is insufficient, "
                        "say so explicitly. "
                        "Return a structured RAC finding."
                    ),
                )

                print(
                    "LLM agent initialized successfully."
                )

            except Exception as exc:

                print(
                    "LLM agent initialization failed:",
                    repr(exc),
                )

                self._agent = None

        else:

            print(
                "LLM agent disabled or API key missing."
            )

        print("=" * 70 + "\n")

    # ========================================================
    # RUN RAC
    # ========================================================

    async def run(
        self,
        event: IncidentEvent,
        component: ComponentFinding,
        evidence: EvidenceFinding,
    ) -> RACFinding:

        print("\n" + "=" * 70)
        print("RAC AGENT STARTED")
        print("=" * 70)

        print(
            "Incident ID:",
            event.incident_id,
        )

        print(
            "Primary evidence:",
            len(evidence.primary),
        )

        print(
            "Supporting evidence:",
            len(evidence.supporting),
        )

        if (
            not evidence.primary
            and not evidence.supporting
        ):

            print(
                "No evidence available."
            )

            print(
                "Returning deterministic NO_INCIDENT result."
            )

            print("=" * 70 + "\n")

            return RACFinding(
                incident_type=(
                    "No Current Incident Detected"
                ),
                component=component.component,
                confidence="LOW",
                severity="NONE",
                root_cause=(
                    "No root cause identified. "
                    "Evidence required: current logs, "
                    "metrics, or health signals."
                ),
                summary=(
                    "No validated incident evidence "
                    "was available."
                ),
                technical_explanation=(
                    "The evidence agent could not "
                    "correlate a concrete failure "
                    "with the incident timestamp."
                ),
                business_impact="Unknown",
                missing_evidence=[
                    "Timestamped application/service logs",
                    "Relevant metrics or health checks",
                ],
            )

        # ----------------------------------------------------
        # LLM RAC
        # ----------------------------------------------------

        if self._agent:

            print(
                "Attempting LLM-based RCA..."
            )

            prompt = {
                "incident": event.model_dump(),
                "component_finding": (
                    component.model_dump()
                ),
                "primary_evidence": [
                    x.model_dump()
                    for x in evidence.primary
                ],
                "supporting_evidence": [
                    x.model_dump()
                    for x in evidence.supporting
                ],
            }

            try:

                result = await asyncio.wait_for(
                    self._agent.run(
                        str(prompt)
                    ),
                    timeout=120,
                )

                rac_result = (
                    result.output
                    if hasattr(result, "output")
                    else result.data
                )

                print(
                    "LLM RCA completed successfully."
                )

                print(
                    "Root cause:",
                    rac_result.root_cause,
                )

                print("=" * 70 + "\n")

                return rac_result

            except asyncio.TimeoutError:

                print(
                    "LLM RCA timed out after 120 seconds."
                )

            except Exception as exc:

                print(
                    "LLM RCA failed:",
                    type(exc).__name__,
                )

                print(
                    "LLM RCA exception:",
                    repr(exc),
                )

                print(
                    "Falling back to deterministic RCA."
                )

        else:

            print(
                "No LLM agent available."
            )

        print(
            "Creating deterministic RAC finding..."
        )

        primary_text = (
            evidence.primary[0].message
            if evidence.primary
            else evidence.supporting[0].message
        )

        finding = RACFinding(
            incident_type=component.incident_type,
            component=component.component,
            confidence=component.confidence,
            severity=component.severity,
            root_cause=(
                "The primary observed failure was: "
                f"{primary_text}"
            ),
            summary=(
                f"{component.incident_type} detected "
                f"in {component.component}."
            ),
            technical_explanation=(
                "Root cause is limited to the observed "
                "failure because no causal dependency "
                "beyond the supplied evidence was "
                "established."
            ),
            business_impact=(
                "Potential service degradation or failed "
                "requests; exact impact is not established "
                "by the supplied evidence."
            ),
            missing_evidence=(
                ["Dependency-level evidence"]
                if len(evidence.primary) == 1
                else []
            ),
            recovery_actions=[
                "Inspect and remediate the failing "
                "component using the primary evidence."
            ],
            verification_actions=[
                "Confirm the component health endpoint "
                "and error rate return to normal."
            ],
            preventive_actions=[
                "Add an alert and dashboard for this "
                "failure signal."
            ],
        )

        print(
            "Deterministic RAC generated successfully."
        )

        print("=" * 70 + "\n")

        return finding