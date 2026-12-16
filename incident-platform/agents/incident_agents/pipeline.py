from __future__ import annotations

import asyncio
from datetime import datetime, timezone
from typing import Any

from .adapters.github import GitHubEvidenceAdapter
from .component import detect_component
from .config import AgentConfig
from .evidence import EvidenceAgent
from .evidence_collector import EvidenceCollector, merge_baseline_evidence
from .fingerprint import incident_fingerprint
from .models import (
    ComponentFinding,
    EvidenceBundle,
    EvidenceFinding,
    GitHubCommit,
    GitHubPullRequest,
    GitHubSummary,
    IncidentEvent,
    IncidentReport,
    RACFinding,
    RawEvidence,
    utc_now,
)
from .rac import RACAgent
from .sdk import incident_category


class ReportAgent:

    def __init__(
        self,
        config: AgentConfig | None = None,
    ):
        self.config = config or AgentConfig()

    # ========================================================
    # MAIN REPORT
    # ========================================================

    def run(
        self,
        event: IncidentEvent,
        component: ComponentFinding,
        evidence: EvidenceFinding,
        rac: RACFinding,
    ) -> IncidentReport:

        status = self._determine_status(
            component=component,
            rac=rac,
        )

        error_info = self._extract_actual_error(
            event=event,
            evidence=evidence,
        )

        incident_type = rac.incident_type or component.incident_type
        category = self._determine_category(
            event=event,
            evidence=evidence,
            error_info=error_info,
        )
        incident_date = self._incident_date(event.incident_timestamp)
        related_frontend_events = [
            item
            for item in (
                *evidence.primary,
                *evidence.supporting,
            )
            if item.source.lower() in {"frontend", "frontend-telemetry"}
        ]

        github_summary = self._build_github_summary(
            evidence
        )

        root_cause = rac.root_cause
        application_id = (
            str(event.metadata.get("application_id")).strip()
            if isinstance(event.metadata, dict) and event.metadata.get("application_id")
            else None
        )
        fingerprint = incident_fingerprint(
            application_id=application_id,
            component=event.component or rac.component,
            error_type=error_info.get("error_type"),
            error_file=error_info.get("error_file"),
            error_function=error_info.get("error_function"),
            error_endpoint=error_info.get("error_endpoint"),
            incident_type=incident_type,
            message=event.message,
        )

        # ----------------------------------------------------
        # Technical explanation
        # ----------------------------------------------------

        technical_explanation = rac.technical_explanation
        if related_frontend_events and error_info.get("error_layer") == "application":
            symptom = related_frontend_events[0].message
            technical_explanation += (
                f" Correlated frontend symptom: `{symptom}`. "
                "The application evidence identifies the backend causal path."
            )
        recovery_actions = rac.recovery_actions
        verification_actions = rac.verification_actions
        preventive_actions = rac.preventive_actions

        # ----------------------------------------------------
        # Final report
        # ----------------------------------------------------

        return IncidentReport(

            # =================================================
            # INCIDENT
            # =================================================

            incident_id=event.incident_id,

            generated_at=utc_now(),

            status=status,

            incident_type=incident_type,

            category=category,

            incident_date=incident_date,

            source=event.source,

            application_id=application_id,

            fingerprint=fingerprint,

            component=rac.component,

            severity=rac.severity,

            confidence=rac.confidence,

            incident_timestamp=(
                event.incident_timestamp
            ),

            # =================================================
            # ACTUAL ERROR
            # =================================================

            error_type=(
                error_info["error_type"]
            ),

            error_message=(
                error_info["error_message"]
            ),

            error_file=(
                error_info["error_file"]
            ),

            error_line=(
                error_info["error_line"]
            ),

            error_function=(
                error_info["error_function"]
            ),

            error_code=(
                error_info["error_code"]
            ),

            error_location=(
                error_info["error_location"]
            ),

            error_layer=(
                error_info["error_layer"]
            ),

            error_endpoint=(
                error_info["error_endpoint"]
            ),

            raw_error=(
                error_info["raw_error"]
            ),

            # =================================================
            # EVIDENCE
            # =================================================

            evidence=evidence.primary,

            supporting_findings=(
                evidence.supporting
            ),

            primary_evidence=evidence.primary,

            related_frontend_events=related_frontend_events,

            # =================================================
            # GITHUB
            # =================================================

            github=github_summary,

            # =================================================
            # RCA
            # =================================================

            root_cause=root_cause,

            summary=self._build_summary(
                incident_type=incident_type,
                component=rac.component,
                original=rac.summary,
                error_info=error_info,
            ),

            technical_explanation=(
                technical_explanation
            ),

            business_impact=(
                rac.business_impact
            ),

            # =================================================
            # RECOVERY
            # =================================================

            recovery_actions=(
                recovery_actions
            ),

            verification_actions=(
                verification_actions
            ),

            preventive_actions=(
                preventive_actions
            ),

            recommended_commands=rac.recommended_commands,

            executed_actions=rac.executed_actions,

            # =================================================
            # MISSING EVIDENCE
            # =================================================

            missing_evidence=(
                rac.missing_evidence
            ),

            hypotheses=list(rac.hypotheses),

            analysis_limitations=list(rac.analysis_limitations),

            # =================================================
            # AGENT RESULTS
            # =================================================

            agent_results={
                "component": (
                    component.model_dump()
                ),

                "evidence": (
                    evidence.model_dump()
                ),

                "rac": (
                    rac.model_dump()
                ),

                "actual_error": error_info,

                "final_incident_type": (
                    incident_type
                ),
            },
        )

    @staticmethod
    def _incident_date(value: str) -> str:
        try:
            timestamp = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
            if timestamp.tzinfo is None:
                timestamp = timestamp.replace(tzinfo=timezone.utc)
            return timestamp.astimezone(timezone.utc).strftime("%d-%m-%Y")
        except (TypeError, ValueError):
            return ""

    @staticmethod
    def _determine_category(
        *,
        event: IncidentEvent,
        evidence: EvidenceFinding,
        error_info: dict[str, Any],
    ) -> str:
        items = [*evidence.primary, *evidence.supporting]
        explicit = event.metadata.get("category") or event.metadata.get("root_category")
        if explicit:
            return incident_category(None, None, {"category": str(explicit)})
        has_backend = any(
            item.source.lower() in {"application", "backend"}
            or (
                item.source.lower() == "loki"
                and isinstance((item.metadata or {}).get("error"), dict)
            )
            for item in items
        ) or error_info.get("error_layer") == "application"
        if has_backend:
            return "Backend"
        error_layer = str(error_info.get("error_layer") or "").lower()
        if error_layer == "frontend":
            return "Frontend"
        if error_layer == "database":
            return "Database"
        if error_info.get("error_type") or error_info.get("error_message"):
            return incident_category(
                error_layer,
                str(error_info.get("error_type") or event.event_type),
                event.metadata,
            )
        if items:
            sources = " ".join(item.source.lower() for item in items)
            return incident_category(sources, event.event_type, event.metadata)
        return incident_category(event.source, event.event_type, event.metadata)

    # ========================================================
    # STATUS
    # ========================================================

    @staticmethod
    def _determine_status(
        *,
        component: ComponentFinding,
        rac: RACFinding,
    ) -> str:

        no_incident_values = {
            "",
            "none",
            "no_incident",
            "no current incident detected",
            "no current incident",
        }

        incident_type = (
            str(
                getattr(
                    component,
                    "incident_type",
                    "",
                )
            )
            .strip()
            .lower()
        )

        if incident_type in no_incident_values:

            return "NO_INCIDENT"

        rac_incident_type = (
            str(
                getattr(
                    rac,
                    "incident_type",
                    "",
                )
            )
            .strip()
            .lower()
        )

        if rac_incident_type in no_incident_values:

            return "NO_INCIDENT"

        return "SUCCESS"

    # ========================================================
    # SUMMARY
    # ========================================================

    @staticmethod
    def _build_summary(
        *,
        incident_type: str,
        component: str,
        original: str,
        error_info: dict[str, Any],
    ) -> str:

        error_type = error_info.get("error_type")
        error_message = error_info.get("error_message")
        error_endpoint = error_info.get("error_endpoint")
        error_function = error_info.get("error_function")
        error_location = error_info.get("error_location")

        if error_type and error_message:
            endpoint = error_endpoint or "the affected endpoint"
            summary = (
                f"The `{component}` `{endpoint}` is failing because "
                f"`{error_type}`: {error_message}"
            )
            if error_function and error_location:
                summary += (
                    f" in `{error_function}()` at `{error_location}`"
                )
            elif error_location:
                summary += f" at `{error_location}`"
            summary += ", causing the request to return an error."
            generic_original = (
                f"{incident_type} detected in {component}."
            )
            if (
                original
                and original not in summary
                and original.lower().strip(".")
                != generic_original.lower().strip(".")
            ):
                summary += f" {original}"
            return summary

        if not incident_type:

            return original

        if (
            original
            and incident_type.lower()
            not in original.lower()
        ):

            return (
                f"{incident_type} detected in "
                f"{component}. "
                f"{original}"
            )

        return original or (
            f"{incident_type} detected in "
            f"{component}."
        )

    # ========================================================
    # ACTUAL ERROR EXTRACTION
    # ========================================================

    def _extract_actual_error(
        self,
        *,
        event: IncidentEvent,
        evidence: EvidenceFinding,
    ) -> dict[str, Any]:

        error: dict[str, Any] = {}

        event_metadata = (
            event.metadata or {}
        )

        event_error = (
            event_metadata.get(
                "error"
            )
        )

        if isinstance(
            event_error,
            dict,
        ):

            error.update(
                event_error
            )

        all_evidence = (
            list(evidence.primary)
            + list(evidence.supporting)
        )

        raw_error = None

        for item in all_evidence:

            item_metadata = (
                item.metadata or {}
            )

            normalized_error = (
                item_metadata.get(
                    "error"
                )
            )

            if isinstance(
                normalized_error,
                dict,
            ):

                for key, value in (
                    normalized_error.items()
                ):

                    if (
                        key not in error
                        or error[key] in (
                            None,
                            "",
                        )
                    ):

                        error[key] = value


            if (
                raw_error is None
                and item.message
            ):

                raw_error = item.message

        if raw_error is None:

            raw_error = (
                event.message
                or None
            )


        error_type = self._string_or_none(
            error.get(
                "type"
            )
        )

        error_message = self._string_or_none(
            error.get(
                "message"
            )
        )

        error_file = self._string_or_none(
            error.get(
                "file"
            )
        )

        error_line = self._normalize_line(
            error.get(
                "line"
            )
        )

        error_function = self._string_or_none(
            error.get(
                "function"
            )
        )

        error_code = self._string_or_none(
            error.get(
                "code"
            )
        )

        error_layer = self._string_or_none(
            error.get(
                "layer"
            )
        )

        error_endpoint = self._string_or_none(
            error.get(
                "endpoint"
            )
        )

        # Frontend telemetry may carry the HTTP status and full URL on
        # the evidence metadata, separate from the normalized error dict.
        http_status: int | None = None
        request_url: str | None = None
        for item in all_evidence:
            item_metadata = item.metadata or {}
            status = item_metadata.get("http_status")
            if status is not None:
                try:
                    http_status = int(status)
                except (TypeError, ValueError):
                    pass
            if not request_url:
                request_url = self._string_or_none(
                    item_metadata.get("url")
                )
            if http_status is not None and request_url:
                break

        if not error_endpoint:
            error_endpoint = request_url

        error_location = None

        if (
            error_file
            and error_line is not None
        ):

            error_location = (
                f"{error_file}:{error_line}"
            )

        elif error_file:

            error_location = error_file

        # ====================================================
        # RETURN REPORT
        # ====================================================

        return {
            "error_type": error_type,

            "error_message": error_message,

            "error_file": error_file,

            "error_line": error_line,

            "error_function": error_function,

            "error_code": error_code,

            "error_location": error_location,

            "error_layer": error_layer,

            "error_endpoint": error_endpoint,

            "http_status": http_status,

            "request_url": request_url,

            "raw_error": raw_error,
        }

    @staticmethod
    def _normalize_line(
        value: Any,
    ) -> int | None:

        if value is None:
            return None

        try:

            return int(
                value
            )

        except (
            TypeError,
            ValueError,
        ):

            return None

    @staticmethod
    def _string_or_none(
        value: Any,
    ) -> str | None:

        if value is None:
            return None

        if isinstance(
            value,
            str,
        ):

            value = value.strip()

            return value or None

        return str(
            value
        )

    # ========================================================
    # GITHUB SUMMARY
    # ========================================================

    def _build_github_summary(
        self,
        evidence: EvidenceFinding,
    ) -> GitHubSummary | None:

        github_evidence = [
            item
            for item in (
                list(evidence.primary)
                + list(evidence.supporting)
            )
            if (
                item.source
                and item.source.lower()
                == "github"
            )
        ]

        if not github_evidence:
            return None

        commits = [
            self._convert_to_github_commit(
                item
            )
            for item in github_evidence
            if self._is_commit_evidence(
                item
            )
        ]

        commits = [
            item
            for item in commits
            if item is not None
        ]

        pull_requests = [
            self._convert_to_github_pull_request(
                item
            )
            for item in github_evidence
            if self._is_pull_request_evidence(
                item
            )
        ]

        pull_requests = [
            item
            for item in pull_requests
            if item is not None
        ]

        most_relevant_commit = (
            self._find_most_relevant_commit(
                commits
            )
        )

        most_relevant_pr = (
            pull_requests[0]
            if pull_requests
            else None
        )

        changed_files: list[str] = []

        for commit in commits:

            changed_files.extend(
                commit.changed_files
            )

        for pull_request in pull_requests:

            changed_files.extend(
                pull_request.changed_files
            )

        changed_files = list(
            dict.fromkeys(
                changed_files
            )
        )

        change_before_incident_minutes = None

        if most_relevant_commit:

            change_before_incident_minutes = (
                most_relevant_commit
                .change_before_incident_minutes
            )

        correlation = (
            self._calculate_github_correlation(
                change_before_incident_minutes
            )
        )

        explanation = (
            self._build_github_explanation(
                commits=commits,
                pull_requests=pull_requests,
                most_relevant_commit=(
                    most_relevant_commit
                ),
                correlation=correlation,
            )
        )

        return GitHubSummary(

            recent_changes_detected=bool(
                commits
                or pull_requests
            ),

            commit_count=len(
                commits
            ),

            pull_request_count=len(
                pull_requests
            ),

            most_relevant_commit=(
                most_relevant_commit
            ),

            most_relevant_pr=(
                most_relevant_pr
            ),

            changed_files=changed_files,

            change_before_incident_minutes=(
                change_before_incident_minutes
            ),

            correlation=correlation,

            explanation=explanation,
        )

    # ========================================================
    # GITHUB HELPERS
    # ========================================================

    @staticmethod
    def _is_commit_evidence(
        evidence: RawEvidence,
    ) -> bool:

        return (
            evidence.kind.lower()
            in {
                "github_commit",
                "commit",
                "code_change",
            }
        )

    @staticmethod
    def _is_pull_request_evidence(
        evidence: RawEvidence,
    ) -> bool:

        return (
            evidence.kind.lower()
            in {
                "github_pull_request",
                "pull_request",
                "pr",
            }
        )

    # ========================================================
    # GITHUB COMMIT
    # ========================================================

    @staticmethod
    def _convert_to_github_commit(
        evidence: RawEvidence,
    ) -> GitHubCommit | None:

        metadata = (
            evidence.metadata or {}
        )

        repository = metadata.get(
            "repository"
        )

        sha = (
            metadata.get(
                "commit_sha"
            )
            or metadata.get(
                "sha"
            )
        )

        if not repository or not sha:

            return None

        pull_requests: list[
            GitHubPullRequest
        ] = []

        raw_prs = metadata.get(
            "pull_requests",
            [],
        )

        if isinstance(
            raw_prs,
            list,
        ):

            for raw_pr in raw_prs:

                if not isinstance(
                    raw_pr,
                    dict,
                ):
                    continue

                number = raw_pr.get(
                    "number"
                )

                if number is None:
                    continue

                try:

                    number = int(
                        number
                    )

                except (
                    TypeError,
                    ValueError,
                ):

                    continue

                pull_requests.append(
                    GitHubPullRequest(

                        number=number,

                        title=str(
                            raw_pr.get(
                                "title",
                                "",
                            )
                        ),

                        url=raw_pr.get(
                            "url"
                        ),

                        state=raw_pr.get(
                            "state"
                        ),

                        merged_at=raw_pr.get(
                            "merged_at"
                        ),

                        user=raw_pr.get(
                            "user"
                        ),

                        changed_files=list(
                            raw_pr.get(
                                "changed_files",
                                [],
                            )
                            or []
                        ),
                    )
                )

        return GitHubCommit(

            repository=str(
                repository
            ),

            sha=str(
                sha
            ),

            message=evidence.message,

            author=metadata.get(
                "author"
            ),

            author_email=metadata.get(
                "author_email"
            ),

            timestamp=evidence.timestamp,

            url=(
                metadata.get(
                    "commit_url"
                )
                or metadata.get(
                    "url"
                )
            ),

            pull_requests=pull_requests,

            changed_files=list(
                metadata.get(
                    "changed_files",
                    [],
                )
                or []
            ),

            change_before_incident_minutes=(
                _safe_float(
                    metadata.get(
                        "change_before_incident_minutes"
                    )
                )
            ),
        )

    # ========================================================
    # GITHUB PULL REQUEST
    # ========================================================

    @staticmethod
    def _convert_to_github_pull_request(
        evidence: RawEvidence,
    ) -> GitHubPullRequest | None:

        metadata = (
            evidence.metadata or {}
        )

        number = (
            metadata.get(
                "pr_number"
            )
            or metadata.get(
                "number"
            )
        )

        if number is None:

            return None

        try:

            number = int(
                number
            )

        except (
            TypeError,
            ValueError,
        ):

            return None

        return GitHubPullRequest(

            number=number,

            title=str(
                metadata.get(
                    "title",
                    evidence.message,
                )
            ),

            url=(
                metadata.get(
                    "pr_url"
                )
                or metadata.get(
                    "url"
                )
            ),

            state=metadata.get(
                "state"
            ),

            merged_at=metadata.get(
                "merged_at"
            ),

            user=metadata.get(
                "user"
            ),

            changed_files=list(
                metadata.get(
                    "changed_files",
                    [],
                )
                or []
            ),
        )

    # ========================================================
    # MOST RELEVANT COMMIT
    # ========================================================

    @staticmethod
    def _find_most_relevant_commit(
        commits: list[GitHubCommit],
    ) -> GitHubCommit | None:

        if not commits:

            return None

        with_distance = [
            commit
            for commit in commits
            if (
                commit
                .change_before_incident_minutes
                is not None
            )
        ]

        if with_distance:

            return min(
                with_distance,
                key=lambda commit: (
                    commit.change_before_incident_minutes
                    if (
                        commit.change_before_incident_minutes
                        is not None
                    )
                    else float("inf")
                ),
            )

        return commits[0]

    # ========================================================
    # GITHUB CORRELATION
    # ========================================================

    @staticmethod
    def _calculate_github_correlation(
        minutes: float | None,
    ) -> str:

        if minutes is None:

            return "NONE"

        if minutes < 0:

            return "NONE"

        if minutes <= 15:

            return "HIGH"

        if minutes <= 60:

            return "MEDIUM"

        return "LOW"

    # ========================================================
    # GITHUB EXPLANATION
    # ========================================================

    @staticmethod
    def _build_github_explanation(
        *,
        commits: list[GitHubCommit],
        pull_requests: list[
            GitHubPullRequest
        ],
        most_relevant_commit: (
            GitHubCommit | None
        ),
        correlation: str,
    ) -> str:

        if not commits and not pull_requests:

            return (
                "No relevant GitHub changes were detected."
            )

        parts: list[str] = []

        if commits:

            parts.append(
                f"{len(commits)} recent GitHub "
                f"commit(s) detected"
            )

        if pull_requests:

            parts.append(
                f"{len(pull_requests)} related "
                f"pull request(s) detected"
            )

        explanation = (
            "; ".join(parts)
            + "."
        )

        if (
            most_relevant_commit
            and
            most_relevant_commit
            .change_before_incident_minutes
            is not None
        ):

            minutes = (
                most_relevant_commit
                .change_before_incident_minutes
            )

            explanation += (
                f" The most relevant commit occurred "
                f"approximately {minutes:.1f} minute(s) "
                f"before the incident."
            )

        if correlation == "HIGH":

            explanation += (
                " The timing shows a high temporal "
                "correlation with the incident."
            )

        elif correlation == "MEDIUM":

            explanation += (
                " The timing shows a moderate temporal "
                "correlation with the incident."
            )

        elif correlation == "LOW":

            explanation += (
                " The timing shows a weak temporal "
                "correlation with the incident."
            )

        return explanation

    # ========================================================
    # SAVE REPORT
    # ========================================================

    def save(
        self,
        report: IncidentReport,
    ) -> str:
        from .report_store import save_report

        return save_report(report, self.config)


class IncidentPipeline:
    def __init__(self, config: AgentConfig | None = None):
        self.config = config or AgentConfig()
        self.evidence_agent = EvidenceAgent(self.config)
        self.rac_agent = RACAgent(self.config)
        self.report_agent = ReportAgent(self.config)
        self.github_adapter = None
        if (
            self.config.github_enabled
            and self.config.github_repository
            and self.config.github_token
        ):
            self.github_adapter = GitHubEvidenceAdapter(
                repository=self.config.github_repository,
                token=self.config.github_token,
                api_url=self.config.github_api_url,
            )

    async def run(
        self,
        event: IncidentEvent,
        evidence: EvidenceBundle,
        save: bool = False,
    ) -> IncidentReport:
        bundle = evidence.model_copy(deep=True)
        if self.github_adapter is not None:
            github_evidence = await asyncio.to_thread(
                self.github_adapter.collect,
                incident=event,
                window_minutes=self.config.github_lookback_minutes,
            )
            bundle.items.extend(github_evidence)
        repository_evidence = EvidenceCollector(
            self.config
        ).collect_repository_evidence(event, bundle.items)
        bundle.items.extend(repository_evidence)
        component = detect_component(event, bundle.items)
        evidence_finding = self.evidence_agent.run(
            event=event,
            bundle=bundle,
            component=component,
        )
        rac = await self.rac_agent.run(
            event=event,
            component=component,
            evidence=evidence_finding,
        )
        report = self.report_agent.run(
            event=event,
            component=component,
            evidence=evidence_finding,
            rac=rac,
        )
        if save:
            self.report_agent.save(report)
        return report


# ============================================================
# UTILITY
# ============================================================

def _safe_float(
    value: Any,
) -> float | None:

    if value is None:

        return None

    try:

        return float(
            value
        )

    except (
        TypeError,
        ValueError,
    ):

        return None