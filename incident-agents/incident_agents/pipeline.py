from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .config import AgentConfig
from .models import (
    ComponentFinding,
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

        incident_type = self._build_incident_type(
            error_info=error_info,
            fallback=rac.incident_type,
        )

        github_summary = self._build_github_summary(
            evidence
        )

        root_cause = rac.root_cause

        if (
            error_info["error_type"]
            or error_info["error_message"]
        ):

            root_cause = self._build_root_cause(
                error_info=error_info,
                original=root_cause,
            )

        # ----------------------------------------------------
        # Technical explanation
        # ----------------------------------------------------

        technical_explanation = (
            self._build_technical_explanation(
                error_info=error_info,
                original=rac.technical_explanation,
            )
        )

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
                rac.recovery_actions
            ),

            verification_actions=(
                rac.verification_actions
            ),

            preventive_actions=(
                rac.preventive_actions
            ),

            # =================================================
            # MISSING EVIDENCE
            # =================================================

            missing_evidence=(
                rac.missing_evidence
            ),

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
    # BUILD EXACT INCIDENT TYPE
    # ========================================================

    @staticmethod
    def _build_incident_type(
        *,
        error_info: dict[str, Any],
        fallback: str,
    ) -> str:

        error_type = (
            error_info.get(
                "error_type"
            )
        )

        error_message = (
            error_info.get(
                "error_message"
            )
        )

        if (
            error_type
            and error_message
        ):

            return (
                f"{error_type}: "
                f"{error_message}"
            )

        if error_type:

            return str(
                error_type
            )

        return fallback

    # ========================================================
    # SUMMARY
    # ========================================================

    @staticmethod
    def _build_summary(
        *,
        incident_type: str,
        component: str,
        original: str,
    ) -> str:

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
    # ROOT CAUSE
    # ========================================================

    @staticmethod
    def _build_root_cause(
        *,
        error_info: dict[str, Any],
        original: str,
    ) -> str:

        error_type = (
            error_info.get(
                "error_type"
            )
        )

        error_message = (
            error_info.get(
                "error_message"
            )
        )

        location = (
            error_info.get(
                "error_location"
            )
        )

        function = (
            error_info.get(
                "error_function"
            )
        )

        if not (
            error_type
            or error_message
        ):

            return original

        parts: list[str] = []

        if error_type:

            parts.append(
                str(
                    error_type
                )
            )

        if error_message:

            parts.append(
                str(
                    error_message
                )
            )

        result = ": ".join(
            parts
        )

        if location:

            result += (
                f". Failure location: "
                f"{location}"
            )

        if function:

            result += (
                f" in `{function}()`"
            )

        return (
            result
            + "."
        )

    # ========================================================
    # TECHNICAL EXPLANATION
    # ========================================================

    @staticmethod
    def _build_technical_explanation(
        *,
        error_info: dict[str, Any],
        original: str,
    ) -> str:

        error_type = (
            error_info.get(
                "error_type"
            )
        )

        error_message = (
            error_info.get(
                "error_message"
            )
        )

        location = (
            error_info.get(
                "error_location"
            )
        )

        endpoint = (
            error_info.get(
                "error_endpoint"
            )
        )

        raw_error = (
            error_info.get(
                "raw_error"
            )
        )

        if not (
            error_type
            or error_message
            or raw_error
        ):

            return original

        parts: list[str] = []

        if error_type:

            parts.append(
                f"The application reported "
                f"`{error_type}`."
            )

        if error_message:

            parts.append(
                f"Reported message: "
                f"`{error_message}`."
            )

        if endpoint:

            parts.append(
                f"Request endpoint: "
                f"`{endpoint}`."
            )

        if location:

            parts.append(
                f"Failure location: "
                f"`{location}`."
            )

        if original:

            parts.append(
                f"Additional RCA analysis: "
                f"{original}"
            )

        return " ".join(
            parts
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

        directory = Path(
            self.config.report_dir
        )

        print("\n" + "=" * 70)
        print("REPORT SAVE STARTED")
        print("=" * 70)

        print(
            "Incident ID:",
            report.incident_id,
        )

        print(
            "Configured report directory:",
            self.config.report_dir,
        )

        print(
            "Report directory:",
            directory,
        )

        print(
            "Absolute report directory:",
            directory.resolve(),
        )

        directory.mkdir(
            parents=True,
            exist_ok=True,
        )

        version = 1

        while True:

            path = (
                directory
                / f"{report.incident_id}-{version}.json"
            )

            if not path.exists():

                break

            version += 1

        content = json.dumps(
            report.model_dump(),
            indent=2,
            default=str,
        )

        path.write_text(
            content,
            encoding="utf-8",
        )

        if not path.exists():

            raise RuntimeError(
                "Report file was not created: "
                f"{path}"
            )

        print(
            "REPORT SAVED SUCCESSFULLY"
        )

        print(
            "Report:",
            path.resolve(),
        )

        print(
            "Size:",
            path.stat().st_size,
            "bytes",
        )

        print("=" * 70 + "\n")

        return str(path)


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