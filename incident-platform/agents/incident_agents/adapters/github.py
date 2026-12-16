from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

import requests

from incident_agents.models import (
    IncidentEvent,
    RawEvidence,
)


class GitHubEvidenceAdapter:
    """
    Collects GitHub evidence around an incident timestamp.

    Evidence includes:
    - Recent commits
    - Associated pull requests
    - Changed files
    - PR merge information
    """

    def __init__(
        self,
        repository: str,
        token: str,
        api_url: str = "https://api.github.com",
        timeout: int = 15,
    ) -> None:

        if not repository:
            raise ValueError(
                "GitHub repository is required"
            )

        if not token:
            raise ValueError(
                "GitHub token is required"
            )

        if "/" not in repository:
            raise ValueError(
                "Repository must be in the format "
                "'owner/repository'"
            )

        self.repository = repository.strip("/")

        self.token = token

        self.api_url = api_url.rstrip("/")

        self.timeout = timeout

        self.session = requests.Session()

        self.session.headers.update(
            {
                "Accept":
                    "application/vnd.github+json",

                "Authorization":
                    f"Bearer {self.token}",

                "X-GitHub-Api-Version":
                    "2022-11-28",
            }
        )

    # ========================================================================
    # HTTP REQUEST
    # ========================================================================

    def _request(
        self,
        method: str,
        path: str,
        params: dict[str, Any] | None = None,
    ) -> Any:

        url = (
            f"{self.api_url}"
            f"{path}"
        )

        response = self.session.request(
            method=method,
            url=url,
            params=params,
            timeout=self.timeout,
        )

        response.raise_for_status()

        return response.json()

    # ========================================================================
    # COMMITS
    # ========================================================================

    def get_commits(
        self,
        since: datetime,
        until: datetime,
        per_page: int = 50,
    ) -> list[dict[str, Any]]:
        """
        Return commits made within time window.
        """

        if since.tzinfo is None:
            since = since.replace(
                tzinfo=timezone.utc
            )

        if until.tzinfo is None:
            until = until.replace(
                tzinfo=timezone.utc
            )

        since = since.astimezone(
            timezone.utc
        )

        until = until.astimezone(
            timezone.utc
        )

        data = self._request(
            "GET",
            f"/repos/{self.repository}/commits",
            params={
                "since":
                    since.isoformat(),

                "until":
                    until.isoformat(),

                "per_page":
                    min(per_page, 100),
            },
        )

        return (
            data
            if isinstance(data, list)
            else []
        )

    # ========================================================================
    # COMMIT → PULL REQUESTS
    # ========================================================================

    def get_commit_pull_requests(
        self,
        commit_sha: str,
    ) -> list[dict[str, Any]]:
        """
        Find pull requests associated with a commit.
        """

        data = self._request(
            "GET",
            f"/repos/{self.repository}"
            f"/commits/{commit_sha}/pulls",
        )

        return (
            data
            if isinstance(data, list)
            else []
        )

    # ========================================================================
    # PULL REQUEST FILES
    # ========================================================================

    def get_pull_request_files(
        self,
        pull_number: int,
        per_page: int = 100,
    ) -> list[dict[str, Any]]:
        """
        Return files changed by a pull request.
        """

        data = self._request(
            "GET",
            f"/repos/{self.repository}"
            f"/pulls/{pull_number}/files",
            params={
                "per_page":
                    min(per_page, 100),
            },
        )

        return (
            data
            if isinstance(data, list)
            else []
        )

    # ========================================================================
    # TIMESTAMP PARSER
    # ========================================================================

    @staticmethod
    def _parse_timestamp(
        value: str | None,
    ) -> datetime | None:

        if not value:
            return None

        try:

            timestamp = value.replace(
                "Z",
                "+00:00",
            )

            parsed = datetime.fromisoformat(
                timestamp
            )

            if parsed.tzinfo is None:
                parsed = parsed.replace(
                    tzinfo=timezone.utc
                )

            return parsed.astimezone(
                timezone.utc
            )

        except ValueError:

            return None

    # ========================================================================
    # COMMIT MESSAGE
    # ========================================================================

    @staticmethod
    def _commit_message(
        commit: dict[str, Any],
    ) -> str:

        message = (
            commit
            .get("commit", {})
            .get("message", "")
        )

        if not message:
            return ""

        return message.splitlines()[0]

    # ========================================================================
    # COLLECT GITHUB EVIDENCE
    # ========================================================================

    def collect(
        self,
        incident: IncidentEvent,
        window_minutes: int = 60,
        max_commits: int = 20,
    ) -> list[RawEvidence]:
        """
        Collect GitHub evidence around the incident timestamp.

        The time window is:

            incident_time - window_minutes
            incident_time

        """

        incident_timestamp = (
            incident.incident_timestamp
        )

        if not incident_timestamp:
            raise ValueError(
                "Incident timestamp is required"
            )

        if incident_timestamp.endswith("Z"):

            incident_timestamp = (
                incident_timestamp[:-1]
                + "+00:00"
            )

        incident_time = datetime.fromisoformat(
            incident_timestamp
        )

        # If the timestamp has no timezone,
        # treat it as UTC.
        if incident_time.tzinfo is None:

            incident_time = (
                incident_time.replace(
                    tzinfo=timezone.utc
                )
            )

        # Always normalize to UTC.
        incident_time = (
            incident_time.astimezone(
                timezone.utc
            )
        )

        # ====================================================================
        # BUILD GITHUB LOOKBACK WINDOW
        # ====================================================================

        start_time = (
            incident_time
            - timedelta(
                minutes=window_minutes
            )
        )

        end_time = incident_time

        # ====================================================================
        # GET COMMITS
        # ====================================================================

        commits = self.get_commits(
            since=start_time,
            until=end_time,
            per_page=max_commits,
        )

        evidence: list[RawEvidence] = []

        # ====================================================================
        # PROCESS COMMITS
        # ====================================================================

        for commit in commits[:max_commits]:

            sha = commit.get(
                "sha"
            )

            if not sha:
                continue

            commit_data = commit.get(
                "commit",
                {},
            )

            author_data = (
                commit_data.get(
                    "author"
                )
                or {}
            )

            author_name = (
                author_data.get(
                    "name"
                )
            )

            author_email = (
                author_data.get(
                    "email"
                )
            )

           
        # ====================================================================
        # COMMIT TIMESTAMP
        # ====================================================================


            commit_timestamp = (
                self._parse_timestamp(
                    author_data.get(
                        "date"
                    )
                )
            )

            if commit_timestamp is None:

                commit_timestamp = (
                    incident_time
                )

          
        # ====================================================================
        # COMMIT MESSAGE
        # ====================================================================


            message = (
                self._commit_message(
                    commit
                )
            )

            html_url = (
                commit.get(
                    "html_url"
                )
            )

            metadata: dict[str, Any] = {

                "repository":
                    self.repository,

                "commit_sha":
                    sha,

                "commit_url":
                    html_url,

                "author":
                    author_name,

                "author_email":
                    author_email,

                "commit_message":
                    message,

                "commit_timestamp":
                    commit_timestamp.isoformat(),
            }

            labels = {

                "provider":
                    "github",

                "repository":
                    self.repository,

                "commit_sha":
                    sha,
            }

            # ================================================================
            # ASSOCIATED PULL REQUESTS
            # ================================================================

            pull_requests = (
                self.get_commit_pull_requests(
                    sha
                )
            )

            pr_data: list[
                dict[str, Any]
            ] = []

            for pr in pull_requests:

                pr_number = pr.get(
                    "number"
                )

                if not pr_number:
                    continue


                files = (
                    self.get_pull_request_files(
                        pr_number
                    )
                )

                changed_files = [

                    {
                        "filename":
                            file.get(
                                "filename"
                            ),

                        "status":
                            file.get(
                                "status"
                            ),

                        "additions":
                            file.get(
                                "additions",
                                0,
                            ),

                        "deletions":
                            file.get(
                                "deletions",
                                0,
                            ),

                        "changes":
                            file.get(
                                "changes",
                                0,
                            ),

                        "patch":
                            str(
                                file.get(
                                    "patch",
                                    "",
                                )
                            )[:12000],
                    }

                    for file in files
                ]

                
            # ====================================================================
            # PR INFO
            # ====================================================================

                pr_info = {

                    "number":
                        pr_number,

                    "title":
                        pr.get(
                            "title"
                        ),

                    "url":
                        pr.get(
                            "html_url"
                        ),

                    "state":
                        pr.get(
                            "state"
                        ),

                    "merged_at":
                        pr.get(
                            "merged_at"
                        ),

                    "user":
                        (
                            pr.get(
                                "user"
                            )
                            or {}
                        ).get(
                            "login"
                        ),

                    "changed_files":
                        changed_files,
                }

                pr_data.append(
                    pr_info
                )

            # ================================================================
            # PR METADATA
            # ================================================================

            metadata[
                "pull_requests"
            ] = pr_data

            if pr_data:

                pr_numbers = [

                    str(
                        pr["number"]
                    )

                    for pr in pr_data

                    if pr.get(
                        "number"
                    )
                ]

                labels[
                    "pull_requests"
                ] = ",".join(
                    pr_numbers
                )

            # ================================================================
            # CHANGED FILES
            # ================================================================

            changed_filenames: list[
                str
            ] = []

            for pr in pr_data:

                for file in pr.get(
                    "changed_files",
                    [],
                ):

                    filename = file.get(
                        "filename"
                    )

                    if filename:
                        changed_filenames.append(
                            filename
                        )

            metadata[
                "changed_files"
            ] = changed_filenames

            changed_files_text = (

                ", ".join(
                    changed_filenames
                )

                if changed_filenames

                else
                    "No changed files available"
            )

            # ================================================================
            # PR TEXT
            # ================================================================

            pr_text = ""

            if pr_data:

                pr_text = (
                    " Pull requests: "
                    + ", ".join(

                        f"#{pr['number']} "
                        f"{pr.get('title', '')}"

                        for pr in pr_data
                    )
                )

            # ================================================================
            # EVIDENCE MESSAGE
            # ================================================================

            evidence_message = (

                f"GitHub commit "
                f"{sha[:12]}: "
                f"{message}. "

                f"Author: "
                f"{author_name or 'unknown'}. "

                f"Changed files: "
                f"{changed_files_text}."

                f"{pr_text}"
            )

            evidence.append(

                RawEvidence(

                    source="github",

                    timestamp=
                        commit_timestamp.isoformat(),

                    message=
                        evidence_message,

                    component=None,

                    kind="code_change",

                    labels=labels,

                    metadata=metadata,
                )
            )

        return evidence