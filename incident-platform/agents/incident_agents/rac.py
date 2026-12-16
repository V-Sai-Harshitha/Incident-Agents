from __future__ import annotations

import asyncio
import os
import re

from .config import AgentConfig
from .database_errors import diagnose as diagnose_database_error
from .metrics import RAC_ANALYSIS
from .models import ComponentFinding, EvidenceFinding, Hypothesis, IncidentEvent, RACFinding, RawEvidence


class RACAgent:

    _CAUSE_KEYS = (
        "root_cause",
        "cause",
        "failure_reason",
        "condition",
    )
    _CORRECTION_KEYS = (
        "correction",
        "recommended_change",
        "remediation",
        "fix",
    )
    _CORRELATION_KEYS = (
        "correlation_id",
        "request_id",
        "trace_id",
        "workflow_id",
        "run_id",
    )

    def __init__(self, config: AgentConfig | None = None):
        self.config = config or AgentConfig()
        self._agent = None

        if self.config.llm_enabled:
            # PydanticAI reads provider keys from the environment. The model string
            # selects the provider, e.g. "google:gemini-2.5-flash" or "openai:gpt-4o-mini".
            if self.config.gemini_api_key:
                os.environ.setdefault("GOOGLE_API_KEY", self.config.gemini_api_key)
            if self.config.openai_api_key:
                os.environ.setdefault("OPENAI_API_KEY", self.config.openai_api_key)
            try:
                from pydantic_ai import Agent

                self._agent = Agent(
                    model=self.config.llm_model,
                    output_type=RACFinding,
                    system_prompt=(
                        "You are a senior enterprise incident-response engineer. Your primary "
                        "objective is to answer: What should the developer do for THIS specific "
                        "incident, based on the available evidence? Analyze the complete incident "
                        "and every correlated primary/supporting evidence item before recommending "
                        "anything. Reconstruct, where supported: entry point or trigger -> request "
                        "or operation -> service/component -> function -> failing statement -> "
                        "violated condition or contract -> root cause -> impact. Use incident "
                        "metadata, timestamps, correlation/request/trace/workflow identifiers, "
                        "endpoint and status, exception and traceback, logs, metrics, traces, source "
                        "and surrounding source, definitions, models, schemas, contracts, config, "
                        "dependencies, callers, tests, and execution history only when supplied and "
                        "confidently correlated to this incident. Repository evidence is labeled by "
                        "artifact_role; use failing_source, related_definition, and test artifacts "
                        "together to establish the actual operation and intended behavior. Do not use "
                        "stale, unrelated, or merely similar evidence. Find the earliest causally "
                        "supported application-owned failure. Do not automatically promote a final "
                        "exception line, HTTP status, handler, middleware, logger, deliberate raise, "
                        "framework frame, or downstream symptom to root cause. Do not blame framework "
                        "or dependency code unless evidence proves it is defective. Inspect the actual "
                        "failing statement and its object, inputs, contract, callers, and downstream "
                        "expectations. Treat supplied source as evidence to analyze, not as a reason "
                        "to ask the developer to capture code, callers, or inputs already present. "
                        "Do not declare uncertainty merely because the exception message omits the "
                        "cause: first determine whether failing_source plus related_definition or test "
                        "artifacts establish the attempted operation, actual interface, mismatch, and "
                        "supported correction. When evidence establishes the exact correction, state "
                        "the file, line, function, incorrect usage, supported correction, and expected "
                        "behavior that are actually available; do not replace a proven correction with "
                        "vague language. Never invent files, lines, symbols, fields, APIs, configuration, "
                        "commands, tests, behavior, state, defects, remediation, approval, execution, "
                        "deployment, recovery, or verification. Do not infer a fix from exception type, "
                        "status, component, category, or a generic template. If evidence does not "
                        "conclusively establish root cause, root_cause must begin exactly: 'Root cause "
                        "could not be conclusively determined from the available evidence.' State the "
                        "specific missing evidence and make the first recovery action the targeted "
                        "confirmation needed to distinguish the relevant possibilities; do not list "
                        "speculative causes. recovery_actions must be concise, ordered, incident-specific, "
                        "and causally supported. Normally return two to five meaningful actions, without "
                        "forcing a fixed template. Each should identify what to do, where when known, why, "
                        "and what result confirms it. Avoid 'capture', 'investigate', 'review', 'resolve', "
                        "or 'correct the condition' when supplied evidence supports a more specific change. "
                        "Target only implicated code or configuration. Put "
                        "immediate resolution in recovery_actions, proof after the change in "
                        "verification_actions, and only evidence-supported long-term improvements in "
                        "preventive_actions. Tests must reproduce the failed behavior and prove intended "
                        "success; use supplied test artifacts and names, and never invent a test file, "
                        "name, or command. recommended_commands may contain only exact entries from "
                        "repository_commands in the runtime prompt. Do not automatically recommend a "
                        "restart, redeploy, rollback, cache clear, database restart, or infrastructure "
                        "change; mention loading a corrected version only when a code/config change "
                        "requires it, without inventing a mechanism. Verification must repeat the "
                        "original failed operation under equivalent conditions and prove both expected "
                        "success and absence of the original failure. Keep executed_actions empty. Never "
                        "claim an action was approved, executed, deployed, recovered, or verified unless "
                        "explicit execution evidence proves that separate state. Keep output concise and "
                        "focused on the concrete correction or targeted confirmation for this incident."
                    ),
                )
            except Exception:
                self._agent = None

    @staticmethod
    def _nonempty(value: object) -> str | None:
        if value is None:
            return None
        text = str(value).strip()
        return text or None

    @classmethod
    def _nested_context(cls, metadata: dict[str, object]) -> dict[str, object]:
        context: dict[str, object] = {}
        for key in ("request_context", "trace_context", "workflow_context"):
            value = metadata.get(key)
            if isinstance(value, dict):
                context.update(value)
        return context

    @classmethod
    def _collect_analysis_context(
        cls,
        event: IncidentEvent,
        evidence: EvidenceFinding,
    ) -> dict[str, object]:
        items = [*evidence.primary, *evidence.supporting]
        metadata_sets: list[dict[str, object]] = [event.metadata or {}]
        metadata_sets.extend(item.metadata or {} for item in items)

        errors: list[dict[str, object]] = []
        event_error = (event.metadata or {}).get("error")
        if isinstance(event_error, dict):
            errors.append(event_error)
        for item in items:
            error = (item.metadata or {}).get("error")
            if isinstance(error, dict):
                errors.append(error)

        def first_error_value(key: str) -> object:
            for error in errors:
                value = error.get(key)
                if value not in (None, ""):
                    return value
            return None

        error_type = cls._nonempty(first_error_value("type"))
        error_message = cls._nonempty(first_error_value("message"))
        error_file = cls._nonempty(first_error_value("file"))
        error_function = cls._nonempty(first_error_value("function"))
        error_code = cls._nonempty(first_error_value("code"))
        error_endpoint = cls._nonempty(first_error_value("endpoint"))
        error_layer = cls._nonempty(first_error_value("layer"))

        error_line = first_error_value("line")
        if error_line is not None:
            try:
                error_line = int(error_line)
            except (TypeError, ValueError):
                error_line = None

        http_status: int | None = None
        request_url: str | None = None
        commit_sha: str | None = None
        causal_claims: list[str] = []
        corrective_claims: list[str] = []
        correlation: dict[str, set[str]] = {
            key: set() for key in cls._CORRELATION_KEYS
        }

        for metadata in metadata_sets:
            for key in cls._CAUSE_KEYS:
                claim = cls._nonempty(metadata.get(key))
                if claim:
                    causal_claims.append(claim)
            for key in cls._CORRECTION_KEYS:
                claim = cls._nonempty(metadata.get(key))
                if claim:
                    corrective_claims.append(claim)
            status = metadata.get("http_status")
            if http_status is None and status is not None:
                try:
                    http_status = int(status)
                except (TypeError, ValueError):
                    pass
            if request_url is None:
                request_url = cls._nonempty(metadata.get("url"))
            if commit_sha is None:
                commit_sha = cls._nonempty(
                    metadata.get("commit_sha") or metadata.get("sha")
                )
            contexts = [metadata, cls._nested_context(metadata)]
            for context in contexts:
                for key in cls._CORRELATION_KEYS:
                    value = cls._nonempty(context.get(key))
                    if value:
                        correlation[key].add(value)

        if not error_endpoint:
            error_endpoint = request_url

        raw_error = next((item.message for item in items if item.message), None)
        if not error_message:
            error_message = cls._nonempty(raw_error or event.message)
        if not error_type:
            error_type = cls._nonempty(event.event_type) or "observed failure"

        query = next(
            (
                cls._nonempty(metadata.get("query"))
                for metadata in metadata_sets
                if cls._nonempty(metadata.get("query"))
            ),
            None,
        )
        database_diagnosis = None
        for text in dict.fromkeys(
            value
            for value in (
                error_message,
                *(cls._nonempty(metadata.get("database_error")) for metadata in metadata_sets),
                raw_error,
            )
            if value
        ):
            database_diagnosis = diagnose_database_error(str(text), query)
            if database_diagnosis is not None:
                break
        if database_diagnosis is not None:
            # The database's own error text states the violated condition.
            causal_claims.append(database_diagnosis.cause)
            corrective_claims.append(database_diagnosis.correction)

        error_location = None
        if error_file and error_line is not None:
            error_location = f"{error_file}:{error_line}"
        elif error_file:
            error_location = error_file

        evidence_kinds = list(
            dict.fromkeys(item.kind for item in items if item.kind)
        )
        evidence_sources = list(
            dict.fromkeys(item.source for item in items if item.source)
        )
        repository_evidence = [
            {
                "kind": item.kind,
                "content": item.message,
                "metadata": item.metadata,
            }
            for item in items
            if item.source == "repository"
        ]
        source_context = next(
            (
                item
                for item in repository_evidence
                if (item.get("metadata") or {}).get("artifact_role")
                == "failing_source"
            ),
            None,
        )

        return {
            "error_type": error_type,
            "error_message": error_message,
            "error_file": error_file,
            "error_line": error_line,
            "error_function": error_function,
            "error_code": error_code,
            "error_endpoint": error_endpoint,
            "error_layer": error_layer,
            "error_location": error_location,
            "http_status": http_status,
            "request_url": request_url,
            "commit_sha": commit_sha,
            "causal_claims": list(dict.fromkeys(causal_claims)),
            "corrective_claims": list(dict.fromkeys(corrective_claims)),
            "correlation": {
                key: sorted(values)
                for key, values in correlation.items()
                if values
            },
            "evidence_kinds": evidence_kinds,
            "evidence_sources": evidence_sources,
            "repository_evidence": repository_evidence,
            "source_context": source_context,
            "database_diagnosis": database_diagnosis.code if database_diagnosis else None,
            "items": items,
        }

    @staticmethod
    def _is_dependency_path(path: str) -> bool:
        normalized = path.replace("\\", "/")
        return any(
            marker in normalized
            for marker in ("/site-packages/", "/dist-packages/", "/node_modules/", "/usr/lib/python")
        )

    @staticmethod
    def _cause_is_established(context: dict[str, object]) -> bool:
        return bool(context.get("causal_claims"))

    @staticmethod
    def _evidence_sentence(context: dict[str, object]) -> str:
        kinds = ", ".join(context.get("evidence_kinds") or []) or "unspecified evidence"
        sources = ", ".join(context.get("evidence_sources") or []) or "unknown sources"
        sentence = f"The correlated evidence set contains {kinds} from {sources}."
        correlation = context.get("correlation") or {}
        if correlation:
            identifiers = ", ".join(
                f"{key}={value}"
                for key, values in correlation.items()
                for value in values
            )
            sentence += f" Correlation identifiers present: {identifiers}."
        return sentence

    @staticmethod
    def _artifact_values(
        context: dict[str, object],
        role: str | None = None,
    ) -> list[dict[str, object]]:
        artifacts = context.get("repository_evidence") or []
        return [
            artifact
            for artifact in artifacts
            if isinstance(artifact, dict)
            and (
                role is None
                or (artifact.get("metadata") or {}).get("artifact_role") == role
            )
        ]

    @classmethod
    def _artifact_anchors(
        cls,
        artifacts: list[dict[str, object]],
    ) -> list[str]:
        anchors: list[str] = []
        for artifact in artifacts:
            metadata = artifact.get("metadata") or {}
            path = cls._nonempty(metadata.get("path"))
            if path:
                anchors.extend((path, os.path.basename(path)))
            anchors.extend(
                str(symbol)
                for symbol in metadata.get("matched_symbols") or []
                if cls._nonempty(symbol)
            )
        return list(dict.fromkeys(anchor for anchor in anchors if anchor))

    @classmethod
    def _recommendation_deficiencies(
        cls,
        finding: RACFinding,
        context: dict[str, object],
    ) -> list[str]:
        source_artifacts = cls._artifact_values(context, "failing_source")
        definition_artifacts = cls._artifact_values(context, "related_definition")
        test_artifacts = cls._artifact_values(context, "test")
        if not source_artifacts:
            return []

        deficiencies: list[str] = []
        root_cause = finding.root_cause.strip()
        if root_cause.startswith(
            "Root cause could not be conclusively determined from the available evidence."
        ) and definition_artifacts:
            deficiencies.append(
                "The conclusion declares uncertainty without explaining why the supplied failing "
                "source and related definitions do not establish the mismatch."
            )

        actions_text = " ".join(finding.recovery_actions).lower()
        generic_phrases = (
            "capture the complete calling path",
            "capture the actual inputs",
            "correct the runtime condition",
            "correct the implementation",
            "fix the issue",
            "resolve the issue",
            "update the implementation",
            "review the code",
            "investigate the issue",
        )
        used_phrases = [phrase for phrase in generic_phrases if phrase in actions_text]
        if used_phrases:
            deficiencies.append(
                "The recovery actions use generic wording despite supplied repository evidence: "
                + ", ".join(used_phrases)
                + "."
            )

        source_anchors = cls._artifact_anchors(source_artifacts)
        source_anchors.extend(
            value
            for value in (
                cls._nonempty(context.get("error_location")),
                cls._nonempty(context.get("error_function")),
                cls._nonempty(context.get("error_code")),
            )
            if value
        )
        recommendation_text = " ".join(
            [finding.root_cause, *finding.recovery_actions]
        ).lower()
        if source_anchors and not any(
            anchor.lower() in recommendation_text for anchor in source_anchors
        ):
            deficiencies.append(
                "The diagnosis and recovery actions do not identify the supplied failing "
                "statement, function, or source location."
            )

        definition_anchors = cls._artifact_anchors(definition_artifacts)
        if definition_anchors and not any(
            anchor.lower() in recommendation_text for anchor in definition_anchors
        ):
            deficiencies.append(
                "The recommendation does not use the supplied related definition or its "
                "supported interface to justify the correction."
            )

        if test_artifacts:
            test_anchors = cls._artifact_anchors(test_artifacts)
            if test_anchors and not any(
                anchor.lower() in actions_text for anchor in test_anchors
            ):
                deficiencies.append(
                    "A supplied test artifact covers the path, but no recovery action references it."
                )
        if not finding.verification_actions:
            deficiencies.append(
                "No verification action repeats the operation that originally failed."
            )
        return deficiencies

    @classmethod
    def _refinement_prompt(
        cls,
        prompt: dict[str, object],
        finding: RACFinding,
        deficiencies: list[str],
    ) -> str:
        return str(
            {
                "task": (
                    "Revise the RAC finding. Analyze all supplied failing_source, "
                    "related_definition, and test artifacts before writing actions. Use the "
                    "strongest conclusion they support. If they establish the mismatch and "
                    "correction, state the exact evidence-supported change rather than asking "
                    "the developer to investigate already supplied information."
                ),
                "quality_failures": deficiencies,
                "previous_finding": finding.model_dump(),
                "incident_context": prompt,
                "required_output": (
                    "Return a complete RACFinding with concise incident-specific recovery "
                    "actions, a targeted test recommendation, verification of the original "
                    "failed operation, no invented commands, and executed_actions empty."
                ),
            }
        )

    @classmethod
    @staticmethod
    def _hypotheses(context: dict[str, object], component: ComponentFinding) -> list[Hypothesis]:
        """Possible root causes inferred from the observed error, clearly separated from facts.

        Every hypothesis names the observed fact it rests on. Nothing about logs,
        metrics, commits, or query results is invented.
        """
        error_type = str(context.get("error_type") or "")
        error_message = str(context.get("error_message") or "")
        endpoint = str(context.get("error_endpoint") or "")
        text = f"{error_type} {error_message}".lower()
        observed = f"`{error_type}: {error_message}`" if error_type else "the submitted incident"
        hypotheses: list[Hypothesis] = []

        def add(statement: str, confidence: str = "LOW") -> None:
            hypotheses.append(Hypothesis(statement=statement, basis=f"Inferred only from the observed error {observed}.", confidence=confidence))

        if re.search(r"keyerror", text):
            key = re.search(r"keyerror: '([^']+)'", f"{error_type}: {error_message}", re.I)
            key_part = f" key {key.group(1)!r}" if key else ""
            add(
                f"The operation expected{key_part} to be present in its input data, but the data at runtime did not contain it. "
                "Possible reasons: the upstream producer omitted or renamed the field, or the input shape changed without a code update."
            )
        if re.search(r"attributeerror", text):
            add(
                "The code accessed an attribute or method that the object does not provide in this environment. "
                "Possible reasons: a library version mismatch, a wrong object type reaching this path, or an interface change."
            )
        if re.search(r"\btypeerror\b", text):
            add(
                "A value of an unexpected type reached the failing operation. "
                "Possible reasons: missing input validation, a contract mismatch with an upstream caller, or unexpected null/empty input."
            )
        if re.search(r"zerodivisionerror", text):
            add("A divisor in the failing computation was zero, suggesting missing validation or unexpected empty input data.")
        if re.search(r"connection(refused|error|reset)|timeout|timed out", text):
            add(
                "A downstream dependency could not be reached or stopped responding. "
                "Possible reasons: the dependency is down, network or DNS failure, or an exhausted connection pool.",
                confidence="MEDIUM",
            )
        if re.search(r"importerror|modulenotfounderror", text):
            add(
                "A required module is missing from the runtime environment. "
                "Possible reasons: a missing dependency in the deployment or a packaging error.",
                confidence="MEDIUM",
            )
        if re.search(r"(^|\b)(operationalerror|interfaceerror|databaseerror)\b", text) and not re.search(
            r"(1146|1054|1049|1062|1451|1452|1048|1406|1064|doesn't exist|unknown column|duplicate entry)", text
        ):
            add(
                "The database operation failed for a reason not stated by the error text. "
                "Possible reasons: connectivity, authentication, permissions, or resource exhaustion on the database server."
            )
        http_status = context.get("http_status")
        if not hypotheses and isinstance(http_status, int) and 500 <= http_status < 600 and endpoint:
            add(
                f"The server-side handler for `{endpoint}` failed while processing this request. "
                "The specific failing statement is unknown because no server-side error details were submitted."
            )
        if not hypotheses and error_type and error_type not in {"observed failure", "unknown"}:
            add(
                f"The failure is a `{error_type}` in `{component.component}`. The evidence does not show what input or "
                "dependency state triggered it; collecting the failing operation's inputs and logs would be needed to narrow it further."
            )
        return hypotheses[:3]

    @staticmethod
    def _analysis_limitations(
        evidence: EvidenceFinding,
        collection: list | None,
        only_submitted: bool,
    ) -> list[str]:
        """Honest account of what this analysis could not examine."""
        limitations: list[str] = []
        if only_submitted:
            limitations.append(
                "Analysis is based only on information submitted with the incident; no external evidence was available."
            )
        if not evidence.supporting:
            limitations.append("No corroborating evidence was available to confirm the primary observation.")
        for entry in collection or []:
            source = entry.get("source") if isinstance(entry, dict) else getattr(entry, "source", None)
            status = entry.get("status") if isinstance(entry, dict) else getattr(entry, "status", None)
            if status in {"unavailable", "failed"}:
                limitations.append(f"{source} evidence could not be collected ({status}).")
            elif status == "not_configured":
                limitations.append(f"{source} evidence was not examined because the integration is not configured.")
        if not any(item.source == "repository" for item in evidence.primary + evidence.supporting):
            limitations.append(
                "No source-code evidence was available, so the failing statement could not be compared with its definitions."
            )
        if not any(item.source == "trace" for item in evidence.primary + evidence.supporting):
            limitations.append("No distributed trace evidence was available.")
        return list(dict.fromkeys(limitations))[:8]

    def _deterministic_finding(
        cls,
        event: IncidentEvent,
        component: ComponentFinding,
        evidence: EvidenceFinding,
        context: dict[str, object],
        repository_commands: list[str] | None = None,
        collection: list | None = None,
    ) -> RACFinding:
        error_type = str(context.get("error_type") or "observed failure")
        error_message = str(context.get("error_message") or "No error message supplied")
        error_location = cls._nonempty(context.get("error_location"))
        error_function = cls._nonempty(context.get("error_function"))
        error_code = cls._nonempty(context.get("error_code"))
        if error_location and cls._is_dependency_path(error_location):
            # A frame inside an installed library is where the error surfaced, not
            # code the application owns; never direct a change there.
            error_location = error_function = error_code = None
        endpoint = cls._nonempty(context.get("error_endpoint"))
        error_layer = cls._nonempty(context.get("error_layer"))
        http_status = context.get("http_status")
        causal_claims = [
            str(claim) for claim in context.get("causal_claims", [])
        ]
        corrective_claims = [
            str(claim) for claim in context.get("corrective_claims", [])
        ]
        established = cls._cause_is_established(context)

        symptom = f"`{error_type}`: {error_message}"
        if http_status is not None:
            symptom += f"; observed HTTP status {http_status}"

        if causal_claims:
            root_cause = (
                f"The observed symptom was {symptom}. Correlated evidence explicitly "
                f"establishes the causal condition as: {'; '.join(causal_claims)}."
            )
            if error_location or error_function or error_code:
                root_cause += " The condition affected"
                if error_code:
                    root_cause += f" `{error_code}`"
                if error_function:
                    root_cause += f" in `{error_function}()`"
                if error_location:
                    root_cause += f" at `{error_location}`"
                root_cause += "."
        else:
            root_cause = (
                "Root cause could not be conclusively determined from the available evidence. "
                f"Known: the affected component is `{component.component}` and the observed "
                f"symptom was {symptom}. The failing location or statement, when present, "
                "establishes where the symptom surfaced but not the violated condition or "
                "technical reason the operation could not complete."
            )

        if endpoint:
            root_cause += f" The affected operation was `{endpoint}`."

        explanation: list[str] = [cls._evidence_sentence(context)]
        if endpoint:
            explanation.append(f"The affected request or operation was `{endpoint}`.")
        if error_function and error_location:
            explanation.append(
                f"Execution reached `{error_function}()` at `{error_location}`."
            )
        elif error_location:
            explanation.append(f"The failure was reported at `{error_location}`.")
        if error_code:
            explanation.append(f"The recorded application operation was `{error_code}`.")
        explanation.append(f"The resulting error was {symptom}.")
        if error_layer == "frontend" and not causal_claims:
            explanation.append(
                "The frontend location is an observation or reporting point; the supplied "
                "evidence does not prove that this reporting code caused the underlying failure."
            )
        if established:
            explanation.append(
                "Together these facts establish the causal chain from the affected operation, "
                "through the violated condition, to the observed component or request failure."
            )
        else:
            explanation.append(
                "The supplied evidence establishes the symptom and affected component but "
                "does not establish a complete causal chain."
            )

        supporting_messages = [
            item.message
            for item in evidence.supporting
            if item.message and item.message != error_message
        ]
        if supporting_messages:
            explanation.append(
                "Correlated supporting observations: "
                + "; ".join(supporting_messages[:3])
                + "."
            )

        recovery_actions: list[str] = []
        verification_actions: list[str] = []
        preventive_actions: list[str] = []
        source_context = context.get("source_context")
        definition_artifacts = cls._artifact_values(context, "related_definition")
        test_artifacts = cls._artifact_values(context, "test")
        definition_anchors = cls._artifact_anchors(definition_artifacts)
        test_anchors = cls._artifact_anchors(test_artifacts)
        correlation = context.get("correlation") or {}
        correlation_text = ", ".join(
            f"{key}={value}"
            for key, values in correlation.items()
            for value in values
        )

        if established:
            target_parts = []
            if error_location:
                target_parts.append(f"`{error_location}`")
            if error_function:
                target_parts.append(f"`{error_function}()`")
            target = " in ".join(target_parts) or f"`{component.component}`"
            if corrective_claims:
                recovery_actions.append(
                    f"At {target}, make the evidence-supported change: "
                    f"{'; '.join(corrective_claims)}. This is required because "
                    f"{'; '.join(causal_claims)}."
                )
            else:
                recovery_actions.append(
                    f"At {target}, change the failing operation"
                    f"{f' `{error_code}`' if error_code else ''} because the correlated "
                    f"evidence establishes: {'; '.join(causal_claims)}. The exact "
                    "replacement is not stated by the deterministic evidence; use the supplied "
                    "source and definitions rather than changing unrelated error handling."
                )

            if endpoint:
                if test_anchors:
                    recovery_actions.append(
                        f"Run the supplied test coverage identified by "
                        f"`{', '.join(test_anchors[:3])}` with the incident input for "
                        f"`{endpoint}`; confirm the expected response and absence of "
                        f"`{error_type}: {error_message}`."
                    )
                else:
                    recovery_actions.append(
                        f"Test `{endpoint}` with the input that reproduced this incident; "
                        "assert the expected response and the downstream result established "
                        "by the supplied request path."
                    )
                verification_actions.append(
                    f"Repeat `{endpoint}` under equivalent conditions and confirm the expected "
                    f"response is returned without `{error_type}: {error_message}`."
                )
            elif any(key in correlation for key in ("workflow_id", "run_id")):
                test_reference = (
                    f" using the supplied test artifact `{', '.join(test_anchors[:3])}`"
                    if test_anchors
                    else ""
                )
                recovery_actions.append(
                    f"Test the corrected workflow path{test_reference} with the same inputs "
                    f"as the execution identified by {correlation_text}; confirm it reaches "
                    "the expected workflow result."
                )
                verification_actions.append(
                    f"Run a new equivalent execution and confirm it completes without "
                    f"`{error_type}: {error_message}`."
                )
            elif error_function:
                test_reference = (
                    f" through the supplied test artifact `{', '.join(test_anchors[:3])}`"
                    if test_anchors
                    else ""
                )
                recovery_actions.append(
                    f"Test `{error_function}()`{test_reference} with the incident inputs; "
                    f"confirm its expected result without `{error_type}: {error_message}`."
                )
                verification_actions.append(
                    f"Repeat the affected `{error_function}()` path and confirm it completes "
                    f"without `{error_type}: {error_message}`."
                )
            else:
                verification_actions.append(
                    f"Repeat the affected operation in `{component.component}` and confirm it "
                    f"completes without `{error_type}: {error_message}`."
                )

            if error_code or error_function or endpoint:
                prevention_target = error_code or error_function or endpoint
                preventive_actions.append(
                    f"Add regression coverage for `{prevention_target}` that reproduces the "
                    "established causal condition and asserts the expected result."
                )
        else:
            if error_layer == "frontend" and http_status is not None and endpoint:
                identifier = f" using {correlation_text}" if correlation_text else ""
                recovery_actions.append(
                    f"Retrieve the backend response body and server-side request trace for "
                    f"`{endpoint}`{identifier}; the observed HTTP {http_status} and frontend "
                    "reporting location identify the failed request but not its underlying cause."
                )
            elif source_context and error_location:
                if definition_anchors:
                    recovery_actions.append(
                        f"Compare the failing statement"
                        f"{f' `{error_code}`' if error_code else ''} at `{error_location}`"
                        f"{f' in `{error_function}()`' if error_function else ''} with the "
                        f"supplied related definitions `{', '.join(definition_anchors[:4])}`; "
                        "identify the exact interface or contract mismatch and use only the access "
                        "pattern or value contract those definitions support. The deterministic "
                        "evidence does not state an exact replacement, so no replacement is guessed."
                    )
                else:
                    recovery_actions.append(
                        f"Obtain the definition or contract for the object used by the failing "
                        f"statement{f' `{error_code}`' if error_code else ''} at "
                        f"`{error_location}`{f' in `{error_function}()`' if error_function else ''}; "
                        "the supplied source identifies the operation, but "
                        "not the interface required to determine a safe correction."
                    )
            elif error_location:
                recovery_actions.append(
                    f"Obtain the surrounding application source and operation inputs for "
                    f"`{error_location}`{f' in `{error_function}()`' if error_function else ''} "
                    f"that produced `{error_type}: {error_message}`; they are "
                    "not present in the correlated evidence and are required to identify the "
                    "application-owned failing statement."
                )
            elif http_status is not None and endpoint:
                identifier = f" using {correlation_text}" if correlation_text else ""
                recovery_actions.append(
                    f"Retrieve the response body and server-side request trace for "
                    f"`{endpoint}`{identifier}; the observed HTTP {http_status} identifies the "
                    "failed request but not its underlying cause."
                )
            elif correlation_text:
                recovery_actions.append(
                    f"Retrieve logs, traces, metrics, and dependency events carrying "
                    f"{correlation_text} around the incident timestamp, then identify the first "
                    "failed operation in that correlated path."
                )
            else:
                recovery_actions.append(
                    f"Capture the execution or startup trace for `{component.component}` at "
                    f"the incident timestamp, including the operation inputs and the first "
                    f"application-owned or dependency failure preceding `{error_type}`."
                )
            if error_code or error_function:
                prevention_target = error_code or error_function
                preventive_actions.append(
                    f"Add regression coverage for `{prevention_target}` using the incident "
                    "input and assert that the original failure does not recur."
                )

        if endpoint:
            business_impact = (
                f"The incident prevented `{endpoint}` from completing successfully in "
                f"`{component.component}`."
            )
        else:
            business_impact = (
                f"The incident disrupted the observed operation of `{component.component}`."
            )
        business_impact += (
            " Broader user, transaction, or availability impact is not asserted because "
            "the supplied evidence does not quantify it."
        )

        confidence = "LOW"
        if established:
            confidence = "HIGH" if evidence.validation == "VALIDATED" else "MEDIUM"

        missing_evidence = list(evidence.missing)
        if not established:
            missing_evidence.append(
                "A complete causal trace containing an application-owned operation or a "
                "confirmed dependency, configuration, or resource condition."
            )
        if not evidence.supporting:
            missing_evidence.append(
                "Correlated supporting evidence from the affected operation or component."
            )

        only_submitted = all(
            (item.metadata or {}).get("provenance") == "submitted_by_application"
            for item in evidence.primary
        ) and bool(evidence.primary)
        hypotheses = [] if established else cls._hypotheses(context, component)
        limitations = cls._analysis_limitations(evidence, collection, only_submitted)

        return RACFinding(
            incident_type=component.incident_type,
            component=component.component,
            confidence=confidence,
            severity=component.severity,
            root_cause=root_cause,
            summary=event.message or f"{component.incident_type} detected.",
            technical_explanation=" ".join(explanation),
            business_impact=business_impact,
            missing_evidence=list(dict.fromkeys(missing_evidence)),
            recovery_actions=recovery_actions,
            verification_actions=verification_actions,
            preventive_actions=preventive_actions,
            recommended_commands=list(repository_commands or []),
            hypotheses=hypotheses,
            analysis_limitations=limitations,
            executed_actions=[],
        )

    async def run(
        self,
        event: IncidentEvent,
        component: ComponentFinding,
        evidence: EvidenceFinding,
        repository_commands: list[str] | None = None,
        collection: list | None = None,
    ) -> RACFinding:
        repository_commands = list(
            dict.fromkeys(
                command.strip()
                for command in (repository_commands or [])
                if command and command.strip()
            )
        )
        if not evidence.primary and not evidence.supporting:
            empty_limitations = self._analysis_limitations(
                evidence,
                collection,
                only_submitted=False,
            )
            return RACFinding(
                incident_type="No Current Incident Detected",
                component=component.component,
                confidence="LOW",
                severity="NONE",
                root_cause=(
                    "Root cause could not be conclusively determined from the available evidence. "
                    "No validated incident evidence was supplied."
                ),
                summary="No validated incident evidence was available.",
                technical_explanation=(
                    "The Evidence Agent could not correlate a concrete failure with the "
                    "incident timestamp."
                ),
                business_impact="Impact could not be established from the available evidence.",
                recovery_actions=[
                    f"Collect timestamped evidence for the failed operation in "
                    f"`{component.component}`, including its trigger, inputs, and the first "
                    "application-owned or dependency failure; this is required to establish "
                    "a causal path before recommending a change."
                ],
                missing_evidence=list(
                    dict.fromkeys(
                        [
                            *evidence.missing,
                            "Timestamped application or service evidence",
                            "Relevant metrics, traces, logs, or health signals",
                        ]
                    )
                ),
                analysis_limitations=empty_limitations,
                executed_actions=[],
            )

        context = self._collect_analysis_context(event, evidence)

        if self._agent:
            prompt = {
                "incident": event.model_dump(),
                "component_finding": component.model_dump(),
                "evidence_validation": evidence.validation,
                "evidence_explanation": evidence.explanation,
                "primary_evidence": [item.model_dump() for item in evidence.primary],
                "supporting_evidence": [item.model_dump() for item in evidence.supporting],
                "missing_evidence": evidence.missing,
                "correlation_seconds": evidence.correlation_seconds,
                "normalized_analysis_context": {
                    key: value
                    for key, value in context.items()
                    if key not in {"items", "repository_evidence", "source_context"}
                },
                "repository_evidence": context.get("repository_evidence") or [],
                "analysis_requirements": [
                    "Identify the application-owned failing statement from failing_source.",
                    "Explain what the statement attempted using its surrounding source.",
                    "Use related_definition artifacts to identify the actual supported interface.",
                    "Explain the mismatch and why it produced the observed failure.",
                    "State the concrete correction when the evidence establishes it.",
                    "Reference supplied test artifacts; otherwise describe the behavior to test.",
                    "Verify by repeating the original failed operation.",
                ],
                "repository_commands": repository_commands,
            }
            try:
                result = await asyncio.wait_for(
                    self._agent.run(str(prompt)),
                    timeout=120,
                )
                finding = result.output if hasattr(result, "output") else result.data
                deficiencies = self._recommendation_deficiencies(finding, context)
                for _ in range(2):
                    if not deficiencies:
                        break
                    try:
                        refined_result = await asyncio.wait_for(
                            self._agent.run(
                                self._refinement_prompt(prompt, finding, deficiencies)
                            ),
                            timeout=120,
                        )
                        refined_finding = (
                            refined_result.output
                            if hasattr(refined_result, "output")
                            else refined_result.data
                        )
                        refined_deficiencies = self._recommendation_deficiencies(
                            refined_finding,
                            context,
                        )
                        if len(refined_deficiencies) >= len(deficiencies):
                            break
                        finding = refined_finding
                        deficiencies = refined_deficiencies
                    except Exception:
                        break
                fallback = self._deterministic_finding(
                    event=event,
                    component=component,
                    evidence=evidence,
                    context=context,
                    repository_commands=repository_commands,
                    collection=collection,
                )
                for field in (
                    "root_cause",
                    "summary",
                    "technical_explanation",
                    "business_impact",
                    "recovery_actions",
                    "verification_actions",
                ):
                    if not getattr(finding, field):
                        setattr(finding, field, getattr(fallback, field))
                finding.recovery_actions = list(
                    dict.fromkeys(
                        action.strip()
                        for action in finding.recovery_actions
                        if action and action.strip()
                    )
                )
                finding.verification_actions = list(
                    dict.fromkeys(
                        action.strip()
                        for action in finding.verification_actions
                        if action and action.strip()
                    )
                )
                finding.preventive_actions = list(
                    dict.fromkeys(
                        action.strip()
                        for action in finding.preventive_actions
                        if action and action.strip()
                    )
                )
                finding.missing_evidence = list(
                    dict.fromkeys([*evidence.missing, *finding.missing_evidence])
                )
                if not finding.hypotheses and "could not be conclusively determined" in (finding.root_cause or ""):
                    finding.hypotheses = fallback.hypotheses
                if not finding.analysis_limitations:
                    finding.analysis_limitations = fallback.analysis_limitations
                finding.recommended_commands = repository_commands
                finding.executed_actions = []
                RAC_ANALYSIS.labels(method="llm").inc()
                return finding
            except Exception:
                RAC_ANALYSIS.labels(method="fallback").inc()
        else:
            RAC_ANALYSIS.labels(method="deterministic").inc()

        return self._deterministic_finding(
            event=event,
            component=component,
            evidence=evidence,
            context=context,
            repository_commands=repository_commands,
            collection=collection,
        )
