/** Contract types for the Incident Platform MCP tools (contract version 1.1). */

export interface RawEvidence {
  source?: string;
  timestamp?: string | null;
  message?: string;
  component?: string | null;
  kind?: string;
  labels?: Record<string, unknown>;
  metadata?: Record<string, unknown>;
  value?: unknown;
}

export interface EvidenceBundle {
  items: RawEvidence[];
  source_health?: Record<string, unknown>;
  window_start?: string | null;
  window_end?: string | null;
}

export interface IncidentError {
  type?: string;
  message?: string;
  file?: string;
  line?: number;
  function?: string;
  endpoint?: string;
  code?: string;
  layer?: string;
}

export interface IncidentEvent {
  incident_id: string;
  incident_timestamp: string;
  source?: string;
  event_type?: string;
  component?: string | null;
  severity?: string;
  message?: string;
  metadata?: Record<string, unknown> & {
    error?: IncidentError;
    trace_id?: string;
    request_context?: Record<string, unknown>;
    health_check_url?: string;
    otlp_traces?: Record<string, unknown>;
  };
}

export interface AnalyzeArguments {
  event: IncidentEvent;
  evidence?: EvidenceBundle;
  logql?: string;
  promql_queries?: string[];
  action_set_version?: number;
}

export interface RecommendedAction {
  action_id: string;
  title: string;
  description: string;
  risk: string;
  action_type: string;
  executable: boolean;
  parameters?: Record<string, unknown>;
}

export interface ApprovalState {
  approval_id: string;
  incident_id: string;
  workflow_id: string;
  action_set_version: number;
  action_set_hash: string;
  status: string;
  requested_at: string;
  expires_at: string;
  decided_at?: string | null;
  decided_by?: string | null;
  rejection_reason?: string | null;
}

export interface IncidentReport {
  incident_id: string;
  generated_at: string;
  status: string;
  incident_type: string;
  category: string;
  source: string;
  application_id: string | null;
  component: string;
  severity: string;
  confidence: string;
  incident_timestamp: string;
  error_type?: string | null;
  error_message?: string | null;
  error_file?: string | null;
  error_line?: number | null;
  error_function?: string | null;
  error_endpoint?: string | null;
  root_cause: string;
  summary: string;
  technical_explanation: string;
  business_impact: string;
  recovery_actions: string[];
  verification_actions: string[];
  preventive_actions: string[];
  recommended_actions: RecommendedAction[];
  approval: ApprovalState | null;
  workflow_id: string | null;
  missing_evidence: string[];
  fingerprint: string | null;
  occurrence_count: number;
  duplicate_incident_ids: string[];
  [key: string]: unknown;
}

export interface IncidentReportSummary {
  incident_id: string;
  status: string | null;
  summary: string | null;
  title: string | null;
  source: string | null;
  application_id: string | null;
  component: string | null;
  severity: string | null;
  confidence: string | null;
  incident_type: string | null;
  error_type: string | null;
  generated_at: string | null;
  root_cause: string | null;
  fingerprint: string | null;
  occurrence_count: number;
}

export interface IncidentStatusView {
  incident_id: string;
  status: string;
  application_id: string | null;
  workflow_id: string | null;
  approval_status: string | null;
  execution_status: string | null;
  verification_status: string | null;
  generated_at: string | null;
  updated_at: string | null;
  phase: string;
  occurrence_count: number;
  duplicate_incident_ids: string[];
}

export interface IncidentWorkflowSubmission {
  incident_id: string;
  workflow_id: string;
  /** SUBMITTED for a new workflow, DEDUPLICATED when merged into a recent incident. */
  status: string;
}

export interface ListReportsFilters {
  limit?: number;
  offset?: number;
  source?: string;
  incident_id_prefix?: string;
  status?: string;
  severity?: string;
  incident_type?: string;
  search?: string;
  created_after?: string;
  created_before?: string;
  fingerprint?: string;
}

export interface ToolDescription {
  name: string;
  description?: string;
  inputSchema?: Record<string, unknown>;
  outputSchema?: Record<string, unknown>;
}

export interface LogEntry {
  message: string;
  /** ISO 8601; defaults to the time the platform receives the entry. */
  timestamp?: string;
  level?: "trace" | "debug" | "info" | "warning" | "error" | "critical";
  trace_id?: string;
  request_id?: string;
  correlation_id?: string;
  logger?: string;
  /** Low-cardinality labels: service, environment. Others are stored in the line. */
  labels?: Record<string, string>;
  attributes?: Record<string, unknown>;
  error?: Record<string, unknown>;
}
