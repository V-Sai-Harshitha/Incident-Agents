import type { AnalyzeArguments, IncidentError, RawEvidence } from "./types.js";

export interface ExceptionIncidentOptions {
  /** Registered incident ID prefix for this application, e.g. "INC-ServiceA-". */
  incidentIdPrefix: string;
  component: string;
  source?: string;
  severity?: string;
  endpoint?: string;
  /** W3C traceparent header or a bare 32-character trace ID. */
  traceparent?: string;
  requestId?: string;
  healthCheckUrl?: string;
  metadata?: Record<string, unknown>;
  now?: Date;
}

const STACK_FRAME = /\(?((?:file:\/\/)?[^\s()]+?):(\d+):\d+\)?$/;

function firstApplicationFrame(stack: string | undefined): { file?: string; line?: number; function?: string } {
  for (const line of (stack ?? "").split("\n").slice(1)) {
    const trimmed = line.trim();
    if (!trimmed.startsWith("at ") || trimmed.includes("node_modules") || trimmed.includes("node:")) continue;
    const match = STACK_FRAME.exec(trimmed);
    if (!match) continue;
    const name = trimmed.slice(3).split(" (")[0];
    return {
      file: match[1].replace(/^file:\/\//, ""),
      line: Number(match[2]),
      function: name.includes("/") || name.includes(":") ? undefined : name,
    };
  }
  return {};
}

export function traceIdFromTraceparent(value: string | undefined): string | undefined {
  if (!value) return undefined;
  const parts = value.trim().split("-");
  const candidate = parts.length === 4 ? parts[1] : value.trim();
  return /^[0-9a-f]{32}$/i.test(candidate) ? candidate.toLowerCase() : undefined;
}

/** Build analyze/submit arguments from a caught JavaScript error. */
export function exceptionToIncident(error: unknown, options: ExceptionIncidentOptions): AnalyzeArguments {
  const err = error instanceof Error ? error : new Error(String(error));
  const now = options.now ?? new Date();
  const timestamp = now.toISOString();
  const frame = firstApplicationFrame(err.stack);
  const traceId = traceIdFromTraceparent(options.traceparent);
  const errorDetails: IncidentError = {
    type: err.name || "Error",
    message: err.message,
    file: frame.file,
    line: frame.line,
    function: frame.function,
    endpoint: options.endpoint,
    layer: "application",
  };
  const suffix = Math.random().toString(16).slice(2, 10).padEnd(8, "0");
  const evidence: RawEvidence = {
    source: "application",
    timestamp,
    message: err.stack ?? `${err.name}: ${err.message}`,
    component: options.component,
    kind: "traceback",
    metadata: { error: errorDetails },
  };
  return {
    event: {
      incident_id: `${options.incidentIdPrefix}${timestamp.slice(0, 10)}-${suffix}`,
      incident_timestamp: timestamp,
      source: options.source ?? options.component,
      event_type: "backend_exception",
      component: options.component,
      severity: options.severity ?? "HIGH",
      message: `${err.name}: ${err.message}`,
      metadata: {
        ...options.metadata,
        error: errorDetails,
        ...(traceId ? { trace_id: traceId } : {}),
        ...(options.healthCheckUrl ? { health_check_url: options.healthCheckUrl } : {}),
        request_context: {
          ...(options.requestId ? { request_id: options.requestId } : {}),
          ...(traceId ? { trace_id: traceId } : {}),
        },
      },
    },
    evidence: { items: [evidence] },
  };
}

export interface ErrorIncidentOptions {
  /** Registered incident ID prefix for this application, e.g. "INC-ServiceA-". */
  incidentIdPrefix: string;
  component: string;
  source?: string;
  severity?: string;
  errorType?: string;
  /** Recent application log lines (up to 20 are attached). */
  logs?: string[];
  metadata?: Record<string, unknown>;
  now?: Date;
}

/**
 * Build analyze/submit arguments from an error message alone — no exception
 * object, no observability tooling. The platform analyzes whatever is sent:
 * the message, an optional error type, log lines, and context.
 */
export function errorToIncident(message: string, options: ErrorIncidentOptions): AnalyzeArguments {
  const now = options.now ?? new Date();
  const timestamp = now.toISOString();
  const suffix = Math.random().toString(16).slice(2, 10).padEnd(8, "0");
  const metadata: Record<string, unknown> = { ...options.metadata };
  if (options.errorType) {
    metadata.error = { type: options.errorType, message };
  }
  if (options.logs?.length) {
    metadata.logs = options.logs.slice(0, 20).map((line) => String(line).slice(0, 4000));
  }
  return {
    event: {
      incident_id: `${options.incidentIdPrefix}${timestamp.slice(0, 10)}-${suffix}`,
      incident_timestamp: timestamp,
      source: options.source ?? options.component,
      event_type: options.errorType ?? "application_error",
      component: options.component,
      severity: options.severity ?? "HIGH",
      message: message.slice(0, 2000),
      metadata,
    },
  };
}
