import type {
  AnalyzeArguments,
  IncidentReport,
  IncidentReportSummary,
  IncidentStatusView,
  IncidentWorkflowSubmission,
  ListReportsFilters,
  LogEntry,
  ToolDescription,
} from "./types.js";

const PROTOCOL_VERSION = "2025-06-18";
const TERMINAL_PHASES = new Set([
  "analysis_completed",
  "awaiting_human_approval",
  "approved",
  "rejected",
  "approval_expired",
  "recovery_failed",
  "recovery_verified",
]);

export class IncidentMCPClientError extends Error {
  readonly code?: number;
  readonly status?: number;

  constructor(message: string, options: { code?: number; status?: number } = {}) {
    super(message);
    this.name = "IncidentMCPClientError";
    this.code = options.code;
    this.status = options.status;
  }
}

export interface IncidentMCPClientOptions {
  /** MCP endpoint, e.g. https://incidents.example.com/mcp */
  url: string;
  /** Application bearer token. Keep it on the server; never ship it to browsers. */
  token?: string;
  /** Per-request timeout in milliseconds (default 180000). */
  timeoutMs?: number;
  /** Allow plain HTTP for non-local hosts (default false). */
  allowInsecureHttp?: boolean;
  fetch?: typeof fetch;
}

interface JsonRpcMessage {
  jsonrpc: "2.0";
  id?: number | string;
  method?: string;
  result?: unknown;
  error?: { code: number; message: string; data?: unknown };
}

interface ToolCallResult {
  content?: Array<{ type: string; text?: string }>;
  structuredContent?: unknown;
  isError?: boolean;
}

function isLocal(url: URL): boolean {
  return ["localhost", "127.0.0.1", "::1", "[::1]"].includes(url.hostname);
}

function parseEventStream(text: string): JsonRpcMessage[] {
  const messages: JsonRpcMessage[] = [];
  for (const block of text.split(/\r?\n\r?\n/)) {
    const data = block
      .split(/\r?\n/)
      .filter((line) => line.startsWith("data:"))
      .map((line) => line.slice(5).trimStart())
      .join("\n");
    if (data) {
      try {
        messages.push(JSON.parse(data) as JsonRpcMessage);
      } catch {
        // Ignore keep-alive or non-JSON events.
      }
    }
  }
  return messages;
}

/**
 * Minimal MCP Streamable HTTP client for the Incident Platform.
 *
 * ```ts
 * const client = new IncidentMCPClient({ url: process.env.INCIDENT_MCP_URL!, token: process.env.INCIDENT_MCP_AUTH_TOKEN });
 * const submission = await client.submitIncidentAnalysis({ event, evidence });
 * const status = await client.waitForIncident(submission.incident_id);
 * const report = await client.getIncidentReport(submission.incident_id);
 * await client.close();
 * ```
 */
export class IncidentMCPClient {
  private readonly url: URL;
  private readonly token?: string;
  private readonly timeoutMs: number;
  private readonly fetchImpl: typeof fetch;
  private sessionId?: string;
  private protocolVersion = PROTOCOL_VERSION;
  private nextId = 1;
  private initialized?: Promise<void>;

  constructor(options: IncidentMCPClientOptions) {
    this.url = new URL(options.url);
    if (this.url.protocol !== "https:" && !(this.url.protocol === "http:" && (isLocal(this.url) || options.allowInsecureHttp))) {
      throw new IncidentMCPClientError("The Incident Platform MCP URL must use HTTPS outside local development");
    }
    this.token = options.token;
    this.timeoutMs = options.timeoutMs ?? 180_000;
    this.fetchImpl = options.fetch ?? fetch;
  }

  static fromEnv(env: Record<string, string | undefined> = process.env): IncidentMCPClient {
    const url = env.INCIDENT_MCP_URL ?? env.MCP_PUBLIC_URL;
    if (!url) throw new IncidentMCPClientError("INCIDENT_MCP_URL is required");
    const timeoutSeconds = Number(env.INCIDENT_MCP_TIMEOUT_SECONDS ?? "180");
    return new IncidentMCPClient({
      url,
      token: env.INCIDENT_MCP_AUTH_TOKEN ?? env.MCP_AUTH_TOKEN,
      timeoutMs: Number.isFinite(timeoutSeconds) && timeoutSeconds > 0 ? timeoutSeconds * 1000 : 180_000,
    });
  }

  private headers(): Record<string, string> {
    const headers: Record<string, string> = {
      Accept: "application/json, text/event-stream",
      "Content-Type": "application/json",
    };
    if (this.token) headers.Authorization = `Bearer ${this.token}`;
    if (this.sessionId) headers["Mcp-Session-Id"] = this.sessionId;
    if (this.sessionId) headers["MCP-Protocol-Version"] = this.protocolVersion;
    return headers;
  }

  private async post(message: JsonRpcMessage): Promise<JsonRpcMessage | undefined> {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    let response: Response;
    try {
      response = await this.fetchImpl(this.url, {
        method: "POST",
        headers: this.headers(),
        body: JSON.stringify(message),
        signal: controller.signal,
      });
    } catch (error) {
      clearTimeout(timer);
      const reason = error instanceof Error && error.name === "AbortError" ? "timed out" : "is unavailable";
      throw new IncidentMCPClientError(`Incident Platform MCP server ${reason}`);
    }
    try {
      const session = response.headers.get("mcp-session-id");
      if (session) this.sessionId = session;
      if (response.status === 401) throw new IncidentMCPClientError("MCP authentication failed", { status: 401 });
      if (response.status === 429) throw new IncidentMCPClientError("MCP rate limit exceeded", { status: 429 });
      if (!response.ok && response.status !== 202) {
        throw new IncidentMCPClientError(`MCP request failed with HTTP ${response.status}`, { status: response.status });
      }
      if (message.id === undefined || response.status === 202) return undefined;
      const text = await response.text();
      const contentType = response.headers.get("content-type") ?? "";
      const messages = contentType.includes("text/event-stream")
        ? parseEventStream(text)
        : [JSON.parse(text) as JsonRpcMessage];
      const reply = messages.find((item) => item.id === message.id);
      if (!reply) throw new IncidentMCPClientError("MCP server returned no response for the request");
      if (reply.error) throw new IncidentMCPClientError(reply.error.message, { code: reply.error.code });
      return reply;
    } finally {
      clearTimeout(timer);
    }
  }

  private async request(method: string, params?: Record<string, unknown>): Promise<unknown> {
    const reply = await this.post({ jsonrpc: "2.0", id: this.nextId++, method, params } as JsonRpcMessage & { params?: unknown });
    return reply?.result;
  }

  /** Perform the MCP initialize handshake (called automatically). */
  connect(): Promise<void> {
    this.initialized ??= (async () => {
      const result = (await this.request("initialize", {
        protocolVersion: PROTOCOL_VERSION,
        capabilities: {},
        clientInfo: { name: "incident-mcp-client-ts", version: "0.1.0" },
      })) as { protocolVersion?: string } | undefined;
      if (result?.protocolVersion) this.protocolVersion = result.protocolVersion;
      await this.post({ jsonrpc: "2.0", method: "notifications/initialized" } as JsonRpcMessage);
    })().catch((error) => {
      this.initialized = undefined;
      throw error;
    });
    return this.initialized;
  }

  async listTools(): Promise<ToolDescription[]> {
    await this.connect();
    const result = (await this.request("tools/list", {})) as { tools?: ToolDescription[] };
    return result?.tools ?? [];
  }

  async callTool<T = unknown>(name: string, args: Record<string, unknown> = {}): Promise<T> {
    await this.connect();
    const result = (await this.request("tools/call", { name, arguments: args })) as ToolCallResult;
    if (result?.isError) {
      const text = result.content?.map((item) => item.text ?? "").join(" ").trim();
      throw new IncidentMCPClientError(text || `MCP tool failed: ${name}`);
    }
    if (result?.structuredContent !== undefined && result.structuredContent !== null) {
      const structured = result.structuredContent as Record<string, unknown>;
      return (Object.keys(structured).length === 1 && "result" in structured ? structured.result : structured) as T;
    }
    const text = result?.content?.find((item) => item.type === "text")?.text;
    return (text ? JSON.parse(text) : undefined) as T;
  }

  analyzeIncident(args: AnalyzeArguments): Promise<IncidentReport> {
    return this.callTool<IncidentReport>("analyze_incident", args as unknown as Record<string, unknown>);
  }

  submitIncidentAnalysis(args: AnalyzeArguments): Promise<IncidentWorkflowSubmission> {
    return this.callTool<IncidentWorkflowSubmission>("submit_incident_analysis", args as unknown as Record<string, unknown>);
  }

  getIncidentReport(incidentId: string): Promise<IncidentReport> {
    return this.callTool<IncidentReport>("get_incident_report", { incident_id: incidentId });
  }

  listIncidentReports(filters: ListReportsFilters = {}): Promise<IncidentReportSummary[]> {
    return this.callTool<IncidentReportSummary[]>("list_incident_reports", filters as Record<string, unknown>);
  }

  getIncidentStatus(incidentId: string): Promise<IncidentStatusView> {
    return this.callTool<IncidentStatusView>("get_incident_status", { incident_id: incidentId });
  }

  /**
   * Poll get_incident_status until analysis finishes (or the incident reaches an
   * approval/recovery phase). A not-yet-written report is treated as in progress.
   */
  async waitForIncident(
    incidentId: string,
    options: { intervalMs?: number; timeoutMs?: number } = {},
  ): Promise<IncidentStatusView> {
    const interval = options.intervalMs ?? 2_000;
    const deadline = Date.now() + (options.timeoutMs ?? 600_000);
    for (;;) {
      try {
        const status = await this.getIncidentStatus(incidentId);
        if (TERMINAL_PHASES.has(status.phase)) return status;
      } catch (error) {
        if (!(error instanceof IncidentMCPClientError) || !/not found/i.test(error.message)) throw error;
      }
      if (Date.now() + interval > deadline) {
        throw new IncidentMCPClientError(`Timed out waiting for incident ${incidentId}`);
      }
      await new Promise((resolve) => setTimeout(resolve, interval));
    }
  }

  /**
   * Ship log entries to the platform (POST /v1/logs). They are stored under this
   * application's identity and attached as evidence to its incidents.
   */
  async sendLogs(entries: LogEntry[]): Promise<number> {
    if (!entries.length) return 0;
    const url = new URL("/v1/logs", this.url);
    const headers: Record<string, string> = { "Content-Type": "application/json" };
    if (this.token) headers.Authorization = `Bearer ${this.token}`;
    const response = await this.fetchImpl(url, { method: "POST", headers, body: JSON.stringify({ logs: entries }) });
    if (!response.ok) {
      throw new IncidentMCPClientError(`Log ingestion failed with HTTP ${response.status}`, { status: response.status });
    }
    const body = (await response.json()) as { accepted?: number };
    return body.accepted ?? 0;
  }

  /** End the MCP session. */
  async close(): Promise<void> {
    if (!this.sessionId) return;
    try {
      await this.fetchImpl(this.url, { method: "DELETE", headers: this.headers() });
    } catch {
      // Session cleanup is best effort.
    } finally {
      this.sessionId = undefined;
      this.initialized = undefined;
    }
  }
}
