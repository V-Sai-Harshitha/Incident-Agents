import type { ComponentType } from "react";

export type IncidentRecord = Record<string, unknown> & { incident_id: string };

export interface IncidentFiltersValue {
  limit?: number;
  offset?: number;
  status?: string;
  severity?: string;
  incident_type?: string;
  search?: string;
  created_after?: string;
  created_before?: string;
  [key: string]: unknown;
}

export interface IncidentReportsProps {
  /** Base path of the host application's incident REST routes. */
  apiBaseUrl?: string;
  className?: string;
  theme?: "light" | "dark";
  canApprove?: boolean;
  onApprove?: (report: IncidentRecord) => void | Promise<void>;
  onReject?: (report: IncidentRecord) => void | Promise<void>;
  initialFilters?: IncidentFiltersValue;
}

export const IncidentReports: ComponentType<IncidentReportsProps>;
export const IncidentList: ComponentType<{
  items: IncidentRecord[];
  selectedId?: string | null;
  onSelect?: (incidentId: string) => void;
  loading?: boolean;
  emptyMessage?: string;
}>;
export const IncidentDetails: ComponentType<{
  report?: IncidentRecord | null;
  status?: Record<string, unknown> | null;
  loading?: boolean;
  error?: string | null;
  onApprove?: (report: IncidentRecord) => void | Promise<void>;
  onReject?: (report: IncidentRecord) => void | Promise<void>;
  [key: string]: unknown;
}>;
export const IncidentFilters: ComponentType<{
  filters: IncidentFiltersValue;
  onChange: (filters: IncidentFiltersValue) => void;
  onRefresh?: () => void;
}>;
export const IncidentStatusBadge: ComponentType<{ status?: string | null }>;
export const IncidentSeverityBadge: ComponentType<{ severity?: string | null }>;

export function useIncidents(
  apiBaseUrl: string,
  initialFilters?: IncidentFiltersValue,
): {
  filters: IncidentFiltersValue;
  setFilters: (filters: IncidentFiltersValue) => void;
  items: IncidentRecord[];
  total: number;
  loading: boolean;
  error: string | null;
  refresh: () => void;
  selectedId: string | null;
  selected: IncidentRecord | null;
  status: Record<string, unknown> | null;
  detailLoading: boolean;
  detailError: string | null;
  [key: string]: unknown;
};

interface RequestOptions {
  signal?: AbortSignal;
  headers?: Record<string, string>;
}

export interface IncidentService {
  listIncidents(params?: IncidentFiltersValue, options?: RequestOptions): Promise<unknown>;
  getIncident(incidentId: string, options?: RequestOptions): Promise<IncidentRecord>;
  getIncidentStatus(incidentId: string, options?: RequestOptions): Promise<Record<string, unknown>>;
}

export function createIncidentService(
  apiBaseUrl: string,
  options?: { headers?: Record<string, string> },
): IncidentService;
export function listIncidents(apiBaseUrl: string, params?: IncidentFiltersValue, options?: RequestOptions): Promise<unknown>;
export function getIncident(apiBaseUrl: string, incidentId: string, options?: RequestOptions): Promise<IncidentRecord>;
export function getIncidentStatus(apiBaseUrl: string, incidentId: string, options?: RequestOptions): Promise<Record<string, unknown>>;
