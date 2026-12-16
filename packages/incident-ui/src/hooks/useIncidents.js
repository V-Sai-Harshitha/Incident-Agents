import { useCallback, useEffect, useMemo, useState } from "react";
import { createIncidentService } from "../services/incidentService.js";

const EMPTY_FILTERS = {
  search: "",
  status: "",
  severity: "",
  incident_type: "",
  created_after: "",
  created_before: "",
  limit: 50,
  offset: 0,
};

function normalizeListResponse(payload) {
  if (Array.isArray(payload)) {
    return { items: payload, total: payload.length };
  }
  if (payload && Array.isArray(payload.items)) {
    return {
      items: payload.items,
      total: payload.total ?? payload.items.length,
    };
  }
  return { items: [], total: 0 };
}

export function useIncidents(apiBaseUrl, initialFilters = {}) {
  const service = useMemo(
    () => createIncidentService(apiBaseUrl),
    [apiBaseUrl]
  );
  const [filters, setFilters] = useState({ ...EMPTY_FILTERS, ...initialFilters });
  const [items, setItems] = useState([]);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [selectedId, setSelectedId] = useState(null);
  const [selected, setSelected] = useState(null);
  const [status, setStatus] = useState(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [detailError, setDetailError] = useState("");

  const refresh = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const payload = await service.listIncidents(filters);
      const normalized = normalizeListResponse(payload);
      setItems(normalized.items);
      setTotal(normalized.total);
    } catch (failure) {
      setError(failure.message || "Unable to load incidents");
      setItems([]);
      setTotal(0);
    } finally {
      setLoading(false);
    }
  }, [filters, service]);

  useEffect(() => {
    refresh();
  }, [refresh]);

  const selectIncident = useCallback(
    async (incidentId) => {
      setSelectedId(incidentId);
      if (!incidentId) {
        setSelected(null);
        setStatus(null);
        setDetailError("");
        return;
      }
      setDetailLoading(true);
      setDetailError("");
      try {
        const [report, statusView] = await Promise.all([
          service.getIncident(incidentId),
          service.getIncidentStatus(incidentId).catch(() => null),
        ]);
        setSelected(report);
        setStatus(statusView);
      } catch (failure) {
        setSelected(null);
        setStatus(null);
        setDetailError(failure.message || "Unable to load incident details");
      } finally {
        setDetailLoading(false);
      }
    },
    [service]
  );

  return {
    filters,
    setFilters,
    items,
    total,
    loading,
    error,
    refresh,
    selectedId,
    selected,
    status,
    detailLoading,
    detailError,
    selectIncident,
  };
}
