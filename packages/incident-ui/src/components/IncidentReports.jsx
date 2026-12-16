import { useMemo } from "react";
import { useIncidents } from "../hooks/useIncidents.js";
import IncidentDetails from "./IncidentDetails.jsx";
import IncidentFilters from "./IncidentFilters.jsx";
import IncidentList from "./IncidentList.jsx";

function countBy(items, key) {
  return items.reduce((acc, item) => {
    const value = String(item[key] || "UNKNOWN").toUpperCase();
    acc[value] = (acc[value] || 0) + 1;
    return acc;
  }, {});
}

export default function IncidentReports({
  apiBaseUrl = "/api/incidents",
  className = "",
  theme = "light",
  canApprove = false,
  onApprove,
  onReject,
  initialFilters,
}) {
  const {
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
  } = useIncidents(apiBaseUrl, initialFilters);

  const byStatus = useMemo(() => countBy(items, "status"), [items]);
  const bySeverity = useMemo(() => countBy(items, "severity"), [items]);

  return (
    <div className={`incident-ui incident-ui--${theme} ${className}`.trim()}>
      <header className="incident-ui__header">
        <div>
          <h1>Incident Reports</h1>
          <p>Centralized analysis history for this application.</p>
        </div>
        <button type="button" className="incident-ui__button" onClick={refresh}>
          Refresh
        </button>
      </header>

      <div className="incident-ui__stats">
        <div><span>Total</span><strong>{total}</strong></div>
        <div><span>Awaiting approval</span><strong>{byStatus.PENDING_APPROVAL || 0}</strong></div>
        <div><span>High / Critical</span><strong>{(bySeverity.HIGH || 0) + (bySeverity.CRITICAL || 0)}</strong></div>
        <div><span>Resolved</span><strong>{byStatus.RESOLVED || 0}</strong></div>
      </div>

      <IncidentFilters filters={filters} onChange={setFilters} onRefresh={refresh} />

      {error ? <div className="incident-ui__state incident-ui__state--error">{error}</div> : null}

      <div className="incident-ui__layout">
        <IncidentList
          items={items}
          selectedId={selectedId}
          onSelect={selectIncident}
          loading={loading}
        />
        <IncidentDetails
          report={selected}
          status={status}
          loading={detailLoading}
          error={detailError}
          canApprove={canApprove}
          onApprove={onApprove}
          onReject={onReject}
        />
      </div>

      <div className="incident-ui__pagination">
        <button
          type="button"
          className="incident-ui__button incident-ui__button--secondary"
          disabled={(filters.offset || 0) <= 0}
          onClick={() =>
            setFilters({
              ...filters,
              offset: Math.max(0, (filters.offset || 0) - (filters.limit || 50)),
            })
          }
        >
          Previous
        </button>
        <span>
          Showing {items.length} of {total} (offset {filters.offset || 0})
        </span>
        <button
          type="button"
          className="incident-ui__button incident-ui__button--secondary"
          disabled={items.length < (filters.limit || 50)}
          onClick={() =>
            setFilters({
              ...filters,
              offset: (filters.offset || 0) + (filters.limit || 50),
            })
          }
        >
          Next
        </button>
      </div>
    </div>
  );
}
