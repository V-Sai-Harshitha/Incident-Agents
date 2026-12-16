export default function IncidentFilters({ filters, onChange, onRefresh }) {
  const update = (key, value) => onChange({ ...filters, [key]: value, offset: 0 });

  return (
    <form
      className="incident-ui__filters"
      onSubmit={(event) => {
        event.preventDefault();
        onRefresh?.();
      }}
    >
      <label>
        Search
        <input
          value={filters.search || ""}
          onChange={(event) => update("search", event.target.value)}
          placeholder="Incident ID or title"
        />
      </label>
      <label>
        Status
        <select
          value={filters.status || ""}
          onChange={(event) => update("status", event.target.value)}
        >
          <option value="">All</option>
          <option value="PENDING_APPROVAL">Awaiting approval</option>
          <option value="APPROVED">Approved</option>
          <option value="REJECTED">Rejected</option>
          <option value="EXPIRED">Expired</option>
          <option value="EXECUTING">Executing</option>
          <option value="RESOLVED">Resolved</option>
          <option value="COMPLETED">Completed</option>
          <option value="OPEN">Open</option>
        </select>
      </label>
      <label>
        Severity
        <select
          value={filters.severity || ""}
          onChange={(event) => update("severity", event.target.value)}
        >
          <option value="">All</option>
          <option value="CRITICAL">Critical</option>
          <option value="HIGH">High</option>
          <option value="MEDIUM">Medium</option>
          <option value="LOW">Low</option>
        </select>
      </label>
      <label>
        Type
        <input
          value={filters.incident_type || ""}
          onChange={(event) => update("incident_type", event.target.value)}
          placeholder="Incident type"
        />
      </label>
      <label>
        From
        <input
          type="date"
          value={(filters.created_after || "").slice(0, 10)}
          onChange={(event) =>
            update(
              "created_after",
              event.target.value ? `${event.target.value}T00:00:00Z` : ""
            )
          }
        />
      </label>
      <label>
        To
        <input
          type="date"
          value={(filters.created_before || "").slice(0, 10)}
          onChange={(event) =>
            update(
              "created_before",
              event.target.value ? `${event.target.value}T23:59:59Z` : ""
            )
          }
        />
      </label>
      <button type="submit" className="incident-ui__button">
        Refresh
      </button>
    </form>
  );
}
