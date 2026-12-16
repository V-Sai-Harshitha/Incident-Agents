import IncidentSeverityBadge from "./IncidentSeverityBadge.jsx";
import IncidentStatusBadge from "./IncidentStatusBadge.jsx";

export default function IncidentList({
  items,
  selectedId,
  onSelect,
  loading,
  emptyMessage = "No incident reports found.",
}) {
  if (loading) {
    return <div className="incident-ui__state">Loading incidents…</div>;
  }
  if (!items.length) {
    return <div className="incident-ui__state">{emptyMessage}</div>;
  }
  return (
    <ul className="incident-ui__list">
      {items.map((item) => {
        const id = item.incident_id;
        const active = id === selectedId;
        return (
          <li key={id}>
            <button
              type="button"
              className={`incident-ui__list-item${active ? " is-active" : ""}`}
              onClick={() => onSelect?.(id)}
            >
              <div className="incident-ui__list-item-top">
                <strong>{item.title || item.summary || id}</strong>
                <IncidentStatusBadge status={item.status} />
              </div>
              <div className="incident-ui__list-item-meta">
                <span>{id}</span>
                <IncidentSeverityBadge severity={item.severity} />
                <span>{item.component || item.source || "—"}</span>
                <span>{item.generated_at || "—"}</span>
              </div>
            </button>
          </li>
        );
      })}
    </ul>
  );
}
