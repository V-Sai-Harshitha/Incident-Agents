export default function IncidentSeverityBadge({ severity }) {
  const value = String(severity || "UNKNOWN").toUpperCase();
  const tone =
    value === "CRITICAL" || value === "HIGH"
      ? "danger"
      : value === "MEDIUM"
        ? "warning"
        : value === "LOW"
          ? "success"
          : "neutral";
  return (
    <span className={`incident-ui__badge incident-ui__badge--${tone}`}>
      {value}
    </span>
  );
}
