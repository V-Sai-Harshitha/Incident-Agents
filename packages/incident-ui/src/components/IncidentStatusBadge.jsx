const LABELS = {
  PENDING_APPROVAL: "Awaiting approval",
  APPROVED: "Approved",
  REJECTED: "Rejected",
  EXPIRED: "Approval expired",
  EXECUTING: "Recovery executing",
  EXECUTION_FAILED: "Recovery failed",
  APPROVED_BUT_NOT_EXECUTABLE: "Not executable",
  VERIFYING: "Verifying",
  VERIFICATION_FAILED: "Verification failed",
  RESOLVED: "Recovery verified",
  COMPLETED: "Completed",
  OPEN: "Open",
};

export default function IncidentStatusBadge({ status }) {
  const value = String(status || "UNKNOWN").toUpperCase();
  const tone =
    value.includes("FAIL") || value === "REJECTED" || value === "EXPIRED"
      ? "danger"
      : value.includes("PENDING") || value.includes("EXECUT") || value.includes("VERIFY")
        ? "warning"
        : value === "RESOLVED" || value === "APPROVED" || value === "COMPLETED"
          ? "success"
          : "neutral";
  return (
    <span className={`incident-ui__badge incident-ui__badge--${tone}`}>
      {LABELS[value] || value}
    </span>
  );
}
