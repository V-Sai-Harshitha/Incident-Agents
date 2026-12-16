import IncidentSeverityBadge from "./IncidentSeverityBadge.jsx";
import IncidentStatusBadge from "./IncidentStatusBadge.jsx";

function Section({ title, children }) {
  if (!children) return null;
  return (
    <section className="incident-ui__section">
      <h3>{title}</h3>
      {children}
    </section>
  );
}

function BulletList({ items }) {
  if (!items?.length) return null;
  return (
    <ul>
      {items.map((item, index) => (
        <li key={`${index}-${typeof item === "string" ? item : item.title || item.action_id}`}>
          {typeof item === "string" ? (
            item
          ) : (
            <>
              <strong>{item.title || item.action_type || "Action"}</strong>
              {item.description ? <div>{item.description}</div> : null}
            </>
          )}
        </li>
      ))}
    </ul>
  );
}

function EvidenceList({ items, title }) {
  if (!items?.length) return null;
  return (
    <Section title={title}>
      <ul className="incident-ui__evidence">
        {items.map((item, index) => (
          <li key={`${item.source}-${index}`}>
            <div>
              <strong>{item.source || "evidence"}</strong>
              {item.kind ? <span> · {item.kind}</span> : null}
            </div>
            <pre>{item.message || JSON.stringify(item, null, 2)}</pre>
          </li>
        ))}
      </ul>
    </Section>
  );
}

export default function IncidentDetails({
  report,
  status,
  loading,
  error,
  onApprove,
  onReject,
  canApprove = false,
}) {
  if (loading) return <div className="incident-ui__state">Loading details…</div>;
  if (error) return <div className="incident-ui__state incident-ui__state--error">{error}</div>;
  if (!report) {
    return <div className="incident-ui__state">Select an incident to view details.</div>;
  }

  const approval = report.approval || {};
  const github = report.github;
  const awaitingApproval = String(report.status || "").toUpperCase() === "PENDING_APPROVAL";

  return (
    <div className="incident-ui__details">
      <header className="incident-ui__details-header">
        <div>
          <h2>{report.summary || report.incident_id}</h2>
          <p>{report.incident_id}</p>
        </div>
        <div className="incident-ui__details-badges">
          <IncidentStatusBadge status={status?.status || report.status} />
          <IncidentSeverityBadge severity={report.severity} />
        </div>
      </header>

      <div className="incident-ui__meta-grid">
        <div><span>Component</span><strong>{report.component || "—"}</strong></div>
        <div><span>Type</span><strong>{report.incident_type || "—"}</strong></div>
        <div><span>Category</span><strong>{report.category || "—"}</strong></div>
        <div><span>Phase</span><strong>{status?.phase || "—"}</strong></div>
        <div><span>Approval</span><strong>{status?.approval_status || approval.status || "—"}</strong></div>
        <div><span>Execution</span><strong>{status?.execution_status || report.execution_status || "—"}</strong></div>
      </div>

      <Section title="Root cause">
        <p>{report.root_cause || "Not available."}</p>
      </Section>
      <Section title="Technical explanation">
        <p>{report.technical_explanation || "Not available."}</p>
      </Section>
      <Section title="Business impact">
        <p>{report.business_impact || null}</p>
      </Section>
      <EvidenceList items={report.primary_evidence || report.evidence} title="Primary evidence" />
      <EvidenceList items={report.supporting_findings} title="Supporting evidence" />
      <Section title="Recovery actions">
        <BulletList items={report.recommended_actions?.length ? report.recommended_actions : report.recovery_actions} />
      </Section>
      <Section title="Verification steps">
        <BulletList items={report.verification_actions} />
      </Section>
      <Section title="Preventive actions">
        <BulletList items={report.preventive_actions} />
      </Section>
      {github ? (
        <Section title="GitHub summary">
          <p>
            {github.repository || "repository"} · commits {github.commit_count ?? "—"} ·
            PRs {github.pull_request_count ?? "—"}
          </p>
        </Section>
      ) : null}

      {canApprove && awaitingApproval ? (
        <div className="incident-ui__approval-actions">
          <button type="button" className="incident-ui__button" onClick={() => onApprove?.(report)}>
            Approve recovery
          </button>
          <button
            type="button"
            className="incident-ui__button incident-ui__button--secondary"
            onClick={() => onReject?.(report)}
          >
            Reject recovery
          </button>
        </div>
      ) : null}
    </div>
  );
}
