/*
 * Application Management for the Incident Operations portal (admins only).
 *
 * Registers external applications and manages their MCP bearer tokens.
 * Raw tokens are held only in the reveal dialog and removed from the page and
 * from memory as soon as it closes; they are never written to storage.
 */
(() => {
  'use strict';
  const TOKEN_KEY = 'incident_demo_access_token';
  const API = '/api/admin/applications';
  const PERMISSIONS = [
    ['incidents:submit', 'Submit incidents'],
    ['incidents:read', 'Read reports'],
    ['incidents:status', 'Read status'],
    ['logs:write', 'Ship logs'],
  ];
  const DEFAULT_PERMISSIONS = ['incidents:submit', 'incidents:read', 'incidents:status'];

  const $ = id => document.getElementById(id);
  const esc = value => String(value == null ? '' : value)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;');
  const when = value => {
    if (!value) return '—';
    const date = new Date(String(value).endsWith('Z') ? value : value + 'Z');
    return Number.isNaN(date.getTime()) ? esc(value) : date.toLocaleString();
  };

  let role = null;
  let busy = false;

  async function api(path, options = {}) {
    const token = localStorage.getItem(TOKEN_KEY);
    const response = await fetch(path, {
      ...options,
      cache: 'no-store',
      headers: {
        Accept: 'application/json',
        ...(options.body ? { 'Content-Type': 'application/json' } : {}),
        ...(token ? { Authorization: `Bearer ${token}` } : {}),
      },
    });
    const text = await response.text();
    const data = text ? JSON.parse(text) : null;
    if (!response.ok) {
      const detail = data && (data.detail || data.error);
      throw new Error(typeof detail === 'string' ? detail : (Array.isArray(detail) ? detail.map(d => d.msg).join('; ') : `Request failed (${response.status})`));
    }
    return data;
  }

  function notify(message, isError = false) {
    const el = $('appsNotice');
    el.textContent = message;
    el.className = 'statusbar' + (isError ? ' error' : '');
    el.hidden = !message;
  }

  function suggestedPrefix(name) {
    const words = String(name || '').replace(/[^A-Za-z0-9 ]/g, ' ').trim().split(/\s+/).filter(Boolean);
    const pascal = words.map(w => w[0].toUpperCase() + w.slice(1)).join('');
    return pascal ? `INC-${pascal}-` : '';
  }

  function permissionBoxes(name, selected) {
    return PERMISSIONS.map(([value, label]) =>
      `<label class="perm"><input type="checkbox" name="${esc(name)}" value="${esc(value)}" ${selected.includes(value) ? 'checked' : ''}> <code>${esc(value)}</code> <span class="muted">${esc(label)}</span></label>`
    ).join('');
  }

  function checked(container, name) {
    return Array.from(container.querySelectorAll(`input[name="${name}"]:checked`)).map(input => input.value);
  }

  // ------------------------------------------------------------------
  // One-time token reveal
  // ------------------------------------------------------------------

  function revealToken(application, credentials) {
    const dialog = $('tokenDialog');
    const input = $('tokenValue');
    input.value = credentials.token;
    $('tokenAppName').textContent = application.name;
    $('tokenAppId').textContent = application.id;
    $('tokenAppPrefix').textContent = application.incident_id_prefix;
    $('tokenDetails').textContent = `${credentials.token_details.token_prefix}… · expires ${credentials.token_details.expires_at ? when(credentials.token_details.expires_at) : 'never'}`;
    $('tokenWarning').textContent = credentials.warning;
    $('tokenCopied').hidden = true;
    $('tokenConfirm').checked = false;
    $('tokenClose').disabled = true;
    dialog.showModal();
    input.select();
  }

  function closeTokenDialog() {
    $('tokenValue').value = '';
    $('tokenDialog').close();
  }

  // ------------------------------------------------------------------
  // Rendering
  // ------------------------------------------------------------------

  function renderTokens(app) {
    if (!app.tokens.length) return '<p class="muted">No tokens.</p>';
    return `<table class="tokens"><thead><tr><th>Token</th><th>Name</th><th>Status</th><th>Created</th><th>Expires</th><th>Last used</th><th></th></tr></thead><tbody>${
      app.tokens.map(token => `<tr>
        <td><code>${esc(token.token_prefix)}…</code></td>
        <td>${esc(token.name)}</td>
        <td><span class="badge token-${esc(token.status)}">${esc(token.status)}</span></td>
        <td>${when(token.created_at)}<div class="muted">${esc(token.created_by || '')}</div></td>
        <td>${token.expires_at ? when(token.expires_at) : 'never'}</td>
        <td>${when(token.last_used_at)}</td>
        <td class="row-actions">${token.status === 'active' && app.status === 'active'
          ? `<button class="button" data-action="rotate" data-app="${esc(app.id)}" data-token="${esc(token.id)}">Rotate</button>
             <button class="button danger" data-action="revoke" data-app="${esc(app.id)}" data-token="${esc(token.id)}">Revoke</button>`
          : ''}</td>
      </tr>`).join('')
    }</tbody></table>`;
  }

  function renderApplications(apps) {
    const list = $('appsList');
    if (!apps.length) {
      list.innerHTML = '<div class="empty"><div><strong>No registered applications</strong>Register an application to issue its first MCP token.</div></div>';
      return;
    }
    list.innerHTML = apps.map(app => `
      <article class="card app-card" data-app-card="${esc(app.id)}">
        <div class="app-head">
          <div>
            <h3>${esc(app.name)} <span class="badge app-${esc(app.status)}">${esc(app.status)}</span></h3>
            <div class="muted">ID <code>${esc(app.id)}</code> · incident prefix <code>${esc(app.incident_id_prefix)}</code> · ${app.active_token_count} active token(s)</div>
            ${app.description ? `<p class="app-description">${esc(app.description)}</p>` : ''}
          </div>
          <div class="row-actions">
            ${app.status === 'active'
              ? `<button class="button" data-action="new-token" data-app="${esc(app.id)}">New token</button>
                 <button class="button danger" data-action="deactivate" data-app="${esc(app.id)}">Deactivate</button>`
              : `<button class="button" data-action="activate" data-app="${esc(app.id)}">Activate</button>`}
          </div>
        </div>
        <div class="perm-row">${permissionBoxes(`perm-${app.id}`, app.permissions)}
          <button class="button" data-action="save-permissions" data-app="${esc(app.id)}">Save permissions</button></div>
        ${renderTokens(app)}
      </article>`).join('');
  }

  async function load() {
    try {
      renderApplications(await api(API));
      await loadPendingRequests();
      await loadReissues();
    } catch (error) {
      notify(error.message, true);
    }
  }

  // ------------------------------------------------------------------
  // Access requests (admin review)
  // ------------------------------------------------------------------

  function requestDetails(req) {
    const rows = [
      ['Channel', req.channel === 'public' ? 'Public onboarding' : 'Portal user'],
      ['Email', req.email ? `${req.email}${req.channel === 'public' ? (req.email_verified ? ' (verified)' : ' (not verified)') : ''}` : null],
      ['Team', req.owning_team], ['Contact', req.contact], ['Environment', req.environment],
      ['Permissions', (req.permissions || []).join(', ')], ['Preferred prefix', req.incident_id_prefix],
      ['Access duration', req.access_days ? `${req.access_days} days` : null],
      ['Requested by', req.requested_by], ['Submitted', when(req.requested_at)],
    ].filter(([, value]) => value);
    return `<dl>${rows.map(([key, value]) => `<dt>${esc(key)}</dt><dd>${esc(value)}</dd>`).join('')}</dl>`;
  }

  function renderPendingRequests(requests) {
    $('requestsSection').hidden = !requests.length;
    $('requestsCount').textContent = requests.length ? `(${requests.length})` : '';
    $('requestsList').innerHTML = requests.map(req => `
      <article class="card req-card" data-req-card="${esc(req.id)}">
        <h3>${esc(req.application_name)} <span class="badge token-${req.channel === 'public' ? 'expired' : 'active'}">${esc(req.channel || 'portal')}</span></h3>
        ${req.channel === 'public' && !req.email_verified ? '<p class="req-meta">⚠ Email address not verified yet — confirm it is legitimate before approving.</p>' : ''}
        ${req.description ? `<p class="app-description">${esc(req.description)}</p>` : ''}
        ${requestDetails(req)}
        ${req.status === 'pending' ? `<div class="row-actions">
          <button class="button primary" data-req-action="review" data-req="${esc(req.id)}">Review &amp; approve</button>
          <button class="button danger" data-req-action="reject" data-req="${esc(req.id)}">Reject…</button>
        </div>` : `<p class="req-meta">Approved — awaiting credential retrieval${req.retrieved_at ? '' : ' (link expires ' + when(req.retrieval_expires_at) + ')'}.</p>`}
        ${req.status === 'approved' && req.channel === 'public' && !req.retrieved_at ? `<div class="row-actions"><button class="button" data-req-action="reissue" data-req="${esc(req.id)}">New retrieval link</button></div>` : ''}
        <div class="req-review" hidden data-req-review="${esc(req.id)}">
          <fieldset><legend>Permissions</legend>${permissionBoxes(`reqperm-${req.id}`, req.permissions && req.permissions.length ? req.permissions : DEFAULT_PERMISSIONS)}</fieldset>
          <label>Incident ID prefix<input type="text" data-field="prefix" value="${esc(req.incident_id_prefix || suggestedPrefix(req.application_name))}" maxlength="64" title="Must end with a dash, e.g. INC-Backend-"></label>
          <p class="req-meta" style="margin:-6px 0 8px">Must look like <code>INC-Name-</code> and end with a dash — every incident ID from this application must start with it. The pre-filled value is generated from the application name.</p>
          <label>Token expires after (days)<input type="number" data-field="days" value="${esc(req.access_days || 90)}" min="1" max="3650"></label>
          <label>Note to the team (optional)<input type="text" data-field="note" maxlength="1000" placeholder="Shown in the request history"></label>
          <div class="row-actions">
            <button class="button primary" data-req-action="approve" data-req="${esc(req.id)}">Approve and generate token</button>
            <button class="button" data-req-action="cancel-review" data-req="${esc(req.id)}">Cancel</button>
          </div>
        </div>
      </article>`).join('');
  }

  async function loadPendingRequests() {
    if (role !== 'admin') return;
    try {
      const pending = await api(`${API}/requests`);
      const all = await api(`${API}/requests?status=all`);
      const awaitingRetrieval = all.filter(r => r.status === 'approved' && r.channel === 'public' && !r.retrieved_at);
      renderPendingRequests([...pending, ...awaitingRetrieval]);
    } catch (error) {
      notify(error.message, true);
    }
  }

  async function onRequestsClick(event) {
    const button = event.target.closest('button[data-req-action]');
    if (!button) return;
    const { reqAction, req } = button.dataset;
    if (reqAction === 'review') {
      $(`requestsList`).querySelector(`[data-req-review="${CSS.escape(req)}"]`).hidden = false;
      button.hidden = true;
    } else if (reqAction === 'cancel-review') {
      const card = button.closest('[data-req-card]');
      card.querySelector('[data-req-review]').hidden = true;
      card.querySelector('button[data-req-action="review"]').hidden = false;
    } else if (reqAction === 'reject') {
      const reason = prompt('Reason for rejecting this request (shown to the requester):');
      if (reason === null) return;
      if (!reason.trim()) { notify('A reason is required to reject a request.', true); return; }
      await act(() => api(`${API}/requests/${encodeURIComponent(req)}/reject`, {
        method: 'POST', body: JSON.stringify({ reason: reason.trim() }),
      }));
    } else if (reqAction === 'reissue') {
      if (!confirm('Create a new retrieval link and email it? Any earlier link stops working.')) return;
      await act(async () => {
        const result = await api(`${API}/requests/${encodeURIComponent(req)}/reissue-retrieval`, { method: 'POST' });
        let message = result.email_sent ? 'New retrieval link emailed.' : 'Link created but not emailed (no SMTP).';
        if (result.dev_retrieval_link) message += ` Development link: ${result.dev_retrieval_link}`;
        notify(message, !result.email_sent);
      });
    } else if (reqAction === 'approve') {
      const review = button.closest('[data-req-review]');
      const card = button.closest('[data-req-card]');
      const days = review.querySelector('[data-field="days"]').value;
      await act(async () => {
        const result = await api(`${API}/requests/${encodeURIComponent(req)}/approve`, {
          method: 'POST',
          body: JSON.stringify({
            permissions: checked(review, `reqperm-${req}`),
            incident_id_prefix: review.querySelector('[data-field="prefix"]').value.trim() || null,
            token_expires_in_days: days ? Number(days) : null,
            note: review.querySelector('[data-field="note"]').value.trim() || null,
          }),
        });
        if (result.credentials) {
          revealToken(result.application, result.credentials);
          notify(`Request approved. Share the token with ${result.request.contact || result.request.requested_by} through a secret manager.`);
        } else if (result.delivery) {
          const d = result.delivery;
          let message = d.email_sent
            ? `Request approved. A one-time credentials link was emailed to ${d.email} (expires ${when(d.link_expires_at)}).`
            : `Request approved, but no email was sent — SMTP is not configured.`;
          if (d.dev_retrieval_link) {
            message += ` Development link (share it manually): ${d.dev_retrieval_link}`;
          }
          notify(message, !d.email_sent);
        }
      });
    }
  }

  // ------------------------------------------------------------------
  // Self-service token reissues (owners request, admins approve prod)
  // ------------------------------------------------------------------

  const REISSUE_STATUS = {
    awaiting_approval: 'Awaiting your approval', link_sent: 'Link emailed', completed: 'Completed',
    rejected: 'Rejected', superseded: 'Replaced by a newer request', expired: 'Link expired',
  };

  function renderReissues(items) {
    const waiting = items.filter(r => r.status === 'awaiting_approval').length;
    $('reissuesSection').hidden = !items.length;
    $('reissuesCount').textContent = waiting ? `(${waiting} awaiting approval)` : `(${items.length} in the last 14 days)`;
    $('reissuesList').innerHTML = items.map(r => `
      <article class="card req-card reissue-card">
        <h3>${esc(r.application_name)}
          <span class="badge reason-replacement">Token replacement</span>
          <span class="badge status-${esc(r.status)}">${esc(REISSUE_STATUS[r.status] || r.status)}</span>
        </h3>
        <dl>
          <dt>Owner</dt><dd>${esc(r.email)}</dd>
          <dt>Requested</dt><dd>${when(r.requested_at)}</dd>
          ${r.decided_at ? `<dt>Decided</dt><dd>${when(r.decided_at)} by ${esc(r.decided_by || '')}</dd>` : ''}
          ${r.decision_reason ? `<dt>Reason</dt><dd>${esc(r.decision_reason)}</dd>` : ''}
          ${r.new_token_prefix ? `<dt>New token</dt><dd><code>${esc(r.new_token_prefix)}…</code> · ${esc(r.old_tokens_affected || 0)} older token(s) revoked</dd>` : ''}
        </dl>
        ${r.status === 'awaiting_approval' ? `<div class="row-actions">
          <button class="button primary" data-reissue-action="approve" data-reissue="${esc(r.id)}">Approve and email link</button>
          <button class="button danger" data-reissue-action="reject" data-reissue="${esc(r.id)}">Reject…</button>
        </div>` : ''}
      </article>`).join('');
  }

  async function loadReissues() {
    if (role !== 'admin') return;
    try {
      renderReissues(await api(`${API}/reissues`));
    } catch (error) {
      notify(error.message, true);
    }
  }

  async function onReissuesClick(event) {
    const button = event.target.closest('button[data-reissue-action]');
    if (!button) return;
    const { reissueAction, reissue } = button.dataset;
    if (reissueAction === 'approve') {
      await act(async () => {
        const result = await api(`${API}/reissues/${encodeURIComponent(reissue)}/approve`, { method: 'POST' });
        let message = result.email_sent ? `Approved. A one-time link was emailed to ${result.request.email}.` : 'Approved, but no email was sent — SMTP is not configured.';
        if (result.dev_retrieval_link) message += ` Development link (share it manually): ${result.dev_retrieval_link}`;
        notify(message, !result.email_sent);
      });
    } else if (reissueAction === 'reject') {
      const reason = prompt('Reason for rejecting this token request (emailed to the owner):');
      if (reason === null) return;
      if (!reason.trim()) { notify('A reason is required to reject a request.', true); return; }
      await act(() => api(`${API}/reissues/${encodeURIComponent(reissue)}/reject`, {
        method: 'POST', body: JSON.stringify({ reason: reason.trim() }),
      }));
    }
  }

  // ------------------------------------------------------------------
  // Actions
  // ------------------------------------------------------------------

  async function act(fn) {
    if (busy) return;
    busy = true;
    notify('');
    try {
      await fn();
      await load();
    } catch (error) {
      notify(error.message, true);
    } finally {
      busy = false;
    }
  }

  async function onListClick(event) {
    const button = event.target.closest('button[data-action]');
    if (!button) return;
    const { action, app, token } = button.dataset;
    const card = button.closest('[data-app-card]');
    if (action === 'new-token') {
      const name = prompt('Token name (for example the environment it is for):', 'Production');
      if (name === null) return;
      const days = prompt('Expires after how many days? Leave empty for no expiry.', '90');
      if (days === null) return;
      await act(async () => {
        const credentials = await api(`${API}/${encodeURIComponent(app)}/tokens`, {
          method: 'POST', body: JSON.stringify({ name, expires_in_days: days.trim() ? Number(days) : null }),
        });
        revealToken(await api(`${API}/${encodeURIComponent(app)}`), credentials);
      });
    } else if (action === 'rotate') {
      const grace = prompt('Rotate token: the old token keeps working for this many hours so the client can switch (0 = revoke immediately).', '24');
      if (grace === null) return;
      await act(async () => {
        const result = await api(`${API}/${encodeURIComponent(app)}/tokens/${encodeURIComponent(token)}/rotate`, {
          method: 'POST', body: JSON.stringify({ grace_hours: Number(grace || 0) }),
        });
        revealToken(await api(`${API}/${encodeURIComponent(app)}`), result.credentials);
      });
    } else if (action === 'revoke') {
      if (!confirm('Revoke this token? Requests using it will be rejected within a few seconds.')) return;
      await act(() => api(`${API}/${encodeURIComponent(app)}/tokens/${encodeURIComponent(token)}/revoke`, { method: 'POST' }));
    } else if (action === 'deactivate') {
      if (!confirm('Deactivate this application? All of its tokens stop working within a few seconds.')) return;
      await act(() => api(`${API}/${encodeURIComponent(app)}/deactivate`, { method: 'POST' }));
    } else if (action === 'activate') {
      await act(() => api(`${API}/${encodeURIComponent(app)}/activate`, { method: 'POST' }));
    } else if (action === 'save-permissions') {
      const originalLabel = button.textContent;
      button.disabled = true;
      button.textContent = 'Saving…';
      try {
        await api(`${API}/${encodeURIComponent(app)}`, {
          method: 'PATCH', body: JSON.stringify({ permissions: checked(card, `perm-${app}`) }),
        });
        button.textContent = 'Saved ✓';
        notify('Permissions saved. Running clients pick up the change within a few seconds.');
        setTimeout(() => { button.textContent = originalLabel; button.disabled = false; }, 2500);
      } catch (error) {
        button.textContent = originalLabel;
        button.disabled = false;
        notify(error.message, true);
      }
      return;
    }
  }

  // ------------------------------------------------------------------
  // View switching
  // ------------------------------------------------------------------

  function showView(name) {
    if (window.UserManagement) { window.UserManagement.showView(name); return; }
    $('incidentsView').hidden = name !== 'incidents';
    $('appsView').hidden = name !== 'apps';
    $('appsButton').classList.toggle('active', name === 'apps');
    if (name === 'apps') load();
  }

  function showApps(show) {
    showView(show ? 'apps' : 'incidents');
  }

  function onSignedIn() {
    role = null;
    api('/api/auth/me').then(user => {
      role = user && user.role;
      $('appsButton').hidden = role !== 'admin';
    }).catch(() => { $('appsButton').hidden = true; });
  }

  function onSignedOut() {
    role = null;
    $('appsButton').hidden = true;
    showView('incidents');
  }

  document.addEventListener('DOMContentLoaded', () => {
    $('appsButton').addEventListener('click', () => showView($('appsView').hidden ? 'apps' : 'incidents'));
    const collapseBtn = $('collapseBtn');
    if (collapseBtn) collapseBtn.addEventListener('click', () => {
      const layout = document.querySelector('.layout');
      const collapsed = layout.classList.toggle('sidebar-collapsed');
      collapseBtn.textContent = collapsed ? '⟩' : '⟨';
      collapseBtn.setAttribute('aria-label', collapsed ? 'Expand sidebar' : 'Collapse sidebar');
    });
    $('requestsList').addEventListener('click', onRequestsClick);
    $('reissuesList').addEventListener('click', onReissuesClick);
    $('appsList').addEventListener('click', onListClick);
    $('tokenCopy').addEventListener('click', async () => {
      try {
        await navigator.clipboard.writeText($('tokenValue').value);
      } catch {
        $('tokenValue').select();
        document.execCommand('copy');
      }
      $('tokenCopied').hidden = false;
    });
    $('tokenConfirm').addEventListener('change', event => { $('tokenClose').disabled = !event.target.checked; });
    $('tokenClose').addEventListener('click', closeTokenDialog);
    $('tokenDialog').addEventListener('cancel', event => {
      if (!$('tokenConfirm').checked) event.preventDefault();
      else $('tokenValue').value = '';
    });
    if (localStorage.getItem(TOKEN_KEY)) onSignedIn();
  });

  window.ApplicationManagement = { onSignedIn, onSignedOut, reload: load };
})();
