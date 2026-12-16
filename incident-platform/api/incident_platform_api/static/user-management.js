/*
 * User Management for the Incident Operations portal (admins only).
 *
 * Operators are invited by email with a pre-assigned role; the recipient sets
 * their own password through a single-use link. No shared invite codes and no
 * passwords ever pass through the admin.
 */
(() => {
  'use strict';
  const TOKEN_KEY = 'incident_demo_access_token';

  const $ = id => document.getElementById(id);
  const esc = value => String(value == null ? '' : value)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;');
  const when = value => {
    if (!value) return '—';
    const date = new Date(String(value).endsWith('Z') ? value : value + 'Z');
    return Number.isNaN(date.getTime()) ? esc(value) : date.toLocaleString();
  };

  let role = null;
  let me = null;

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
    const el = $('usersNotice');
    el.textContent = message;
    el.className = 'statusbar' + (isError ? ' error' : '');
    el.hidden = !message;
  }

  function renderInvitations(invitations) {
    $('invitationsSection').hidden = !invitations.length;
    $('invitationsCount').textContent = invitations.length ? `(${invitations.length})` : '';
    $('invitationsList').innerHTML = invitations.map(inv => `
      <article class="card req-card">
        <div class="user-row">
          <div class="who">
            <strong>${esc(inv.email)} <span class="badge role-${esc(inv.role)}">${esc(inv.role)}</span></strong>
            <span class="req-meta invite-${esc(inv.status)}">${esc(inv.status)} · invited by ${esc(inv.invited_by)} · ${when(inv.created_at)}${inv.status === 'pending' ? ' · expires ' + when(inv.expires_at) : ''}${inv.accepted_at ? ' · accepted ' + when(inv.accepted_at) : ''}</span>
          </div>
          <div class="row-actions">
            ${inv.status === 'pending' ? `<button class="button danger" data-inv-action="revoke" data-inv="${esc(inv.id)}">Revoke</button>` : ''}
          </div>
        </div>
      </article>`).join('');
  }

  function renderUsers(users) {
    $('usersCount').textContent = users.length ? `(${users.length})` : '';
    $('usersList').innerHTML = users.map(user => `
      <article class="card req-card">
        <div class="user-row">
          <div class="who">
            <strong>${esc(user.name)} <span class="badge role-${esc(user.role)}">${esc(user.role)}</span></strong>
            <span class="req-meta">${esc(user.email)} · joined ${when(user.created_at)}</span>
          </div>
          <div class="row-actions">
            <select class="role-select" data-user-role="${esc(user.id)}" ${user.id === me ? 'disabled title="You cannot change your own role here"' : ''}>
              ${['viewer', 'approver', 'admin'].map(r => `<option value="${r}" ${user.role === r ? 'selected' : ''}>${r}</option>`).join('')}
            </select>
          </div>
        </div>
      </article>`).join('');
  }

  async function load() {
    try {
      const [users, invitations] = await Promise.all([
        api('/api/auth/users'),
        api('/api/auth/invitations'),
      ]);
      renderUsers(users);
      renderInvitations(invitations.filter(inv => inv.status === 'pending' || inv.status === 'accepted').slice(0, 20));
    } catch (error) {
      notify(error.message, true);
    }
  }

  async function sendInvitation() {
    const email = $('inviteEmail').value.trim();
    if (!email) { notify('Enter an email address first.', true); return; }
    const button = $('inviteSubmit');
    button.disabled = true;
    notify('');
    $('inviteDevLink').hidden = true;
    try {
      const result = await api('/api/auth/invitations', {
        method: 'POST',
        body: JSON.stringify({ email, role: $('inviteRole').value }),
      });
      if (result.dev_invite_link) {
        const box = $('inviteDevLink');
        box.innerHTML = `Development mode (no email configured) — share this link directly: <a href="${esc(result.dev_invite_link)}" target="_blank" rel="noreferrer" style="color:var(--accent)">${esc(result.dev_invite_link)}</a>`;
        box.hidden = false;
        notify('Invitation created. Without SMTP the link is shown above instead of being emailed.');
      } else {
        notify(`Invitation emailed to ${email}.`);
      }
      $('inviteEmail').value = '';
      await load();
    } catch (error) {
      notify(error.message, true);
    } finally {
      button.disabled = false;
    }
  }

  async function onUsersClick(event) {
    const target = event.target.closest('[data-inv-action]');
    if (!target) return;
    if (target.dataset.invAction === 'revoke') {
      if (!confirm('Revoke this invitation? The emailed link stops working immediately.')) return;
      try {
        await api(`/api/auth/invitations/${encodeURIComponent(target.dataset.inv)}`, { method: 'DELETE' });
        notify('Invitation revoked.');
        await load();
      } catch (error) {
        notify(error.message, true);
      }
    }
  }

  async function onRoleChange(event) {
    const select = event.target.closest('[data-user-role]');
    if (!select) return;
    try {
      await api(`/api/auth/users/${encodeURIComponent(select.dataset.userRole)}/role`, {
        method: 'PUT',
        body: JSON.stringify({ role: select.value }),
      });
      notify('Role updated.');
      await load();
    } catch (error) {
      notify(error.message, true);
      await load();
    }
  }

  function showView(name) {
    $('incidentsView').hidden = name !== 'incidents';
    $('appsView').hidden = name !== 'apps';
    $('usersView').hidden = name !== 'users';
    $('appsButton').classList.toggle('active', name === 'apps');
    $('usersButton').classList.toggle('active', name === 'users');
    if (name === 'apps' && window.ApplicationManagement) window.ApplicationManagement.reload();
    if (name === 'users') load();
  }

  function onSignedIn() {
    role = null;
    me = null;
    api('/api/auth/me').then(user => {
      role = user && user.role;
      me = user && user.id;
      $('usersButton').hidden = role !== 'admin';
    }).catch(() => { $('usersButton').hidden = true; });
  }

  function onSignedOut() {
    role = null;
    me = null;
    $('usersButton').hidden = true;
    showView('incidents');
  }

  document.addEventListener('DOMContentLoaded', () => {
    $('usersButton').addEventListener('click', () => showView($('usersView').hidden ? 'users' : 'incidents'));
    $('inviteSubmit').addEventListener('click', sendInvitation);
    $('invitationsList').addEventListener('click', onUsersClick);
    $('usersList').addEventListener('change', onRoleChange);
  });

  window.UserManagement = { onSignedIn, onSignedOut, showView };
})();
