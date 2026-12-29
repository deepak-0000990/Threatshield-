import { api, ApiError, clearSession, getSession, isAuthenticated, onSessionChange } from './api.js';
import {
  analyzeCallLocal,
  analyzePrivacyLocal,
  analyzeSmsLocal,
  analyzeUrlLocal,
  inspectApkBytesLocal,
} from './local-analyzers.js';
import {
  clearNode,
  el,
  formatBytes,
  formatTimestamp,
  humanizeEnum,
  renderAlert,
  renderAndroidLimitationBanner,
  renderAssessmentPanel,
  renderCheckboxCard,
  renderEmptyState,
  renderRiskBadge,
  renderStatCard,
  renderStatusBadge,
  showToast,
  svgEl,
} from './components.js';

const MAX_BROWSER_BASE64_BYTES = 25 * 1024 * 1024;

const NAV_ITEMS = [
  { id: 'dashboard', label: 'Dashboard', path: 'M3 12l9-9 9 9M5 10v10h14V10' },
  { id: 'calls', label: 'Call Protection', path: 'M5 4h4l2 5-2.5 1.5a11 11 0 005 5L15 13l5 2v4a2 2 0 01-2 2A16 16 0 013 6a2 2 0 012-2z' },
  { id: 'sms', label: 'SMS Phishing', path: 'M4 5h16a1 1 0 011 1v10a1 1 0 01-1 1H8l-4 3V6a1 1 0 011-1z' },
  { id: 'urls', label: 'URL Analyzer', path: 'M10 14a4 4 0 005.7 0l2.8-2.8a4 4 0 00-5.7-5.7L11 7M14 10a4 4 0 00-5.7 0l-2.8 2.8a4 4 0 005.7 5.7L13 17' },
  { id: 'malware', label: 'Malware APK', path: 'M12 3l8 3.5v5.5c0 4.8-3.4 8.7-8 10-4.6-1.3-8-5.2-8-10V6.5L12 3z' },
  { id: 'privacy', label: 'Privacy Audit', path: 'M12 11a3 3 0 100-6 3 3 0 000 6zm0 0v3m-6 6a6 6 0 0112 0' },
  { id: 'intelligence', label: 'Threat Intel', path: 'M12 3a9 9 0 100 18 9 9 0 000-18zm0 0c2.5 2.5 3.8 5.7 3.8 9s-1.3 6.5-3.8 9m0-18c-2.5 2.5-3.8 5.7-3.8 9s1.3 6.5 3.8 9M3.5 12h17' },
  { id: 'history', label: 'History', path: 'M12 7v5l3 2m6-2a9 9 0 11-18 0 9 9 0 0118 0z' },
  { id: 'devices', label: 'Devices', path: 'M7 3h10a1 1 0 011 1v16a1 1 0 01-1 1H7a1 1 0 01-1-1V4a1 1 0 011-1zm5 15h.01' },
  { id: 'settings', label: 'Settings', path: 'M12 9a3 3 0 100 6 3 3 0 000-6zm7.4 3l1.6 1-1.5 2.6-1.9-.3a6.5 6.5 0 01-1.7 1l-.3 1.9h-3l-.3-1.9a6.5 6.5 0 01-1.7-1l-1.9.3L3 13l1.6-1a6.5 6.5 0 010-2L3 9l1.5-2.6 1.9.3a6.5 6.5 0 011.7-1l.3-1.9h3l.3 1.9a6.5 6.5 0 011.7 1l1.9-.3L21 9l-1.6 1a6.5 6.5 0 010 2z' },
  { id: 'auth', label: 'Account', path: 'M12 12a4 4 0 100-8 4 4 0 000 8zm-7 9a7 7 0 0114 0' },
];

const COMMON_PERMISSIONS = [
  { name: 'android.permission.READ_SMS', label: 'READ_SMS', desc: 'Read stored SMS messages including OTP codes' },
  { name: 'android.permission.RECEIVE_SMS', label: 'RECEIVE_SMS', desc: 'Intercept incoming SMS messages' },
  { name: 'android.permission.SEND_SMS', label: 'SEND_SMS', desc: 'Send SMS messages silently or directly' },
  { name: 'android.permission.READ_CONTACTS', label: 'READ_CONTACTS', desc: 'Read stored contact names and numbers' },
  { name: 'android.permission.READ_CALL_LOG', label: 'READ_CALL_LOG', desc: 'Read incoming/outgoing call history' },
  { name: 'android.permission.ACCESS_BACKGROUND_LOCATION', label: 'ACCESS_BACKGROUND_LOCATION', desc: 'Track location while app is not in foreground' },
  { name: 'android.permission.RECORD_AUDIO', label: 'RECORD_AUDIO', desc: 'Capture ambient audio via microphone' },
  { name: 'android.permission.CAMERA', label: 'CAMERA', desc: 'Capture photos and video streams' },
  { name: 'android.permission.SYSTEM_ALERT_WINDOW', label: 'SYSTEM_ALERT_WINDOW', desc: 'Draw overlays over other applications' },
  { name: 'android.permission.BIND_ACCESSIBILITY_SERVICE', label: 'BIND_ACCESSIBILITY_SERVICE', desc: 'Inspect screen content and simulate taps' },
  { name: 'android.permission.BIND_DEVICE_ADMIN', label: 'BIND_DEVICE_ADMIN', desc: 'Enforce policies and resist uninstall' },
  { name: 'android.permission.REQUEST_INSTALL_PACKAGES', label: 'REQUEST_INSTALL_PACKAGES', desc: 'Prompt sideloading of additional APKs' },
];

const state = {
  route: 'dashboard',
  backendConnected: false,
  backendChecked: false,
  livePayload: null,
  readyPayload: null,
  readyStatus: null,
  lastScanId: '',
  historyOffset: 0,
  threatsOffset: 0,
};

let renderSeq = 0;

const dom = {
  main: document.getElementById('main-content'),
  nav: document.getElementById('nav-links'),
  pageTitle: document.getElementById('page-title'),
  sidebar: document.getElementById('sidebar'),
  backdrop: document.getElementById('sidebar-backdrop'),
  sidebarToggle: document.getElementById('sidebar-toggle'),
  sidebarClose: document.getElementById('sidebar-close'),
  statusPill: document.getElementById('backend-status-pill'),
  statusText: document.getElementById('backend-status-text'),
  userPillLabel: document.getElementById('user-pill-label'),
};

function canCallProtectedApi() {
  return state.backendConnected && isAuthenticated();
}

function normalizeRouteFromHash() {
  const raw = (window.location.hash || '#/dashboard').replace(/^#\/?/, '').split('?')[0].trim().toLowerCase();
  return NAV_ITEMS.some((item) => item.id === raw) ? raw : 'dashboard';
}

function renderSidebarNav() {
  clearNode(dom.nav);
  for (const item of NAV_ITEMS) {
    const icon = svgEl(
      'svg',
      { class: 'nav-icon', viewBox: '0 0 24 24', 'aria-hidden': 'true' },
      svgEl('path', { d: item.path }),
    );
    const link = el(
      'a',
      {
        className: `nav-link${state.route === item.id ? ' active' : ''}`,
        href: `#/${item.id}`,
        onClick: () => closeMobileSidebar(),
      },
      icon,
      el('span', null, item.label),
    );
    dom.nav.appendChild(link);
  }
}

function openMobileSidebar() {
  dom.sidebar.classList.add('open');
  dom.backdrop.hidden = false;
  dom.sidebarToggle.setAttribute('aria-expanded', 'true');
}

function closeMobileSidebar() {
  dom.sidebar.classList.remove('open');
  dom.backdrop.hidden = true;
  dom.sidebarToggle.setAttribute('aria-expanded', 'false');
}

function updateTopbarUser() {
  const session = getSession();
  if (session?.user) {
    dom.userPillLabel.textContent = session.user.display_name || session.user.email || 'Signed in';
  } else {
    dom.userPillLabel.textContent = 'Sign in';
  }
}

function updateBackendPill() {
  dom.statusPill.classList.remove('status-checking', 'status-connected', 'status-offline');
  if (!state.backendChecked) {
    dom.statusPill.classList.add('status-checking');
    dom.statusText.textContent = 'Checking Backend...';
  } else if (state.backendConnected) {
    dom.statusPill.classList.add('status-connected');
    dom.statusText.textContent = 'Connected';
  } else {
    dom.statusPill.classList.add('status-offline');
    dom.statusText.textContent = 'Offline — Local Check Mode';
  }
}

async function probeBackendHealth({ silent = false } = {}) {
  try {
    const [live, ready] = await Promise.allSettled([api.healthLive(), api.healthReady()]);
    state.backendChecked = true;
    if (live.status === 'fulfilled') {
      state.backendConnected = true;
      state.livePayload = live.value;
    } else {
      state.backendConnected = false;
      state.livePayload = null;
    }
    if (ready.status === 'fulfilled') {
      state.readyStatus = ready.value?.status ?? 200;
      state.readyPayload = ready.value?.data ?? ready.value;
    } else {
      state.readyStatus = ready.reason?.status || null;
      state.readyPayload = null;
    }
  } catch {
    state.backendChecked = true;
    state.backendConnected = false;
    state.livePayload = null;
    state.readyPayload = null;
  }
  updateBackendPill();
  if (!silent) {
    showToast(
      state.backendConnected
        ? 'Backend API health check succeeded.'
        : 'Backend API is unreachable — Local Pre-Check mode active.',
      state.backendConnected ? 'success' : 'warning',
    );
  }
}

function errorMessage(err) {
  if (err instanceof ApiError) {
    return `${err.message} (${err.status || 'network'})`;
  }
  return err?.message || 'Unexpected error.';
}

function bytesToBase64(bytes) {
  const chunkSize = 0x8000;
  let binary = '';
  for (let i = 0; i < bytes.length; i += chunkSize) {
    const slice = bytes.subarray(i, i + chunkSize);
    binary += String.fromCharCode(...slice);
  }
  return btoa(binary);
}

function measurePasswordStrength(password) {
  const value = String(password || '');
  let score = 0;
  if (value.length >= 12) score += 1;
  if (/[a-z]/.test(value) && /[A-Z]/.test(value)) score += 1;
  if (/\d/.test(value)) score += 1;
  if (/[^A-Za-z0-9]/.test(value)) score += 1;
  const labels = ['Too weak', 'Weak', 'Fair', 'Strong', 'Very strong'];
  return { score: value ? Math.max(1, score) : 0, label: value ? labels[score] : 'Enter a password' };
}

function renderAuthOrOfflineNotice(featureLabel) {
  if (!state.backendConnected) {
    return renderAlert({
      title: 'Backend API Offline — Local Pre-Check Mode',
      body: `${featureLabel} is running locally in your browser using pure JS heuristics. Start the Rust API (and refresh status) to query reputation feeds or save history.`,
      tone: 'warn',
    });
  }
  if (!isAuthenticated()) {
    return renderAlert({
      title: 'Sign in for Backend Verified Results',
      body: `${featureLabel} can run as a Local Pre-Check while signed out. Sign in on the Account view to query backend reputation feeds and persist scan history.`,
      tone: 'info',
    });
  }
  return null;
}

function viewHeader(title, subtitle) {
  return el(
    'div',
    { className: 'view-header' },
    el('div', null, el('h2', { className: 'card-title' }, title), el('p', { className: 'view-subtitle' }, subtitle)),
  );
}

// ============================================================================
// 1. Dashboard View
// ============================================================================
async function renderDashboardView(container, mySeq) {
  const stack = el('div', { className: 'view-stack' });
  const healthCard = el('div', { className: 'card' });
  const statsContainer = el('div', { className: 'grid-4' });
  const notificationsCard = el('div', { className: 'card' });

  const refreshBtn = el(
    'button',
    {
      type: 'button',
      className: 'btn btn-secondary btn-sm',
      onClick: async () => {
        await probeBackendHealth();
        if (state.route === 'dashboard') {
          await renderCurrentRoute();
        }
      },
    },
    'Re-check Health',
  );

  stack.append(
    el(
      'div',
      { className: 'view-header' },
      el(
        'div',
        null,
        el('h2', { className: 'card-title' }, 'Security Overview'),
        el(
          'p',
          { className: 'view-subtitle' },
          'Live backend status, account telemetry, and direct access to Threatshield screening tools.',
        ),
      ),
      refreshBtn,
    ),
    healthCard,
    statsContainer,
    el(
      'div',
      { className: 'quick-actions' },
      [
        ['#/calls', 'Screen Caller', 'Normalize E.164 numbers, check spam reputation, and manage lists.'],
        ['#/sms', 'Analyze SMS', 'Privacy-first phishing check with automatic OTP & URL redaction.'],
        ['#/urls', 'Inspect URL', 'Static phishing heuristics plus optional upstream feed checks.'],
        ['#/malware', 'Inspect APK', 'Verify ZIP header & SHA-256 statically — zero execution.'],
        ['#/privacy', 'Privacy Audit', 'Evaluate dangerous permission combos & spyware signals.'],
        ['#/intelligence', 'Threat Intel', 'Inspect feed versions, providers, and sync status.'],
      ].map(([href, title, desc]) =>
        el(
          'a',
          { className: 'quick-card', href },
          el('span', { className: 'quick-card-title' }, title),
          el('span', { className: 'quick-card-desc' }, desc),
        ),
      ),
    ),
    notificationsCard,
  );

  container.appendChild(stack);

  // Health card
  clearNode(healthCard);
  const ready = state.readyPayload;
  healthCard.append(
    el(
      'div',
      { className: 'card-header' },
      el('h3', { className: 'card-title' }, 'Backend Service Health'),
      renderStatusBadge(state.backendConnected ? ready?.status || 'connected' : 'offline'),
    ),
    state.backendConnected
      ? el(
          'div',
          { className: 'kv-grid' },
          el('div', { className: 'kv-item' }, el('div', { className: 'kv-label' }, 'Service'), el('div', { className: 'kv-value mono' }, state.livePayload?.service || 'threatshield-api')),
          el('div', { className: 'kv-item' }, el('div', { className: 'kv-label' }, 'Version / Env'), el('div', { className: 'kv-value mono' }, `${state.livePayload?.version || '—'} (${state.livePayload?.environment || '—'})`)),
          el('div', { className: 'kv-item' }, el('div', { className: 'kv-label' }, 'Database'), el('div', { className: 'kv-value' }, ready ? renderStatusBadge(ready.database) : '—')),
          el('div', { className: 'kv-item' }, el('div', { className: 'kv-label' }, 'Redis'), el('div', { className: 'kv-value' }, ready ? renderStatusBadge(ready.redis) : '—')),
          el('div', { className: 'kv-item' }, el('div', { className: 'kv-label' }, 'Intel Providers Enabled'), el('div', { className: 'kv-value' }, ready?.threat_intel_enabled_providers ?? '—')),
        )
      : renderAlert({
          title: 'Backend API Unreachable',
          body: 'The web proxy received no live response from /health/live. All analyzers remain usable in honest Local Pre-Check mode.',
          tone: 'warn',
        }),
  );

  // Overview stats & notifications
  if (canCallProtectedApi()) {
    statsContainer.append(
      renderStatCard({ label: 'Total Events', value: '…', meta: 'Loading from backend' }),
      renderStatCard({ label: 'High Risk', value: '…', tone: 'high' }),
      renderStatCard({ label: 'Suspicious', value: '…', tone: 'suspicious' }),
      renderStatCard({ label: 'Total Scans', value: '…', tone: 'accent' }),
    );
    try {
      const overview = await api.getDashboardOverview();
      if (mySeq !== renderSeq) return;
      const summary = overview?.summary || {};
      const notifs = Array.isArray(overview?.recent_notifications) ? overview.recent_notifications : [];
      clearNode(statsContainer);
      statsContainer.append(
        renderStatCard({ label: 'Total Events', value: summary.total_events ?? 0, meta: `Feed: ${summary.latest_feed_version || 'none'}` }),
        renderStatCard({ label: 'High Risk Events', value: summary.high_risk_events ?? 0, tone: 'high', meta: 'Multi-indicator corroborated' }),
        renderStatCard({ label: 'Suspicious Events', value: summary.suspicious_events ?? 0, tone: 'suspicious', meta: 'Review recommended' }),
        renderStatCard({ label: 'Total Scans', value: summary.total_scans ?? 0, tone: 'accent', meta: `${summary.active_devices ?? 0} active device(s) · ${summary.unread_notifications ?? 0} unread` }),
      );

      clearNode(notificationsCard);
      notificationsCard.append(
        el(
          'div',
          { className: 'card-header' },
          el('h3', { className: 'card-title' }, 'Recent Notifications'),
          el('span', { className: 'badge badge-backend' }, 'Backend Verified'),
        ),
        notifs.length === 0
          ? renderEmptyState('No unread notifications', 'Alerts raised by backend security events will appear here.')
          : el(
              'div',
              { className: 'table-wrap' },
              el(
                'table',
                { className: 'data-table' },
                el('thead', null, el('tr', null, el('th', null, 'Severity'), el('th', null, 'Title'), el('th', null, 'Message'), el('th', null, 'Created'))),
                el(
                  'tbody',
                  null,
                  notifs.map((n) =>
                    el(
                      'tr',
                      null,
                      el('td', null, renderRiskBadge(n.severity)),
                      el('td', null, n.title),
                      el('td', null, n.body),
                      el('td', null, formatTimestamp(n.created_at)),
                    ),
                  ),
                ),
              ),
            ),
      );
    } catch (err) {
      if (mySeq !== renderSeq) return;
      clearNode(statsContainer);
      statsContainer.append(
        renderAlert({ title: 'Unable to load dashboard overview', body: errorMessage(err), tone: 'danger' }),
      );
      clearNode(notificationsCard);
      notificationsCard.append(renderEmptyState('Notifications unavailable', errorMessage(err)));
    }
  } else {
    statsContainer.append(
      renderStatCard({ label: 'Total Events', value: '—', meta: 'Sign in with live backend' }),
      renderStatCard({ label: 'High Risk Events', value: '—', tone: 'high', meta: 'Backend Verified only' }),
      renderStatCard({ label: 'Suspicious Events', value: '—', tone: 'suspicious', meta: 'Backend Verified only' }),
      renderStatCard({ label: 'Total Scans', value: '—', tone: 'accent', meta: 'No fabricated metrics' }),
    );
    notificationsCard.append(
      el('div', { className: 'card-header' }, el('h3', { className: 'card-title' }, 'Recent Notifications')),
      renderEmptyState(
        state.backendConnected ? 'Sign in required' : 'Backend offline',
        'Dashboard counts and notifications are only shown when retrieved directly from the live Threatshield API.',
      ),
    );
  }
}

// ============================================================================
// 2. Calls View
// ============================================================================
async function renderCallsView(container, mySeq) {
  const stack = el('div', { className: 'view-stack' });
  const resultSlot = el('div');
  const repSlot = el('div');
  const listsSlot = el('div');

  const notice = renderAuthOrOfflineNotice('Call Protection');

  const analyzeForm = el(
    'form',
    {
      className: 'form-stack',
      onSubmit: async (ev) => {
        ev.preventDefault();
        const fd = new FormData(ev.currentTarget);
        const phone_number = String(fd.get('phone_number') || '').trim();
        const default_country_code = String(fd.get('default_country_code') || '').trim() || null;
        const caller_display_name = String(fd.get('caller_display_name') || '').trim() || null;
        clearNode(resultSlot);
        try {
          let result;
          let origin = 'local';
          if (canCallProtectedApi()) {
            try {
              result = await api.analyzeCall({ phone_number, default_country_code, caller_display_name });
              origin = 'backend';
            } catch (err) {
              if (err.status === 502 || err.status === 0) {
                showToast('Backend unreachable — falling back to Local Pre-Check.', 'warning');
                result = analyzeCallLocal({ phone_number, default_country_code });
              } else {
                throw err;
              }
            }
          } else {
            result = analyzeCallLocal({ phone_number, default_country_code });
          }

          resultSlot.appendChild(
            renderAssessmentPanel({
              title: 'Caller Risk Assessment',
              assessment: result.assessment,
              indicators: result.indicators || [],
              origin,
              extraMeta: [
                { label: 'Normalized E.164', value: result.normalized_number, mono: true },
                { label: 'Country Code', value: result.country_code ? `+${result.country_code}` : '—' },
                { label: 'List Override', value: result.list_override ? humanizeEnum(result.list_override) : 'None' },
              ],
            }),
          );
        } catch (err) {
          resultSlot.appendChild(renderAlert({ title: 'Call analysis error', body: errorMessage(err), tone: 'danger' }));
        }
      },
    },
    el(
      'div',
      { className: 'form-row' },
      el('label', { className: 'field' }, el('span', { className: 'field-label' }, 'Phone Number'), el('input', { className: 'input mono', type: 'tel', name: 'phone_number', placeholder: '+1 415 555 0100', required: true })),
      el('label', { className: 'field' }, el('span', { className: 'field-label' }, 'Default Country Code (optional)'), el('input', { className: 'input mono', type: 'text', name: 'default_country_code', placeholder: '1 or 91' })),
    ),
    el('label', { className: 'field' }, el('span', { className: 'field-label' }, 'Caller Display Name (optional)'), el('input', { className: 'input', type: 'text', name: 'caller_display_name', placeholder: 'Network CNAM label' })),
    el('div', { className: 'btn-row' }, el('button', { type: 'submit', className: 'btn btn-primary' }, 'Analyze Caller')),
  );

  const repForm = el(
    'form',
    {
      className: 'form-stack',
      onSubmit: async (ev) => {
        ev.preventDefault();
        clearNode(repSlot);
        if (!canCallProtectedApi()) {
          repSlot.appendChild(renderAlert({ title: 'Backend sign-in required', body: 'Reputation lookups query the backend PostgreSQL/Redis cache.', tone: 'info' }));
          return;
        }
        const fd = new FormData(ev.currentTarget);
        const phone = String(fd.get('phone') || '').trim();
        const default_country_code = String(fd.get('default_country_code') || '').trim() || undefined;
        try {
          const data = await api.getCallReputation({ phone, default_country_code });
          if (!data.found || !data.reputation) {
            repSlot.appendChild(renderAlert({ title: `No reputation record for ${data.normalized_number}`, body: 'This number has not been reported in the backend database yet.', tone: 'info' }));
          } else {
            const r = data.reputation;
            repSlot.appendChild(
              el(
                'div',
                { className: 'kv-grid' },
                el('div', { className: 'kv-item' }, el('div', { className: 'kv-label' }, 'Number'), el('div', { className: 'kv-value mono' }, r.e164_number)),
                el('div', { className: 'kv-item' }, el('div', { className: 'kv-label' }, 'Category'), el('div', { className: 'kv-value' }, humanizeEnum(r.threat_category))),
                el('div', { className: 'kv-item' }, el('div', { className: 'kv-label' }, 'Risk Score'), el('div', { className: 'kv-value' }, `${r.risk_score}/100`)),
                el('div', { className: 'kv-item' }, el('div', { className: 'kv-label' }, 'Reports'), el('div', { className: 'kv-value' }, String(r.report_count))),
                el('div', { className: 'kv-item' }, el('div', { className: 'kv-label' }, 'Level'), el('div', { className: 'kv-value' }, renderRiskBadge(r.risk_level))),
                el('div', { className: 'kv-item' }, el('div', { className: 'kv-label' }, 'Last Reported'), el('div', { className: 'kv-value' }, formatTimestamp(r.last_reported_at))),
              ),
            );
          }
        } catch (err) {
          repSlot.appendChild(renderAlert({ title: 'Lookup failed', body: errorMessage(err), tone: 'danger' }));
        }
      },
    },
    el(
      'div',
      { className: 'form-row' },
      el('label', { className: 'field' }, el('span', { className: 'field-label' }, 'Phone Number'), el('input', { className: 'input mono', type: 'tel', name: 'phone', placeholder: '+1 415 555 0199', required: true })),
      el('label', { className: 'field' }, el('span', { className: 'field-label' }, 'Country Code (optional)'), el('input', { className: 'input mono', type: 'text', name: 'default_country_code', placeholder: '1' })),
    ),
    el('div', { className: 'btn-row' }, el('button', { type: 'submit', className: 'btn btn-secondary' }, 'Lookup Reputation')),
  );

  const reportForm = el(
    'form',
    {
      className: 'form-stack',
      onSubmit: async (ev) => {
        ev.preventDefault();
        if (!canCallProtectedApi()) {
          showToast('Sign in with a connected backend to submit spam/fraud reports.', 'warning');
          return;
        }
        const form = ev.currentTarget;
        const fd = new FormData(form);
        try {
          await api.reportCall({
            phone_number: String(fd.get('phone_number') || '').trim(),
            default_country_code: String(fd.get('default_country_code') || '').trim() || null,
            category: String(fd.get('category') || 'spam_call'),
            notes: String(fd.get('notes') || '').trim() || null,
          });
          showToast('Caller report submitted to backend.', 'success');
          form.reset();
        } catch (err) {
          showToast(errorMessage(err), 'error');
        }
      },
    },
    el(
      'div',
      { className: 'form-row' },
      el('label', { className: 'field' }, el('span', { className: 'field-label' }, 'Phone Number'), el('input', { className: 'input mono', type: 'tel', name: 'phone_number', placeholder: '+1 415 555 0199', required: true })),
      el(
        'label',
        { className: 'field' },
        el('span', { className: 'field-label' }, 'Category'),
        el(
          'select',
          { className: 'select', name: 'category' },
          el('option', { value: 'spam_call' }, 'Spam Call'),
          el('option', { value: 'fraud_call' }, 'Fraud Call'),
          el('option', { value: 'fake_banking' }, 'Fake Banking'),
          el('option', { value: 'otp_phishing' }, 'OTP Phishing'),
          el('option', { value: 'delivery_scam' }, 'Delivery Scam'),
        ),
      ),
    ),
    el('label', { className: 'field' }, el('span', { className: 'field-label' }, 'Notes (max 500 chars, no sensitive data)'), el('textarea', { className: 'textarea', name: 'notes', maxlength: '500', placeholder: 'Describe observed pattern without including OTPs or account numbers.' })),
    el('div', { className: 'btn-row' }, el('button', { type: 'submit', className: 'btn btn-danger' }, 'Submit Report')),
  );

  async function loadPhoneLists() {
    clearNode(listsSlot);
    if (!canCallProtectedApi()) {
      listsSlot.appendChild(renderEmptyState('Personal lists require backend sign-in', 'Connect and sign in to manage whitelist/blacklist entries.'));
      return;
    }
    try {
      const rows = await api.listPhoneLists();
      if (mySeq !== renderSeq) return;
      if (!Array.isArray(rows) || rows.length === 0) {
        listsSlot.appendChild(renderEmptyState('No saved entries', 'Add trusted numbers to your whitelist or unwanted callers to your blacklist.'));
        return;
      }
      listsSlot.appendChild(
        el(
          'div',
          { className: 'table-wrap' },
          el(
            'table',
            { className: 'data-table' },
            el('thead', null, el('tr', null, el('th', null, 'E.164 Number'), el('th', null, 'List'), el('th', null, 'Note'), el('th', null, 'Added'), el('th', null, 'Action'))),
            el(
              'tbody',
              null,
              rows.map((row) =>
                el(
                  'tr',
                  null,
                  el('td', { className: 'mono' }, row.phone_e164),
                  el('td', null, renderStatusBadge(row.list_type)),
                  el('td', null, row.note || '—'),
                  el('td', null, formatTimestamp(row.created_at)),
                  el(
                    'td',
                    null,
                    el(
                      'button',
                      {
                        type: 'button',
                        className: 'btn btn-danger btn-sm',
                        onClick: async () => {
                          try {
                            await api.deletePhoneList({ phone: row.phone_e164 });
                            showToast(`Removed ${row.phone_e164}.`, 'success');
                            await loadPhoneLists();
                          } catch (err) {
                            showToast(errorMessage(err), 'error');
                          }
                        },
                      },
                      'Delete',
                    ),
                  ),
                ),
              ),
            ),
          ),
        ),
      );
    } catch (err) {
      listsSlot.appendChild(renderAlert({ title: 'Failed to load phone lists', body: errorMessage(err), tone: 'danger' }));
    }
  }

  const listForm = el(
    'form',
    {
      className: 'form-stack',
      onSubmit: async (ev) => {
        ev.preventDefault();
        if (!canCallProtectedApi()) {
          showToast('Sign in with a connected backend to edit phone lists.', 'warning');
          return;
        }
        const form = ev.currentTarget;
        const fd = new FormData(form);
        try {
          await api.upsertPhoneList({
            phone_number: String(fd.get('phone_number') || '').trim(),
            default_country_code: String(fd.get('default_country_code') || '').trim() || null,
            list_type: String(fd.get('list_type') || 'blacklist'),
            note: String(fd.get('note') || '').trim() || null,
          });
          showToast('Personal list updated.', 'success');
          form.reset();
          await loadPhoneLists();
        } catch (err) {
          showToast(errorMessage(err), 'error');
        }
      },
    },
    el(
      'div',
      { className: 'form-row' },
      el('label', { className: 'field' }, el('span', { className: 'field-label' }, 'Phone Number'), el('input', { className: 'input mono', type: 'tel', name: 'phone_number', placeholder: '+1 415 555 0123', required: true })),
      el(
        'label',
        { className: 'field' },
        el('span', { className: 'field-label' }, 'List Type'),
        el(
          'select',
          { className: 'select', name: 'list_type' },
          el('option', { value: 'blacklist' }, 'Blacklist (block)'),
          el('option', { value: 'whitelist' }, 'Whitelist (trust)'),
        ),
      ),
    ),
    el('label', { className: 'field' }, el('span', { className: 'field-label' }, 'Note (optional, max 240 chars)'), el('input', { className: 'input', type: 'text', name: 'note', maxlength: '240', placeholder: 'e.g. Verified bank line or robocaller' })),
    el('div', { className: 'btn-row' }, el('button', { type: 'submit', className: 'btn btn-primary' }, 'Save Entry')),
  );

  stack.append(
    viewHeader('Call Protection', 'Normalize caller IDs to E.164, inspect spam/fraud risk, report bad callers, and manage personal allow/block lists.'),
    notice,
    el('div', { className: 'grid-2' },
      el('div', { className: 'card' }, el('h3', { className: 'card-title' }, 'Analyze Incoming Call'), el('p', { className: 'card-desc' }, 'Uses multi-indicator scoring so one weak signal never escalates a caller to High risk.'), analyzeForm),
      el('div', { className: 'card' }, el('h3', { className: 'card-title' }, 'Reputation Lookup'), el('p', { className: 'card-desc' }, 'Query cached and persisted community/carrier reputation records.'), repForm, repSlot),
    ),
    resultSlot,
    el('div', { className: 'grid-2' },
      el('div', { className: 'card' }, el('h3', { className: 'card-title' }, 'Report Spam or Fraud Caller'), reportForm),
      el('div', { className: 'card' }, el('h3', { className: 'card-title' }, 'Personal Whitelist / Blacklist'), listForm, listsSlot),
    ),
  );
  container.appendChild(stack);
  await loadPhoneLists();
}

// ============================================================================
// 3. SMS Phishing View
// ============================================================================
async function renderSmsView(container) {
  const stack = el('div', { className: 'view-stack' });
  const resultSlot = el('div');

  const form = el(
    'form',
    {
      className: 'form-stack',
      onSubmit: async (ev) => {
        ev.preventDefault();
        const fd = new FormData(ev.currentTarget);
        const sender = String(fd.get('sender') || '').trim();
        const body = String(fd.get('body') || '');
        const repRaw = String(fd.get('sender_reputation_score') || '').trim();
        const sender_reputation_score = repRaw === '' ? null : Number(repRaw);

        clearNode(resultSlot);
        try {
          let result;
          let origin = 'local';
          if (canCallProtectedApi()) {
            try {
              result = await api.analyzeSms({ sender, body, sender_reputation_score });
              origin = 'backend';
            } catch (err) {
              if (err.status === 502 || err.status === 0) {
                showToast('Backend unreachable — running Local Pre-Check.', 'warning');
                result = await analyzeSmsLocal({ sender, body, sender_reputation_score });
              } else {
                throw err;
              }
            }
          } else {
            result = await analyzeSmsLocal({ sender, body, sender_reputation_score });
          }

          resultSlot.append(
            el(
              'div',
              { className: 'card form-stack' },
              el(
                'div',
                { className: 'card-header' },
                el('h3', { className: 'card-title' }, 'Redacted Preview & Extracted Domains'),
                el('span', { className: 'badge badge-safe' }, 'Raw SMS Not Stored'),
              ),
              el('div', { className: 'code-box' }, result.redacted_preview || '(empty)'),
              el(
                'div',
                { className: 'kv-grid' },
                el('div', { className: 'kv-item' }, el('div', { className: 'kv-label' }, 'Message SHA-256'), el('div', { className: 'kv-value mono' }, result.message_sha256)),
                el('div', { className: 'kv-item' }, el('div', { className: 'kv-label' }, 'Sender SHA-256'), el('div', { className: 'kv-value mono' }, result.sender_sha256)),
              ),
              el(
                'div',
                null,
                el('div', { className: 'field-label' }, 'Extracted Domains'),
                result.extracted_domains?.length
                  ? el('div', { className: 'chip-list' }, result.extracted_domains.map((d) => el('span', { className: 'chip' }, d)))
                  : el('p', { className: 'field-hint' }, 'No HTTP/HTTPS links detected in this message.'),
              ),
            ),
            renderAssessmentPanel({
              title: 'SMS Phishing Risk Assessment',
              assessment: result.assessment,
              indicators: result.indicators || [],
              origin,
            }),
          );
        } catch (err) {
          resultSlot.appendChild(renderAlert({ title: 'SMS analysis failed', body: errorMessage(err), tone: 'danger' }));
        }
      },
    },
    el(
      'div',
      { className: 'form-row' },
      el('label', { className: 'field' }, el('span', { className: 'field-label' }, 'Sender ID or Number'), el('input', { className: 'input mono', type: 'text', name: 'sender', placeholder: 'e.g. VK-BANK or +14155550199', required: true })),
      el('label', { className: 'field' }, el('span', { className: 'field-label' }, 'Sender Reputation Score (optional, 0-100)'), el('input', { className: 'input', type: 'number', name: 'sender_reputation_score', min: '0', max: '100', placeholder: 'Leave blank if unknown' })),
    ),
    el('label', { className: 'field' }, el('span', { className: 'field-label' }, 'Message Text (analyzed in memory only)'), el('textarea', { className: 'textarea', name: 'body', maxlength: '8192', placeholder: 'Paste suspicious SMS text here to inspect phishing cues and extracted links.', required: true })),
    el('div', { className: 'btn-row' }, el('button', { type: 'submit', className: 'btn btn-primary' }, 'Analyze SMS')),
  );

  stack.append(
    viewHeader('SMS Phishing Analyzer', 'Privacy-first in-memory SMS inspection. OTP codes, email addresses, and URL query strings are automatically masked and never stored.'),
    renderAuthOrOfflineNotice('SMS Analysis'),
    renderAlert({
      title: 'Privacy Guarantee',
      body: 'Raw SMS bodies are never logged, persisted to PostgreSQL/Redis, or echoed back in API responses. Only SHA-256 digests and redacted previews are emitted.',
      tone: 'safe',
    }),
    el('div', { className: 'card' }, form),
    resultSlot,
  );
  container.appendChild(stack);
}

// ============================================================================
// 4. URL Analyzer View
// ============================================================================
async function renderUrlsView(container) {
  const stack = el('div', { className: 'view-stack' });
  const resultSlot = el('div');

  const form = el(
    'form',
    {
      className: 'form-stack',
      onSubmit: async (ev) => {
        ev.preventDefault();
        const fd = new FormData(ev.currentTarget);
        const url = String(fd.get('url') || '').trim();
        const check_upstream_feeds = fd.get('check_upstream_feeds') === 'on';
        clearNode(resultSlot);
        try {
          let result;
          let origin = 'local';
          if (canCallProtectedApi()) {
            try {
              result = await api.analyzeUrl({ url, check_upstream_feeds });
              origin = 'backend';
            } catch (err) {
              if (err.status === 502 || err.status === 0) {
                showToast('Backend unreachable — running Local Pre-Check.', 'warning');
                result = await analyzeUrlLocal({ url });
              } else {
                throw err;
              }
            }
          } else {
            result = await analyzeUrlLocal({ url });
          }

          const upstreamChecks = Array.isArray(result.upstream_checks) ? result.upstream_checks : [];

          resultSlot.append(
            renderAssessmentPanel({
              title: 'URL Threat Assessment',
              assessment: result.assessment,
              indicators: result.indicators || [],
              origin,
              extraMeta: [
                { label: 'Canonical URL', value: result.canonical_url, mono: true },
                { label: 'Domain', value: result.domain, mono: true },
                { label: 'URL SHA-256', value: result.url_sha256, mono: true },
                { label: 'Cache Hit', value: origin === 'backend' ? (result.cache_hit ? 'Yes' : 'No') : 'Local only' },
              ],
            }),
            origin === 'backend' && upstreamChecks.length > 0
              ? el(
                  'div',
                  { className: 'card' },
                  el('h3', { className: 'card-title' }, 'Upstream Feed Checks'),
                  el(
                    'div',
                    { className: 'table-wrap' },
                    el(
                      'table',
                      { className: 'data-table' },
                      el('thead', null, el('tr', null, el('th', null, 'Provider'), el('th', null, 'Status'), el('th', null, 'Malicious'))),
                      el(
                        'tbody',
                        null,
                        upstreamChecks.map((c) =>
                          el(
                            'tr',
                            null,
                            el('td', { className: 'mono' }, c.provider),
                            el('td', null, renderStatusBadge(c.status)),
                            el('td', null, c.malicious === null || c.malicious === undefined ? '—' : c.malicious ? 'Yes' : 'No'),
                          ),
                        ),
                      ),
                    ),
                  ),
                )
              : null,
          );
        } catch (err) {
          resultSlot.appendChild(renderAlert({ title: 'URL analysis error', body: errorMessage(err), tone: 'danger' }));
        }
      },
    },
    el('label', { className: 'field' }, el('span', { className: 'field-label' }, 'Candidate HTTP/HTTPS URL'), el('input', { className: 'input mono', type: 'url', name: 'url', placeholder: 'https://login.example.com/verify?token=redacted', required: true })),
    el('span', { className: 'field-hint' }, 'Query parameters and fragments are stripped automatically before hashing or display. Threatshield never fetches or visits submitted URLs.'),
    renderCheckboxCard({
      name: 'check_upstream_feeds',
      label: 'Check configured upstream threat-intelligence feeds',
      description: 'Only applies when connected and signed in. Unconfigured providers honestly report not_configured.',
      value: 'on',
    }),
    el('div', { className: 'btn-row' }, el('button', { type: 'submit', className: 'btn btn-primary' }, 'Analyze URL')),
  );

  stack.append(
    viewHeader('URL & Domain Threat Analyzer', 'Static phishing inspection for IP literals, punycode homographs, embedded credentials, suspicious TLDs, shorteners, and brand lookalikes.'),
    renderAuthOrOfflineNotice('URL Analysis'),
    el('div', { className: 'card' }, form),
    resultSlot,
  );
  container.appendChild(stack);
}

// ============================================================================
// 5. Malware APK View
// ============================================================================
async function renderMalwareView(container, mySeq) {
  const stack = el('div', { className: 'view-stack' });
  const inspectSlot = el('div');
  const statusSlot = el('div');
  const sigSlot = el('div');

  let selectedFile = null;
  let selectedBytes = null;
  let selectedMeta = null;

  const fileInput = el('input', { type: 'file', className: 'hidden', accept: '.apk,.zip,application/vnd.android.package-archive' });
  const dropzone = el(
    'div',
    {
      className: 'dropzone',
      role: 'button',
      tabindex: '0',
      'aria-label': 'Select or drop an APK file for passive static inspection',
      onClick: () => fileInput.click(),
      onKeydown: (ev) => {
        if (ev.key === 'Enter' || ev.key === ' ') {
          ev.preventDefault();
          fileInput.click();
        }
      },
      onDragover: (ev) => {
        ev.preventDefault();
        dropzone.classList.add('drag-active');
      },
      onDragleave: () => dropzone.classList.remove('drag-active'),
      onDrop: (ev) => {
        ev.preventDefault();
        dropzone.classList.remove('drag-active');
        const file = ev.dataTransfer?.files?.[0];
        if (file) handleFile(file);
      },
    },
    el('span', { className: 'dropzone-title' }, 'Drop an APK file here or click to choose'),
    el('span', { className: 'dropzone-sub' }, 'Passive inspection only: checks PK\\x03\\x04 magic bytes, byte size, and SHA-256 via Web Crypto. Zero execution or unpacking.'),
  );

  fileInput.addEventListener('change', () => {
    const file = fileInput.files?.[0];
    if (file) handleFile(file);
  });

  async function handleFile(file) {
    selectedFile = file;
    selectedBytes = null;
    selectedMeta = null;
    clearNode(inspectSlot);
    inspectSlot.appendChild(renderAlert({ title: 'Inspecting bytes locally...', body: `Computing SHA-256 for ${file.name} (${formatBytes(file.size)}).`, tone: 'info' }));
    try {
      const buffer = await file.arrayBuffer();
      selectedBytes = new Uint8Array(buffer);
      selectedMeta = await inspectApkBytesLocal(selectedBytes);
      renderInspectionResult();
    } catch (err) {
      clearNode(inspectSlot);
      inspectSlot.appendChild(renderAlert({ title: 'Inspection failed', body: errorMessage(err), tone: 'danger' }));
    }
  }

  function renderInspectionResult() {
    clearNode(inspectSlot);
    if (!selectedFile || !selectedMeta) return;

    const canSubmit =
      selectedMeta.valid_header &&
      selectedMeta.within_size_limit &&
      selectedBytes &&
      selectedBytes.byteLength <= MAX_BROWSER_BASE64_BYTES &&
      canCallProtectedApi();

    const submitBtn = el(
      'button',
      {
        type: 'button',
        className: 'btn btn-primary',
        disabled: !canSubmit,
        onClick: async () => {
          submitBtn.disabled = true;
          try {
            const apk_base64 = bytesToBase64(selectedBytes);
            const res = await api.submitMalwareScan({
              file_name: selectedFile.name,
              apk_base64,
            });
            state.lastScanId = res.scan_id;
            showToast(`Scan queued (${res.scan_id}).`, 'success');
            statusInput.value = res.scan_id;
            clearNode(statusSlot);
            statusSlot.appendChild(
              el(
                'div',
                { className: 'kv-grid' },
                el('div', { className: 'kv-item' }, el('div', { className: 'kv-label' }, 'Scan ID'), el('div', { className: 'kv-value mono' }, res.scan_id)),
                el('div', { className: 'kv-item' }, el('div', { className: 'kv-label' }, 'Status'), el('div', { className: 'kv-value' }, renderStatusBadge(res.status))),
                el('div', { className: 'kv-item' }, el('div', { className: 'kv-label' }, 'Known Signature Match'), el('div', { className: 'kv-value' }, res.known_signature_match ? `Yes (${res.matched_family || 'unknown'})` : 'No')),
                el('div', { className: 'kv-item' }, el('div', { className: 'kv-label' }, 'Queued for Worker'), el('div', { className: 'kv-value' }, res.queued_for_worker ? 'Yes' : 'DB job queued (Redis offline)')),
                el('div', { className: 'kv-item' }, el('div', { className: 'kv-label' }, 'Object Storage'), el('div', { className: 'kv-value' }, res.object_storage_configured ? 'Configured' : 'Not configured')),
              ),
            );
          } catch (err) {
            showToast(errorMessage(err), 'error');
            submitBtn.disabled = !canSubmit;
          }
        },
      },
      'Submit to Isolated Worker',
    );

    const submitHint = !canCallProtectedApi()
      ? 'Sign in with a connected backend to submit this sample to the isolated malware worker.'
      : selectedBytes.byteLength > MAX_BROWSER_BASE64_BYTES
        ? `Browser base64 encoding is capped at ${formatBytes(MAX_BROWSER_BASE64_BYTES)} to avoid excessive memory usage.`
        : !selectedMeta.valid_header
          ? 'File failed ZIP magic byte check (PK\\x03\\x04) and cannot be submitted as an APK.'
          : 'Submits inert base64 bytes to POST /api/v1/malware/scan for isolated static analysis.';

    inspectSlot.appendChild(
      el(
        'div',
        { className: 'card form-stack' },
        el(
          'div',
          { className: 'card-header' },
          el('h3', { className: 'card-title' }, 'Local Static Header Inspection'),
          el('div', { className: 'badge-group' }, el('span', { className: 'badge badge-local' }, 'Local Pre-Check'), renderStatusBadge(selectedMeta.valid_header ? 'ready' : 'failed')),
        ),
        el(
          'div',
          { className: 'kv-grid' },
          el('div', { className: 'kv-item' }, el('div', { className: 'kv-label' }, 'File Name'), el('div', { className: 'kv-value mono' }, selectedFile.name)),
          el('div', { className: 'kv-item' }, el('div', { className: 'kv-label' }, 'Size'), el('div', { className: 'kv-value' }, formatBytes(selectedMeta.size_bytes))),
          el('div', { className: 'kv-item' }, el('div', { className: 'kv-label' }, 'Magic Bytes'), el('div', { className: 'kv-value mono' }, selectedMeta.magic_hex || '—')),
          el('div', { className: 'kv-item' }, el('div', { className: 'kv-label' }, 'ZIP Header Valid'), el('div', { className: 'kv-value' }, selectedMeta.valid_header ? 'Yes (PK\\x03\\x04)' : 'No')),
          el('div', { className: 'kv-item' }, el('div', { className: 'kv-label' }, 'SHA-256'), el('div', { className: 'kv-value mono' }, selectedMeta.sha256)),
        ),
        selectedMeta.error ? renderAlert({ title: 'Validation warning', body: selectedMeta.error, tone: 'warn' }) : null,
        el('div', { className: 'btn-row' }, submitBtn, el('span', { className: 'field-hint' }, submitHint)),
      ),
    );
  }

  const statusInput = el('input', { className: 'input mono', type: 'text', name: 'scan_id', placeholder: 'UUID from scan submission', value: state.lastScanId, required: true });
  const statusForm = el(
    'form',
    {
      className: 'form-stack',
      onSubmit: async (ev) => {
        ev.preventDefault();
        clearNode(statusSlot);
        if (!canCallProtectedApi()) {
          statusSlot.appendChild(renderAlert({ title: 'Sign in required', body: 'Connect and sign in to poll scan status.', tone: 'info' }));
          return;
        }
        try {
          const row = await api.getMalwareScanStatus(statusInput.value.trim());
          statusSlot.appendChild(
            el(
              'div',
              { className: 'kv-grid' },
              el('div', { className: 'kv-item' }, el('div', { className: 'kv-label' }, 'Scan ID'), el('div', { className: 'kv-value mono' }, row.id)),
              el('div', { className: 'kv-item' }, el('div', { className: 'kv-label' }, 'Status'), el('div', { className: 'kv-value' }, renderStatusBadge(row.status))),
              el('div', { className: 'kv-item' }, el('div', { className: 'kv-label' }, 'Risk Level'), el('div', { className: 'kv-value' }, row.risk_level ? renderRiskBadge(row.risk_level) : 'Pending')),
              el('div', { className: 'kv-item' }, el('div', { className: 'kv-label' }, 'Score'), el('div', { className: 'kv-value' }, row.risk_score ?? '—')),
              el('div', { className: 'kv-item' }, el('div', { className: 'kv-label' }, 'SHA-256'), el('div', { className: 'kv-value mono' }, row.target_sha256)),
              el('div', { className: 'kv-item' }, el('div', { className: 'kv-label' }, 'Updated'), el('div', { className: 'kv-value' }, formatTimestamp(row.updated_at))),
            ),
          );
          if (row.error_message) {
            statusSlot.appendChild(renderAlert({ title: 'Worker error', body: row.error_message, tone: 'danger' }));
          }
        } catch (err) {
          statusSlot.appendChild(renderAlert({ title: 'Status lookup failed', body: errorMessage(err), tone: 'danger' }));
        }
      },
    },
    el('label', { className: 'field' }, el('span', { className: 'field-label' }, 'Scan ID (UUID)'), statusInput),
    el('div', { className: 'btn-row' }, el('button', { type: 'submit', className: 'btn btn-secondary' }, 'Check Scan Status')),
  );

  async function loadSignatures() {
    clearNode(sigSlot);
    if (!canCallProtectedApi()) {
      sigSlot.appendChild(renderEmptyState('Backend sign-in required', 'Active malware signatures are retrieved from GET /api/v1/malware/signatures.'));
      return;
    }
    try {
      const rows = await api.listMalwareSignatures({ limit: 50 });
      if (mySeq !== renderSeq) return;
      if (!Array.isArray(rows) || rows.length === 0) {
        sigSlot.appendChild(renderEmptyState('No active signatures', 'Backend returned zero active malware signatures.'));
        return;
      }
      sigSlot.appendChild(
        el(
          'div',
          { className: 'table-wrap' },
          el(
            'table',
            { className: 'data-table' },
            el('thead', null, el('tr', null, el('th', null, 'Rule ID'), el('th', null, 'Name'), el('th', null, 'Family'), el('th', null, 'Type'), el('th', null, 'Severity'), el('th', null, 'Version'))),
            el(
              'tbody',
              null,
              rows.map((s) =>
                el(
                  'tr',
                  null,
                  el('td', { className: 'mono' }, s.rule_id),
                  el('td', null, s.rule_name),
                  el('td', null, s.malware_family || '—'),
                  el('td', { className: 'mono' }, s.signature_type),
                  el('td', null, renderRiskBadge(s.severity)),
                  el('td', { className: 'mono' }, s.version),
                ),
              ),
            ),
          ),
        ),
      );
    } catch (err) {
      sigSlot.appendChild(renderAlert({ title: 'Could not load signatures', body: errorMessage(err), tone: 'danger' }));
    }
  }

  stack.append(
    viewHeader('Malware APK Static Inspector', 'Inspect APK header bytes and SHA-256 hash safely in your browser, submit inert bytes to the isolated worker, poll scan status, and browse active signatures.'),
    renderAuthOrOfflineNotice('Malware Worker Scanning'),
    el('div', { className: 'card form-stack' }, fileInput, dropzone),
    inspectSlot,
    el('div', { className: 'card form-stack' }, el('h3', { className: 'card-title' }, 'Poll Scan Status'), statusForm, statusSlot),
    el('div', { className: 'card form-stack' }, el('div', { className: 'card-header' }, el('h3', { className: 'card-title' }, 'Active Malware Signatures'), canCallProtectedApi() ? el('span', { className: 'badge badge-backend' }, 'Backend Verified') : null), sigSlot),
  );
  container.appendChild(stack);
  await loadSignatures();
}

// ============================================================================
// 6. Privacy Audit View
// ============================================================================
async function renderPrivacyView(container, mySeq) {
  const stack = el('div', { className: 'view-stack' });
  const resultSlot = el('div');
  const reportsSlot = el('div');

  const form = el(
    'form',
    {
      className: 'form-stack',
      onSubmit: async (ev) => {
        ev.preventDefault();
        const fd = new FormData(ev.currentTarget);
        const package_name = String(fd.get('package_name') || '').trim();
        const permissions = fd.getAll('permissions').map(String);
        const extraRaw = String(fd.get('extra_permissions') || '').trim();
        if (extraRaw) {
          for (const part of extraRaw.split(/[\n,]+/)) {
            const p = part.trim();
            if (p && !permissions.includes(p)) permissions.push(p);
          }
        }
        const apiRaw = String(fd.get('android_api_level') || '').trim();
        const snapshot = {
          package_name,
          permissions,
          accessibility_enabled: fd.get('accessibility_enabled') === 'on',
          device_admin_enabled: fd.get('device_admin_enabled') === 'on',
          hidden_launcher_icon: fd.get('hidden_launcher_icon') === 'on',
          unknown_installer_source: fd.get('unknown_installer_source') === 'on',
          persistent_background_activity: fd.get('persistent_background_activity') === 'on',
          android_api_level: apiRaw === '' ? null : Number(apiRaw),
        };

        clearNode(resultSlot);
        try {
          let result;
          let origin = 'local';
          if (canCallProtectedApi()) {
            try {
              result = await api.analyzePrivacy(snapshot);
              origin = 'backend';
            } catch (err) {
              if (err.status === 502 || err.status === 0) {
                showToast('Backend unreachable — running Local Pre-Check.', 'warning');
                result = analyzePrivacyLocal(snapshot);
              } else {
                throw err;
              }
            }
          } else {
            result = analyzePrivacyLocal(snapshot);
          }

          resultSlot.append(
            renderAssessmentPanel({
              title: `Privacy Assessment — ${result.package_name}`,
              assessment: result.assessment,
              indicators: result.indicators || [],
              origin,
              extraMeta: [
                { label: 'Package', value: result.package_name, mono: true },
                { label: 'Permissions Reviewed', value: String(result.permission_breakdown?.length || 0) },
              ],
            }),
            result.permission_breakdown?.length
              ? el(
                  'div',
                  { className: 'card' },
                  el('h3', { className: 'card-title' }, 'Permission Sensitivity Breakdown'),
                  el(
                    'div',
                    { className: 'table-wrap' },
                    el(
                      'table',
                      { className: 'data-table' },
                      el('thead', null, el('tr', null, el('th', null, 'Permission'), el('th', null, 'Group'), el('th', null, 'Sensitivity'), el('th', null, 'Rationale'))),
                      el(
                        'tbody',
                        null,
                        result.permission_breakdown.map((p) =>
                          el(
                            'tr',
                            null,
                            el('td', { className: 'mono' }, p.permission),
                            el('td', null, humanizeEnum(p.group)),
                            el('td', null, renderRiskBadge(p.sensitivity)),
                            el('td', null, p.rationale),
                          ),
                        ),
                      ),
                    ),
                  ),
                )
              : null,
            renderAndroidLimitationBanner(result.limitations),
          );
          if (origin === 'backend') {
            await loadReports();
          }
        } catch (err) {
          resultSlot.appendChild(renderAlert({ title: 'Privacy audit failed', body: errorMessage(err), tone: 'danger' }));
        }
      },
    },
    el(
      'div',
      { className: 'form-row' },
      el('label', { className: 'field' }, el('span', { className: 'field-label' }, 'Android Package Name'), el('input', { className: 'input mono', type: 'text', name: 'package_name', placeholder: 'com.example.app', required: true })),
      el('label', { className: 'field' }, el('span', { className: 'field-label' }, 'Android API Level (optional)'), el('input', { className: 'input', type: 'number', name: 'android_api_level', min: '21', max: '50', placeholder: '34' })),
    ),
    el('div', { className: 'field' }, el('span', { className: 'field-label' }, 'Declared / Granted Permissions'), el('div', { className: 'perm-grid' }, COMMON_PERMISSIONS.map((p) => renderCheckboxCard({ name: 'permissions', label: p.label, description: p.desc, value: p.name })))),
    el('label', { className: 'field' }, el('span', { className: 'field-label' }, 'Additional Permissions (comma or newline separated)'), el('input', { className: 'input mono', type: 'text', name: 'extra_permissions', placeholder: 'android.permission.INTERNET' })),
    el(
      'div',
      { className: 'perm-grid' },
      renderCheckboxCard({ name: 'accessibility_enabled', label: 'Accessibility Service Enabled', description: 'Active binding to accessibility APIs', value: 'on' }),
      renderCheckboxCard({ name: 'device_admin_enabled', label: 'Device Admin Active', description: 'App holds Device Administrator privilege', value: 'on' }),
      renderCheckboxCard({ name: 'hidden_launcher_icon', label: 'Hidden Launcher Icon', description: 'App conceals its drawer icon', value: 'on' }),
      renderCheckboxCard({ name: 'unknown_installer_source', label: 'Unknown Installer Source', description: 'Sideloaded outside a verified store', value: 'on' }),
      renderCheckboxCard({ name: 'persistent_background_activity', label: 'Persistent Background Activity', description: 'Registers boot or persistent receivers', value: 'on' }),
    ),
    el('div', { className: 'btn-row' }, el('button', { type: 'submit', className: 'btn btn-primary' }, 'Evaluate Privacy Risk')),
  );

  async function loadReports() {
    clearNode(reportsSlot);
    if (!canCallProtectedApi()) {
      reportsSlot.appendChild(renderEmptyState('Backend sign-in required', 'Saved privacy reports are loaded from GET /api/v1/privacy/reports.'));
      return;
    }
    try {
      const rows = await api.listPrivacyReports({ limit: 25, offset: 0 });
      if (mySeq !== renderSeq) return;
      if (!Array.isArray(rows) || rows.length === 0) {
        reportsSlot.appendChild(renderEmptyState('No saved privacy reports', 'Evaluated privacy risk reports will appear here.'));
        return;
      }
      reportsSlot.appendChild(
        el(
          'div',
          { className: 'table-wrap' },
          el(
            'table',
            { className: 'data-table' },
            el('thead', null, el('tr', null, el('th', null, 'Package'), el('th', null, 'Category'), el('th', null, 'Risk'), el('th', null, 'Score'), el('th', null, 'Created'))),
            el(
              'tbody',
              null,
              rows.map((r) =>
                el(
                  'tr',
                  null,
                  el('td', { className: 'mono' }, r.metadata?.package_name || '—'),
                  el('td', null, humanizeEnum(r.threat_category)),
                  el('td', null, renderRiskBadge(r.risk_level)),
                  el('td', null, String(r.risk_score)),
                  el('td', null, formatTimestamp(r.created_at)),
                ),
              ),
            ),
          ),
        ),
      );
    } catch (err) {
      reportsSlot.appendChild(renderAlert({ title: 'Could not load saved reports', body: errorMessage(err), tone: 'danger' }));
    }
  }

  stack.append(
    viewHeader('Privacy & Spyware Audit', 'Evaluate dangerous Android permission combinations and stealth metadata signals with honest OS sandboxing disclosures.'),
    renderAuthOrOfflineNotice('Privacy Audit'),
    el('div', { className: 'card' }, form),
    resultSlot,
    renderAndroidLimitationBanner(),
    el('div', { className: 'card form-stack' }, el('h3', { className: 'card-title' }, 'Saved Privacy Reports'), reportsSlot),
  );
  container.appendChild(stack);
  await loadReports();
}

// ============================================================================
// 7. Threat Intelligence View
// ============================================================================
async function renderIntelligenceView(container, mySeq) {
  const stack = el('div', { className: 'view-stack' });
  const versionCard = el('div', { className: 'card form-stack' });
  const syncSlot = el('div');
  const updatesSlot = el('div');

  const syncBtn = el(
    'button',
    {
      type: 'button',
      className: 'btn btn-primary btn-sm',
      disabled: !canCallProtectedApi(),
      onClick: async () => {
        syncBtn.disabled = true;
        clearNode(syncSlot);
        try {
          const outcomes = await api.triggerIntelligenceSync();
          syncSlot.appendChild(
            el(
              'div',
              { className: 'table-wrap' },
              el(
                'table',
                { className: 'data-table' },
                el('thead', null, el('tr', null, el('th', null, 'Provider'), el('th', null, 'Status'), el('th', null, 'Records Fetched'), el('th', null, 'Message'))),
                el(
                  'tbody',
                  null,
                  (Array.isArray(outcomes) ? outcomes : []).map((o) =>
                    el(
                      'tr',
                      null,
                      el('td', { className: 'mono' }, o.provider),
                      el('td', null, renderStatusBadge(o.status)),
                      el('td', null, String(o.records_fetched ?? 0)),
                      el('td', null, o.message || '—'),
                    ),
                  ),
                ),
              ),
            ),
          );
          showToast('Threat intelligence sync finished.', 'success');
          await loadUpdates();
        } catch (err) {
          syncSlot.appendChild(renderAlert({ title: 'Sync failed', body: errorMessage(err), tone: 'danger' }));
        } finally {
          syncBtn.disabled = !canCallProtectedApi();
        }
      },
    },
    'Trigger Sync',
  );

  async function loadVersion() {
    clearNode(versionCard);
    if (!state.backendConnected) {
      versionCard.append(
        el('h3', { className: 'card-title' }, 'Feed Versions & Configured Providers'),
        renderAlert({ title: 'Backend API Offline', body: 'Cannot query /api/v1/intelligence/version while offline. No synthetic feed versions are shown.', tone: 'warn' }),
      );
      return;
    }
    try {
      const data = await api.getIntelligenceVersion();
      if (mySeq !== renderSeq) return;
      const feeds = Array.isArray(data?.feeds) ? data.feeds : [];
      const providers = Array.isArray(data?.configured_providers) ? data.configured_providers : [];

      versionCard.append(
        el(
          'div',
          { className: 'card-header' },
          el('h3', { className: 'card-title' }, 'Feed Versions & Configured Providers'),
          el('div', { className: 'badge-group' }, el('span', { className: 'badge badge-backend' }, 'Backend Verified'), syncBtn),
        ),
        el('h4', { className: 'field-label' }, 'Configured Providers'),
        providers.length === 0
          ? renderEmptyState('No providers reported', 'Backend returned an empty configured_providers list.')
          : el(
              'div',
              { className: 'table-wrap' },
              el(
                'table',
                { className: 'data-table' },
                el('thead', null, el('tr', null, el('th', null, 'Provider'), el('th', null, 'Status'), el('th', null, 'Base URL'))),
                el(
                  'tbody',
                  null,
                  providers.map((p) =>
                    el(
                      'tr',
                      null,
                      el('td', { className: 'mono' }, p.provider),
                      el('td', null, renderStatusBadge(p.enabled ? 'up' : 'not_configured')),
                      el('td', { className: 'mono' }, p.base_url),
                    ),
                  ),
                ),
              ),
            ),
        el('h4', { className: 'field-label' }, 'Tracked Database Feeds'),
        feeds.length === 0
          ? renderEmptyState('No feed rows', 'Database feed versions will appear once seeded or synced.')
          : el(
              'div',
              { className: 'table-wrap' },
              el(
                'table',
                { className: 'data-table' },
                el('thead', null, el('tr', null, el('th', null, 'Source Key'), el('th', null, 'Display Name'), el('th', null, 'Version'), el('th', null, 'Last Synced'))),
                el(
                  'tbody',
                  null,
                  feeds.map((f) =>
                    el(
                      'tr',
                      null,
                      el('td', { className: 'mono' }, f.source_key),
                      el('td', null, f.display_name),
                      el('td', { className: 'mono' }, f.feed_version || '—'),
                      el('td', null, formatTimestamp(f.last_synced_at)),
                    ),
                  ),
                ),
              ),
            ),
        syncSlot,
      );
    } catch (err) {
      versionCard.append(renderAlert({ title: 'Could not load feed version', body: errorMessage(err), tone: 'danger' }));
    }
  }

  async function loadUpdates() {
    clearNode(updatesSlot);
    if (!canCallProtectedApi()) {
      updatesSlot.appendChild(renderEmptyState('Backend sign-in required', 'Update history is served from GET /api/v1/intelligence/updates.'));
      return;
    }
    try {
      const updates = await api.getIntelligenceUpdates({ limit: 50 });
      if (mySeq !== renderSeq) return;
      if (!Array.isArray(updates) || updates.length === 0) {
        updatesSlot.appendChild(renderEmptyState('No update logs yet', 'Trigger a sync to fetch updates from enabled providers.'));
        return;
      }
      updatesSlot.appendChild(
        el(
          'div',
          { className: 'table-wrap' },
          el(
            'table',
            { className: 'data-table' },
            el('thead', null, el('tr', null, el('th', null, 'Version'), el('th', null, 'Status'), el('th', null, 'Added / Updated'), el('th', null, 'Started'), el('th', null, 'Error'))),
            el(
              'tbody',
              null,
              updates.map((u) =>
                el(
                  'tr',
                  null,
                  el('td', { className: 'mono' }, u.feed_version),
                  el('td', null, renderStatusBadge(u.status)),
                  el('td', null, `${u.records_added ?? 0} / ${u.records_updated ?? 0}`),
                  el('td', null, formatTimestamp(u.started_at)),
                  el('td', null, u.error_message || '—'),
                ),
              ),
            ),
          ),
        ),
      );
    } catch (err) {
      updatesSlot.appendChild(renderAlert({ title: 'Could not load updates log', body: errorMessage(err), tone: 'danger' }));
    }
  }

  stack.append(
    viewHeader('Threat Intelligence', 'Monitor upstream feed versions, configured provider status (no secrets exposed), sync history, and manual sync triggers.'),
    versionCard,
    el('div', { className: 'card form-stack' }, el('h3', { className: 'card-title' }, 'Intelligence Updates Log'), updatesSlot),
  );
  container.appendChild(stack);
  await Promise.all([loadVersion(), loadUpdates()]);
}

// ============================================================================
// 8. History View
// ============================================================================
async function renderHistoryView(container, mySeq) {
  const stack = el('div', { className: 'view-stack' });
  const bodySlot = el('div');
  let activeTab = 'threats';
  const PAGE_SIZE = 20;

  const filterEventType = el(
    'select',
    { className: 'select', 'aria-label': 'Filter by event type' },
    el('option', { value: '' }, 'All event types'),
    el('option', { value: 'call_screened' }, 'Call screened'),
    el('option', { value: 'sms_analyzed' }, 'SMS analyzed'),
    el('option', { value: 'url_checked' }, 'URL checked'),
    el('option', { value: 'privacy_risk' }, 'Privacy risk'),
    el('option', { value: 'spyware_alert' }, 'Spyware alert'),
  );
  const filterRiskLevel = el(
    'select',
    { className: 'select', 'aria-label': 'Filter by risk level' },
    el('option', { value: '' }, 'All risk levels'),
    el('option', { value: 'high' }, 'High'),
    el('option', { value: 'suspicious' }, 'Suspicious'),
    el('option', { value: 'low' }, 'Low'),
  );

  const tabThreats = el('button', { type: 'button', className: 'tab-btn active', onClick: () => switchTab('threats') }, 'Security Events');
  const tabScans = el('button', { type: 'button', className: 'tab-btn', onClick: () => switchTab('scans') }, 'Scan History');

  function switchTab(next) {
    activeTab = next;
    tabThreats.classList.toggle('active', next === 'threats');
    tabScans.classList.toggle('active', next === 'scans');
    loadTab();
  }

  async function loadTab() {
    clearNode(bodySlot);
    if (!canCallProtectedApi()) {
      bodySlot.appendChild(renderEmptyState('Backend sign-in required', 'Connect and sign in to view historical security events and scan records.'));
      return;
    }
    try {
      if (activeTab === 'threats') {
        const events = await api.getDashboardThreats({
          event_type: filterEventType.value,
          risk_level: filterRiskLevel.value,
          limit: PAGE_SIZE,
          offset: state.threatsOffset,
        });
        if (mySeq !== renderSeq) return;
        const rows = Array.isArray(events) ? events : [];
        bodySlot.append(
          el(
            'div',
            { className: 'form-row' },
            filterEventType,
            filterRiskLevel,
          ),
          rows.length === 0
            ? renderEmptyState('No matching security events', 'Try adjusting filters or running an analysis while signed in.')
            : el(
                'div',
                { className: 'table-wrap' },
                el(
                  'table',
                  { className: 'data-table' },
                  el('thead', null, el('tr', null, el('th', null, 'Type'), el('th', null, 'Category'), el('th', null, 'Risk'), el('th', null, 'Score'), el('th', null, 'Action'), el('th', null, 'Timestamp'))),
                  el(
                    'tbody',
                    null,
                    rows.map((e) =>
                      el(
                        'tr',
                        null,
                        el('td', { className: 'mono' }, e.event_type),
                        el('td', null, humanizeEnum(e.threat_category)),
                        el('td', null, renderRiskBadge(e.risk_level)),
                        el('td', null, String(e.risk_score)),
                        el('td', null, humanizeEnum(e.recommended_action)),
                        el('td', null, formatTimestamp(e.created_at)),
                      ),
                    ),
                  ),
                ),
              ),
          el(
            'div',
            { className: 'pagination-bar' },
            el('span', null, `Showing offset ${state.threatsOffset} (${rows.length} row(s))`),
            el(
              'div',
              { className: 'btn-row' },
              el('button', { type: 'button', className: 'btn btn-secondary btn-sm', disabled: state.threatsOffset === 0, onClick: () => { state.threatsOffset = Math.max(0, state.threatsOffset - PAGE_SIZE); loadTab(); } }, 'Previous'),
              el('button', { type: 'button', className: 'btn btn-secondary btn-sm', disabled: rows.length < PAGE_SIZE, onClick: () => { state.threatsOffset += PAGE_SIZE; loadTab(); } }, 'Next'),
            ),
          ),
        );
      } else {
        const data = await api.getDashboardHistory({ limit: PAGE_SIZE, offset: state.historyOffset });
        if (mySeq !== renderSeq) return;
        const scans = Array.isArray(data?.scans) ? data.scans : [];
        bodySlot.append(
          scans.length === 0
            ? renderEmptyState('No scan records found', 'Submit an APK scan while signed in to populate scan history.')
            : el(
                'div',
                { className: 'table-wrap' },
                el(
                  'table',
                  { className: 'data-table' },
                  el('thead', null, el('tr', null, el('th', null, 'Type'), el('th', null, 'Label'), el('th', null, 'Status'), el('th', null, 'Risk'), el('th', null, 'SHA-256'), el('th', null, 'Created'))),
                  el(
                    'tbody',
                    null,
                    scans.map((s) =>
                      el(
                        'tr',
                        null,
                        el('td', { className: 'mono' }, s.scan_type),
                        el('td', null, s.target_label || '—'),
                        el('td', null, renderStatusBadge(s.status)),
                        el('td', null, s.risk_level ? renderRiskBadge(s.risk_level) : '—'),
                        el('td', { className: 'mono' }, s.target_sha256 ? `${s.target_sha256.slice(0, 16)}…` : '—'),
                        el('td', null, formatTimestamp(s.created_at)),
                      ),
                    ),
                  ),
                ),
              ),
          el(
            'div',
            { className: 'pagination-bar' },
            el('span', null, `Showing offset ${state.historyOffset} (${scans.length} scan(s))`),
            el(
              'div',
              { className: 'btn-row' },
              el('button', { type: 'button', className: 'btn btn-secondary btn-sm', disabled: state.historyOffset === 0, onClick: () => { state.historyOffset = Math.max(0, state.historyOffset - PAGE_SIZE); loadTab(); } }, 'Previous'),
              el('button', { type: 'button', className: 'btn btn-secondary btn-sm', disabled: scans.length < PAGE_SIZE, onClick: () => { state.historyOffset += PAGE_SIZE; loadTab(); } }, 'Next'),
            ),
          ),
        );
      }
    } catch (err) {
      bodySlot.appendChild(renderAlert({ title: 'Could not load history', body: errorMessage(err), tone: 'danger' }));
    }
  }

  filterEventType.addEventListener('change', () => {
    state.threatsOffset = 0;
    loadTab();
  });
  filterRiskLevel.addEventListener('change', () => {
    state.threatsOffset = 0;
    loadTab();
  });

  stack.append(
    viewHeader('Threats & Scan History', 'Filter persisted backend security events and static malware scan records.'),
    el('div', { className: 'card form-stack' }, el('div', { className: 'tabs' }, tabThreats, tabScans), bodySlot),
  );
  container.appendChild(stack);
  await loadTab();
}

// ============================================================================
// 9. Devices View
// ============================================================================
async function renderDevicesView(container, mySeq) {
  const stack = el('div', { className: 'view-stack' });
  const listSlot = el('div');

  const form = el(
    'form',
    {
      className: 'form-stack',
      onSubmit: async (ev) => {
        ev.preventDefault();
        if (!canCallProtectedApi()) {
          showToast('Sign in with a connected backend to register a device.', 'warning');
          return;
        }
        const formEl = ev.currentTarget;
        const fd = new FormData(formEl);
        try {
          await api.registerDevice({
            device_fingerprint: String(fd.get('device_fingerprint') || '').trim(),
            device_name: String(fd.get('device_name') || '').trim(),
            manufacturer: String(fd.get('manufacturer') || '').trim() || null,
            model: String(fd.get('model') || '').trim() || null,
            android_api_level: String(fd.get('android_api_level') || '').trim() || null,
            app_version: String(fd.get('app_version') || '').trim(),
          });
          showToast('Device registered.', 'success');
          formEl.reset();
          await loadDevices();
        } catch (err) {
          showToast(errorMessage(err), 'error');
        }
      },
    },
    el(
      'div',
      { className: 'form-row' },
      el('label', { className: 'field' }, el('span', { className: 'field-label' }, 'Device Fingerprint'), el('input', { className: 'input mono', type: 'text', name: 'device_fingerprint', placeholder: 'sha256-or-stable-id', required: true })),
      el('label', { className: 'field' }, el('span', { className: 'field-label' }, 'Device Name'), el('input', { className: 'input', type: 'text', name: 'device_name', placeholder: 'Work Pixel 8', required: true })),
    ),
    el(
      'div',
      { className: 'form-row' },
      el('label', { className: 'field' }, el('span', { className: 'field-label' }, 'Manufacturer (optional)'), el('input', { className: 'input', type: 'text', name: 'manufacturer', placeholder: 'Google' })),
      el('label', { className: 'field' }, el('span', { className: 'field-label' }, 'Model (optional)'), el('input', { className: 'input', type: 'text', name: 'model', placeholder: 'Pixel 8' })),
    ),
    el(
      'div',
      { className: 'form-row' },
      el('label', { className: 'field' }, el('span', { className: 'field-label' }, 'Android API Level (21-50, optional)'), el('input', { className: 'input', type: 'number', name: 'android_api_level', min: '21', max: '50', placeholder: '34' })),
      el('label', { className: 'field' }, el('span', { className: 'field-label' }, 'App Version'), el('input', { className: 'input mono', type: 'text', name: 'app_version', placeholder: '0.1.0', required: true })),
    ),
    el('div', { className: 'btn-row' }, el('button', { type: 'submit', className: 'btn btn-primary' }, 'Register Device')),
  );

  async function loadDevices() {
    clearNode(listSlot);
    if (!canCallProtectedApi()) {
      listSlot.appendChild(renderEmptyState('Backend sign-in required', 'Registered devices are loaded from GET /api/v1/devices.'));
      return;
    }
    try {
      const devices = await api.listDevices();
      if (mySeq !== renderSeq) return;
      if (!Array.isArray(devices) || devices.length === 0) {
        listSlot.appendChild(renderEmptyState('No devices registered', 'Register an Android device above to associate scans and alerts.'));
        return;
      }
      listSlot.appendChild(
        el(
          'div',
          { className: 'table-wrap' },
          el(
            'table',
            { className: 'data-table' },
            el('thead', null, el('tr', null, el('th', null, 'Name'), el('th', null, 'Hardware'), el('th', null, 'API Level'), el('th', null, 'Version'), el('th', null, 'Status'), el('th', null, 'Last Seen'))),
            el(
              'tbody',
              null,
              devices.map((d) =>
                el(
                  'tr',
                  null,
                  el('td', null, d.device_name),
                  el('td', null, [d.manufacturer, d.model].filter(Boolean).join(' ') || '—'),
                  el('td', null, d.android_api_level ?? '—'),
                  el('td', { className: 'mono' }, d.app_version),
                  el('td', null, renderStatusBadge(d.is_active ? 'ready' : 'muted')),
                  el('td', null, formatTimestamp(d.last_seen_at)),
                ),
              ),
            ),
          ),
        ),
      );
    } catch (err) {
      listSlot.appendChild(renderAlert({ title: 'Could not load devices', body: errorMessage(err), tone: 'danger' }));
    }
  }

  stack.append(
    viewHeader('Registered Devices', 'Manage Android endpoints associated with your Threatshield account.'),
    el('div', { className: 'grid-2' },
      el('div', { className: 'card form-stack' }, el('h3', { className: 'card-title' }, 'Register Device'), form),
      el('div', { className: 'card form-stack' }, el('h3', { className: 'card-title' }, 'Your Devices'), listSlot),
    ),
  );
  container.appendChild(stack);
  await loadDevices();
}

// ============================================================================
// 10. Settings View
// ============================================================================
async function renderSettingsView(container, mySeq) {
  const stack = el('div', { className: 'view-stack' });
  const settingsSlot = el('div', { className: 'card form-stack' });

  stack.append(
    viewHeader('Protection & Privacy Settings', 'All 9 backend user_settings controls plus web console transport and token storage details.'),
    settingsSlot,
    el(
      'div',
      { className: 'card form-stack' },
      el('h3', { className: 'card-title' }, 'Web Console Connection & Security'),
      el(
        'div',
        { className: 'kv-grid' },
        el('div', { className: 'kv-item' }, el('div', { className: 'kv-label' }, 'API Proxy Path'), el('div', { className: 'kv-value mono' }, 'Same-origin /api/v1/* & /health/*')),
        el('div', { className: 'kv-item' }, el('div', { className: 'kv-label' }, 'Backend Status'), el('div', { className: 'kv-value' }, state.backendConnected ? 'Connected' : 'Offline — Local Check Mode')),
        el('div', { className: 'kv-item' }, el('div', { className: 'kv-label' }, 'Token Storage'), el('div', { className: 'kv-value' }, 'sessionStorage only (never localStorage)')),
        el('div', { className: 'kv-item' }, el('div', { className: 'kv-label' }, 'CSP Policy'), el('div', { className: 'kv-value mono' }, "default-src 'self'; script-src 'self'; style-src 'self'")),
      ),
      renderAlert({
        title: 'Token Storage Note',
        body: 'Because the current Threatshield Rust API issues stateless Bearer tokens in JSON rather than HttpOnly cookies, tokens are kept in sessionStorage so they clear when the browser tab closes.',
        tone: 'info',
      }),
    ),
  );
  container.appendChild(stack);

  if (!canCallProtectedApi()) {
    settingsSlot.append(
      el('h3', { className: 'card-title' }, 'Account Protection Toggles'),
      renderEmptyState('Backend sign-in required', 'Connect and sign in to view or update persisted user_settings.'),
    );
    return;
  }

  try {
    const settings = await api.getSettings();
    if (mySeq !== renderSeq) return;

    const form = el(
      'form',
      {
        className: 'form-stack',
        onSubmit: async (ev) => {
          ev.preventDefault();
          const fd = new FormData(ev.currentTarget);
          try {
            const updated = await api.putSettings({
              call_protection_enabled: fd.get('call_protection_enabled') === 'on',
              sms_protection_enabled: fd.get('sms_protection_enabled') === 'on',
              malware_scan_enabled: fd.get('malware_scan_enabled') === 'on',
              privacy_monitor_enabled: fd.get('privacy_monitor_enabled') === 'on',
              dns_filtering_enabled: fd.get('dns_filtering_enabled') === 'on',
              auto_block_high_risk_calls: fd.get('auto_block_high_risk_calls') === 'on',
              alert_min_risk_level: String(fd.get('alert_min_risk_level') || 'suspicious'),
              share_anonymized_telemetry: fd.get('share_anonymized_telemetry') === 'on',
              data_retention_days: Number(fd.get('data_retention_days') || 30),
            });
            showToast(`Settings saved (updated ${formatTimestamp(updated.updated_at)}).`, 'success');
          } catch (err) {
            showToast(errorMessage(err), 'error');
          }
        },
      },
      el(
        'div',
        { className: 'settings-list' },
        renderCheckboxCard({ name: 'call_protection_enabled', label: 'Call Protection', description: 'Screen incoming calls against reputation & heuristics.', checked: settings.call_protection_enabled, value: 'on' }),
        renderCheckboxCard({ name: 'sms_protection_enabled', label: 'SMS Phishing Protection', description: 'In-memory SMS phishing heuristics with automatic redaction.', checked: settings.sms_protection_enabled, value: 'on' }),
        renderCheckboxCard({ name: 'malware_scan_enabled', label: 'Malware APK Scanning', description: 'Allow static APK analysis via the isolated worker queue.', checked: settings.malware_scan_enabled, value: 'on' }),
        renderCheckboxCard({ name: 'privacy_monitor_enabled', label: 'Privacy & Spyware Monitor', description: 'Track risky Android permission combinations.', checked: settings.privacy_monitor_enabled, value: 'on' }),
        renderCheckboxCard({ name: 'dns_filtering_enabled', label: 'DNS Filtering (No TLS Interception)', description: 'DNS-level domain filtering via Android VpnService.', checked: settings.dns_filtering_enabled, value: 'on' }),
        renderCheckboxCard({ name: 'auto_block_high_risk_calls', label: 'Auto-Block High-Risk Calls', description: 'Only applies to multi-indicator High-risk callers.', checked: settings.auto_block_high_risk_calls, value: 'on' }),
        renderCheckboxCard({ name: 'share_anonymized_telemetry', label: 'Share Anonymized Telemetry', description: 'Optional opt-in aggregate threat metrics (zero raw SMS or PII).', checked: settings.share_anonymized_telemetry, value: 'on' }),
      ),
      el(
        'div',
        { className: 'form-row' },
        el(
          'label',
          { className: 'field' },
          el('span', { className: 'field-label' }, 'Alert Minimum Risk Level'),
          el(
            'select',
            { className: 'select', name: 'alert_min_risk_level' },
            el('option', { value: 'low', selected: settings.alert_min_risk_level === 'low' }, 'Low'),
            el('option', { value: 'suspicious', selected: settings.alert_min_risk_level === 'suspicious' }, 'Suspicious'),
            el('option', { value: 'high', selected: settings.alert_min_risk_level === 'high' }, 'High'),
          ),
        ),
        el(
          'label',
          { className: 'field' },
          el('span', { className: 'field-label' }, 'Data Retention Days (7-365)'),
          el('input', { className: 'input', type: 'number', name: 'data_retention_days', min: '7', max: '365', value: String(settings.data_retention_days ?? 30), required: true }),
        ),
      ),
      el('div', { className: 'btn-row' }, el('button', { type: 'submit', className: 'btn btn-primary' }, 'Save Settings'), el('span', { className: 'field-hint' }, `Last updated: ${formatTimestamp(settings.updated_at)}`)),
    );

    settingsSlot.append(
      el('div', { className: 'card-header' }, el('h3', { className: 'card-title' }, 'Account Protection Toggles'), el('span', { className: 'badge badge-backend' }, 'Backend Verified')),
      form,
    );
  } catch (err) {
    settingsSlot.append(renderAlert({ title: 'Could not load settings', body: errorMessage(err), tone: 'danger' }));
  }
}

// ============================================================================
// 11. Auth View
// ============================================================================
async function renderAuthView(container) {
  const stack = el('div', { className: 'view-stack' });
  const session = getSession();

  stack.appendChild(
    viewHeader('Account & Authentication', 'Register or sign in against the Threatshield Rust API. Tokens stay in sessionStorage only and rotate via single-flight refresh.'),
  );

  if (session?.user) {
    stack.appendChild(
      el(
        'div',
        { className: 'card form-stack' },
        el('div', { className: 'card-header' }, el('h3', { className: 'card-title' }, 'Active Session'), el('span', { className: 'badge badge-safe' }, 'Signed In')),
        el(
          'div',
          { className: 'kv-grid' },
          el('div', { className: 'kv-item' }, el('div', { className: 'kv-label' }, 'Email'), el('div', { className: 'kv-value mono' }, session.user.email)),
          el('div', { className: 'kv-item' }, el('div', { className: 'kv-label' }, 'Display Name'), el('div', { className: 'kv-value' }, session.user.display_name || '—')),
          el('div', { className: 'kv-item' }, el('div', { className: 'kv-label' }, 'Role'), el('div', { className: 'kv-value' }, session.user.role)),
          el('div', { className: 'kv-item' }, el('div', { className: 'kv-label' }, 'Access Expires'), el('div', { className: 'kv-value' }, session.access_expires_at ? formatTimestamp(session.access_expires_at * 1000) : '—')),
        ),
        el(
          'div',
          { className: 'btn-row' },
          el('button', {
            type: 'button',
            className: 'btn btn-secondary',
            onClick: async () => {
              await api.logout({ all_devices: false });
              showToast('Signed out from this session.', 'success');
              await renderCurrentRoute();
            },
          }, 'Sign out'),
          el('button', {
            type: 'button',
            className: 'btn btn-danger',
            onClick: async () => {
              await api.logout({ all_devices: true });
              showToast('Signed out and revoked all sessions.', 'success');
              await renderCurrentRoute();
            },
          }, 'Sign out all devices'),
        ),
      ),
    );
  }

  if (!state.backendConnected) {
    stack.appendChild(
      renderAlert({
        title: 'Backend API Offline',
        body: 'Authentication requires the live Threatshield API (/api/v1/auth/*). You can still use Call, SMS, URL, APK header, and Privacy analyzers in Local Pre-Check mode.',
        tone: 'warn',
      }),
    );
  }

  const formCard = el('div', { className: 'card form-stack' });
  const formHost = el('div');
  const tabLogin = el('button', { type: 'button', className: 'tab-btn active', onClick: () => showTab('login') }, 'Sign In');
  const tabRegister = el('button', { type: 'button', className: 'tab-btn', onClick: () => showTab('register') }, 'Create Account');

  function showTab(mode) {
    tabLogin.classList.toggle('active', mode === 'login');
    tabRegister.classList.toggle('active', mode === 'register');
    clearNode(formHost);

    if (mode === 'login') {
      formHost.appendChild(
        el(
          'form',
          {
            className: 'form-stack',
            onSubmit: async (ev) => {
              ev.preventDefault();
              const fd = new FormData(ev.currentTarget);
              try {
                await api.login({
                  email: String(fd.get('email') || '').trim(),
                  password: String(fd.get('password') || ''),
                });
                state.backendConnected = true;
                state.backendChecked = true;
                updateBackendPill();
                showToast('Signed in successfully.', 'success');
                window.location.hash = '#/dashboard';
              } catch (err) {
                showToast(errorMessage(err), 'error');
              }
            },
          },
          el('label', { className: 'field' }, el('span', { className: 'field-label' }, 'Email Address'), el('input', { className: 'input', type: 'email', name: 'email', autocomplete: 'email', required: true })),
          el('label', { className: 'field' }, el('span', { className: 'field-label' }, 'Password'), el('input', { className: 'input', type: 'password', name: 'password', autocomplete: 'current-password', required: true })),
          el('div', { className: 'btn-row' }, el('button', { type: 'submit', className: 'btn btn-primary' }, 'Sign In')),
        ),
      );
    } else {
      const strengthFill = el('div', { className: 'strength-fill strength-0' });
      const strengthLabel = el('span', { className: 'field-hint' }, 'Use 12+ chars with mixed case, digits, and symbols.');
      const pwInput = el('input', {
        className: 'input',
        type: 'password',
        name: 'password',
        autocomplete: 'new-password',
        minlength: '12',
        required: true,
        onInput: () => {
          const { score, label } = measurePasswordStrength(pwInput.value);
          strengthFill.className = `strength-fill strength-${score}`;
          strengthLabel.textContent = `Password strength: ${label}`;
        },
      });

      formHost.appendChild(
        el(
          'form',
          {
            className: 'form-stack',
            onSubmit: async (ev) => {
              ev.preventDefault();
              const fd = new FormData(ev.currentTarget);
              try {
                await api.register({
                  email: String(fd.get('email') || '').trim(),
                  display_name: String(fd.get('display_name') || '').trim() || null,
                  password: String(fd.get('password') || ''),
                });
                state.backendConnected = true;
                state.backendChecked = true;
                updateBackendPill();
                showToast('Account created and signed in.', 'success');
                window.location.hash = '#/dashboard';
              } catch (err) {
                showToast(errorMessage(err), 'error');
              }
            },
          },
          el('label', { className: 'field' }, el('span', { className: 'field-label' }, 'Display Name (optional)'), el('input', { className: 'input', type: 'text', name: 'display_name', autocomplete: 'name' })),
          el('label', { className: 'field' }, el('span', { className: 'field-label' }, 'Email Address'), el('input', { className: 'input', type: 'email', name: 'email', autocomplete: 'email', required: true })),
          el(
            'label',
            { className: 'field' },
            el('span', { className: 'field-label' }, 'Password'),
            pwInput,
            el('div', { className: 'strength-meter' }, strengthFill),
            strengthLabel,
          ),
          el('div', { className: 'btn-row' }, el('button', { type: 'submit', className: 'btn btn-primary' }, 'Create Account')),
        ),
      );
    }
  }

  formCard.append(el('div', { className: 'tabs' }, tabLogin, tabRegister), formHost);
  showTab('login');

  stack.append(
    formCard,
    renderAlert({
      title: 'Session Storage Policy',
      body: 'Access and refresh tokens are stored strictly in sessionStorage (never localStorage) and are never logged to the browser console.',
      tone: 'info',
    }),
  );

  if (session?.user && !state.backendConnected) {
    stack.append(
      el('button', {
        type: 'button',
        className: 'btn btn-secondary btn-sm',
        onClick: () => {
          clearSession();
          showToast('Local session cleared.', 'info');
          renderCurrentRoute();
        },
      }, 'Clear local session'),
    );
  }

  container.appendChild(stack);
}

// ============================================================================
// Router & Bootstrap
// ============================================================================
async function renderCurrentRoute() {
  renderSeq += 1;
  const mySeq = renderSeq;
  state.route = normalizeRouteFromHash();
  const activeNav = NAV_ITEMS.find((n) => n.id === state.route);
  dom.pageTitle.textContent = activeNav ? activeNav.label : 'Dashboard';
  renderSidebarNav();
  clearNode(dom.main);

  switch (state.route) {
    case 'calls':
      await renderCallsView(dom.main, mySeq);
      break;
    case 'sms':
      await renderSmsView(dom.main);
      break;
    case 'urls':
      await renderUrlsView(dom.main);
      break;
    case 'malware':
      await renderMalwareView(dom.main, mySeq);
      break;
    case 'privacy':
      await renderPrivacyView(dom.main, mySeq);
      break;
    case 'intelligence':
      await renderIntelligenceView(dom.main, mySeq);
      break;
    case 'history':
      await renderHistoryView(dom.main, mySeq);
      break;
    case 'devices':
      await renderDevicesView(dom.main, mySeq);
      break;
    case 'settings':
      await renderSettingsView(dom.main, mySeq);
      break;
    case 'auth':
      await renderAuthView(dom.main);
      break;
    case 'dashboard':
    default:
      await renderDashboardView(dom.main, mySeq);
      break;
  }
}

async function init() {
  onSessionChange(() => updateTopbarUser());
  updateTopbarUser();
  updateBackendPill();

  dom.sidebarToggle.addEventListener('click', openMobileSidebar);
  dom.sidebarClose.addEventListener('click', closeMobileSidebar);
  dom.backdrop.addEventListener('click', closeMobileSidebar);
  dom.statusPill.addEventListener('click', async () => {
    await probeBackendHealth();
    await renderCurrentRoute();
  });

  window.addEventListener('hashchange', () => {
    renderCurrentRoute();
  });

  if (!window.location.hash) {
    window.location.replace('#/dashboard');
  }

  await probeBackendHealth({ silent: true });
  await renderCurrentRoute();
}

init();
