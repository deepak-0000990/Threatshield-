/**
 * Safe DOM builders and reusable UI components for Threatshield.
 * Zero unsafe HTML string interpolation — strictly `document.createElement`
 * / `createElementNS` + `textContent` to eliminate XSS risks.
 */

const SVG_NS = 'http://www.w3.org/2000/svg';

/** Safe element factory. */
export function el(tag, attrs = {}, ...children) {
  const node = document.createElement(tag);
  if (attrs && typeof attrs === 'object') {
    for (const [key, value] of Object.entries(attrs)) {
      if (value === undefined || value === null || value === false) continue;
      if (key === 'className') {
        node.className = String(value);
      } else if (key === 'textContent') {
        node.textContent = String(value);
      } else if (key.startsWith('on') && typeof value === 'function') {
        node.addEventListener(key.slice(2).toLowerCase(), value);
      } else if (key === 'checked' || key === 'disabled' || key === 'selected' || key === 'required' || key === 'hidden') {
        node[key] = Boolean(value);
      } else if (key === 'value') {
        node.value = String(value);
      } else {
        node.setAttribute(key, value === true ? '' : String(value));
      }
    }
  }
  appendChildren(node, children);
  return node;
}

/** Safe SVG element factory. */
export function svgEl(tag, attrs = {}, ...children) {
  const node = document.createElementNS(SVG_NS, tag);
  for (const [key, value] of Object.entries(attrs || {})) {
    if (value === undefined || value === null || value === false) continue;
    node.setAttribute(key, String(value));
  }
  appendChildren(node, children);
  return node;
}

function appendChildren(parent, children) {
  for (const child of children) {
    if (child === undefined || child === null || child === false) continue;
    if (Array.isArray(child)) {
      appendChildren(parent, child);
    } else if (child instanceof Node) {
      parent.appendChild(child);
    } else {
      parent.appendChild(document.createTextNode(String(child)));
    }
  }
}

export function clearNode(node) {
  node.replaceChildren();
}

export function formatTimestamp(value) {
  if (!value) return '—';
  const d = new Date(value);
  if (Number.isNaN(d.getTime())) return String(value);
  return d.toLocaleString();
}

export function formatBytes(bytes) {
  const num = Number(bytes || 0);
  if (num < 1024) return `${num} B`;
  if (num < 1024 * 1024) return `${(num / 1024).toFixed(1)} KB`;
  return `${(num / (1024 * 1024)).toFixed(2)} MB`;
}

export function humanizeEnum(val) {
  if (!val) return '—';
  return String(val).replaceAll('_', ' ');
}

export function renderRiskBadge(level) {
  const normalized = String(level || 'low').toLowerCase();
  const safeClass =
    normalized === 'high' ? 'badge-high' : normalized === 'suspicious' ? 'badge-suspicious' : 'badge-low';
  return el('span', { className: `badge ${safeClass}` }, humanizeEnum(normalized));
}

export function renderStatusBadge(status) {
  const normalized = String(status || 'unknown').toLowerCase();
  return el('span', { className: `badge badge-${normalized.replace(/[^a-z0-9_-]/g, '')}` }, humanizeEnum(normalized));
}

/** Honest provenance badge distinguishing Backend Verified vs Local Pre-Check. */
export function renderOriginBadge(origin) {
  if (origin === 'backend') {
    return el('span', { className: 'badge badge-backend' }, 'Backend Verified');
  }
  return el('span', { className: 'badge badge-local' }, 'Local Pre-Check');
}

/** Circular SVG risk gauge (zero inline styles — uses SVG presentation attrs). */
export function renderRiskGauge(score, level) {
  const clamped = Math.max(0, Math.min(100, Math.round(Number(score) || 0)));
  const normalized =
    String(level || '').toLowerCase() || (clamped >= 70 ? 'high' : clamped >= 30 ? 'suspicious' : 'low');
  const radius = 50;
  const circumference = 2 * Math.PI * radius;
  const dashOffset = circumference * (1 - clamped / 100);

  const svg = svgEl(
    'svg',
    {
      class: 'risk-gauge-svg',
      viewBox: '0 0 120 120',
      width: '120',
      height: '120',
      role: 'img',
      'aria-label': `Risk score ${clamped} out of 100 (${normalized})`,
    },
    svgEl('circle', {
      class: 'risk-gauge-track',
      cx: '60',
      cy: '60',
      r: String(radius),
    }),
    svgEl('circle', {
      class: 'risk-gauge-arc',
      cx: '60',
      cy: '60',
      r: String(radius),
      'stroke-dasharray': circumference.toFixed(2),
      'stroke-dashoffset': dashOffset.toFixed(2),
    }),
  );

  return el(
    'div',
    { className: `risk-gauge risk-gauge-${normalized}` },
    svg,
    el(
      'div',
      { className: 'risk-gauge-center' },
      el('span', { className: 'risk-gauge-score' }, String(clamped)),
      el('span', { className: 'risk-gauge-label' }, humanizeEnum(normalized)),
    ),
  );
}

export function renderStatCard({ label, value, meta = '', tone = 'default' }) {
  const toneClass = tone === 'default' ? '' : ` stat-${tone}`;
  return el(
    'div',
    { className: `stat-card${toneClass}` },
    el('span', { className: 'stat-label' }, label),
    el('span', { className: 'stat-value' }, value === null || value === undefined ? '—' : String(value)),
    meta ? el('span', { className: 'stat-meta' }, meta) : null,
  );
}

export function renderAlert({ title, body, tone = 'info' }) {
  return el(
    'div',
    { className: `alert alert-${tone}`, role: tone === 'danger' ? 'alert' : 'note' },
    title ? el('div', { className: 'alert-title' }, title) : null,
    body ? el('div', { className: 'alert-body' }, body) : null,
  );
}

export function renderEmptyState(title, message) {
  return el(
    'div',
    { className: 'empty-state' },
    el('div', { className: 'empty-state-title' }, title),
    el('div', null, message),
  );
}

export function renderAndroidLimitationBanner(notes = null) {
  const items = Array.isArray(notes) && notes.length > 0
    ? notes
    : [
        {
          code: 'ANDROID_NO_PRIVATE_APP_DATA',
          message:
            'Android sandboxing prevents scanning private internal storage or runtime memory of other apps.',
        },
        {
          code: 'ANDROID_VPN_DNS_ONLY',
          message:
            'DNS protection uses VpnService and never intercepts or decrypts private HTTPS/TLS traffic.',
        },
        {
          code: 'ANDROID_SPYWARE_DETECTION_BEST_EFFORT',
          message:
            'Heuristic analysis cannot guarantee detection of zero-day, OS-level, or commercial spyware.',
        },
      ];

  return el(
    'div',
    { className: 'alert alert-info' },
    el('div', { className: 'alert-title' }, 'Android Platform & Privacy Boundaries'),
    el(
      'ul',
      { className: 'reason-list' },
      items.map((item) =>
        el('li', null, el('strong', { className: 'mono' }, `${item.code}: `), item.message),
      ),
    ),
  );
}

export function renderAssessmentPanel({ assessment, indicators = [], origin, extraMeta = [], title = 'Risk Assessment' }) {
  const safeAssessment = assessment || {
    score: 0,
    level: 'low',
    category: 'benign',
    confidence: 'low',
    reasons: [],
    recommended_action: 'allow',
    indicator_count: indicators.length,
  };

  const kvItems = [
    { label: 'Category', value: humanizeEnum(safeAssessment.category) },
    { label: 'Recommended Action', value: humanizeEnum(safeAssessment.recommended_action) },
    { label: 'Confidence', value: humanizeEnum(safeAssessment.confidence) },
    { label: 'Indicator Count', value: String(safeAssessment.indicator_count ?? indicators.length) },
    ...extraMeta,
  ];

  return el(
    'div',
    { className: 'card result-panel' },
    el(
      'div',
      { className: 'card-header' },
      el('h2', { className: 'card-title' }, title),
      el(
        'div',
        { className: 'badge-group' },
        renderOriginBadge(origin),
        renderRiskBadge(safeAssessment.level),
      ),
    ),
    el(
      'div',
      { className: 'result-top' },
      renderRiskGauge(safeAssessment.score, safeAssessment.level),
      el(
        'div',
        { className: 'result-summary' },
        el(
          'div',
          { className: 'kv-grid' },
          kvItems.map((item) =>
            el(
              'div',
              { className: 'kv-item' },
              el('div', { className: 'kv-label' }, item.label),
              el('div', { className: `kv-value${item.mono ? ' mono' : ''}` }, item.value ?? '—'),
            ),
          ),
        ),
      ),
    ),
    safeAssessment.reasons?.length
      ? el(
          'div',
          null,
          el('h3', { className: 'field-label' }, 'Scoring Reasons'),
          el(
            'ul',
            { className: 'reason-list' },
            safeAssessment.reasons.map((r) => el('li', null, r)),
          ),
        )
      : renderAlert({
          title: 'No elevated risk indicators triggered',
          body:
            origin === 'backend'
              ? 'Backend evaluation found zero matching threat indicators for this input.'
              : 'Local heuristic check found zero matching patterns. Sign in with a connected backend for reputation feeds.',
          tone: 'safe',
        }),
    indicators.length > 0
      ? el(
          'div',
          { className: 'table-wrap' },
          el(
            'table',
            { className: 'data-table' },
            el(
              'thead',
              null,
              el(
                'tr',
                null,
                el('th', null, 'Code'),
                el('th', null, 'Source'),
                el('th', null, 'Severity'),
                el('th', null, 'Weight'),
                el('th', null, 'Description'),
              ),
            ),
            el(
              'tbody',
              null,
              indicators.map((ind) =>
                el(
                  'tr',
                  null,
                  el('td', { className: 'mono' }, ind.code),
                  el('td', { className: 'mono' }, ind.source),
                  el('td', null, renderRiskBadge(ind.severity)),
                  el('td', null, `+${ind.weight}`),
                  el('td', null, ind.description),
                ),
              ),
            ),
          ),
        )
      : null,
  );
}

/** Displays a dismissible toast notification. */
export function showToast(message, tone = 'info', durationMs = 4200) {
  const region = document.getElementById('toast-region');
  if (!region) return;
  const toast = el(
    'div',
    { className: `toast toast-${tone}` },
    el('span', { className: 'toast-msg' }, message),
    el(
      'button',
      {
        type: 'button',
        className: 'toast-close',
        'aria-label': 'Dismiss notification',
        onClick: () => toast.remove(),
      },
      '×',
    ),
  );
  region.appendChild(toast);
  if (durationMs > 0) {
    setTimeout(() => toast.remove(), durationMs);
  }
}

export function renderCheckboxCard({ name, label, description, checked = false, value = '' }) {
  return el(
    'label',
    { className: 'checkbox-row' },
    el('input', { type: 'checkbox', name, checked, value }),
    el(
      'div',
      { className: 'checkbox-content' },
      el('span', { className: 'checkbox-title' }, label),
      description ? el('span', { className: 'checkbox-desc' }, description) : null,
    ),
  );
}
