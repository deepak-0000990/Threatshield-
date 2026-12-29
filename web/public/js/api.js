/**
 * Threatshield API client matching Rust backend `/api/v1/*` and `/health/*`
 * routes and DTO field names 1:1.
 *
 * Token storage policy:
 * - Access and refresh tokens are stored in `sessionStorage` only (never
 *   `localStorage`) to minimize persistence and cross-tab XSS exposure.
 * - Tokens and passwords are never logged to the console.
 * - Concurrent 401 responses share a single in-flight refresh rotation request.
 */

const STORAGE_KEY = 'threatshield.session.v1';

/** Structured API error with honest HTTP status and backend error code. */
export class ApiError extends Error {
  constructor(message, { status = 0, code = 'network_error', payload = null } = {}) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.code = code;
    this.payload = payload;
  }
}

function readSessionStorage() {
  try {
    const raw = globalThis.sessionStorage?.getItem(STORAGE_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed !== 'object') return null;
    return parsed;
  } catch {
    return null;
  }
}

function writeSessionStorage(session) {
  try {
    if (!session) {
      globalThis.sessionStorage?.removeItem(STORAGE_KEY);
    } else {
      globalThis.sessionStorage?.setItem(STORAGE_KEY, JSON.stringify(session));
    }
  } catch {
    // Ignore storage quota or disabled sessionStorage gracefully
  }
}

let currentSession = readSessionStorage();
let refreshInFlight = null;
const sessionListeners = new Set();

function notifySessionChange() {
  for (const listener of sessionListeners) {
    try {
      listener(getSession());
    } catch {
      // Never break caller on subscriber errors
    }
  }
}

export function onSessionChange(listener) {
  sessionListeners.add(listener);
  return () => sessionListeners.delete(listener);
}

export function getSession() {
  if (!currentSession) return null;
  return {
    user: currentSession.user || null,
    access_token: currentSession.access_token || null,
    refresh_token: currentSession.refresh_token || null,
    token_type: currentSession.token_type || 'Bearer',
    access_expires_at: currentSession.access_expires_at ?? null,
    refresh_expires_at: currentSession.refresh_expires_at ?? null,
  };
}

export function isAuthenticated() {
  return Boolean(currentSession?.access_token);
}

export function setAuthSession(authData) {
  if (!authData || !authData.access_token) {
    currentSession = null;
    writeSessionStorage(null);
    notifySessionChange();
    return;
  }
  currentSession = {
    user: authData.user || null,
    access_token: authData.access_token,
    refresh_token: authData.refresh_token || null,
    token_type: authData.token_type || 'Bearer',
    access_expires_at: authData.access_expires_at ?? null,
    refresh_expires_at: authData.refresh_expires_at ?? null,
  };
  writeSessionStorage(currentSession);
  notifySessionChange();
}

export function clearSession() {
  currentSession = null;
  writeSessionStorage(null);
  notifySessionChange();
}

function buildQuery(params = {}) {
  const sp = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value !== undefined && value !== null && String(value) !== '') {
      sp.set(key, String(value));
    }
  }
  const encoded = sp.toString();
  return encoded ? `?${encoded}` : '';
}

async function parseJsonSafe(response) {
  const text = await response.text();
  if (!text) return null;
  try {
    return JSON.parse(text);
  } catch {
    return null;
  }
}

async function rotateRefreshToken() {
  if (!currentSession?.refresh_token) {
    clearSession();
    return null;
  }
  if (refreshInFlight) {
    return refreshInFlight;
  }

  refreshInFlight = (async () => {
    try {
      const response = await fetch('/api/v1/auth/refresh', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
        body: JSON.stringify({ refresh_token: currentSession.refresh_token }),
      });
      const json = await parseJsonSafe(response);
      if (!response.ok || !json?.success || !json?.data?.access_token) {
        clearSession();
        return null;
      }
      setAuthSession(json.data);
      return json.data;
    } catch {
      return null;
    } finally {
      refreshInFlight = null;
    }
  })();

  return refreshInFlight;
}

async function request(path, { method = 'GET', body, auth = true, retryOn401 = true, allowNonOkJson = false } = {}) {
  const headers = { Accept: 'application/json' };
  if (body !== undefined) {
    headers['Content-Type'] = 'application/json';
  }
  if (auth && currentSession?.access_token) {
    headers.Authorization = `Bearer ${currentSession.access_token}`;
  }

  let response;
  try {
    response = await fetch(path, {
      method,
      headers,
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
  } catch {
    throw new ApiError('Network error while reaching the Threatshield web proxy.', {
      status: 0,
      code: 'network_error',
    });
  }

  if (response.status === 401 && auth && retryOn401 && currentSession?.refresh_token) {
    const refreshed = await rotateRefreshToken();
    if (refreshed?.access_token) {
      return request(path, { method, body, auth, retryOn401: false, allowNonOkJson });
    }
  }

  const json = await parseJsonSafe(response);

  if (allowNonOkJson && json && typeof json === 'object' && 'success' in json && json.success === true) {
    return { status: response.status, data: json.data, timestamp: json.timestamp };
  }

  if (!response.ok || (json && json.success === false)) {
    const errBody = json?.error || {};
    const message =
      errBody.message ||
      (response.status === 502
        ? 'Backend API is unreachable.'
        : `Request failed with HTTP ${response.status}`);
    throw new ApiError(message, {
      status: response.status,
      code: errBody.code || `http_${response.status}`,
      payload: json,
    });
  }

  if (json && typeof json === 'object' && 'data' in json) {
    return json.data;
  }
  return json;
}

export const api = {
  // Health probes (unauthenticated)
  healthLive() {
    return request('/health/live', { auth: false });
  },
  healthReady() {
    return request('/health/ready', { auth: false, allowNonOkJson: true });
  },

  // Auth (`/api/v1/auth/*`)
  async register({ email, password, display_name }) {
    const data = await request('/api/v1/auth/register', {
      method: 'POST',
      auth: false,
      body: {
        email,
        password,
        display_name: display_name || null,
      },
    });
    setAuthSession(data);
    return data;
  },
  async login({ email, password, device_id }) {
    const data = await request('/api/v1/auth/login', {
      method: 'POST',
      auth: false,
      body: {
        email,
        password,
        device_id: device_id || null,
      },
    });
    setAuthSession(data);
    return data;
  },
  refresh() {
    return rotateRefreshToken();
  },
  async logout({ all_devices = false } = {}) {
    const refreshToken = currentSession?.refresh_token || null;
    try {
      if (isAuthenticated()) {
        return await request('/api/v1/auth/logout', {
          method: 'POST',
          retryOn401: false,
          body: {
            refresh_token: refreshToken,
            all_devices: Boolean(all_devices),
          },
        });
      }
      return { revoked_tokens: 0 };
    } finally {
      clearSession();
    }
  },

  // Devices & Settings (`/api/v1/devices`, `/api/v1/settings`)
  listDevices() {
    return request('/api/v1/devices');
  },
  registerDevice(payload) {
    return request('/api/v1/devices', {
      method: 'POST',
      body: {
        device_fingerprint: payload.device_fingerprint,
        device_name: payload.device_name,
        manufacturer: payload.manufacturer || null,
        model: payload.model || null,
        android_api_level:
          payload.android_api_level !== undefined && payload.android_api_level !== '' && payload.android_api_level !== null
            ? Number(payload.android_api_level)
            : null,
        app_version: payload.app_version,
      },
    });
  },
  getSettings() {
    return request('/api/v1/settings');
  },
  putSettings(payload) {
    return request('/api/v1/settings', {
      method: 'PUT',
      body: {
        call_protection_enabled: Boolean(payload.call_protection_enabled),
        sms_protection_enabled: Boolean(payload.sms_protection_enabled),
        malware_scan_enabled: Boolean(payload.malware_scan_enabled),
        privacy_monitor_enabled: Boolean(payload.privacy_monitor_enabled),
        dns_filtering_enabled: Boolean(payload.dns_filtering_enabled),
        auto_block_high_risk_calls: Boolean(payload.auto_block_high_risk_calls),
        alert_min_risk_level: payload.alert_min_risk_level,
        share_anonymized_telemetry: Boolean(payload.share_anonymized_telemetry),
        data_retention_days: Number(payload.data_retention_days),
      },
    });
  },

  // Call Protection (`/api/v1/calls/*`)
  analyzeCall({ phone_number, default_country_code, caller_display_name, device_id }) {
    return request('/api/v1/calls/analyze', {
      method: 'POST',
      body: {
        phone_number,
        default_country_code: default_country_code || null,
        caller_display_name: caller_display_name || null,
        device_id: device_id || null,
      },
    });
  },
  getCallReputation({ phone, default_country_code }) {
    return request(
      `/api/v1/calls/reputation${buildQuery({ phone, default_country_code })}`,
    );
  },
  reportCall({ phone_number, default_country_code, category, notes, device_id }) {
    return request('/api/v1/calls/report', {
      method: 'POST',
      body: {
        phone_number,
        default_country_code: default_country_code || null,
        category,
        notes: notes || null,
        device_id: device_id || null,
      },
    });
  },
  listPhoneLists({ list_type } = {}) {
    return request(`/api/v1/calls/lists${buildQuery({ list_type })}`);
  },
  upsertPhoneList({ phone_number, default_country_code, list_type, note }) {
    return request('/api/v1/calls/lists', {
      method: 'POST',
      body: {
        phone_number,
        default_country_code: default_country_code || null,
        list_type,
        note: note || null,
      },
    });
  },
  deletePhoneList({ phone, default_country_code }) {
    return request(
      `/api/v1/calls/lists${buildQuery({ phone, default_country_code })}`,
      { method: 'DELETE' },
    );
  },

  // SMS & URLs (`/api/v1/sms/analyze`, `/api/v1/urls/analyze`)
  analyzeSms({ sender, body, sender_reputation_score, device_id }) {
    return request('/api/v1/sms/analyze', {
      method: 'POST',
      body: {
        sender,
        body,
        sender_reputation_score:
          sender_reputation_score !== undefined && sender_reputation_score !== '' && sender_reputation_score !== null
            ? Number(sender_reputation_score)
            : null,
        device_id: device_id || null,
      },
    });
  },
  analyzeUrl({ url, check_upstream_feeds = false, device_id }) {
    return request('/api/v1/urls/analyze', {
      method: 'POST',
      body: {
        url,
        check_upstream_feeds: Boolean(check_upstream_feeds),
        device_id: device_id || null,
      },
    });
  },

  // Malware (`/api/v1/malware/*`)
  submitMalwareScan({ file_name, apk_base64, device_id }) {
    return request('/api/v1/malware/scan', {
      method: 'POST',
      body: {
        file_name: file_name || null,
        apk_base64,
        device_id: device_id || null,
      },
    });
  },
  getMalwareScanStatus(scanId) {
    return request(`/api/v1/malware/scan/${encodeURIComponent(scanId)}`);
  },
  listMalwareSignatures({ limit = 100 } = {}) {
    return request(`/api/v1/malware/signatures${buildQuery({ limit })}`);
  },

  // Privacy (`/api/v1/privacy/*`)
  analyzePrivacy(payload) {
    return request('/api/v1/privacy/analyze', {
      method: 'POST',
      body: {
        package_name: payload.package_name,
        permissions: Array.isArray(payload.permissions) ? payload.permissions : [],
        accessibility_enabled: Boolean(payload.accessibility_enabled),
        device_admin_enabled: Boolean(payload.device_admin_enabled),
        hidden_launcher_icon: Boolean(payload.hidden_launcher_icon),
        unknown_installer_source: Boolean(payload.unknown_installer_source),
        persistent_background_activity: Boolean(payload.persistent_background_activity),
        android_api_level:
          payload.android_api_level !== undefined && payload.android_api_level !== '' && payload.android_api_level !== null
            ? Number(payload.android_api_level)
            : null,
        device_id: payload.device_id || null,
      },
    });
  },
  listPrivacyReports({ limit = 50, offset = 0 } = {}) {
    return request(`/api/v1/privacy/reports${buildQuery({ limit, offset })}`);
  },

  // Threat Intelligence (`/api/v1/intelligence/*`)
  getIntelligenceVersion() {
    return request('/api/v1/intelligence/version', { auth: false });
  },
  getIntelligenceUpdates({ limit = 50 } = {}) {
    return request(`/api/v1/intelligence/updates${buildQuery({ limit })}`);
  },
  triggerIntelligenceSync() {
    return request('/api/v1/intelligence/sync', { method: 'POST' });
  },

  // Dashboard (`/api/v1/dashboard/*`)
  getDashboardOverview() {
    return request('/api/v1/dashboard/overview');
  },
  getDashboardThreats({ event_type, risk_level, limit = 50, offset = 0 } = {}) {
    return request(
      `/api/v1/dashboard/threats${buildQuery({ event_type, risk_level, limit, offset })}`,
    );
  },
  getDashboardHistory({ limit = 50, offset = 0 } = {}) {
    return request(`/api/v1/dashboard/history${buildQuery({ limit, offset })}`);
  },
};
