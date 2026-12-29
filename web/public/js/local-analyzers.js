/**
 * Pure ES2022 local heuristic analyzers mirroring Threatshield Rust engines
 * and multi-indicator RiskEngine policy. Safe to run in both browsers and Node.
 *
 * Security & privacy invariants:
 * - Zero network requests, zero code execution, zero APK unpacking.
 * - Single or duplicate indicators are STRICTLY capped below 70 (default 69)
 *   with `confidence: 'low'` so one weak signal never triggers High risk.
 * - Raw SMS text is redacted in memory and never retained in returned results.
 */

export const RISK_THRESHOLDS = Object.freeze({
  suspiciousMin: 30,
  highMin: 70,
});

export const MAX_SMS_BODY_BYTES = 8 * 1024;
export const MAX_URL_LENGTH = 2048;
export const DEFAULT_MAX_APK_BYTES = 100 * 1024 * 1024;
export const APK_ZIP_MAGIC = Object.freeze([0x50, 0x4b, 0x03, 0x04]);

const TWO_DIGIT_CALLING_CODES = new Set([
  '20', '27', '30', '31', '32', '33', '34', '36', '39', '40', '41', '43', '44',
  '45', '46', '47', '48', '49', '51', '52', '53', '54', '55', '56', '57', '58',
  '60', '61', '62', '63', '64', '65', '66', '81', '82', '84', '86', '90', '91',
  '92', '93', '94', '95', '98',
]);

const HIGH_RISK_PREFIXES = ['+900', '+1900', '+882', '+883', '+870'];

const BANKING_KEYWORDS = [
  'bank',
  'kyc',
  'account suspended',
  'account blocked',
  'verify your account',
  'netbanking',
  'credit card',
  'debit card',
];

const OTP_KEYWORDS = [
  'otp',
  'one-time password',
  'verification code',
  'security code',
  'share your code',
  'do not share',
];

const DELIVERY_KEYWORDS = [
  'package held',
  'parcel',
  'delivery failed',
  'customs fee',
  'redelivery',
  'courier',
  'incomplete address',
];

const URGENCY_KEYWORDS = [
  'urgent',
  'immediately',
  'within 24 hours',
  'act now',
  'final warning',
  'suspended today',
];

const URL_SHORTENERS = [
  'bit.ly',
  'tinyurl.com',
  't.co',
  'rb.gy',
  'shorturl.at',
  'cutt.ly',
  'is.gd',
];

const SUSPICIOUS_TLDS = [
  '.zip', '.mov', '.top', '.xyz', '.click', '.loan', '.gq', '.tk', '.ml', '.cf',
  '.work', '.support',
];

const TYPOSQUAT_PATTERNS = [
  'paypa1',
  'g00gle',
  'arnazon',
  'micros0ft',
  'app1e',
  'faceb00k',
  'netf1ix',
  'secure-login',
  'verify-account',
  'bank-verify',
  'kyc-update',
];

const PHISHING_PATH_KEYWORDS = [
  '/login',
  '/signin',
  '/verify',
  '/kyc',
  '/update',
  '/password',
  '/reset',
  '/otp',
  '/wallet',
  '/secure',
];

export const DEFAULT_ANDROID_LIMITATIONS = Object.freeze([
  {
    code: 'ANDROID_NO_PRIVATE_APP_DATA',
    message:
      'Android sandboxing prevents scanning private internal storage or runtime memory of other apps.',
  },
  {
    code: 'ANDROID_ACCESSIBILITY_VISIBILITY_LIMIT',
    message:
      'Inspecting enabled Accessibility Services and system settings is restricted by Android OS versions and requires user consent.',
  },
  {
    code: 'ANDROID_VPN_DNS_ONLY',
    message:
      'Network protection uses DNS-level filtering via VpnService and does NOT intercept or decrypt private HTTPS/TLS traffic.',
  },
  {
    code: 'ANDROID_SPYWARE_DETECTION_BEST_EFFORT',
    message:
      'Heuristic risk analysis cannot guarantee detection of zero-day, OS-level, or commercial spyware.',
  },
]);

function recommendedActionFor(level, category) {
  if (level === 'low') return 'allow';
  if (level === 'suspicious') {
    return category === 'excessive_privacy_risk' ? 'review_permissions' : 'warn';
  }
  if (category === 'malware_apk' || category === 'spyware') return 'quarantine';
  if (category === 'excessive_privacy_risk') return 'review_permissions';
  return 'block';
}

/**
 * Multi-indicator risk engine matching `backend/risk-engine/src/lib.rs`.
 */
export function evaluateRisk(category, indicators, thresholds = RISK_THRESHOLDS) {
  if (!Array.isArray(indicators) || indicators.length === 0) {
    return {
      score: 0,
      level: 'low',
      category: 'benign',
      confidence: 'low',
      reasons: [],
      recommended_action: 'allow',
      indicator_count: 0,
    };
  }

  let rawScore = 0;
  const distinctIndicators = new Set();
  const distinctSources = new Set();
  const reasons = [];

  for (const ind of indicators) {
    const weight = Math.max(0, Math.min(255, Number(ind.weight) || 0));
    rawScore = Math.min(255, rawScore + weight);
    const source = String(ind.source || '').trim().toLowerCase();
    const code = String(ind.code || '').trim().toLowerCase();
    if (source) distinctSources.add(source);
    distinctIndicators.add(`${source}::${code}`);
    reasons.push(`[${ind.source}:${ind.code}] ${ind.description} (+${weight})`);
  }

  const clamped = Math.min(100, rawScore);
  const singleOnly = distinctIndicators.size < 2;
  const cap = Math.max(0, thresholds.highMin - 1);
  let score = clamped;

  if (singleOnly && clamped > cap) {
    score = cap;
    reasons.push(
      `Multi-indicator policy: score capped at ${cap} because fewer than 2 distinct indicators corroborated this finding.`,
    );
  }

  let level = 'low';
  if (score >= thresholds.highMin) {
    level = 'high';
  } else if (score >= thresholds.suspiciousMin) {
    level = 'suspicious';
  }

  let confidence = 'low';
  if (singleOnly) {
    confidence = 'low';
  } else if (distinctSources.size >= 2 && level === 'high') {
    confidence = 'high';
  } else if (distinctSources.size >= 2 || level === 'high') {
    confidence = 'medium';
  }

  const effectiveCategory = level === 'low' && score === 0 ? 'benign' : category;
  return {
    score,
    level,
    category: effectiveCategory,
    confidence,
    reasons,
    recommended_action: recommendedActionFor(level, effectiveCategory),
    indicator_count: indicators.length,
  };
}

/** Computes lowercase hex SHA-256 of bytes or UTF-8 string via Web Crypto / Node crypto. */
export async function sha256Hex(input) {
  const bytes =
    typeof input === 'string'
      ? new TextEncoder().encode(input)
      : input instanceof Uint8Array
        ? input
        : new Uint8Array(input);
  if (!globalThis.crypto?.subtle) {
    throw new Error('Web Crypto SubtleCrypto API is unavailable in this environment.');
  }
  const digest = await globalThis.crypto.subtle.digest('SHA-256', bytes);
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, '0')).join('');
}

/** Normalizes a phone number into basic E.164 (`+[1-9][0-9]{6,14}`). */
export function normalizeE164(raw, defaultCountryCode = null) {
  const trimmed = String(raw ?? '').trim();
  if (!trimmed) {
    throw new Error('invalid phone number: empty input');
  }

  let cleaned = '';
  for (let i = 0; i < trimmed.length; i += 1) {
    const ch = trimmed[i];
    if (ch === '+' && i === 0) {
      cleaned += '+';
    } else if (ch >= '0' && ch <= '9') {
      cleaned += ch;
    } else if (ch === ' ' || ch === '-' || ch === '(' || ch === ')' || ch === '.') {
      continue;
    } else {
      throw new Error('invalid phone number: contains unsupported characters');
    }
  }

  let withPlus;
  if (cleaned.startsWith('+')) {
    withPlus = cleaned;
  } else if (cleaned.startsWith('00')) {
    withPlus = `+${cleaned.slice(2)}`;
  } else if (defaultCountryCode) {
    const ccDigits = String(defaultCountryCode).replace(/\D/g, '');
    if (!ccDigits || ccDigits.startsWith('0')) {
      throw new Error('invalid phone number: invalid default country code');
    }
    withPlus = `+${ccDigits}${cleaned}`;
  } else {
    throw new Error("invalid phone number: missing leading '+' country prefix");
  }

  const digits = withPlus.slice(1);
  if (!digits || digits.startsWith('0')) {
    throw new Error('invalid phone number: country code must start with 1-9');
  }
  if (digits.length < 7 || digits.length > 15) {
    throw new Error('invalid phone number: E.164 digit length must be between 7 and 15');
  }

  return withPlus;
}

export function inferCountryCode(e164) {
  if (!e164 || !e164.startsWith('+')) return null;
  const digits = e164.slice(1);
  if (digits.startsWith('1') || digits.startsWith('7')) return digits.slice(0, 1);
  if (digits.length >= 2 && TWO_DIGIT_CALLING_CODES.has(digits.slice(0, 2))) {
    return digits.slice(0, 2);
  }
  if (digits.length >= 3) return digits.slice(0, 3);
  return null;
}

/** Local caller heuristic analyzer matching backend `call-engine`. */
export function analyzeCallLocal({
  phone_number,
  default_country_code = null,
  is_whitelisted = false,
  is_blacklisted = false,
  reputation = null,
}) {
  const normalized_number = normalizeE164(phone_number, default_country_code);
  const country_code = inferCountryCode(normalized_number);
  const list_override = is_whitelisted ? 'whitelisted' : is_blacklisted ? 'blacklisted' : null;

  const indicators = [];
  let category = 'benign';

  if (!is_whitelisted) {
    if (is_blacklisted) {
      category = 'spam_call';
      indicators.push({
        code: 'CALL_USER_BLACKLIST',
        description: "Caller matches the user's personal blocklist",
        weight: 60,
        source: 'user_blacklist',
        severity: 'suspicious',
      });
    }

    if (reputation) {
      const reportCount = Number(reputation.report_count || 0);
      const upstreamScore = Number(reputation.upstream_score || 0);
      const repSource = String(reputation.source || 'local_reputation');
      if (reportCount >= 10) {
        category = 'spam_call';
        indicators.push({
          code: 'CALL_HIGH_REPORT_VOLUME',
          description: `Number has ${reportCount} community/carrier spam reports`,
          weight: 45,
          source: repSource,
          severity: 'high',
        });
      } else if (reportCount >= 3) {
        category = 'spam_call';
        indicators.push({
          code: 'CALL_MODERATE_REPORT_VOLUME',
          description: `Number has ${reportCount} recent spam reports`,
          weight: 25,
          source: repSource,
          severity: 'suspicious',
        });
      }
      if (upstreamScore >= 70) {
        if (category === 'benign') category = 'spam_call';
        indicators.push({
          code: 'CALL_UPSTREAM_HIGH_REPUTATION_RISK',
          description: `Upstream reputation flagged elevated risk (${upstreamScore}/100)`,
          weight: 40,
          source: `reputation:${repSource}`,
          severity: 'high',
        });
      } else if (upstreamScore >= 30) {
        if (category === 'benign') category = 'spam_call';
        indicators.push({
          code: 'CALL_UPSTREAM_SUSPICIOUS_REPUTATION',
          description: `Upstream reputation marked number suspicious (${upstreamScore}/100)`,
          weight: 25,
          source: `reputation:${repSource}`,
          severity: 'suspicious',
        });
      }
      if (reputation.suspected_fraud) {
        category = 'fraud_call';
        indicators.push({
          code: 'CALL_SUSPECTED_FRAUD_PATTERN',
          description: 'Reputation intelligence links caller to suspected fraud',
          weight: 45,
          source: 'fraud_intel',
          severity: 'high',
        });
      }
      if (reputation.attestation_failed) {
        if (category === 'benign') category = 'spam_call';
        indicators.push({
          code: 'CALL_ATTESTATION_FAILED',
          description: 'Caller ID attestation failed (possible number spoofing)',
          weight: 25,
          source: 'network_attestation',
          severity: 'suspicious',
        });
      }
    }

    const digits = normalized_number.slice(1);
    let maxRun = 1;
    let curRun = 1;
    for (let i = 1; i < digits.length; i += 1) {
      if (digits[i] === digits[i - 1]) {
        curRun += 1;
        if (curRun > maxRun) maxRun = curRun;
      } else {
        curRun = 1;
      }
    }
    if (maxRun >= 6) {
      if (category === 'benign') category = 'spam_call';
      indicators.push({
        code: 'CALL_REPEATED_DIGIT_PATTERN',
        description: 'Caller ID contains a long repeated-digit run suggestive of spoofing',
        weight: 15,
        source: 'number_pattern_heuristic',
        severity: 'low',
      });
    }

    if (HIGH_RISK_PREFIXES.some((p) => normalized_number.startsWith(p))) {
      if (category === 'benign') category = 'spam_call';
      indicators.push({
        code: 'CALL_PREMIUM_OR_SAT_PREFIX',
        description:
          'Number prefix matches a premium-rate or satellite range abused in callback scams',
        weight: 25,
        source: 'prefix_heuristic',
        severity: 'suspicious',
      });
    }
  }

  return {
    normalized_number,
    country_code,
    indicators,
    assessment: evaluateRisk(category, indicators),
    list_override,
  };
}

function containsAny(lowerText, patterns) {
  return patterns.some((p) => lowerText.includes(p));
}

function trimEdgeChars(str, chars) {
  let start = 0;
  let end = str.length;
  while (start < end && chars.has(str[start])) start += 1;
  while (end > start && chars.has(str[end - 1])) end -= 1;
  return str.slice(start, end);
}

const URL_EDGE_CHARS = new Set(['"', "'", '(', ')', '[', ']', '<', '>', ',', ';', '!', '?']);

/** Extracts candidate HTTP/HTTPS URLs from SMS text without fetching them. */
export function extractUrls(text) {
  const urls = [];
  const tokens = String(text || '').split(/\s+/);
  for (const token of tokens) {
    if (!token) continue;
    const trimmed = trimEdgeChars(token, URL_EDGE_CHARS);
    const lower = trimmed.toLowerCase();
    if (lower.startsWith('http://') || lower.startsWith('https://')) {
      const cleaned = trimmed.replace(/\.+$/, '');
      if (cleaned && !urls.includes(cleaned)) {
        urls.push(cleaned);
      }
    }
  }
  return urls;
}

/** Extracts normalized lowercase hostname from an HTTP/HTTPS URL string. */
export function extractDomain(url) {
  const lower = String(url || '').toLowerCase();
  let withoutScheme;
  if (lower.startsWith('https://')) {
    withoutScheme = lower.slice(8);
  } else if (lower.startsWith('http://')) {
    withoutScheme = lower.slice(7);
  } else {
    return null;
  }
  const authority = withoutScheme.split(/[/?#]/, 1)[0] || withoutScheme;
  const atIdx = authority.lastIndexOf('@');
  const hostPort = atIdx === -1 ? authority : authority.slice(atIdx + 1);
  let host;
  if (hostPort.startsWith('[')) {
    const closeIdx = hostPort.indexOf(']');
    if (closeIdx === -1) return null;
    host = hostPort.slice(1, closeIdx);
  } else {
    host = hostPort.split(':', 1)[0];
  }
  host = host.replace(/\.+$/, '');
  if (!host) return null;
  if (host.includes('.') || host.includes(':')) return host;
  return null;
}

/** Strips query strings and fragments so sensitive URL parameters are never retained. */
export function canonicalizeUrlWithoutQuery(url) {
  const trimmed = String(url || '').trim();
  if (!trimmed) {
    throw new Error('invalid url: url must not be empty');
  }
  if (trimmed.length > MAX_URL_LENGTH) {
    throw new Error(`invalid url: url exceeds maximum length of ${MAX_URL_LENGTH} bytes`);
  }
  const lower = trimmed.toLowerCase();
  let scheme;
  let rest;
  if (lower.startsWith('https://')) {
    scheme = 'https';
    rest = lower.slice(8);
  } else if (lower.startsWith('http://')) {
    scheme = 'http';
    rest = lower.slice(7);
  } else {
    throw new Error('invalid url: only http:// and https:// schemes are supported');
  }

  const authorityEndMatch = rest.search(/[/?#]/);
  const authorityEnd = authorityEndMatch === -1 ? rest.length : authorityEndMatch;
  const authority = rest.slice(0, authorityEnd);
  const hasUserinfo = authority.includes('@');
  const domain = extractDomain(trimmed);
  if (!domain) {
    throw new Error('invalid url: missing or invalid hostname');
  }

  const pathAndMore = rest.slice(authorityEnd);
  const pathEndMatch = pathAndMore.search(/[?#]/);
  const rawPath = pathEndMatch === -1 ? pathAndMore : pathAndMore.slice(0, pathEndMatch);
  const normalizedPath = rawPath || '/';
  const canonicalUrl = `${scheme}://${domain}${normalizedPath}`;
  return { canonicalUrl, domain, scheme, hasUserinfo, path: normalizedPath };
}

/** Redacts OTP/long digits, email addresses, and URL query strings. */
export function redactSmsBody(body) {
  const tokens = String(body || '').split(/\s+/).filter(Boolean);
  const redacted = [];

  for (const token of tokens) {
    const lower = token.toLowerCase();
    if (lower.startsWith('http://') || lower.startsWith('https://')) {
      const domain = extractDomain(token);
      redacted.push(domain ? `[URL:${domain}]` : '[URL]');
      continue;
    }
    if (token.includes('@') && token.includes('.')) {
      redacted.push('[EMAIL]');
      continue;
    }
    const core = token.replace(/^[^a-zA-Z0-9]+|[^a-zA-Z0-9]+$/g, '');
    if (core.length >= 4 && /^[0-9]+$/.test(core)) {
      redacted.push('[DIGITS]');
      continue;
    }
    redacted.push(token);
  }

  const joined = redacted.join(' ');
  const MAX_PREVIEW_CHARS = 160;
  if (joined.length > MAX_PREVIEW_CHARS) {
    return `${joined.slice(0, MAX_PREVIEW_CHARS)}...`;
  }
  return joined;
}

function isIpLiteral(domain) {
  if (domain.includes(':')) return true;
  const parts = domain.split('.');
  if (parts.length !== 4) return false;
  return parts.every((part) => {
    if (!/^\d{1,3}$/.test(part)) return false;
    const num = Number(part);
    return num >= 0 && num <= 255;
  });
}

function isShortenerDomain(domain) {
  return URL_SHORTENERS.some((s) => domain === s || domain.endsWith(`.${s}`));
}

/** Local static URL analyzer matching backend `sms-engine` URL heuristics. */
export async function analyzeUrlLocal({
  url,
  upstream_reputation_score = null,
  is_blocklisted = false,
  upstream_source = null,
}) {
  const { canonicalUrl, domain, scheme, hasUserinfo, path } = canonicalizeUrlWithoutQuery(url);
  const indicators = [];
  let category = 'benign';

  if (is_blocklisted) {
    category = 'malicious_domain';
    indicators.push({
      code: 'URL_BLOCKLISTED',
      description: 'Domain or URL matches a blocklisted threat intelligence entry',
      weight: 55,
      source: upstream_source || 'blocklist',
      severity: 'high',
    });
  }

  if (upstream_reputation_score !== null && upstream_reputation_score !== undefined) {
    const score = Number(upstream_reputation_score);
    const src = upstream_source || 'threat_intelligence';
    if (score >= 70) {
      if (category === 'benign') category = 'malicious_url';
      indicators.push({
        code: 'URL_UPSTREAM_HIGH_RISK',
        description: `Upstream threat intelligence flagged URL (${score}/100)`,
        weight: 45,
        source: src,
        severity: 'high',
      });
    } else if (score >= 30) {
      if (category === 'benign') category = 'malicious_url';
      indicators.push({
        code: 'URL_UPSTREAM_SUSPICIOUS',
        description: `Upstream intelligence marked URL suspicious (${score}/100)`,
        weight: 25,
        source: src,
        severity: 'suspicious',
      });
    }
  }

  if (scheme === 'http') {
    if (category === 'benign') category = 'malicious_url';
    indicators.push({
      code: 'URL_INSECURE_HTTP',
      description: 'Link uses unencrypted HTTP rather than HTTPS',
      weight: 15,
      source: 'url_scheme_check',
      severity: 'low',
    });
  }

  if (hasUserinfo) {
    category = 'malicious_url';
    indicators.push({
      code: 'URL_CREDENTIAL_IN_AUTHORITY',
      description: "URL contains embedded userinfo ('@'), commonly used to mask destination",
      weight: 35,
      source: 'url_structure_check',
      severity: 'high',
    });
  }

  if (isIpLiteral(domain)) {
    if (category === 'benign') category = 'malicious_domain';
    indicators.push({
      code: 'URL_IP_LITERAL_HOST',
      description: 'URL points directly to a raw IP address instead of a domain name',
      weight: 30,
      source: 'url_host_check',
      severity: 'suspicious',
    });
  }

  if (domain.includes('xn--')) {
    if (category === 'benign') category = 'malicious_domain';
    indicators.push({
      code: 'URL_PUNYCODE_HOMOGRAPH',
      description: 'Domain uses punycode encoding (possible IDN homograph lookalike)',
      weight: 25,
      source: 'url_host_check',
      severity: 'suspicious',
    });
  }

  const labelCount = domain.split('.').length;
  if (!isIpLiteral(domain) && labelCount >= 4) {
    if (category === 'benign') category = 'malicious_domain';
    indicators.push({
      code: 'URL_EXCESSIVE_SUBDOMAINS',
      description: `Hostname contains ${labelCount} labels, often used for spoofing`,
      weight: 20,
      source: 'url_host_check',
      severity: 'suspicious',
    });
  }

  if (SUSPICIOUS_TLDS.some((tld) => domain.endsWith(tld))) {
    if (category === 'benign') category = 'malicious_domain';
    indicators.push({
      code: 'URL_SUSPICIOUS_TLD',
      description: 'Domain uses a top-level domain frequently abused in phishing campaigns',
      weight: 20,
      source: 'url_tld_check',
      severity: 'suspicious',
    });
  }

  if (isShortenerDomain(domain)) {
    if (category === 'benign') category = 'malicious_url';
    indicators.push({
      code: 'URL_SHORTENER_REDIRECT',
      description: 'URL shortener obscures the final landing domain',
      weight: 25,
      source: 'url_shortener_check',
      severity: 'suspicious',
    });
  }

  if (containsAny(domain, TYPOSQUAT_PATTERNS)) {
    category = 'malicious_domain';
    indicators.push({
      code: 'URL_TYPOSQUAT_PATTERN',
      description: 'Domain resembles a brand-impersonation or credential-lure hostname',
      weight: 35,
      source: 'url_brand_check',
      severity: 'high',
    });
  }

  if (containsAny(path, PHISHING_PATH_KEYWORDS)) {
    if (category === 'benign') category = 'sms_phishing';
    indicators.push({
      code: 'URL_PHISHING_PATH_KEYWORD',
      description: 'URL path contains credential or verification lure keywords',
      weight: 15,
      source: 'url_path_check',
      severity: 'low',
    });
  }

  const url_sha256 = await sha256Hex(canonicalUrl);
  return {
    canonical_url: canonicalUrl,
    url_sha256,
    domain,
    indicators,
    assessment: evaluateRisk(category, indicators),
    cache_hit: false,
    upstream_checks: [],
  };
}

/** Privacy-first local SMS phishing analyzer matching backend `sms-engine`. */
export async function analyzeSmsLocal({ sender, body, sender_reputation_score = null }) {
  const cleanSender = String(sender || '').trim();
  const rawBody = String(body || '');
  if (!cleanSender) {
    throw new Error('sender must not be empty');
  }
  const byteLen = new TextEncoder().encode(rawBody).length;
  if (byteLen > MAX_SMS_BODY_BYTES) {
    throw new Error(`sms body exceeds maximum allowed size of ${MAX_SMS_BODY_BYTES} bytes`);
  }

  const urls = extractUrls(rawBody);
  const extracted_domains = [];
  for (const u of urls) {
    const d = extractDomain(u);
    if (d && !extracted_domains.includes(d)) extracted_domains.push(d);
  }

  const lowerBody = rawBody.toLowerCase();
  const indicators = [];
  let category = 'benign';

  if (containsAny(lowerBody, BANKING_KEYWORDS)) {
    category = 'fake_banking';
    indicators.push({
      code: 'SMS_BANKING_LURE',
      description: 'Message contains banking or KYC verification lure phrasing',
      weight: 30,
      source: 'sms_heuristic_keywords',
      severity: 'suspicious',
    });
  }

  if (containsAny(lowerBody, OTP_KEYWORDS)) {
    if (category === 'benign') category = 'otp_phishing';
    indicators.push({
      code: 'SMS_OTP_REFERENCE',
      description: 'Message references one-time passcodes or verification codes',
      weight: 20,
      source: 'sms_heuristic_otp',
      severity: 'low',
    });
  }

  if (containsAny(lowerBody, DELIVERY_KEYWORDS)) {
    if (category === 'benign') category = 'delivery_scam';
    indicators.push({
      code: 'SMS_DELIVERY_LURE',
      description: 'Message matches common parcel or customs-fee scam phrasing',
      weight: 30,
      source: 'sms_heuristic_delivery',
      severity: 'suspicious',
    });
  }

  if (containsAny(lowerBody, URGENCY_KEYWORDS)) {
    if (category === 'benign') category = 'sms_phishing';
    indicators.push({
      code: 'SMS_URGENCY_PRESSURE',
      description: 'Message uses urgent deadline pressure typical of phishing',
      weight: 20,
      source: 'sms_heuristic_urgency',
      severity: 'suspicious',
    });
  }

  if (urls.length > 0) {
    if (category === 'benign') category = 'sms_phishing';
    indicators.push({
      code: 'SMS_CONTAINS_URL',
      description: `Message contains ${urls.length} embedded link(s)`,
      weight: 15,
      source: 'sms_url_extractor',
      severity: 'low',
    });
  }

  if (extracted_domains.some(isShortenerDomain)) {
    if (category === 'benign') category = 'malicious_url';
    indicators.push({
      code: 'SMS_SHORTENED_URL',
      description: 'Message uses a URL shortener that obscures the final destination',
      weight: 25,
      source: 'sms_url_heuristic',
      severity: 'suspicious',
    });
  }

  if (sender_reputation_score !== null && sender_reputation_score !== undefined && sender_reputation_score !== '') {
    const score = Number(sender_reputation_score);
    if (score >= 70) {
      if (category === 'benign') category = 'sms_phishing';
      indicators.push({
        code: 'SMS_SENDER_HIGH_RISK',
        description: `Sender reputation flagged high risk (${score}/100)`,
        weight: 35,
        source: 'sender_reputation',
        severity: 'high',
      });
    } else if (score >= 30) {
      if (category === 'benign') category = 'sms_phishing';
      indicators.push({
        code: 'SMS_SENDER_SUSPICIOUS',
        description: `Sender reputation marked suspicious (${score}/100)`,
        weight: 20,
        source: 'sender_reputation',
        severity: 'suspicious',
      });
    }
  }

  const hasUrlOrUrgency = indicators.some((i) =>
    ['SMS_CONTAINS_URL', 'SMS_SHORTENED_URL', 'SMS_URGENCY_PRESSURE', 'SMS_SENDER_HIGH_RISK'].includes(i.code),
  );
  if (category === 'otp_phishing' && !hasUrlOrUrgency) {
    category = 'benign';
  }

  const [message_sha256, sender_sha256] = await Promise.all([
    sha256Hex(rawBody),
    sha256Hex(cleanSender.toLowerCase()),
  ]);

  return {
    message_sha256,
    sender_sha256,
    redacted_preview: redactSmsBody(rawBody),
    extracted_domains,
    indicators,
    assessment: evaluateRisk(category, indicators),
  };
}

/**
 * Passive APK byte inspection (never executes, loads, or unpacks APKs).
 * Verifies ZIP magic header (`PK\x03\x04`), size bounds, and SHA-256 hash.
 */
export async function inspectApkBytesLocal(inputBytes, { maxBytes = DEFAULT_MAX_APK_BYTES } = {}) {
  const bytes = inputBytes instanceof Uint8Array ? inputBytes : new Uint8Array(inputBytes);
  const size_bytes = bytes.byteLength;
  const warnings = [];

  if (size_bytes < 4) {
    return {
      valid_header: false,
      magic_hex: Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join(' '),
      size_bytes,
      within_size_limit: size_bytes <= maxBytes,
      sha256: await sha256Hex(bytes),
      error: 'APK payload is empty or too short to be a valid archive (expected PK\\x03\\x04 header).',
      warnings,
    };
  }

  const validHeader = APK_ZIP_MAGIC.every((b, idx) => bytes[idx] === b);
  const magic_hex = Array.from(bytes.slice(0, 4), (b) => b.toString(16).padStart(2, '0')).join(' ');
  const withinSizeLimit = size_bytes <= maxBytes;
  const sha256 = await sha256Hex(bytes);

  if (!validHeader) {
    warnings.push('File does not start with standard ZIP local file header PK\\x03\\x04.');
  }
  if (!withinSizeLimit) {
    warnings.push(`File size (${size_bytes} bytes) exceeds limit (${maxBytes} bytes).`);
  }

  return {
    valid_header: validHeader,
    magic_hex,
    size_bytes,
    within_size_limit: withinSizeLimit,
    sha256,
    error: !validHeader
      ? 'Invalid APK magic bytes: expected ZIP local file header (PK\\x03\\x04).'
      : !withinSizeLimit
        ? `APK size ${size_bytes} bytes exceeds configured limit ${maxBytes} bytes.`
        : null,
    warnings,
  };
}

function hasPerm(perms, shortName) {
  return perms.some((p) => p === shortName || p.endsWith(`.${shortName}`));
}

function buildPermissionBreakdown(permissions) {
  return permissions.map((permission) => {
    const parts = permission.split('.');
    const short = parts[parts.length - 1] || permission;
    switch (short) {
      case 'BIND_ACCESSIBILITY_SERVICE':
        return {
          permission,
          group: 'accessibility',
          sensitivity: 'high',
          rationale: 'Can inspect screen content and simulate user taps across apps.',
        };
      case 'BIND_DEVICE_ADMIN':
        return {
          permission,
          group: 'device_admin',
          sensitivity: 'high',
          rationale: 'Prevents easy uninstallation and can enforce device policies.',
        };
      case 'READ_SMS':
      case 'RECEIVE_SMS':
      case 'SEND_SMS':
        return {
          permission,
          group: 'messaging',
          sensitivity: 'high',
          rationale: 'Can read, intercept, or send SMS messages including OTP codes.',
        };
      case 'ACCESS_BACKGROUND_LOCATION':
        return {
          permission,
          group: 'location',
          sensitivity: 'high',
          rationale: 'Tracks precise or coarse device location while app is not in use.',
        };
      case 'RECORD_AUDIO':
        return {
          permission,
          group: 'microphone',
          sensitivity: 'suspicious',
          rationale: 'Allows capturing ambient audio or phone conversation surroundings.',
        };
      case 'CAMERA':
        return {
          permission,
          group: 'camera',
          sensitivity: 'suspicious',
          rationale: 'Allows capturing photos or video streams.',
        };
      case 'SYSTEM_ALERT_WINDOW':
        return {
          permission,
          group: 'overlay',
          sensitivity: 'suspicious',
          rationale: 'Can draw over other apps, risking tapjacking or fake login overlays.',
        };
      case 'READ_CALL_LOG':
        return {
          permission,
          group: 'call_log',
          sensitivity: 'suspicious',
          rationale: 'Exposes incoming, outgoing, and missed call history.',
        };
      case 'READ_CONTACTS':
        return {
          permission,
          group: 'contacts',
          sensitivity: 'suspicious',
          rationale: 'Reads stored names, phone numbers, and contact metadata.',
        };
      case 'REQUEST_INSTALL_PACKAGES':
        return {
          permission,
          group: 'installer',
          sensitivity: 'suspicious',
          rationale: 'Can prompt installation of secondary APKs outside the store.',
        };
      default:
        return {
          permission,
          group: 'standard',
          sensitivity: 'low',
          rationale: "General Android capability; review in context of the app's stated purpose.",
        };
    }
  });
}

/** Local privacy & spyware permission-combo analyzer matching `privacy-engine`. */
export function analyzePrivacyLocal(snapshot = {}) {
  const package_name = String(snapshot.package_name || '').trim() || 'unknown.package';
  const permissions = Array.isArray(snapshot.permissions) ? snapshot.permissions : [];
  const hasSms = hasPerm(permissions, 'READ_SMS') || hasPerm(permissions, 'RECEIVE_SMS');
  const hasContacts = hasPerm(permissions, 'READ_CONTACTS');
  const hasCallLog = hasPerm(permissions, 'READ_CALL_LOG');
  const hasBgLocation = hasPerm(permissions, 'ACCESS_BACKGROUND_LOCATION');
  const hasMic = hasPerm(permissions, 'RECORD_AUDIO');
  const hasCamera = hasPerm(permissions, 'CAMERA');
  const hasOverlay = hasPerm(permissions, 'SYSTEM_ALERT_WINDOW');
  const hasAccessibility =
    Boolean(snapshot.accessibility_enabled) || hasPerm(permissions, 'BIND_ACCESSIBILITY_SERVICE');
  const hasDeviceAdmin =
    Boolean(snapshot.device_admin_enabled) || hasPerm(permissions, 'BIND_DEVICE_ADMIN');

  const indicators = [];
  let category = 'benign';

  if (hasSms && hasAccessibility && hasContacts) {
    category = 'spyware';
    indicators.push({
      code: 'PRIV_COMBO_SMS_ACCESSIBILITY_CONTACTS',
      description: 'Combines SMS access, Accessibility Service, and Contacts access',
      weight: 45,
      source: 'privacy_combo_rules',
      severity: 'high',
    });
  } else if (hasSms && hasAccessibility) {
    category = 'spyware';
    indicators.push({
      code: 'PRIV_COMBO_SMS_ACCESSIBILITY',
      description: 'Combines SMS reading capability with Accessibility Service control',
      weight: 35,
      source: 'privacy_combo_rules',
      severity: 'high',
    });
  }

  if (hasAccessibility && hasDeviceAdmin) {
    category = 'spyware';
    indicators.push({
      code: 'PRIV_COMBO_ACCESSIBILITY_DEVICE_ADMIN',
      description: 'Holds both Accessibility Service and Device Administrator privileges',
      weight: 40,
      source: 'privacy_combo_rules',
      severity: 'high',
    });
  }

  if (hasBgLocation && (hasMic || hasCamera)) {
    if (category !== 'spyware') category = 'excessive_privacy_risk';
    indicators.push({
      code: 'PRIV_COMBO_BG_LOCATION_MEDIA',
      description: 'Combines background location with microphone or camera permissions',
      weight: 30,
      source: 'privacy_combo_rules',
      severity: 'suspicious',
    });
  }

  if (hasSms && hasCallLog && hasContacts) {
    if (category !== 'spyware') category = 'excessive_privacy_risk';
    indicators.push({
      code: 'PRIV_COMBO_SMS_CALLLOG_CONTACTS',
      description: 'Broad access to SMS, call history, and contact directory together',
      weight: 25,
      source: 'privacy_combo_rules',
      severity: 'suspicious',
    });
  }

  if (hasOverlay && hasAccessibility) {
    category = 'spyware';
    indicators.push({
      code: 'PRIV_COMBO_OVERLAY_ACCESSIBILITY',
      description: 'Overlay permission combined with Accessibility Service enables hijacking',
      weight: 30,
      source: 'privacy_combo_rules',
      severity: 'high',
    });
  }

  if (snapshot.hidden_launcher_icon) {
    if (category === 'benign') category = 'spyware';
    indicators.push({
      code: 'SPYWARE_HIDDEN_LAUNCHER_ICON',
      description: 'App hides its launcher icon, reducing user visibility',
      weight: 25,
      source: 'spyware_metadata',
      severity: 'suspicious',
    });
  }

  if (snapshot.unknown_installer_source) {
    if (category === 'benign') category = 'excessive_privacy_risk';
    indicators.push({
      code: 'SPYWARE_UNKNOWN_INSTALLER',
      description: 'App was sideloaded from an unverified installer source',
      weight: 15,
      source: 'spyware_metadata',
      severity: 'low',
    });
  }

  if (snapshot.persistent_background_activity && (hasBgLocation || hasMic || hasSms)) {
    if (category === 'benign') category = 'excessive_privacy_risk';
    indicators.push({
      code: 'SPYWARE_PERSISTENT_SENSITIVE_BG',
      description: 'Persistent background execution paired with sensitive data permissions',
      weight: 20,
      source: 'spyware_metadata',
      severity: 'suspicious',
    });
  }

  return {
    package_name,
    indicators,
    permission_breakdown: buildPermissionBreakdown(permissions),
    assessment: evaluateRisk(category, indicators),
    limitations: DEFAULT_ANDROID_LIMITATIONS.map((n) => ({ ...n })),
  };
}
