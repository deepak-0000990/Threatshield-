import test from 'node:test';
import assert from 'node:assert/strict';

import {
  analyzeCallLocal,
  analyzePrivacyLocal,
  analyzeSmsLocal,
  analyzeUrlLocal,
  evaluateRisk,
  extractUrls,
  inspectApkBytesLocal,
  normalizeE164,
  redactSmsBody,
} from '../public/js/local-analyzers.js';

test('normalizeE164 handles valid formats and rejects invalid input', () => {
  assert.equal(normalizeE164('+1 (415) 555-0199'), '+14155550199');
  assert.equal(normalizeE164('0044 20 7946 0958'), '+442079460958');
  assert.equal(normalizeE164('98765-43210', '91'), '+919876543210');

  assert.throws(() => normalizeE164(''));
  assert.throws(() => normalizeE164('4155550199'));
  assert.throws(() => normalizeE164('+0123456789'));
  assert.throws(() => normalizeE164('+12345'));
  assert.throws(() => normalizeE164('+1415abc0199'));
});

test('evaluateRisk strictly caps single and duplicate indicators below 70', () => {
  const single = evaluateRisk('fraud_call', [
    {
      code: 'ONLY_ONE',
      source: 'single_source',
      weight: 95,
      severity: 'high',
      description: 'Strong single signal',
    },
  ]);
  assert.equal(single.score, 69);
  assert.equal(single.level, 'suspicious');
  assert.equal(single.confidence, 'low');
  assert.ok(single.score < 70);

  const duplicate = evaluateRisk('malicious_url', [
    {
      code: 'DUP_CODE',
      source: 'same_src',
      weight: 50,
      severity: 'high',
      description: 'First copy',
    },
    {
      code: 'dup_code',
      source: 'SAME_SRC',
      weight: 50,
      severity: 'high',
      description: 'Second copy',
    },
  ]);
  assert.equal(duplicate.score, 69);
  assert.equal(duplicate.level, 'suspicious');
  assert.equal(duplicate.confidence, 'low');
  assert.ok(duplicate.score < 70);

  const multi = evaluateRisk('malware_apk', [
    { code: 'SIG_A', source: 'src_a', weight: 45, severity: 'high', description: 'Signal A' },
    { code: 'SIG_B', source: 'src_b', weight: 40, severity: 'high', description: 'Signal B' },
  ]);
  assert.equal(multi.score, 85);
  assert.equal(multi.level, 'high');
  assert.equal(multi.confidence, 'high');
  assert.equal(multi.recommended_action, 'quarantine');
});

test('analyzeCallLocal respects whitelist, caps single blacklist, and escalates multi-signal fraud', () => {
  const whitelisted = analyzeCallLocal({
    phone_number: '+14155550199',
    is_whitelisted: true,
    reputation: {
      report_count: 30,
      upstream_score: 90,
      source: 'community',
      suspected_fraud: true,
      attestation_failed: true,
    },
  });
  assert.equal(whitelisted.list_override, 'whitelisted');
  assert.equal(whitelisted.assessment.score, 0);
  assert.equal(whitelisted.assessment.level, 'low');

  const blacklistedOnly = analyzeCallLocal({
    phone_number: '+14155550123',
    is_blacklisted: true,
  });
  assert.equal(blacklistedOnly.list_override, 'blacklisted');
  assert.ok(blacklistedOnly.assessment.score < 70);

  const multiFraud = analyzeCallLocal({
    phone_number: '+1-415-555-0100',
    reputation: {
      report_count: 20,
      upstream_score: 85,
      source: 'carrier_feed',
      suspected_fraud: true,
      attestation_failed: true,
    },
  });
  assert.equal(multiFraud.assessment.category, 'fraud_call');
  assert.equal(multiFraud.assessment.level, 'high');
  assert.ok(multiFraud.assessment.score >= 70);
});

test('redactSmsBody and extractUrls mask OTP digits, emails, and query strings', () => {
  const sample =
    'Your OTP is 482910. Email victim@example.com or open https://phish.example.test/login?token=secret123';
  const urls = extractUrls(sample);
  assert.deepEqual(urls, ['https://phish.example.test/login?token=secret123']);

  const redacted = redactSmsBody(sample);
  assert.ok(!redacted.includes('482910'));
  assert.ok(!redacted.includes('victim@example.com'));
  assert.ok(!redacted.includes('secret123'));
  assert.ok(redacted.includes('[DIGITS]'));
  assert.ok(redacted.includes('[EMAIL]'));
  assert.ok(redacted.includes('[URL:phish.example.test]'));
});

test('analyzeSmsLocal scores banking phishing high and normal OTP low', async () => {
  const phish = await analyzeSmsLocal({
    sender: '+14155550199',
    body: 'URGENT: Your bank account suspended today! Update KYC immediately at https://bit.ly/fix-kyc',
    sender_reputation_score: 80,
  });
  assert.equal(phish.assessment.category, 'fake_banking');
  assert.equal(phish.assessment.level, 'high');
  assert.equal(phish.message_sha256.length, 64);
  assert.deepEqual(phish.extracted_domains, ['bit.ly']);
  assert.ok(!phish.redacted_preview.includes('fix-kyc'));

  const benignOtp = await analyzeSmsLocal({
    sender: 'MYAPP',
    body: 'Your verification code is 991244. Do not share this OTP.',
  });
  assert.equal(benignOtp.assessment.level, 'low');
  assert.equal(benignOtp.assessment.category, 'benign');
  assert.ok(!benignOtp.redacted_preview.includes('991244'));
});

test('analyzeUrlLocal flags phishing URL structures and strips query parameters', async () => {
  const suspicious = await analyzeUrlLocal({
    url: 'http://user:pass@192.0.2.10/login?session=secret_token',
  });
  assert.equal(suspicious.canonical_url, 'http://192.0.2.10/login');
  assert.ok(!suspicious.canonical_url.includes('secret_token'));
  assert.equal(suspicious.domain, '192.0.2.10');
  assert.equal(suspicious.assessment.level, 'high');
  const codes = suspicious.indicators.map((i) => i.code);
  assert.ok(codes.includes('URL_INSECURE_HTTP'));
  assert.ok(codes.includes('URL_CREDENTIAL_IN_AUTHORITY'));
  assert.ok(codes.includes('URL_IP_LITERAL_HOST'));
  assert.ok(codes.includes('URL_PHISHING_PATH_KEYWORD'));

  const puny = await analyzeUrlLocal({
    url: 'https://a.b.xn--example.invalid/verify',
  });
  const punyCodes = puny.indicators.map((i) => i.code);
  assert.ok(punyCodes.includes('URL_PUNYCODE_HOMOGRAPH'));
  assert.ok(punyCodes.includes('URL_EXCESSIVE_SUBDOMAINS'));

  const tld = await analyzeUrlLocal({
    url: 'https://portal.example.zip/signin',
  });
  assert.ok(tld.indicators.some((i) => i.code === 'URL_SUSPICIOUS_TLD'));

  const safe = await analyzeUrlLocal({
    url: 'https://example.com/docs',
  });
  assert.equal(safe.assessment.level, 'low');
  assert.equal(safe.assessment.score, 0);
});

test('inspectApkBytesLocal checks ZIP magic bytes, size limit, and SHA-256 passively', async () => {
  const validZip = new Uint8Array([0x50, 0x4b, 0x03, 0x04, 0x14, 0x00, 0x00, 0x00]);
  const ok = await inspectApkBytesLocal(validZip);
  assert.equal(ok.valid_header, true);
  assert.equal(ok.within_size_limit, true);
  assert.equal(ok.size_bytes, 8);
  assert.equal(ok.sha256.length, 64);
  assert.equal(ok.error, null);

  const badMagic = new Uint8Array([0x7f, 0x45, 0x4c, 0x46]);
  const bad = await inspectApkBytesLocal(badMagic);
  assert.equal(bad.valid_header, false);
  assert.ok(bad.error);

  const tiny = new Uint8Array([0x50, 0x4b]);
  const shortRes = await inspectApkBytesLocal(tiny);
  assert.equal(shortRes.valid_header, false);

  const tooBig = await inspectApkBytesLocal(validZip, { maxBytes: 4 });
  assert.equal(tooBig.within_size_limit, false);
  assert.ok(tooBig.error);
});

test('analyzePrivacyLocal flags stalkerware combos, includes limitations, and caps single signals', () => {
  const stalker = analyzePrivacyLocal({
    package_name: 'com.example.tracker',
    permissions: [
      'android.permission.READ_SMS',
      'android.permission.READ_CONTACTS',
      'android.permission.ACCESS_BACKGROUND_LOCATION',
      'android.permission.RECORD_AUDIO',
      'android.permission.SYSTEM_ALERT_WINDOW',
    ],
    accessibility_enabled: true,
    device_admin_enabled: true,
    hidden_launcher_icon: true,
    unknown_installer_source: true,
    persistent_background_activity: true,
  });
  assert.equal(stalker.assessment.category, 'spyware');
  assert.equal(stalker.assessment.level, 'high');
  assert.ok(stalker.assessment.score >= 70);
  assert.ok(stalker.limitations.some((l) => l.code === 'ANDROID_NO_PRIVATE_APP_DATA'));
  assert.ok(stalker.limitations.some((l) => l.code === 'ANDROID_VPN_DNS_ONLY'));

  const singleHidden = analyzePrivacyLocal({
    package_name: 'com.example.helper',
    hidden_launcher_icon: true,
  });
  assert.ok(singleHidden.assessment.score < 70);
  assert.ok(singleHidden.limitations.length > 0);
});
