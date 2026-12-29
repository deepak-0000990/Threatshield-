# Android Platform Limitations & Honest Protection Bounds

Threatshield is designed to be **strictly honest** about what an unrooted, Play-policy-compliant Android application can and cannot observe or block. Marketing "100% malware/spyware detection" on modern Android violates technical reality and erodes user trust.

## 1. Summary of OS Sandboxing Constraints

| Capability Area | What Threatshield CAN Do | What Threatshield CANNOT Do |
| --- | --- | --- |
| **Other Apps' Private Data** | Inspect public package metadata, declared permissions, install source, and user-selected APK archives (`SafeApkArchiveInspector`) | Cannot read private files, databases, caches, or runtime memory of other apps due to Linux UID sandboxing |
| **Malware / APK Scanning** | Streaming SHA-256, pure-JVM ZIP entry/zip-bomb inspection, manifest & permission flags, optional upload to isolated static backend worker | Cannot execute APKs on device, cannot scan system-restricted partitions, and cannot guarantee zero-day detection of heavily obfuscated/polymorphic malware |
| **Spyware Detection** | Flag suspicious permission combinations (e.g., SMS + Accessibility + Contacts + Device Admin), unknown install sources, and known spyware indicators | Cannot guarantee complete spyware detection — especially kernel/OS-level exploits, zero-click spyware, or stalkerware disguised inside legitimate dual-use apps |
| **Accessibility Service Visibility** | Inspect accessibility status only within permissions granted by the user and Android APIs | Cannot silently inspect all third-party accessibility configurations or force-disable them without user action |
| **Network Protection (`VpnService`)** | Perform **DNS-level domain reputation filtering** via `DnsPacketParser.kt` (minimal RFC 1035 IPv4/UDP query parser returning synthetic `NXDOMAIN` for blocked domains) | **No TLS/HTTPS interception:** cannot inspect encrypted URL paths, POST bodies, chat payloads, or certificate-pinned app traffic. Only one active VPN app is permitted by Android at a time; IPv6/DoH/DoT bypass DNS-over-UDP inspection unless handled by the OS/network |
| **Call Protection (`CallScreeningService`)** | Screen incoming calls when designated as default call screening app, enforce `whitelist > blacklist > high-risk reputation > unknown` via local Room DB (`CallProtectionRepository`), log redacted history | Cannot intercept VoIP calls inside third-party apps (WhatsApp, Signal, Telegram, etc.); behavior varies across Android versions and OEMs (`callDirection` & `setSilenceCall` require API 29+) |
| **SMS Protection** | Analyze user-shared text/URLs or permitted SMS events locally with `LocalSmsAnalyzer` (strips URL query params, retains no raw SMS body) | Google Play restricts `READ_SMS` / `RECEIVE_SMS` to default handlers or narrowly approved roles; cannot read RCS end-to-end encrypted messages from other apps |
| **Background Execution** | Schedule periodic threat-intel delta syncs via `WorkManager` (`ThreatIntelSyncWorker`) with exponential backoff | OEM battery optimizers (Doze mode, vendor task killers) may delay background syncs and feed refreshes |

## 2. Version & Google Play Policy Nuances

- **SMS & Call Log Permissions (Play Policy):** `:sms-protection` and `:call-protection` avoid silently requesting Play-restricted permissions in `:app`'s manifest; distribution builds can support user-initiated share/paste analysis or the default `CallScreeningService` role cleanly.
- **`QUERY_ALL_PACKAGES` Restriction:** Broad package enumeration on Android 11+ (API 30+) requires Play Store justification. Only metadata strictly required for anti-malware/privacy scoring may be requested.
- **Scoped Storage (Android 10+):** Arbitrary filesystem scanning is blocked. Users explicitly pick APK files through the Storage Access Framework (SAF) or supported intents.
- **Cleartext & Backup Hardening:** `android/app/src/main/res/xml/network_security_config.xml` forbids cleartext traffic in release builds, and `AndroidManifest.xml` disables automatic backups (`allowBackup="false"`).
- **One Active VPN Slot:** Enabling Threatshield's DNS protection conflicts with corporate or commercial VPNs.
- **No Root CA / TLS MITM Commitment:** Threatshield deliberately **never** asks users to install a custom root CA certificate to decrypt HTTPS traffic.

## 3. Product Communication Principles

1. **No Fake "100% Protected" Claims:** All 13 Compose screens distinguish between *enabled protections*, *unavailable permissions*, *offline cache state*, and *inherent OS limits*.
2. **Explain Confidence & Reasons:** Risk verdicts show `ConfidenceLevel`, `reasons`, and `indicator_count` alongside the `0–100` score.
3. **Graceful Offline Degradation:** When offline or when backend intel keys are `NotConfigured`, Room offline caches and on-device heuristics continue operating while clearly displaying sync status.
4. **Explicit User Consent:** Enabling `VpnService`, setting the default Call Screening role, or uploading an APK for remote static analysis always requires explicit, revocable user consent.
