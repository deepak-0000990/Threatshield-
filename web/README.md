# Threatshield Web Console

Standalone, zero-dependency web dashboard for Threatshield built with pure ES2022 modules, modern CSS3, semantic HTML5, Web Crypto API, and a Node.js 24 static + reverse-proxy server.

## Features

- **Zero external npm dependencies**: runs directly with Node.js (no `node_modules`).
- **11 security modules**: Dashboard, Calls, SMS Phishing, URL Analyzer, Malware APK Inspector, Privacy Audit, Threat Intelligence, History, Devices, Settings, and Auth.
- **Honest verification badges**: every result is explicitly labeled **Backend Verified** (from the live Rust `/api/v1/*` backend) or **Local Pre-Check** (in-browser heuristic evaluation when offline or signed out). Zero fake threat scan results.
- **Privacy-first SMS redaction**: masks OTP digits, emails, and URL query strings in memory before rendering.
- **Safe APK static inspection**: checks `PK\x03\x04` magic bytes, byte size, and SHA-256 via Web Crypto (`crypto.subtle`) — never executes or unpacks APKs.
- **Strict XSS & CSP hardening**:
  - `Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'`
  - Zero inline `<script>` tags or `style=""` attributes.
  - Zero `innerHTML` / `outerHTML` / `document.write` / `eval` sinks — all UI is constructed with `document.createElement` and `textContent`.
  - Tokens stored in `sessionStorage` only (single-flight refresh rotation). Note: because the Rust API returns stateless Bearer tokens rather than `HttpOnly` cookies, `sessionStorage` is used to minimize persistence and cross-tab exposure.
  - `/metrics` is blocked externally on both `server.mjs` and `nginx.conf`.
  - When the backend is unreachable, `/api/*` and `/health/*` return an honest `502` JSON error envelope.

## Run Locally

### Linux / macOS

```bash
cd web
BACKEND_URL=http://127.0.0.1:8080 PORT=3000 npm start
```

### Windows PowerShell

```powershell
cd web
$env:BACKEND_URL = "http://127.0.0.1:8080"
$env:PORT = "3000"
npm start
```

Open `http://127.0.0.1:3000` in your browser.

## Checks & Tests

```bash
npm run check
npm test
```

Or from repository root:

```bash
node --check web/server.mjs web/public/js/api.js web/public/js/local-analyzers.js web/public/js/components.js web/public/js/app.js
node --test web/tests/analyzers.test.mjs web/tests/server.smoke.mjs
```

## Docker Build

Minimal non-root `nginx:1.27-alpine` image serving `public/` on port `8081` and proxying `/api/v1/` and `/health/` to `api:8080` (denying `/metrics`):

```bash
docker build -t threatshield-web ./web
docker run --rm -p 8081:8081 threatshield-web
```
