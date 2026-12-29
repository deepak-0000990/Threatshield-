import http from 'node:http';
import https from 'node:https';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

export const DEFAULT_PUBLIC_DIR = path.join(__dirname, 'public');
export const DEFAULT_BACKEND_URL = 'http://127.0.0.1:8080';
export const DEFAULT_PORT = 3000;
export const DEFAULT_HOST = '127.0.0.1';

export const SECURITY_HEADERS = Object.freeze({
  'Content-Security-Policy':
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'",
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'no-referrer',
  'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
  'Cross-Origin-Opener-Policy': 'same-origin',
  'Cross-Origin-Resource-Policy': 'same-origin',
});

const MIME_TYPES = Object.freeze({
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.mjs': 'text/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.ico': 'image/x-icon',
  '.txt': 'text/plain; charset=utf-8',
  '.woff2': 'font/woff2',
});

const HOP_BY_HOP_HEADERS = new Set([
  'connection',
  'keep-alive',
  'proxy-authenticate',
  'proxy-authorization',
  'te',
  'trailer',
  'transfer-encoding',
  'upgrade',
  'host',
]);

function applySecurityHeaders(res) {
  for (const [name, value] of Object.entries(SECURITY_HEADERS)) {
    res.setHeader(name, value);
  }
}

function sendJson(res, statusCode, payload) {
  const body = JSON.stringify(payload);
  applySecurityHeaders(res);
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    'Content-Length': Buffer.byteLength(body),
  });
  res.end(body);
}

function sendErrorEnvelope(res, statusCode, code, message) {
  sendJson(res, statusCode, {
    success: false,
    error: { code, message },
    timestamp: new Date().toISOString(),
  });
}

function isTraversalAttempt(rawPathname) {
  if (!rawPathname || rawPathname.includes('\0') || rawPathname.includes('\\')) {
    return true;
  }
  const lower = rawPathname.toLowerCase();
  if (lower.includes('%00') || lower.includes('%5c') || lower.includes('%2f..') || lower.includes('..%2f')) {
    return true;
  }
  let decoded;
  try {
    decoded = decodeURIComponent(rawPathname);
  } catch {
    return true;
  }
  if (decoded.includes('\0') || decoded.includes('\\')) {
    return true;
  }
  const segments = decoded.split('/');
  if (segments.some((seg) => seg === '..')) {
    return true;
  }
  return false;
}

function resolveStaticPath(publicDir, rawPathname) {
  if (isTraversalAttempt(rawPathname)) {
    return { error: 403 };
  }
  let decoded;
  try {
    decoded = decodeURIComponent(rawPathname);
  } catch {
    return { error: 400 };
  }

  let relative = decoded === '/' ? 'index.html' : decoded.replace(/^\/+/, '');
  if (!relative) {
    relative = 'index.html';
  }
  const normalizedRoot = path.resolve(publicDir);
  const candidate = path.resolve(normalizedRoot, relative);
  if (candidate !== normalizedRoot && !candidate.startsWith(normalizedRoot + path.sep)) {
    return { error: 403 };
  }
  return { filePath: candidate };
}

function isProxyPath(pathname) {
  return pathname.startsWith('/api/') || pathname.startsWith('/health/');
}

function proxyRequest(req, res, backendBaseUrl, timeoutMs) {
  let targetUrl;
  try {
    targetUrl = new URL(req.url || '/', backendBaseUrl);
  } catch {
    sendErrorEnvelope(res, 502, 'bad_gateway', 'Invalid BACKEND_URL configuration.');
    return;
  }

  const transport = targetUrl.protocol === 'https:' ? https : http;
  const outgoingHeaders = {};
  for (const [key, value] of Object.entries(req.headers)) {
    if (!HOP_BY_HOP_HEADERS.has(key.toLowerCase()) && value !== undefined) {
      outgoingHeaders[key] = value;
    }
  }
  outgoingHeaders['x-forwarded-proto'] = 'http';
  outgoingHeaders['x-forwarded-for'] = req.socket?.remoteAddress || 'unknown';

  const proxyReq = transport.request(
    {
      protocol: targetUrl.protocol,
      hostname: targetUrl.hostname,
      port: targetUrl.port || (targetUrl.protocol === 'https:' ? 443 : 80),
      method: req.method,
      path: `${targetUrl.pathname}${targetUrl.search}`,
      headers: outgoingHeaders,
      timeout: timeoutMs,
    },
    (proxyRes) => {
      applySecurityHeaders(res);
      const responseHeaders = { 'Cache-Control': 'no-store' };
      for (const [key, value] of Object.entries(proxyRes.headers)) {
        const lower = key.toLowerCase();
        if (!HOP_BY_HOP_HEADERS.has(lower) && !(lower in SECURITY_HEADERS) && value !== undefined) {
          responseHeaders[key] = value;
        }
      }
      res.writeHead(proxyRes.statusCode || 502, responseHeaders);
      proxyRes.pipe(res);
    },
  );

  proxyReq.on('timeout', () => {
    proxyReq.destroy(new Error('Upstream timeout'));
  });

  proxyReq.on('error', () => {
    if (res.headersSent) {
      res.end();
      return;
    }
    sendErrorEnvelope(
      res,
      502,
      'backend_unreachable',
      'Threatshield backend API is unreachable. Switch to Local Pre-Check mode or start the backend service.',
    );
  });

  req.on('error', () => {
    proxyReq.destroy();
  });

  req.pipe(proxyReq);
}

function serveStaticFile(req, res, publicDir, rawPathname) {
  if (req.method !== 'GET' && req.method !== 'HEAD') {
    sendErrorEnvelope(res, 405, 'method_not_allowed', 'Method not allowed.');
    return;
  }

  const resolved = resolveStaticPath(publicDir, rawPathname);
  if (resolved.error) {
    sendErrorEnvelope(res, resolved.error, 'forbidden_path', 'Access denied.');
    return;
  }

  let filePath = resolved.filePath;
  let stat;
  try {
    stat = fs.statSync(filePath);
    if (stat.isDirectory()) {
      filePath = path.join(filePath, 'index.html');
      stat = fs.statSync(filePath);
    }
  } catch {
    // Only fall back to SPA index.html for extension-less routes (not missing assets)
    if (!path.extname(rawPathname)) {
      const indexFile = path.join(path.resolve(publicDir), 'index.html');
      try {
        stat = fs.statSync(indexFile);
        filePath = indexFile;
      } catch {
        sendErrorEnvelope(res, 404, 'not_found', 'Resource not found.');
        return;
      }
    } else {
      sendErrorEnvelope(res, 404, 'not_found', 'Resource not found.');
      return;
    }
  }

  if (!stat.isFile()) {
    sendErrorEnvelope(res, 404, 'not_found', 'Resource not found.');
    return;
  }

  const ext = path.extname(filePath).toLowerCase();
  const contentType = MIME_TYPES[ext] || 'application/octet-stream';
  applySecurityHeaders(res);
  res.writeHead(200, {
    'Content-Type': contentType,
    'Content-Length': stat.size,
    'Cache-Control': ext === '.html' ? 'no-cache' : 'public, max-age=300',
  });

  if (req.method === 'HEAD') {
    res.end();
    return;
  }

  const stream = fs.createReadStream(filePath);
  stream.on('error', () => {
    if (!res.headersSent) {
      sendErrorEnvelope(res, 500, 'read_error', 'Failed to read static asset.');
    } else {
      res.destroy();
    }
  });
  stream.pipe(res);
}

/**
 * Create the Threatshield web server (static assets + reverse proxy to API).
 * Exported for deterministic smoke testing on ephemeral port 0.
 */
export function createServer(options = {}) {
  const publicDir = options.publicDir || DEFAULT_PUBLIC_DIR;
  const backendUrl = options.backendUrl || process.env.BACKEND_URL || DEFAULT_BACKEND_URL;
  const proxyTimeoutMs = Number(options.proxyTimeoutMs || process.env.PROXY_TIMEOUT_MS || 15000);

  const server = http.createServer((req, res) => {
    const rawUrl = req.url || '/';
    const qIndex = rawUrl.indexOf('?');
    const rawPathname = qIndex === -1 ? rawUrl : rawUrl.slice(0, qIndex);

    if (rawPathname === '/metrics' || rawPathname.startsWith('/metrics/')) {
      sendErrorEnvelope(res, 403, 'forbidden', 'Metrics endpoint is not exposed on the web tier.');
      return;
    }

    if (isTraversalAttempt(rawPathname)) {
      sendErrorEnvelope(res, 403, 'forbidden_path', 'Invalid request path.');
      return;
    }

    if (isProxyPath(rawPathname)) {
      proxyRequest(req, res, backendUrl, proxyTimeoutMs);
      return;
    }

    serveStaticFile(req, res, publicDir, rawPathname);
  });

  server.requestTimeout = 30000;
  server.headersTimeout = 10000;
  server.keepAliveTimeout = 5000;
  return server;
}

function startCli() {
  const port = Number(process.env.PORT || DEFAULT_PORT);
  const host = process.env.HOST || DEFAULT_HOST;
  const backendUrl = process.env.BACKEND_URL || DEFAULT_BACKEND_URL;

  const server = createServer({ backendUrl });
  server.listen(port, host, () => {
    const addr = server.address();
    const boundPort = typeof addr === 'object' && addr ? addr.port : port;
    process.stdout.write(
      `Threatshield web dashboard listening on http://${host}:${boundPort} (proxying /api & /health -> ${backendUrl})\n`,
    );
  });

  let shuttingDown = false;
  const shutdown = (signal) => {
    if (shuttingDown) return;
    shuttingDown = true;
    process.stdout.write(`Received ${signal}; shutting down gracefully...\n`);
    server.close(() => {
      process.exit(0);
    });
    setTimeout(() => process.exit(1), 10000).unref();
  };

  process.on('SIGINT', () => shutdown('SIGINT'));
  process.on('SIGTERM', () => shutdown('SIGTERM'));
}

const isDirectEntry =
  process.argv[1] && path.resolve(process.argv[1]) === path.resolve(__filename);
if (isDirectEntry) {
  startCli();
}
