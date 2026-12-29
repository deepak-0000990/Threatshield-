import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { createServer, SECURITY_HEADERS } from '../server.mjs';

function getUnusedPort() {
  return new Promise((resolve, reject) => {
    const tmp = http.createServer();
    tmp.listen(0, '127.0.0.1', () => {
      const addr = tmp.address();
      const port = typeof addr === 'object' && addr ? addr.port : 0;
      tmp.close((err) => (err ? reject(err) : resolve(port)));
    });
    tmp.on('error', reject);
  });
}

function startWebServer(backendUrl) {
  return new Promise((resolve, reject) => {
    const server = createServer({ backendUrl, proxyTimeoutMs: 1500 });
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      resolve({ server, baseUrl: `http://127.0.0.1:${addr.port}` });
    });
    server.on('error', reject);
  });
}

function closeServer(server) {
  return new Promise((resolve) => server.close(() => resolve()));
}

function rawGet(port, rawPath) {
  return new Promise((resolve, reject) => {
    const req = http.request(
      { host: '127.0.0.1', port, path: rawPath, method: 'GET' },
      (res) => {
        let body = '';
        res.on('data', (chunk) => {
          body += chunk;
        });
        res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body }));
      },
    );
    req.on('error', reject);
    req.end();
  });
}

test('server serves static assets with strict CSP and blocks traversal, metrics, and offline API honestly', async () => {
  const closedPort = await getUnusedPort();
  const { server, baseUrl } = await startWebServer(`http://127.0.0.1:${closedPort}`);
  const port = Number(new URL(baseUrl).port);

  try {
    for (const [assetPath, expectedType] of [
      ['/', 'text/html'],
      ['/styles.css', 'text/css'],
      ['/js/app.js', 'text/javascript'],
    ]) {
      const res = await fetch(`${baseUrl}${assetPath}`);
      assert.equal(res.status, 200, `expected 200 for ${assetPath}`);
      assert.ok((res.headers.get('content-type') || '').includes(expectedType));
      assert.equal(res.headers.get('content-security-policy'), SECURITY_HEADERS['Content-Security-Policy']);
      assert.equal(res.headers.get('x-content-type-options'), 'nosniff');
      assert.equal(res.headers.get('x-frame-options'), 'DENY');
      assert.equal(res.headers.get('referrer-policy'), 'no-referrer');
      const text = await res.text();
      assert.ok(text.length > 0);
      if (assetPath === '/') {
        assert.ok(!/<script\b[^>]*>[\s\S]*?<\/script>/i.test(text.replace(/<script\s+type="module"\s+src="\/js\/app\.js"><\/script>/i, '')), 'index.html must not contain inline scripts');
        assert.ok(!/\sstyle\s*=/i.test(text), 'index.html must not contain inline style attributes');
      }
    }

    // Encoded traversal must be rejected (use raw HTTP request so client doesn't normalize)
    const traversal = await rawGet(port, '/%2e%2e/Cargo.toml');
    assert.ok(traversal.status === 403 || traversal.status === 404, `expected 403/404, got ${traversal.status}`);

    const traversalNested = await rawGet(port, '/js/..%2f..%2fpackage.json');
    assert.ok(traversalNested.status === 403 || traversalNested.status === 404);

    // Metrics endpoint must never be exposed externally
    const metricsRes = await rawGet(port, '/metrics');
    assert.equal(metricsRes.status, 403);

    // Offline backend must return honest 502 JSON envelope
    const apiRes = await fetch(`${baseUrl}/api/v1/intelligence/version`);
    assert.equal(apiRes.status, 502);
    const json = await apiRes.json();
    assert.equal(json.success, false);
    assert.equal(json.error?.code, 'backend_unreachable');
    assert.ok(typeof json.error?.message === 'string' && json.error.message.length > 0);
    assert.equal(apiRes.headers.get('content-security-policy'), SECURITY_HEADERS['Content-Security-Policy']);
  } finally {
    await closeServer(server);
  }
});
