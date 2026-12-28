'use strict';

/**
 * Lightweight zero-dependency reverse proxy for opencode-workstation on Render.
 * - Routes /sz-agent/* -> Sub Zero Render Agent (127.0.0.1:8787)
 * - Routes everything else (including WebSockets & SSE) -> OpenCode (127.0.0.1:4096)
 */
const http = require('http');
const net = require('net');

const LISTEN_PORT = Number(process.env.PORT) || 10000;
const OPENCODE_HOST = '127.0.0.1';
const OPENCODE_PORT = Number(process.env.OPENCODE_INTERNAL_PORT) || 4096;
const AGENT_HOST = '127.0.0.1';
const AGENT_PORT = Number(process.env.AGENT_INTERNAL_PORT) || 8787;
const AGENT_PREFIX = '/sz-agent';

function resolveTarget(rawUrl = '/') {
  if (rawUrl === AGENT_PREFIX || rawUrl.startsWith(AGENT_PREFIX + '/') || rawUrl.startsWith(AGENT_PREFIX + '?')) {
    const stripped = rawUrl.slice(AGENT_PREFIX.length) || '/';
    return {
      host: AGENT_HOST,
      port: AGENT_PORT,
      path: stripped.startsWith('/') ? stripped : '/' + stripped,
      name: 'sz-agent'
    };
  }
  return {
    host: OPENCODE_HOST,
    port: OPENCODE_PORT,
    path: rawUrl,
    name: 'opencode'
  };
}

const server = http.createServer((req, res) => {
  const target = resolveTarget(req.url);

  // Proxy request cleanly with streaming / SSE preserved (no buffering)
  const headers = { ...req.headers };
  headers['x-forwarded-host'] = req.headers.host || '';
  headers['x-forwarded-proto'] = req.headers['x-forwarded-proto'] || 'https';

  const proxyReq = http.request(
    {
      hostname: target.host,
      port: target.port,
      path: target.path,
      method: req.method,
      headers
    },
    (proxyRes) => {
      const respHeaders = { ...proxyRes.headers };
      if (/text\/event-stream/i.test(respHeaders['content-type'] || '')) {
        respHeaders['x-accel-buffering'] = 'no';
        respHeaders['cache-control'] = 'no-cache, no-transform';
      }
      res.writeHead(proxyRes.statusCode || 502, respHeaders);
      proxyRes.pipe(res);
    }
  );

  proxyReq.on('error', (err) => {
    if (!res.headersSent) {
      res.writeHead(502, { 'Content-Type': 'application/json; charset=utf-8' });
      res.end(JSON.stringify({
        error: `Upstream ${target.name} unavailable`,
        detail: err.code || err.message
      }));
    } else if (!res.writableEnded) {
      res.end();
    }
  });

  req.on('aborted', () => proxyReq.destroy());
  req.pipe(proxyReq);
});

// Transparent WebSocket / Upgrade tunnel (required by OpenCode Web & Android app)
server.on('upgrade', (req, clientSocket, head) => {
  const target = resolveTarget(req.url);
  const upstreamSocket = net.connect(target.port, target.host, () => {
    const reqLines = [`${req.method} ${target.path} HTTP/${req.httpVersion}`];
    for (let i = 0; i < req.rawHeaders.length; i += 2) {
      reqLines.push(`${req.rawHeaders[i]}: ${req.rawHeaders[i + 1]}`);
    }
    upstreamSocket.write(reqLines.join('\r\n') + '\r\n\r\n');
    if (head && head.length) upstreamSocket.write(head);
    clientSocket.pipe(upstreamSocket);
    upstreamSocket.pipe(clientSocket);
  });

  const cleanup = () => {
    if (!clientSocket.destroyed) clientSocket.destroy();
    if (!upstreamSocket.destroyed) upstreamSocket.destroy();
  };
  upstreamSocket.on('error', cleanup);
  clientSocket.on('error', cleanup);
});

server.keepAliveTimeout = 65_000;
server.headersTimeout = 66_000;

server.listen(LISTEN_PORT, '0.0.0.0', () => {
  console.log(`[PROXY] Listening on 0.0.0.0:${LISTEN_PORT}`);
  console.log(`[PROXY] ${AGENT_PREFIX}/* -> http://${AGENT_HOST}:${AGENT_PORT}/*`);
  console.log(`[PROXY] /* -> http://${OPENCODE_HOST}:${OPENCODE_PORT}/*`);
});
