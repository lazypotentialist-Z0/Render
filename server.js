'use strict';

const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { spawn } = require('child_process');

// ---------------------------------------------------------------------------
// Configuration (Zero hardcoded secrets)
// ---------------------------------------------------------------------------
const PORT = Number(process.env.PORT) || 8787;
const HOST = process.env.HOST || (process.env.RENDER ? '0.0.0.0' : '0.0.0.0');
const AUTH_TOKEN = (process.env.AGENT_AUTH_TOKEN || '').trim();
const ALLOW_UNAUTH_LOCAL = process.env.ALLOW_UNAUTH_LOCAL === 'true';
const WORKSPACE_ROOT = path.resolve(process.env.WORKSPACE_ROOT || path.join(process.cwd(), 'workspace'));
const SESSION_ISOLATION = process.env.SESSION_ISOLATION === 'true';
const ALLOWED_ORIGINS = (process.env.ALLOWED_ORIGINS || '')
  .split(',')
  .map((s) => s.trim())
  .filter(Boolean);
const MAX_BODY_BYTES = Number(process.env.MAX_BODY_BYTES) || 10 * 1024 * 1024;
const MAX_OUTPUT_BYTES = Number(process.env.MAX_OUTPUT_BYTES) || 256 * 1024;
const DEFAULT_TIMEOUT_MS = Math.min(Number(process.env.DEFAULT_TIMEOUT_MS) || 60_000, 300_000);
const MAX_TIMEOUT_MS = Math.min(Number(process.env.MAX_TIMEOUT_MS) || 300_000, 600_000);
const ENABLE_LLM_PROXY = process.env.ENABLE_LLM_PROXY !== 'false';
const RATE_LIMIT_PER_MIN = Number(process.env.RATE_LIMIT_PER_MIN) || 120;
const IS_RENDER = !!process.env.RENDER;
const HAS_PERSISTENT_DISK = process.env.HAS_PERSISTENT_DISK === 'true';

if (!AUTH_TOKEN && !(ALLOW_UNAUTH_LOCAL && (HOST === '127.0.0.1' || HOST === 'localhost'))) {
  console.error('[FATAL] AGENT_AUTH_TOKEN is required. Set AGENT_AUTH_TOKEN to a strong random secret (e.g. openssl rand -hex 32).');
  process.exit(1);
}

fs.mkdirSync(WORKSPACE_ROOT, { recursive: true });
const REAL_WORKSPACE_ROOT = fs.realpathSync(WORKSPACE_ROOT);

// ---------------------------------------------------------------------------
// Dangerous command detection (defense-in-depth + explicit user approval)
// ---------------------------------------------------------------------------
const DANGEROUS_PATTERNS = [
  { reason: 'Recursive forced deletion (rm -rf)', re: /\brm\s+(-[a-z]*r[a-z]*f|-[a-z]*f[a-z]*r|-r\s+-f|-f\s+-r|--recursive\s+--force)/i },
  { reason: 'Privilege escalation (sudo/su)', re: /(^|[;&|]\s*)(sudo|su)\b/i },
  { reason: 'Disk/filesystem modification', re: /\b(mkfs|fdisk|parted|dd\s+if=|wipefs)\b/i },
  { reason: 'System power/process disruption', re: /\b(shutdown|reboot|poweroff|halt|killall\s+-9|pkill\s+-9)\b/i },
  { reason: 'Remote script piped to shell', re: /\b(curl|wget)\b[^|]*\|\s*(sh|bash|zsh|python3?)\b/i },
  { reason: 'Broad permission change (chmod 777)', re: /\bchmod\s+(-R\s+)?0?777\b/i },
  { reason: 'Environment/credential dump', re: /\b(printenv|env\s*$|\$\{?AGENT_AUTH_TOKEN\}?)\b/i },
  { reason: 'Force git history rewrite', re: /\bgit\s+(push\s+.*--force|reset\s+--hard|clean\s+-[a-z]*f[a-z]*d)\b/i },
  { reason: 'Escape outside workspace (/etc, /root, /proc)', re: /(>|>>|\brm\b|\bmv\b|\bcp\b|\bcat\b)\s+['"]?\/(etc|root|boot|sys|proc)\b/i }
];

function inspectCommandRisk(command) {
  const cmd = String(command || '').trim();
  const reasons = [];
  for (const p of DANGEROUS_PATTERNS) {
    if (p.re.test(cmd)) reasons.push(p.reason);
  }
  return {
    requiresApproval: reasons.length > 0,
    reasons
  };
}

// ---------------------------------------------------------------------------
// Security helpers: constant-time auth, redaction, path jail, rate limiting
// ---------------------------------------------------------------------------
function safeEqual(a, b) {
  const bufA = Buffer.from(String(a), 'utf8');
  const bufB = Buffer.from(String(b), 'utf8');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function checkAuth(req) {
  if (!AUTH_TOKEN) return ALLOW_UNAUTH_LOCAL;
  const header = req.headers.authorization || '';
  const m = header.match(/^Bearer\s+(.+)$/i);
  if (!m) return false;
  return safeEqual(m[1].trim(), AUTH_TOKEN);
}

function redactOutput(text) {
  if (typeof text !== 'string' || !text) return text;
  let out = text;
  if (AUTH_TOKEN && AUTH_TOKEN.length >= 6) {
    out = out.split(AUTH_TOKEN).join('<REDACTED_AGENT_TOKEN>');
  }
  return out
    .replace(/Bearer\s+[A-Za-z0-9._\-+/=]{12,}/gi, 'Bearer <REDACTED>')
    .replace(/\b(sk|numes)_[A-Za-z0-9_\-]{12,}\b/g, '<REDACTED>');
}

function sanitizeSessionId(raw) {
  const s = String(raw || '').trim();
  if (!s) return 'default';
  return s.replace(/[^a-zA-Z0-9_-]/g, '_').slice(0, 48) || 'default';
}

function getSessionRoot(req) {
  if (!SESSION_ISOLATION) return REAL_WORKSPACE_ROOT;
  const sid = sanitizeSessionId(req.headers['x-session-id']);
  const dir = path.join(REAL_WORKSPACE_ROOT, 'sessions', sid);
  fs.mkdirSync(dir, { recursive: true });
  return fs.realpathSync(dir);
}

function resolveSafePath(rootDir, userPath = '.') {
  const raw = String(userPath || '.').replace(/\0/g, '');
  if (path.isAbsolute(raw)) {
    throw Object.assign(new Error('Absolute paths are not allowed. Use paths relative to workspace root.'), { statusCode: 400 });
  }
  const candidate = path.resolve(rootDir, raw);
  if (candidate !== rootDir && !candidate.startsWith(rootDir + path.sep)) {
    throw Object.assign(new Error('Path traversal outside workspace is blocked.'), { statusCode: 403 });
  }

  // Symlink escape guard: walk up until an existing ancestor is found, then realpath it
  let probe = candidate;
  while (!fs.existsSync(probe)) {
    const parent = path.dirname(probe);
    if (parent === probe) break;
    probe = parent;
  }
  const realProbe = fs.realpathSync(probe);
  if (realProbe !== rootDir && !realProbe.startsWith(rootDir + path.sep)) {
    throw Object.assign(new Error('Symlink escape outside workspace is blocked.'), { statusCode: 403 });
  }
  return candidate;
}

const rateBuckets = new Map();
function checkRateLimit(ip) {
  const now = Date.now();
  const win = 60_000;
  let arr = rateBuckets.get(ip) || [];
  arr = arr.filter((t) => now - t < win);
  if (arr.length >= RATE_LIMIT_PER_MIN) return false;
  arr.push(now);
  rateBuckets.set(ip, arr);
  if (rateBuckets.size > 500) {
    for (const [k, v] of rateBuckets.entries()) {
      if (!v.length || now - v[v.length - 1] > win) rateBuckets.delete(k);
    }
  }
  return true;
}

function setCorsHeaders(req, res) {
  const origin = req.headers.origin;
  if (!origin) return true;
  const isExt = /^chrome-extension:\/\//i.test(origin) || /^moz-extension:\/\//i.test(origin);
  const isLocal = /^https?:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/i.test(origin);
  const explicit = ALLOWED_ORIGINS.includes('*') || ALLOWED_ORIGINS.includes(origin);
  if (isExt || isLocal || explicit) {
    res.setHeader('Access-Control-Allow-Origin', origin);
    res.setHeader('Vary', 'Origin');
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', 'Authorization, Content-Type, X-Session-Id, Accept');
    res.setHeader('Access-Control-Max-Age', '86400');
    return true;
  }
  return false;
}

function sendJson(res, status, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff'
  });
  res.end(body);
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', (c) => {
      size += c.length;
      if (size > MAX_BODY_BYTES) {
        reject(Object.assign(new Error(`Request body exceeded ${MAX_BODY_BYTES} bytes.`), { statusCode: 413 }));
        req.destroy();
        return;
      }
      chunks.push(c);
    });
    req.on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8');
      if (!raw.trim()) {
        resolve({});
        return;
      }
      try {
        resolve(JSON.parse(raw));
      } catch (_) {
        reject(Object.assign(new Error('Invalid JSON body.'), { statusCode: 400 }));
      }
    });
    req.on('error', reject);
  });
}

// ---------------------------------------------------------------------------
// Disk-backed persistent job manager (survives browser close, disconnects & restarts)
// ---------------------------------------------------------------------------
const jobs = new Map();
const jobSubscribers = new Map(); // jobId -> Set<fn>
const MAX_STORED_JOBS = 200;
const JOB_STORE_DIR = process.env.JOB_STORE_DIR
  ? path.resolve(process.env.JOB_STORE_DIR)
  : path.join(REAL_WORKSPACE_ROOT, '.sz-jobs');
try { fs.mkdirSync(JOB_STORE_DIR, { recursive: true }); } catch (_) {}

function jobMetaPath(id) { return path.join(JOB_STORE_DIR, `${id}.json`); }
function jobStdoutPath(id) { return path.join(JOB_STORE_DIR, `${id}.stdout.log`); }
function jobStderrPath(id) { return path.join(JOB_STORE_DIR, `${id}.stderr.log`); }

function writeFileAtomic(filePath, content) {
  const tmp = `${filePath}.tmp.${process.pid}.${Date.now()}`;
  fs.writeFileSync(tmp, content, 'utf8');
  fs.renameSync(tmp, filePath);
}

function persistJobMeta(job) {
  if (!job || !job.id) return;
  try {
    const meta = {
      id: job.id,
      sessionId: job.sessionId || 'default',
      command: job.command,
      cwd: job.cwd || '.',
      status: job.status,
      pid: job.pid || null,
      exitCode: job.exitCode,
      signal: job.signal,
      timedOut: !!job.timedOut,
      cancelled: !!job.cancelled,
      truncated: !!job.truncated,
      error: job.error || null,
      stdoutBytes: job.stdoutBytes || 0,
      stderrBytes: job.stderrBytes || 0,
      startedAt: job.startedAt,
      endedAt: job.endedAt || null
    };
    writeFileAtomic(jobMetaPath(job.id), JSON.stringify(meta, null, 2));
  } catch (err) {
    console.warn('[JOB] Failed to persist metadata:', job.id, err && err.message ? err.message : err);
  }
}

function readLogSlice(filePath, offset = 0, maxBytes = 256 * 1024) {
  try {
    if (!fs.existsSync(filePath)) return { data: '', totalBytes: 0, offset: 0, nextOffset: null };
    const stat = fs.statSync(filePath);
    const totalBytes = stat.size;
    const start = Math.max(0, Math.min(totalBytes, Number(offset) || 0));
    const lim = Number.isFinite(maxBytes) && maxBytes > 0 ? maxBytes : totalBytes;
    const len = Math.max(0, Math.min(totalBytes - start, lim));
    if (len === 0) return { data: '', totalBytes, offset: start, nextOffset: start < totalBytes ? start : null };
    const fd = fs.openSync(filePath, 'r');
    const buf = Buffer.alloc(len);
    try {
      fs.readSync(fd, buf, 0, len, start);
    } finally {
      fs.closeSync(fd);
    }
    const nextOffset = start + len < totalBytes ? start + len : null;
    return { data: buf.toString('utf8'), totalBytes, offset: start, nextOffset };
  } catch (_) {
    return { data: '', totalBytes: 0, offset: 0, nextOffset: null };
  }
}

function isPidAlive(pid) {
  if (!pid || !Number.isInteger(pid) || pid <= 1) return false;
  try { process.kill(pid, 0); return true; } catch (_) { return false; }
}

function loadPersistedJobs() {
  try {
    const files = fs.readdirSync(JOB_STORE_DIR).filter((f) => f.endsWith('.json') && !f.includes('.tmp.'));
    for (const f of files) {
      try {
        const meta = JSON.parse(fs.readFileSync(path.join(JOB_STORE_DIR, f), 'utf8'));
        if (!meta || !meta.id) continue;
        if (meta.status === 'running') {
          if (meta.pid && isPidAlive(meta.pid)) {
            meta.recoveredAlive = true;
          } else {
            meta.status = 'interrupted';
            meta.endedAt = meta.endedAt || Date.now();
            meta.error = meta.error || 'Server restarted before job completed.';
            writeFileAtomic(jobMetaPath(meta.id), JSON.stringify(meta, null, 2));
          }
        }
        jobs.set(meta.id, { ...meta, proc: null, timer: null });
      } catch (_) {}
    }
    if (jobs.size > 0) console.log(`[JOB] Loaded ${jobs.size} persisted job(s) from ${JOB_STORE_DIR}`);
  } catch (_) {}
}
loadPersistedJobs();

function emitJobEvent(jobId, evt) {
  const subs = jobSubscribers.get(jobId);
  if (!subs) return;
  for (const fn of Array.from(subs)) {
    try { fn(evt); } catch (_) {}
  }
}

function subscribeJob(jobId, fn) {
  if (!jobSubscribers.has(jobId)) jobSubscribers.set(jobId, new Set());
  jobSubscribers.get(jobId).add(fn);
  return () => {
    const s = jobSubscribers.get(jobId);
    if (s) {
      s.delete(fn);
      if (s.size === 0) jobSubscribers.delete(jobId);
    }
  };
}

function pruneJobs() {
  if (jobs.size <= MAX_STORED_JOBS) return;
  const entries = Array.from(jobs.entries())
    .filter(([, j]) => j.status !== 'running')
    .sort((a, b) => a[1].startedAt - b[1].startedAt);
  while (jobs.size > MAX_STORED_JOBS && entries.length) {
    const [id] = entries.shift();
    jobs.delete(id);
    for (const p of [jobMetaPath(id), jobStdoutPath(id), jobStderrPath(id)]) {
      try { if (fs.existsSync(p)) fs.unlinkSync(p); } catch (_) {}
    }
  }
}

function killProcessGroup(procOrPid, signal = 'SIGTERM') {
  const pid = typeof procOrPid === 'number' ? procOrPid : (procOrPid && procOrPid.pid);
  if (!pid || pid <= 1) return;
  try {
    process.kill(-pid, signal);
  } catch (_) {
    try { process.kill(pid, signal); } catch (__) {}
  }
}

function createSafeEnv(rootDir) {
  // Never expose AGENT_AUTH_TOKEN or host secrets to executed commands
  return {
    HOME: rootDir,
    PATH: process.env.PATH || '/usr/local/bin:/usr/bin:/bin',
    LANG: process.env.LANG || 'C.UTF-8',
    TERM: 'dumb',
    PYTHONUNBUFFERED: '1',
    NODE_NO_WARNINGS: '1',
    WORKSPACE_ROOT: rootDir
  };
}

function startCommandJob({ command, cwd, sessionRoot, sessionId = 'default', timeoutMs, jobId, onChunk = null }) {
  const id = jobId || `job_${crypto.randomBytes(6).toString('hex')}`;
  const effTimeout = Math.min(Math.max(Number(timeoutMs) || DEFAULT_TIMEOUT_MS, 1000), MAX_TIMEOUT_MS);

  const job = {
    id,
    sessionId,
    command: redactOutput(command),
    cwd: path.relative(sessionRoot, cwd) || '.',
    status: 'running',
    pid: null,
    exitCode: null,
    signal: null,
    timedOut: false,
    cancelled: false,
    truncated: false,
    error: null,
    stdoutBytes: 0,
    stderrBytes: 0,
    startedAt: Date.now(),
    endedAt: null,
    proc: null,
    timer: null
  };
  jobs.set(id, job);
  persistJobMeta(job);
  pruneJobs();

  const outStream = fs.createWriteStream(jobStdoutPath(id), { flags: 'a' });
  const errStream = fs.createWriteStream(jobStderrPath(id), { flags: 'a' });

  const donePromise = new Promise((resolve) => {
    let finished = false;
    const finalize = (extra = {}) => {
      if (finished) return;
      finished = true;
      if (job.timer) clearTimeout(job.timer);
      job.endedAt = Date.now();
      job.proc = null;
      Object.assign(job, extra);
      try { outStream.end(); } catch (_) {}
      try { errStream.end(); } catch (_) {}
      persistJobMeta(job);
      emitJobEvent(id, { event: 'done', data: publicJob(job) });
      resolve(job);
    };

    const proc = spawn('/bin/sh', ['-c', command], {
      cwd,
      env: createSafeEnv(sessionRoot),
      detached: true,
      stdio: ['ignore', 'pipe', 'pipe']
    });
    job.proc = proc;
    job.pid = proc.pid || null;
    persistJobMeta(job);

    job.timer = setTimeout(() => {
      job.timedOut = true;
      killProcessGroup(proc, 'SIGTERM');
      setTimeout(() => killProcessGroup(proc, 'SIGKILL'), 1500);
      const note = `\n[Command timed out after ${effTimeout}ms]\n`;
      try { errStream.write(note); } catch (_) {}
      job.stderrBytes += Buffer.byteLength(note, 'utf8');
      if (onChunk) onChunk({ type: 'stderr', data: note });
      emitJobEvent(id, { event: 'stderr', data: { jobId: id, data: note } });
    }, effTimeout);

    proc.stdout.on('data', (buf) => {
      if (job.stdoutBytes >= MAX_OUTPUT_BYTES) {
        job.truncated = true;
        return;
      }
      const slice = buf.slice(0, MAX_OUTPUT_BYTES - job.stdoutBytes);
      job.stdoutBytes += slice.length;
      const text = redactOutput(slice.toString('utf8'));
      try { outStream.write(text); } catch (_) {}
      if (onChunk) onChunk({ type: 'stdout', data: text });
      emitJobEvent(id, { event: 'stdout', data: { jobId: id, data: text } });
    });

    proc.stderr.on('data', (buf) => {
      if (job.stderrBytes >= MAX_OUTPUT_BYTES) {
        job.truncated = true;
        return;
      }
      const slice = buf.slice(0, MAX_OUTPUT_BYTES - job.stderrBytes);
      job.stderrBytes += slice.length;
      const text = redactOutput(slice.toString('utf8'));
      try { errStream.write(text); } catch (_) {}
      if (onChunk) onChunk({ type: 'stderr', data: text });
      emitJobEvent(id, { event: 'stderr', data: { jobId: id, data: text } });
    });

    proc.on('error', (err) => {
      const msg = redactOutput(err.message || String(err));
      job.error = msg;
      job.stderrBytes += Buffer.byteLength(msg, 'utf8');
      try { errStream.write(msg); } catch (_) {}
      if (onChunk) onChunk({ type: 'stderr', data: msg });
      emitJobEvent(id, { event: 'stderr', data: { jobId: id, data: msg } });
      finalize({ status: 'error', exitCode: -1 });
    });

    proc.on('close', (code, sig) => {
      const status = job.cancelled
        ? 'cancelled'
        : job.timedOut
          ? 'timeout'
          : (code === 0 ? 'completed' : 'failed');
      finalize({ status, exitCode: code, signal: sig });
    });
  });

  return { job, donePromise };
}

async function runCommandJob(opts) {
  const { donePromise } = startCommandJob(opts);
  return donePromise;
}

function publicJobSummary(j) {
  return {
    jobId: j.id,
    sessionId: j.sessionId || 'default',
    command: j.command,
    cwd: j.cwd || '.',
    status: j.status,
    pid: j.pid || null,
    exitCode: j.exitCode,
    signal: j.signal,
    timedOut: !!j.timedOut,
    cancelled: !!j.cancelled,
    truncated: !!j.truncated,
    error: j.error || null,
    stdoutBytes: j.stdoutBytes || 0,
    stderrBytes: j.stderrBytes || 0,
    durationMs: (j.endedAt || Date.now()) - j.startedAt,
    startedAt: new Date(j.startedAt).toISOString(),
    endedAt: j.endedAt ? new Date(j.endedAt).toISOString() : null
  };
}

function publicJob(j, { stdoutOffset = 0, stderrOffset = 0, maxBytes = 256 * 1024 } = {}) {
  const out = readLogSlice(jobStdoutPath(j.id), stdoutOffset, maxBytes);
  const err = readLogSlice(jobStderrPath(j.id), stderrOffset, maxBytes);
  return {
    ...publicJobSummary(j),
    stdout: out.data,
    stderr: err.data,
    stdoutTotalBytes: out.totalBytes,
    stderrTotalBytes: err.totalBytes,
    stdoutNextOffset: out.nextOffset,
    stderrNextOffset: err.nextOffset
  };
}

// ---------------------------------------------------------------------------
// Request Handler
// ---------------------------------------------------------------------------
async function handleRequest(req, res) {
  setCorsHeaders(req, res);
  if (req.method === 'OPTIONS') {
    res.writeHead(204);
    res.end();
    return;
  }

  const parsedUrl = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`);
  const pathname = parsedUrl.pathname;

  // Unauthenticated minimal health check (for Render healthCheckPath & wake pings)
  if (req.method === 'GET' && (pathname === '/health' || pathname === '/healthz')) {
    sendJson(res, 200, {
      ok: true,
      service: 'sub-zero-render-agent',
      version: '1.0.0',
      uptimeSec: Math.floor(process.uptime()),
      isRender: IS_RENDER,
      ephemeralFilesystem: IS_RENDER && !HAS_PERSISTENT_DISK
    });
    return;
  }

  const clientIp = (req.headers['x-forwarded-for'] || req.socket.remoteAddress || 'unknown').toString().split(',')[0].trim();
  if (!checkRateLimit(clientIp)) {
    sendJson(res, 429, { error: 'Rate limit exceeded. Slow down and retry.' });
    return;
  }

  if (!checkAuth(req)) {
    console.warn(`[AUTH] Rejected unauthorized ${req.method} ${pathname} from ${clientIp}`);
    sendJson(res, 401, { error: 'Unauthorized. Provide valid Authorization: Bearer <AGENT_AUTH_TOKEN>.' });
    return;
  }

  const sessionRoot = getSessionRoot(req);

  try {
    // --- Environment Info ---
    if (req.method === 'GET' && pathname === '/api/info') {
      let pyVer = 'missing';
      try {
        const { execFileSync } = require('child_process');
        pyVer = execFileSync('python3', ['--version'], { encoding: 'utf8', timeout: 3000, stdio: ['ignore', 'pipe', 'pipe'] }).trim() || 'missing';
      } catch (_) {}
      sendJson(res, 200, {
        ok: true,
        nodeVersion: process.version,
        pythonVersion: pyVer,
        platform: process.platform,
        arch: process.arch,
        workspaceRoot: sessionRoot,
        jobStoreDir: JOB_STORE_DIR,
        sessionIsolation: SESSION_ISOLATION,
        isRender: IS_RENDER,
        ephemeralFilesystem: IS_RENDER && !HAS_PERSISTENT_DISK,
        persistentNote: IS_RENDER && !HAS_PERSISTENT_DISK
          ? 'Files are stored on an ephemeral Render filesystem and reset on redeploy or sleep restart. Attach a Render Persistent Disk or commit work to git for permanence.'
          : 'Workspace filesystem ready.',
        llmProxyEnabled: ENABLE_LLM_PROXY,
        activeJobs: Array.from(jobs.values()).filter((j) => j.status === 'running').length,
        totalPersistedJobs: jobs.size
      });
      return;
    }

    const reqSessionId = String(req.headers['x-session-id'] || 'default').replace(/[^a-zA-Z0-9_-]/g, '_').slice(0, 48) || 'default';

    // --- List Persisted Jobs ---
    if (req.method === 'GET' && pathname === '/api/jobs') {
      const statusFilter = parsedUrl.searchParams.get('status') || '';
      const limit = Math.min(Math.max(Number(parsedUrl.searchParams.get('limit')) || 50, 1), 200);
      const list = Array.from(jobs.values())
        .filter((j) => !SESSION_ISOLATION || j.sessionId === reqSessionId)
        .filter((j) => !statusFilter || j.status === statusFilter)
        .sort((a, b) => (b.startedAt || 0) - (a.startedAt || 0))
        .slice(0, limit)
        .map(publicJobSummary);
      sendJson(res, 200, { ok: true, total: list.length, jobs: list });
      return;
    }

    // --- Start Detached Persistent Background Job (returns immediately!) ---
    if (req.method === 'POST' && pathname === '/api/jobs/start') {
      const body = await readJsonBody(req);
      const command = String(body.command || '').trim();
      if (!command) { sendJson(res, 400, { error: 'command is required.' }); return; }
      if (command.length > 20_000) { sendJson(res, 400, { error: 'command too long.' }); return; }
      const risk = inspectCommandRisk(command);
      if (risk.requiresApproval && !body.approved) {
        sendJson(res, 409, {
          error: 'Command requires explicit user approval before execution.',
          requiresApproval: true,
          reasons: risk.reasons,
          command: redactOutput(command)
        });
        return;
      }
      const cwd = resolveSafePath(sessionRoot, body.cwd || '.');
      if (!fs.existsSync(cwd) || !fs.statSync(cwd).isDirectory()) {
        sendJson(res, 400, { error: `Working directory does not exist: ${body.cwd || '.'}` });
        return;
      }
      const jobId = body.jobId && /^[a-zA-Z0-9_-]{4,48}$/.test(body.jobId)
        ? body.jobId
        : `job_${crypto.randomBytes(6).toString('hex')}`;
      const timeoutMs = Number(body.timeoutMs) || DEFAULT_TIMEOUT_MS;
      const { job } = startCommandJob({ command, cwd, sessionRoot, sessionId: reqSessionId, timeoutMs, jobId });
      sendJson(res, 202, { ok: true, ...publicJobSummary(job) });
      return;
    }

    // --- Cancel Job (works for live & PID-recovered jobs) ---
    const cancelMatch = pathname.match(/^\/api\/jobs\/([a-zA-Z0-9_-]+)\/cancel$/);
    if (req.method === 'POST' && cancelMatch) {
      const job = jobs.get(cancelMatch[1]);
      if (!job) { sendJson(res, 404, { error: 'Job not found.' }); return; }
      if (job.status === 'running') {
        job.cancelled = true;
        const target = job.proc || job.pid;
        if (target) {
          killProcessGroup(target, 'SIGTERM');
          setTimeout(() => killProcessGroup(target, 'SIGKILL'), 1500);
        }
        if (!job.proc && (!job.pid || !isPidAlive(job.pid))) {
          job.status = 'cancelled';
          job.endedAt = Date.now();
          persistJobMeta(job);
        } else {
          persistJobMeta(job);
        }
      }
      sendJson(res, 200, { ok: true, jobId: job.id, status: job.cancelled && job.status === 'running' ? 'cancelling' : job.status });
      return;
    }

    // --- Tail / Reconnect SSE Stream for a Persisted Job ---
    const streamMatch = pathname.match(/^\/api\/jobs\/([a-zA-Z0-9_-]+)\/stream$/);
    if (req.method === 'GET' && streamMatch) {
      const job = jobs.get(streamMatch[1]);
      if (!job) { sendJson(res, 404, { error: 'Job not found.' }); return; }
      const outOff = Math.max(0, Number(parsedUrl.searchParams.get('stdoutOffset')) || 0);
      const errOff = Math.max(0, Number(parsedUrl.searchParams.get('stderrOffset')) || 0);
      res.writeHead(200, {
        'Content-Type': 'text/event-stream; charset=utf-8',
        'Cache-Control': 'no-cache, no-transform',
        Connection: 'keep-alive',
        'X-Accel-Buffering': 'no'
      });
      const emit = (event, data) => {
        if (res.writableEnded) return;
        res.write(`event: ${event}\ndata: ${JSON.stringify(data)}\n\n`);
      };
      emit('start', publicJobSummary(job));
      const replayOut = readLogSlice(jobStdoutPath(job.id), outOff, Infinity);
      if (replayOut.data) emit('stdout', { jobId: job.id, data: replayOut.data });
      const replayErr = readLogSlice(jobStderrPath(job.id), errOff, Infinity);
      if (replayErr.data) emit('stderr', { jobId: job.id, data: replayErr.data });

      if (job.status !== 'running') {
        emit('done', publicJob(job));
        if (!res.writableEnded) res.end();
        return;
      }
      const unsub = subscribeJob(job.id, (evt) => {
        emit(evt.event, evt.data);
        if (evt.event === 'done') {
          unsub();
          if (!res.writableEnded) res.end();
        }
      });
      req.on('close', () => unsub());
      return;
    }

    // --- Retrieve Job (supports incremental ?stdoutOffset=&stderrOffset=&maxBytes=) ---
    const jobMatch = pathname.match(/^\/api\/jobs\/([a-zA-Z0-9_-]+)$/);
    if (req.method === 'GET' && jobMatch) {
      const job = jobs.get(jobMatch[1]);
      if (!job) { sendJson(res, 404, { error: 'Job not found.' }); return; }
      const stdoutOffset = Math.max(0, Number(parsedUrl.searchParams.get('stdoutOffset')) || 0);
      const stderrOffset = Math.max(0, Number(parsedUrl.searchParams.get('stderrOffset')) || 0);
      const rawMax = Number(parsedUrl.searchParams.get('maxBytes'));
      const maxBytes = Number.isFinite(rawMax) && rawMax > 0 ? rawMax : 256 * 1024;
      sendJson(res, 200, { ok: true, ...publicJob(job, { stdoutOffset, stderrOffset, maxBytes }) });
      return;
    }

    // --- Execute Command (JSON or SSE stream) ---
    if (req.method === 'POST' && (pathname === '/api/exec' || pathname === '/api/test')) {
      const body = await readJsonBody(req);
      const command = String(body.command || '').trim();
      if (!command) {
        sendJson(res, 400, { error: 'command is required.' });
        return;
      }
      if (command.length > 20_000) {
        sendJson(res, 400, { error: 'command too long.' });
        return;
      }

      const risk = inspectCommandRisk(command);
      if (risk.requiresApproval && !body.approved) {
        sendJson(res, 409, {
          error: 'Command requires explicit user approval before execution.',
          requiresApproval: true,
          reasons: risk.reasons,
          command: redactOutput(command)
        });
        return;
      }

      const cwd = resolveSafePath(sessionRoot, body.cwd || '.');
      if (!fs.existsSync(cwd) || !fs.statSync(cwd).isDirectory()) {
        sendJson(res, 400, { error: `Working directory does not exist: ${body.cwd || '.'}` });
        return;
      }

      const jobId = body.jobId && /^[a-zA-Z0-9_-]{4,48}$/.test(body.jobId)
        ? body.jobId
        : `job_${crypto.randomBytes(6).toString('hex')}`;
      const wantsStream = !!body.stream || /text\/event-stream/i.test(req.headers.accept || '');
      const timeoutMs = Number(body.timeoutMs) || DEFAULT_TIMEOUT_MS;

      console.log(`[EXEC] job=${jobId} len=${command.length} stream=${wantsStream} approved=${!!body.approved}`);

      if (wantsStream) {
        res.writeHead(200, {
          'Content-Type': 'text/event-stream; charset=utf-8',
          'Cache-Control': 'no-cache, no-transform',
          Connection: 'keep-alive',
          'X-Accel-Buffering': 'no'
        });
        const emit = (event, data) => {
          if (res.writableEnded) return;
          res.write(`event: ${event}\ndata: ${JSON.stringify(data)}\n\n`);
        };
        emit('start', { jobId, command: redactOutput(command), startedAt: new Date().toISOString() });

        req.on('close', () => {
          const active = jobs.get(jobId);
          // Only kill on client disconnect if caller asked for autoCancelOnDisconnect
          if (body.autoCancelOnDisconnect && active && active.status === 'running' && active.proc) {
            active.cancelled = true;
            killProcessGroup(active.proc, 'SIGTERM');
          }
        });

        const job = await runCommandJob({
          command,
          cwd,
          sessionRoot,
          sessionId: reqSessionId,
          timeoutMs,
          jobId,
          onChunk: (chunk) => emit(chunk.type, { jobId, data: chunk.data })
        });
        emit('done', publicJob(job));
        if (!res.writableEnded) res.end();
        return;
      }

      const job = await runCommandJob({ command, cwd, sessionRoot, sessionId: reqSessionId, timeoutMs, jobId });
      sendJson(res, 200, { ok: true, ...publicJob(job) });
      return;
    }

    // --- File System Operations (Strictly jailed to sessionRoot) ---
    if (req.method === 'POST' && pathname === '/api/fs/list') {
      const body = await readJsonBody(req);
      const target = resolveSafePath(sessionRoot, body.path || '.');
      if (!fs.existsSync(target)) {
        sendJson(res, 404, { error: 'Directory not found.' });
        return;
      }
      const stat = fs.statSync(target);
      if (!stat.isDirectory()) {
        sendJson(res, 400, { error: 'Target path is not a directory.' });
        return;
      }
      const entries = fs.readdirSync(target, { withFileTypes: true })
        .slice(0, 500)
        .map((d) => {
          let size = null;
          try {
            if (d.isFile()) size = fs.statSync(path.join(target, d.name)).size;
          } catch (_) {}
          return {
            name: d.name,
            path: path.relative(sessionRoot, path.join(target, d.name)) || '.',
            type: d.isDirectory() ? 'dir' : (d.isSymbolicLink() ? 'symlink' : 'file'),
            size
          };
        })
        .sort((a, b) => (a.type === b.type ? a.name.localeCompare(b.name) : (a.type === 'dir' ? -1 : 1)));
      sendJson(res, 200, { ok: true, path: path.relative(sessionRoot, target) || '.', entries });
      return;
    }

    if (req.method === 'POST' && pathname === '/api/fs/read') {
      const body = await readJsonBody(req);
      if (!body.path) {
        sendJson(res, 400, { error: 'path is required.' });
        return;
      }
      const target = resolveSafePath(sessionRoot, body.path);
      if (!fs.existsSync(target)) {
        sendJson(res, 404, { error: 'File not found.' });
        return;
      }
      const stat = fs.statSync(target);
      if (stat.isDirectory()) {
        sendJson(res, 400, { error: 'Cannot read a directory.' });
        return;
      }
      const maxRead = Math.min(Number(body.maxBytes) || 512 * 1024, 1024 * 1024);
      const buf = fs.readFileSync(target);
      const truncated = buf.length > maxRead;
      const content = buf.slice(0, maxRead).toString('utf8');
      sendJson(res, 200, {
        ok: true,
        path: path.relative(sessionRoot, target),
        size: buf.length,
        truncated,
        content
      });
      return;
    }

    if (req.method === 'POST' && pathname === '/api/fs/write') {
      const body = await readJsonBody(req);
      if (!body.path) {
        sendJson(res, 400, { error: 'path is required.' });
        return;
      }
      if (typeof body.content !== 'string') {
        sendJson(res, 400, { error: 'content (string) is required.' });
        return;
      }
      const target = resolveSafePath(sessionRoot, body.path);
      fs.mkdirSync(path.dirname(target), { recursive: true });
      fs.writeFileSync(target, body.content, 'utf8');
      const size = Buffer.byteLength(body.content, 'utf8');
      console.log(`[FS] write ${path.relative(sessionRoot, target)} (${size} bytes)`);
      sendJson(res, 200, { ok: true, path: path.relative(sessionRoot, target), size });
      return;
    }

    if (req.method === 'POST' && pathname === '/api/fs/mkdir') {
      const body = await readJsonBody(req);
      if (!body.path) {
        sendJson(res, 400, { error: 'path is required.' });
        return;
      }
      const target = resolveSafePath(sessionRoot, body.path);
      fs.mkdirSync(target, { recursive: true });
      sendJson(res, 200, { ok: true, path: path.relative(sessionRoot, target) });
      return;
    }

    if (req.method === 'POST' && pathname === '/api/fs/rename') {
      const body = await readJsonBody(req);
      if (!body.from || !body.to) {
        sendJson(res, 400, { error: 'from and to paths are required.' });
        return;
      }
      const src = resolveSafePath(sessionRoot, body.from);
      const dst = resolveSafePath(sessionRoot, body.to);
      if (!fs.existsSync(src)) {
        sendJson(res, 404, { error: 'Source file does not exist.' });
        return;
      }
      fs.mkdirSync(path.dirname(dst), { recursive: true });
      fs.renameSync(src, dst);
      sendJson(res, 200, { ok: true, from: path.relative(sessionRoot, src), to: path.relative(sessionRoot, dst) });
      return;
    }

    if (req.method === 'POST' && pathname === '/api/fs/delete') {
      const body = await readJsonBody(req);
      if (!body.path || body.path === '.' || body.path === '/') {
        sendJson(res, 400, { error: 'Refusing to delete workspace root.' });
        return;
      }
      if (!body.approved) {
        sendJson(res, 409, {
          error: 'File deletion requires explicit user approval.',
          requiresApproval: true,
          reasons: [`Delete ${body.path}`]
        });
        return;
      }
      const target = resolveSafePath(sessionRoot, body.path);
      if (!fs.existsSync(target)) {
        sendJson(res, 404, { error: 'Target does not exist.' });
        return;
      }
      fs.rmSync(target, { recursive: !!body.recursive, force: false });
      sendJson(res, 200, { ok: true, deleted: path.relative(sessionRoot, target) });
      return;
    }

    // --- Optional LLM Proxy (solves Numes.ai 403 cors_forbidden if browser sends Origin) ---
    if (req.method === 'POST' && pathname === '/api/llm/proxy') {
      if (!ENABLE_LLM_PROXY) {
        sendJson(res, 403, { error: 'LLM proxy disabled on this agent.' });
        return;
      }
      const body = await readJsonBody(req);
      const targetUrl = String(body.url || '').trim();
      let parsed;
      try {
        parsed = new URL(targetUrl);
      } catch (_) {
        sendJson(res, 400, { error: 'Invalid target URL.' });
        return;
      }
      if (parsed.protocol !== 'https:') {
        sendJson(res, 400, { error: 'LLM proxy only forwards to https:// endpoints.' });
        return;
      }
      // Block private/loopback/metadata SSRF targets
      if (/^(localhost|127\.|10\.|192\.168\.|169\.254\.|172\.(1[6-9]|2\d|3[01])\.|\[::1\])/i.test(parsed.hostname)) {
        sendJson(res, 403, { error: 'LLM proxy refuses private/loopback addresses.' });
        return;
      }

      const method = (body.method || 'POST').toUpperCase();
      if (method !== 'GET' && method !== 'POST') {
        sendJson(res, 400, { error: 'Only GET and POST are allowed.' });
        return;
      }

      const fwdHeaders = {};
      if (body.headers && typeof body.headers === 'object') {
        for (const [k, v] of Object.entries(body.headers)) {
          if (/^(authorization|content-type|accept|x-request-id|x-session-id|http-referer|x-title)$/i.test(k)) {
            fwdHeaders[k] = String(v);
          }
        }
      }

      const upstream = await fetch(parsed.toString(), {
        method,
        headers: fwdHeaders,
        body: method === 'POST' && body.body !== undefined
          ? (typeof body.body === 'string' ? body.body : JSON.stringify(body.body))
          : undefined
      });

      const ct = upstream.headers.get('content-type') || 'application/json';
      res.writeHead(upstream.status, {
        'Content-Type': ct,
        'Cache-Control': 'no-store',
        ...(upstream.headers.get('retry-after') ? { 'Retry-After': upstream.headers.get('retry-after') } : {})
      });
      if (upstream.body) {
        const reader = upstream.body.getReader();
        while (true) {
          const { value, done } = await reader.read();
          if (done) break;
          if (!res.writableEnded) res.write(value);
        }
      }
      if (!res.writableEnded) res.end();
      return;
    }

    sendJson(res, 404, { error: `Unknown endpoint: ${req.method} ${pathname}` });
  } catch (err) {
    const code = err && err.statusCode ? err.statusCode : 500;
    const msg = redactOutput(err && err.message ? err.message : 'Internal server error');
    sendJson(res, code, { error: msg });
  }
}

const server = http.createServer(handleRequest);
server.keepAliveTimeout = 65_000;
server.headersTimeout = 66_000;

server.listen(PORT, HOST, () => {
  console.log(`[READY] Sub Zero Render Agent listening on http://${HOST}:${PORT}`);
  console.log(`[INFO] Workspace root: ${REAL_WORKSPACE_ROOT}`);
  console.log(`[INFO] Auth: ${AUTH_TOKEN ? 'Bearer token enabled' : 'LOCAL UNAUTH MODE (dev only)'}`);
  console.log(`[INFO] Session isolation: ${SESSION_ISOLATION}`);
  if (IS_RENDER && !HAS_PERSISTENT_DISK) {
    console.warn('[WARN] Running on Render without persistent disk: workspace files reset on restart/redeploy.');
  }
});
