'use strict';
/**
 * Logger request/response API (CommonJS agar bisa dipakai server custom `src/index.js`
 * maupun route Next.js). State disimpan di globalThis sehingga dipakai bersama oleh
 * semua instance modul dalam satu proses.
 */
const { EventEmitter } = require('events');

const g = globalThis;
const S = g.__wudysoftApiLog || (g.__wudysoftApiLog = {
  bus: new EventEmitter(),
  ring: [],
  seq: 0,
  queue: [],
  since: Date.now(),
  counters: { total: 0, errors: 0, sumMs: 0, s2: 0, s3: 0, s4: 0, s5: 0 },
  timer: null,
  retryAt: 0,
});
S.bus.setMaxListeners(0);

const RING_MAX = 300;
const BODY_MAX = 2000;
const CHUNK_MAX = 4096;
const IGNORE = [/^\/api\/stats/, /^\/api\/live/, /^\/api\/socket/, /^\/api\/auth\/(session|csrf|_log|forgot-password|oauth-bridge)/];
const SENSITIVE = /(pass(word)?|token|secret|authorization|cookie|api[-_]?key|csrf|session|credential|set-cookie)/i;
const BINARY_CT = /^(image|audio|video|font)\/|application\/(octet-stream|pdf|zip|gzip|x-tar|vnd\.)/i;
const IS_SERVERLESS = Boolean(
  process.env.NETLIFY ||
  process.env.VERCEL ||
  process.env.AWS_LAMBDA_FUNCTION_NAME ||
  process.env.CF_PAGES ||
  process.env.FUNCTION_TARGET
);

const now = () => (typeof performance !== 'undefined' ? performance.now() : Date.now());

function delayRace(promise, ms) {
  let t;
  const timeout = new Promise((resolve) => {
    t = setTimeout(resolve, ms);
    if (t.unref) t.unref();
  });
  return Promise.race([
    Promise.resolve(promise).catch(() => {}),
    timeout,
  ]).finally(() => clearTimeout(t));
}

function toBuf(chunk, encoding) {
  if (chunk == null || typeof chunk === 'function') return null;
  if (Buffer.isBuffer(chunk)) return chunk;
  if (chunk instanceof Uint8Array) return Buffer.from(chunk.buffer, chunk.byteOffset, chunk.byteLength);
  if (chunk instanceof ArrayBuffer) return Buffer.from(chunk);
  if (typeof chunk === 'string') {
    const enc = typeof encoding === 'string' && Buffer.isEncoding(encoding) ? encoding : 'utf8';
    return Buffer.from(chunk, enc);
  }
  return Buffer.from(String(chunk), 'utf8');
}

/* ---------------- redaksi ---------------- */
function redact(value, depth = 0) {
  if (value == null) return value;
  if (typeof value === 'string') return value.length > 500 ? `${value.slice(0, 500)}…` : value;
  if (typeof value !== 'object') return value;
  if (depth > 4) return '[…]';
  if (Array.isArray(value)) return value.slice(0, 20).map((v) => redact(v, depth + 1));
  const out = {};
  let n = 0;
  for (const [k, v] of Object.entries(value)) {
    if (n++ > 40) { out['…'] = 'dipotong'; break; }
    out[k] = SENSITIVE.test(k) ? '[redacted]' : redact(v, depth + 1);
  }
  return out;
}

function redactHeaders(h) {
  const out = {};
  for (const [k, v] of Object.entries(h || {})) {
    if (v == null) continue;
    const val = Array.isArray(v) ? v.join(', ') : String(v);
    out[k.toLowerCase()] = SENSITIVE.test(k) ? '[redacted]' : val.length > 200 ? `${val.slice(0, 200)}…` : val;
  }
  return out;
}

function preview(body, contentType, totalBytes = 0) {
  if (BINARY_CT.test(contentType || '')) {
    const mime = String(contentType).split(';')[0].trim();
    const kb = totalBytes ? ` · ${(totalBytes / 1024).toFixed(1)} KB` : '';
    return `[binary ${mime}${kb}]`;
  }
  if (body == null || body === '') return '';
  let v = body;
  if (Buffer.isBuffer(v)) v = v.toString('utf8');
  if (typeof v === 'object') {
    try { return JSON.stringify(redact(v)).slice(0, BODY_MAX); } catch { return '[object]'; }
  }
  const s = String(v);
  if (/json/i.test(contentType || '') || /^\s*[\[{]/.test(s)) {
    try { return JSON.stringify(redact(JSON.parse(s))).slice(0, BODY_MAX); } catch { /* bukan JSON utuh */ }
  }
  return s.slice(0, BODY_MAX);
}

const ipOf = (req) => {
  const h = req?.headers || {};
  const raw =
    h['x-nf-client-connection-ip'] ||
    h['cf-connecting-ip'] ||
    h['true-client-ip'] ||
    h['x-vercel-forwarded-for'] ||
    h['x-forwarded-for'] ||
    h['x-real-ip'] ||
    req?.socket?.remoteAddress ||
    '';
  const ip = String(raw).split(',')[0].trim();
  if (!ip) return '127.0.0.1';
  return ip.startsWith('::ffff:') ? ip.slice(7) : ip;
};

function queryOf(req, url) {
  const i = url.indexOf('?');
  if (i < 0) return {};
  const o = {};
  try {
    new URLSearchParams(url.slice(i + 1)).forEach((v, k) => { o[k] = v; });
  } catch { /* query tidak valid */ }
  return redact(o);
}

/* ---------------- perekaman ---------------- */
function startLog(req, res, { fromOuter = false } = {}) {
  if (req.__wudysoftLog) return req.__wudysoftLog;
  const url = String(req.url || '');
  const path = url.split('?')[0];
  if (!path.startsWith('/api/') || IGNORE.some((r) => r.test(path))) {
    req.__wudysoftLog = { skip: true };
    return req.__wudysoftLog;
  }
  let doneFn;
  const done = new Promise((r) => { doneFn = r; });
  const ctx = {
    skip: false,
    fromOuter,
    inner: false,
    finished: false,
    done,
    doneFn,
    start: now(),
    url,
    path,
    size: 0,
    outer: [],
    got: 0,
    plain: [],
    plainGot: 0,
    plainSize: 0,
    hasPlain: false,
  };
  req.__wudysoftLog = ctx;

  const capture = (chunk, encoding) => {
    const b = toBuf(chunk, encoding);
    if (!b || !b.length) return;
    ctx.size += b.length;
    if (ctx.got < CHUNK_MAX) {
      const part = b.subarray(0, CHUNK_MAX - ctx.got);
      ctx.outer.push(part);
      ctx.got += part.length;
    }
  };
  const w = res.write;
  const e = res.end;
  res.write = function (chunk, encoding, ...rest) {
    capture(chunk, encoding);
    return w.call(this, chunk, encoding, ...rest);
  };
  res.end = function (chunk, encoding, ...rest) {
    capture(chunk, encoding);
    return e.call(this, chunk, encoding, ...rest);
  };
  res.once('finish', () => finish(req, res, ctx));
  res.once('close', () => {
    if (!ctx.finished) finish(req, res, ctx);
  });
  return ctx;
}

/** Lapisan dalam: menangkap body respons SEBELUM kompresi gzip dari server custom. */
function captureInner(res, ctx) {
  const take = (chunk, encoding) => {
    const b = toBuf(chunk, encoding);
    if (!b || !b.length) return;
    ctx.hasPlain = true;
    ctx.plainSize += b.length;
    if (ctx.plainGot < CHUNK_MAX) {
      const part = b.subarray(0, CHUNK_MAX - ctx.plainGot);
      ctx.plain.push(part);
      ctx.plainGot += part.length;
    }
  };
  const w = res.write;
  const e = res.end;
  res.write = function (chunk, encoding, ...rest) {
    take(chunk, encoding);
    return w.call(this, chunk, encoding, ...rest);
  };
  res.end = function (chunk, encoding, ...rest) {
    take(chunk, encoding);
    return e.call(this, chunk, encoding, ...rest);
  };
}

function finish(req, res, ctx) {
  if (ctx.finished) return;
  ctx.finished = true;
  const ms = Math.max(0, Math.round(now() - ctx.start));
  const status = Number(res.statusCode) || 200;
  const resCT = String((res.getHeader && res.getHeader('content-type')) || '');
  const reqCT = String((req.headers && req.headers['content-type']) || '');
  const encoded = res.getHeader && res.getHeader('content-encoding');
  const totalResBytes = ctx.plainSize || ctx.size;

  let resBody = '';
  if (BINARY_CT.test(resCT)) resBody = preview(null, resCT, totalResBytes);
  else if (ctx.hasPlain) resBody = preview(Buffer.concat(ctx.plain), resCT, totalResBytes);
  else if (!encoded && ctx.outer.length) resBody = preview(Buffer.concat(ctx.outer), resCT, totalResBytes);
  else if (encoded) resBody = '[terkompresi]';

  S.seq += 1;
  const ev = {
    id: `${Date.now().toString(36)}${S.seq}`,
    seq: S.seq,
    ts: Date.now(),
    method: req.method || 'GET',
    path: ctx.path,
    query: queryOf(req, ctx.url),
    status,
    ms,
    ip: ipOf(req),
    ua: String((req.headers && req.headers['user-agent']) || '').slice(0, 160),
    req: {
      bytes: Number((req.headers && req.headers['content-length']) || 0),
      contentType: reqCT,
      headers: redactHeaders(req.headers),
      body: preview(req.body, reqCT),
    },
    res: {
      bytes: totalResBytes,
      contentType: resCT,
      headers: redactHeaders(res.getHeaders ? res.getHeaders() : {}),
      body: resBody,
      truncated: totalResBytes > CHUNK_MAX,
    },
  };
  record(ev);
  if (ctx.doneFn) ctx.doneFn();
}

function record(ev) {
  S.ring.push(ev);
  if (S.ring.length > RING_MAX) S.ring.splice(0, S.ring.length - RING_MAX);
  const c = S.counters;
  c.total += 1;
  c.sumMs += ev.ms;
  if (ev.status >= 500) { c.s5 += 1; c.errors += 1; }
  else if (ev.status >= 400) { c.s4 += 1; c.errors += 1; }
  else if (ev.status >= 300) c.s3 += 1;
  else c.s2 += 1;
  S.bus.emit('log', ev);
  S.queue.push(ev);
  if (S.queue.length > 500) S.queue.splice(0, S.queue.length - 500);
  if (!S.timer) {
    S.timer = setInterval(flush, 2000);
    if (S.timer.unref) S.timer.unref();
  }
  setImmediate(() => { flush().catch(() => {}); });
}

/* ---------------- persistensi (opsional, batch) ---------------- */
function getModel() {
  const mongoose = require('mongoose');
  if (mongoose.models.ApiLog) return mongoose.models.ApiLog;
  const schema = new mongoose.Schema({
    eid: { type: String, index: true },
    path: { type: String, required: true, index: true },
    method: { type: String, required: true, default: 'GET' },
    statusCode: { type: Number, required: true, index: true },
    latencyMs: { type: Number, required: true },
    isSuccess: { type: Boolean, required: true, index: true },
    ip: { type: String, default: '127.0.0.1' },
    query: { type: String },
    ua: { type: String },
    reqBody: { type: String },
    resBody: { type: String },
    reqBytes: { type: Number },
    resBytes: { type: Number },
    contentType: { type: String },
    timestamp: { type: Date, default: Date.now, index: { expires: '7d' } },
  }, { timestamps: false });
  return mongoose.model('ApiLog', schema);
}

const toDoc = (e) => ({
  eid: e.id,
  path: e.path,
  method: e.method,
  statusCode: e.status,
  latencyMs: e.ms,
  isSuccess: e.status < 400,
  ip: e.ip,
  query: JSON.stringify(e.query),
  ua: e.ua,
  reqBody: e.req.body,
  resBody: e.res.body,
  reqBytes: e.req.bytes,
  resBytes: e.res.bytes,
  contentType: e.res.contentType,
  timestamp: new Date(e.ts),
});

let flushing = null;
function flush() {
  if (flushing) return flushing;
  if (!S.queue.length) return Promise.resolve();
  if (Date.now() < (S.retryAt || 0)) return Promise.resolve();
  flushing = (async () => {
    try {
      await require('./mongoose.cjs')();
      const batch = S.queue.splice(0, 200);
      if (!batch.length) return;
      try {
        await getModel().insertMany(batch.map(toDoc), { ordered: false });
      } catch (err) {
        if (!err || !err.insertedDocs) S.queue.unshift(...batch.slice(0, 100));
      }
    } catch {
      S.retryAt = Date.now() + 8000;
      if (S.queue.length > 500) S.queue.splice(0, S.queue.length - 500);
    } finally {
      flushing = null;
    }
  })();
  return flushing;
}

const pending = () => S.queue.slice();

/* ---------------- API publik ---------------- */
function withApiLog(handler) {
  if (typeof handler !== 'function') return handler;
  if (handler.__wudysoftLogged) return handler;

  const apiLogged = async function apiLogged(req, res) {
    const ctx = startLog(req, res, { fromOuter: false });
    if (!ctx.skip && ctx.fromOuter && !ctx.inner) {
      ctx.inner = true;
      captureInner(res, ctx);
    }
    try {
      return await handler(req, res);
    } catch (err) {
      console.error(`[API] Unhandled error on ${req?.method || 'GET'} ${req?.url || ''}:`, err);
      if (!res.headersSent && !res.writableEnded) {
        return res.status(500).json({
          ok: false,
          error: err?.message || 'Internal Server Error',
        });
      }
    } finally {
      if (!ctx.skip && ctx.done) {
        try {
          if (IS_SERVERLESS) {
            if (!ctx.finished) await delayRace(ctx.done, 350);
            if (S.queue.length && Date.now() >= (S.retryAt || 0)) {
              await delayRace(flush(), 800);
            }
          }
        } catch { /* log tidak boleh merusak respons */ }
      }
    }
  };
  apiLogged.__wudysoftLogged = true;
  return apiLogged;
}

const snapshot = (limit = 100) => S.ring.slice(-limit).reverse();
const since = (seq) => S.ring.filter((e) => e.seq > seq).reverse();
function counters() {
  const c = S.counters;
  return {
    startedAt: S.since,
    total: c.total,
    errors: c.errors,
    avgMs: c.total ? Math.round(c.sumMs / c.total) : 0,
    byClass: { '2xx': c.s2, '3xx': c.s3, '4xx': c.s4, '5xx': c.s5 },
    lastSeq: S.seq,
  };
}
function clearLogs() {
  S.ring.length = 0;
  S.queue.length = 0;
  Object.assign(S.counters, { total: 0, errors: 0, sumMs: 0, s2: 0, s3: 0, s4: 0, s5: 0 });
  S.since = Date.now();
}

module.exports = {
  bus: S.bus,
  startLog,
  withApiLog,
  snapshot,
  since,
  counters,
  clearLogs,
  getModel,
  flush,
  pending,
  redact,
};
