/**
 * Sumber data Live Stats (server-only). MongoDB adalah sumber kebenaran; memori proses hanya
 * menambah event yang belum sempat tersimpan.
 */
import connectMongo from "@/lib/mongoose";
import ApiLog from "@/models/ApiLog";
import logger from "@/lib/apiLogger.cjs";

function withTimeout(p, ms = 3000) {
  let t;
  const guarded = Promise.resolve(p);
  const timer = new Promise((_, rej) => {
    t = setTimeout(() => rej(new Error("timeout")), ms);
    if (t.unref) t.unref();
  });
  return Promise.race([guarded, timer]).finally(() => {
    clearTimeout(t);
    guarded.catch(() => {});
  });
}

const safeJson = (s) => { try { return s ? JSON.parse(s) : {}; } catch { return {}; } };

export function rowToEvent(l) {
  const tsVal = l.timestamp ? new Date(l.timestamp).getTime() : Date.now();
  return {
    id: l.eid || String(l._id),
    seq: 0,
    ts: Number.isFinite(tsVal) ? tsVal : Date.now(),
    method: l.method || "GET",
    path: l.path || "/",
    query: safeJson(l.query),
    status: Number(l.statusCode) || 200,
    ms: Number(l.latencyMs) || 0,
    ip: l.ip || "127.0.0.1",
    ua: l.ua || "",
    req: { bytes: l.reqBytes || 0, contentType: "", headers: {}, body: l.reqBody || "" },
    res: { bytes: l.resBytes || 0, contentType: l.contentType || "", headers: {}, body: l.resBody || "", truncated: false },
  };
}

function merge(lists, limit) {
  const seen = new Map();
  for (const list of lists) for (const e of list) if (!seen.has(e.id)) seen.set(e.id, e);
  return [...seen.values()].sort((a, b) => b.ts - a.ts).slice(0, limit);
}

let cache = { at: 0, value: null };

export async function dbCounters() {
  if (cache.value && Date.now() - cache.at < 4000) return cache.value;
  const rows = await withTimeout(
    ApiLog.aggregate([
      { $group: { _id: { $floor: { $divide: ["$statusCode", 100] } }, n: { $sum: 1 }, ms: { $sum: "$latencyMs" } } },
    ])
  );
  const by = { "2xx": 0, "3xx": 0, "4xx": 0, "5xx": 0 };
  let total = 0, sumMs = 0;
  for (const r of rows) {
    total += r.n; sumMs += r.ms;
    if (by[`${r._id}xx`] !== undefined) by[`${r._id}xx`] += r.n;
  }
  const value = { total, sumMs, byClass: by };
  cache = { at: Date.now(), value };
  return value;
}

export const invalidateCounters = () => { cache = { at: 0, value: null }; };

export async function liveSnapshot({ after = 0, limit = 150 } = {}) {
  const mem = after ? logger.snapshot(300).filter((e) => e.ts >= after) : logger.snapshot(limit);
  const unsaved = logger.pending().filter((e) => !after || e.ts >= after);
  let dbEvents = [];
  let source = "memory";
  let counters = logger.counters();

  try {
    await withTimeout(connectMongo(), 3000);
    const q = after ? { timestamp: { $gte: new Date(after) } } : {};
    const rows = await withTimeout(ApiLog.find(q).sort({ timestamp: -1 }).limit(after ? 300 : limit).lean());
    dbEvents = rows.map(rowToEvent);
    const agg = await dbCounters();

    const queued = unsaved.filter((e) => !dbEvents.some((d) => d.id === e.id));
    let total = agg.total, sumMs = agg.sumMs;
    const by = { ...agg.byClass };
    for (const e of queued) {
      total += 1; sumMs += e.ms;
      const k = `${Math.floor(e.status / 100)}xx`;
      if (by[k] !== undefined) by[k] += 1;
    }
    counters = {
      source: "db",
      windowLabel: "7 hari terakhir",
      total,
      errors: by["4xx"] + by["5xx"],
      avgMs: total ? Math.round(sumMs / total) : 0,
      byClass: by,
      lastSeq: logger.counters().lastSeq,
    };
    source = "db";
  } catch {
    counters = { ...logger.counters(), source: "memory", windowLabel: "sejak instance menyala" };
  }

  const events = merge([dbEvents, mem, unsaved], after ? 300 : limit);
  return { events, counters, source };
}
