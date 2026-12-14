// Cluster SQLite of the Parent Supervisor (Cluster Durable Object).
//
// Mirrors Adapter 2's `cluster.sqlite` (global resourceVersion, cluster-scoped objects,
// supervisor state) and adds the durable facet outbox plus the indexed deadlines the
// on-demand `alarm()` is armed from. Every query the alarm path runs is answered from
// an index (no full table scans: DO SQLite bills rows read).

import type { Effects, FacetOp } from "./protocol";

/** First retry delay for undelivered facet operations and pending intents. */
export const RETRY_BASE_MS = 1_000;
/** Retry backoff ceiling. */
export const RETRY_MAX_MS = 60_000;

/** Retry delay after `failures` consecutive failures (1 s, 2 s, 4 s, ... up to 60 s). */
export function backoff(failures: number): number {
  const exp = Math.min(Math.max(failures - 1, 0), 16);
  return Math.min(RETRY_MAX_MS, RETRY_BASE_MS * 2 ** exp);
}

export function migrate(sql: SqlStorage): void {
  sql.exec(`
    CREATE TABLE IF NOT EXISTS meta_kv (
      key TEXT PRIMARY KEY,
      value INTEGER NOT NULL
    );
    INSERT OR IGNORE INTO meta_kv (key, value) VALUES ('rv', 0);
    CREATE TABLE IF NOT EXISTS objects (
      kind TEXT NOT NULL,
      namespace TEXT NOT NULL,
      name TEXT NOT NULL,
      json TEXT NOT NULL,
      rv INTEGER NOT NULL,
      expires_at INTEGER,
      PRIMARY KEY (kind, namespace, name)
    );
    CREATE INDEX IF NOT EXISTS objects_lease_expiry
      ON objects (expires_at) WHERE expires_at IS NOT NULL;
    CREATE TABLE IF NOT EXISTS supervisor_state (
      id INTEGER PRIMARY KEY CHECK (id = 1),
      json TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS pending_intents (
      seq INTEGER PRIMARY KEY,
      intent TEXT NOT NULL,
      state TEXT NOT NULL,
      attempts INTEGER NOT NULL,
      next_retry_at INTEGER NOT NULL
    );
    CREATE INDEX IF NOT EXISTS pending_intents_due
      ON pending_intents (state, next_retry_at);
    CREATE TABLE IF NOT EXISTS facets (
      ns TEXT PRIMARY KEY,
      alive INTEGER NOT NULL,
      abort_count INTEGER NOT NULL
    );
    CREATE INDEX IF NOT EXISTS facets_down ON facets (alive) WHERE alive = 0;
    CREATE TABLE IF NOT EXISTS outbox (
      seq INTEGER PRIMARY KEY AUTOINCREMENT,
      ns TEXT NOT NULL,
      op TEXT NOT NULL,
      -- A put's object JSON, kept as is: nesting it inside the op column would escape it again.
      row_json TEXT,
      attempts INTEGER NOT NULL DEFAULT 0,
      next_attempt_at INTEGER NOT NULL
    );
    CREATE INDEX IF NOT EXISTS outbox_due ON outbox (next_attempt_at);
    CREATE INDEX IF NOT EXISTS outbox_by_ns ON outbox (ns, seq);
  `);
  // Stores created before row_json existed gain the column (their rows keep the old form).
  const cols = sql.exec<{ name: string }>("PRAGMA table_info(outbox)").toArray();
  if (!cols.some((c) => c.name === "row_json")) {
    sql.exec("ALTER TABLE outbox ADD COLUMN row_json TEXT");
  }
}

export interface DurableSnapshot {
  rv: number;
  clusterObjects: string[];
  supervisorState: string | null;
  facets: { ns: string; alive: boolean; abort_count: number }[];
  pendingFacetOps: FacetOp[];
}

/** The stored form of one outbox entry. */
export type OutboxRow = {
  op: string;
  row_json: string | null;
};

/** Splits a put's object JSON out of the operation, so it is serialized only once. */
export function encodeOutboxOp(op: FacetOp): OutboxRow {
  if (op.op !== "put") {
    return { op: JSON.stringify(op), row_json: null };
  }
  const { json, ...meta } = op.row;
  return { op: JSON.stringify({ ...op, row: meta }), row_json: json };
}

export function decodeOutboxOp(r: OutboxRow): FacetOp {
  const op = JSON.parse(r.op) as FacetOp;
  if (op.op === "put") {
    // Entries written before row_json existed still carry the JSON inside `op`.
    return { ...op, row: { ...op.row, json: r.row_json ?? op.row.json } };
  }
  return op;
}

export function readSnapshot(sql: SqlStorage): DurableSnapshot {
  const rv = sql.exec<{ value: number }>("SELECT value FROM meta_kv WHERE key = 'rv'").one().value;
  const clusterObjects = sql
    .exec<{ json: string }>("SELECT json FROM objects ORDER BY kind, namespace, name")
    .toArray()
    .map((r) => r.json);
  const sup = sql
    .exec<{ json: string }>("SELECT json FROM supervisor_state WHERE id = 1")
    .toArray();
  const facets = sql
    .exec<{ ns: string; alive: number; abort_count: number }>(
      "SELECT ns, alive, abort_count FROM facets ORDER BY ns",
    )
    .toArray()
    .map((r) => ({ ns: r.ns, alive: r.alive !== 0, abort_count: r.abort_count }));
  const pendingFacetOps = sql
    .exec<OutboxRow>("SELECT op, row_json FROM outbox ORDER BY seq")
    .toArray()
    .map(decodeOutboxOp);
  return {
    rv,
    clusterObjects,
    supervisorState: sup[0]?.json ?? null,
    facets,
    pendingFacetOps,
  };
}

interface SupervisorStateJson {
  intents: unknown[];
}

/**
 * Commits one command's effects. Must run inside `transactionSync`: the cluster rows,
 * the supervisor state and the outbox entries land atomically (P1, P3).
 */
export function applyEffects(sql: SqlStorage, fx: Effects, now: number): void {
  if (fx.rv !== null) {
    sql.exec("UPDATE meta_kv SET value = ? WHERE key = 'rv'", fx.rv);
  }
  for (const op of fx.cluster_ops) {
    if (op.op === "put") {
      const r = op.row;
      sql.exec(
        `INSERT INTO objects (kind, namespace, name, json, rv, expires_at)
         VALUES (?, ?, ?, ?, ?, ?)
         ON CONFLICT(kind, namespace, name) DO UPDATE SET
           json = excluded.json, rv = excluded.rv, expires_at = excluded.expires_at`,
        r.kind,
        r.namespace,
        r.name,
        r.json,
        r.rv,
        r.expires_at,
      );
    } else {
      sql.exec(
        "DELETE FROM objects WHERE kind = ? AND namespace = ? AND name = ?",
        op.key.kind,
        op.key.namespace,
        op.key.name,
      );
    }
  }
  if (fx.supervisor_state !== null) {
    sql.exec(
      `INSERT INTO supervisor_state (id, json) VALUES (1, ?)
       ON CONFLICT(id) DO UPDATE SET json = excluded.json`,
      fx.supervisor_state,
    );
    const state = JSON.parse(fx.supervisor_state) as SupervisorStateJson;
    sql.exec("DELETE FROM pending_intents");
    state.intents.forEach((intent, seq) => {
      sql.exec(
        `INSERT INTO pending_intents (seq, intent, state, attempts, next_retry_at)
         VALUES (?, ?, 'pending', 0, ?)`,
        seq,
        JSON.stringify(intent),
        now + RETRY_BASE_MS,
      );
    });
  }
  if (fx.pending_intents === 0) {
    sql.exec("DELETE FROM pending_intents");
  }
  for (const op of fx.facet_ops) {
    // A facet's queue is delivered in order, so a new entry behind a backed-off head
    // waits for the head's retry time (served by the `(ns, seq)` index).
    const head = sql
      .exec<{ attempts: number; next_attempt_at: number }>(
        "SELECT attempts, next_attempt_at FROM outbox WHERE ns = ? ORDER BY seq LIMIT 1",
        op.ns,
      )
      .toArray()[0];
    const stored = encodeOutboxOp(op);
    sql.exec(
      "INSERT INTO outbox (ns, op, row_json, attempts, next_attempt_at) VALUES (?, ?, ?, ?, ?)",
      op.ns,
      stored.op,
      stored.row_json,
      head?.attempts ?? 0,
      Math.max(now, head?.next_attempt_at ?? now),
    );
    switch (op.op) {
      case "ensure":
        sql.exec("INSERT OR IGNORE INTO facets (ns, alive, abort_count) VALUES (?, 1, 0)", op.ns);
        break;
      case "abort":
        sql.exec(
          `INSERT INTO facets (ns, alive, abort_count) VALUES (?, 0, 1)
           ON CONFLICT(ns) DO UPDATE SET alive = 0, abort_count = abort_count + 1`,
          op.ns,
        );
        // The alarm probes the aborted facet (restart from its SQLite) shortly after.
        sql.exec(
          "INSERT OR IGNORE INTO meta_kv (key, value) VALUES ('facet_probe_at', ?)",
          now + RETRY_BASE_MS,
        );
        break;
      case "recover":
        sql.exec(
          `INSERT INTO facets (ns, alive, abort_count) VALUES (?, 1, 0)
           ON CONFLICT(ns) DO UPDATE SET alive = 1`,
          op.ns,
        );
        if (sql.exec("SELECT 1 FROM facets WHERE alive = 0 LIMIT 1").toArray().length === 0) {
          sql.exec("DELETE FROM meta_kv WHERE key IN ('facet_probe_at', 'facet_probe_failures')");
        }
        break;
      case "drop":
        sql.exec("DELETE FROM facets WHERE ns = ?", op.ns);
        break;
      default:
        break;
    }
  }
}

/** Pushes every still-pending intent's next retry back (after a failed replay). */
export function deferPendingIntents(sql: SqlStorage, now: number): void {
  const row = sql
    .exec<{ attempts: number | null }>("SELECT MAX(attempts) AS attempts FROM pending_intents")
    .one();
  const attempts = (row.attempts ?? 0) + 1;
  sql.exec(
    "UPDATE pending_intents SET attempts = ?, next_retry_at = ?",
    attempts,
    now + backoff(attempts),
  );
}

/**
 * Earliest deadline that needs the controllers, or `null` when nothing is pending:
 * - the next Node Lease expiry still in the future (the dead-man switch: every
 *   heartbeat pushes it back, so a healthy cluster never fires the alarm),
 * - the next retry of a pending Parent -> Child Facet intent,
 * - the next delivery attempt of an undelivered outbox entry.
 * Each MIN is answered from an index.
 */
function metaValue(sql: SqlStorage, key: string): number | null {
  return (
    sql.exec<{ value: number }>("SELECT value FROM meta_kv WHERE key = ?", key).toArray()[0]
      ?.value ?? null
  );
}

/**
 * After the alarm probed the aborted facets: none left clears the probe, otherwise the
 * next probe backs off (1 s, 2 s, ... 60 s).
 */
export function scheduleFacetProbe(sql: SqlStorage, now: number, stillDown: number): void {
  if (stillDown === 0) {
    sql.exec("DELETE FROM meta_kv WHERE key IN ('facet_probe_at', 'facet_probe_failures')");
    return;
  }
  const failures = (metaValue(sql, "facet_probe_failures") ?? 0) + 1;
  sql.exec(
    "INSERT OR REPLACE INTO meta_kv (key, value) VALUES ('facet_probe_failures', ?), ('facet_probe_at', ?)",
    failures,
    now + backoff(failures),
  );
}

/**
 * Records that the controllers have run at `now`: every Lease that had expired by then
 * has been handled (its Node marked NotReady), so it no longer arms the alarm.
 */
export function markLeasesSwept(sql: SqlStorage, now: number): void {
  sql.exec("INSERT OR REPLACE INTO meta_kv (key, value) VALUES ('lease_swept_at', ?)", now);
}

export function nextDeadline(sql: SqlStorage): number | null {
  // Leases that expired after the last controller run are still due (even if `now` is
  // already past them), so a request arriving between the expiry and the alarm firing
  // cannot disarm the dead-man switch.
  const swept =
    sql
      .exec<{ value: number }>("SELECT value FROM meta_kv WHERE key = 'lease_swept_at'")
      .toArray()[0]?.value ?? 0;
  const lease = sql
    .exec<{ t: number | null }>(
      "SELECT MIN(expires_at) AS t FROM objects WHERE expires_at IS NOT NULL AND expires_at >= ?",
      swept,
    )
    .one().t;
  const intent = sql
    .exec<{ t: number | null }>(
      "SELECT MIN(next_retry_at) AS t FROM pending_intents WHERE state = 'pending'",
    )
    .one().t;
  const outbox = sql
    .exec<{ t: number | null }>("SELECT MIN(next_attempt_at) AS t FROM outbox")
    .one().t;
  // An aborted facet is probed (and recovered) by the alarm, with backoff.
  const down = sql.exec("SELECT 1 FROM facets WHERE alive = 0 LIMIT 1").toArray().length > 0;
  const probe = down ? (metaValue(sql, "facet_probe_at") ?? 0) : null;
  const candidates = [
    // A Lease is valid while `now <= expiry`: the controllers must run just after it.
    lease === null ? null : lease + 1,
    intent,
    outbox,
    probe,
  ].filter((t): t is number => t !== null);
  return candidates.length === 0 ? null : Math.min(...candidates);
}
