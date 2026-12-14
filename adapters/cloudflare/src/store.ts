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
      abort_count INTEGER NOT NULL,
      -- An aborted facet's own next restart probe, and its failed probes so far.
      probe_at INTEGER,
      probe_failures INTEGER NOT NULL DEFAULT 0
    );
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
  for (const [col, def] of [
    ["probe_at", "INTEGER"],
    ["probe_failures", "INTEGER NOT NULL DEFAULT 0"],
  ] as const) {
    const have = sql.exec<{ name: string }>("PRAGMA table_info(facets)").toArray();
    if (!have.some((c) => c.name === col)) {
      sql.exec(`ALTER TABLE facets ADD COLUMN ${col} ${def}`);
    }
  }
  // Facets aborted under the old schema kept one shared probe time in meta_kv: give
  // each of them that time (or "due now"), so the alarm still covers them.
  sql.exec(
    `UPDATE facets SET probe_at = COALESCE(
       (SELECT value FROM meta_kv WHERE key = 'facet_probe_at'), 0)
     WHERE alive = 0 AND probe_at IS NULL`,
  );
  sql.exec("DELETE FROM meta_kv WHERE key IN ('facet_probe_at', 'facet_probe_failures')");
  sql.exec("DROP INDEX IF EXISTS facets_down");
  sql.exec("CREATE INDEX IF NOT EXISTS facets_probe ON facets (probe_at) WHERE alive = 0");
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
        // The alarm probes the aborted facet (restart from its SQLite) 1 s later, with
        // its own backoff from there.
        sql.exec(
          `INSERT INTO facets (ns, alive, abort_count, probe_at, probe_failures)
           VALUES (?, 0, 1, ?, 0)
           ON CONFLICT(ns) DO UPDATE SET alive = 0, abort_count = abort_count + 1,
             probe_at = excluded.probe_at, probe_failures = 0`,
          op.ns,
          now + RETRY_BASE_MS,
        );
        break;
      case "recover":
        sql.exec(
          `INSERT INTO facets (ns, alive, abort_count) VALUES (?, 1, 0)
           ON CONFLICT(ns) DO UPDATE SET alive = 1, probe_at = NULL, probe_failures = 0`,
          op.ns,
        );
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
/** Aborted facets whose restart probe is due (served by the `facets_probe` index). */
export function dueFacetProbes(sql: SqlStorage, now: number): string[] {
  return sql
    .exec<{ ns: string }>(
      "SELECT ns FROM facets WHERE alive = 0 AND probe_at <= ? ORDER BY ns",
      now,
    )
    .toArray()
    .map((r) => r.ns);
}

/** A facet's probe failed: its next one backs off (1 s, 2 s, 4 s, ... 60 s). */
export function deferFacetProbe(sql: SqlStorage, ns: string, now: number): void {
  const failures =
    (sql.exec<{ n: number }>("SELECT probe_failures AS n FROM facets WHERE ns = ?", ns).toArray()[0]
      ?.n ?? 0) + 1;
  sql.exec(
    "UPDATE facets SET probe_failures = ?, probe_at = ? WHERE ns = ?",
    failures,
    // The first probe already waited 1 s: failures continue the doubling from there.
    now + backoff(failures + 1),
    ns,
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
  // Each aborted facet is probed (and recovered) by the alarm on its own backoff.
  const probe = sql
    .exec<{ t: number | null }>("SELECT MIN(probe_at) AS t FROM facets WHERE alive = 0")
    .one().t;
  const candidates = [
    // A Lease is valid while `now <= expiry`: the controllers must run just after it.
    lease === null ? null : lease + 1,
    intent,
    outbox,
    probe,
  ].filter((t): t is number => t !== null);
  return candidates.length === 0 ? null : Math.min(...candidates);
}
