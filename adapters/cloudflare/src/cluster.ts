// Parent Supervisor: the Cluster Durable Object.
//
// A thin shell around the coracle-wasm Parent Supervisor runtime. Kubernetes semantics
// (routing, authentication, NodeRestriction/RBAC, CAS, Watch causality, Finalizers,
// Lease expiry, scheduling, intents) all run inside the wasm binary; this class only
//
// 1. feeds requests and the clock into the runtime,
// 2. commits the returned effects to the Cluster SQLite and the durable facet outbox in
//    one `transactionSync` before answering (P1, P3),
// 3. delivers the outbox to the `ctx.facets` Child Facets in order, retrying with
//    backoff from an on-demand `alarm()` (P3),
// 4. streams Watch frames over chunked HTTP or hibernatable WebSockets (P2), and
// 5. arms exactly one `alarm()` at the earliest indexed deadline, or none at all
//    (dead-man switch for Node Leases; no empty re-arming).

import { DurableObject } from "cloudflare:workers";
import wasmModule from "../build/coracle_wasm.wasm";
import type { FacetRowOp, FacetStats, NamespaceFacet } from "./facet";
import { byteStringToBytes, toBase64, WasmGuest } from "./guest";
import type {
  Effects,
  FacetOp,
  HttpOutcome,
  ParentCommand,
  StreamFrames,
  WatchStreamSpec,
} from "./protocol";
import {
  applyEffects,
  backoff,
  decodeOutboxOp,
  deferFacetProbe,
  deferPendingIntents,
  dueFacetProbes,
  markLeasesSwept,
  migrate,
  nextDeadline,
  readSnapshot,
} from "./store";

const DEFAULT_MAX_BODY_BYTES = 3 * 1024 * 1024;
const BOOKMARK_INTERVAL_MS = 30_000;
/**
 * Live frames a chunked Watch client may leave unread before it is disconnected. The
 * initial list is not counted: it is served lazily, as the client reads.
 */
const MAX_UNREAD_FRAMES = 1024;
/**
 * Safety-net alarm armed before an outbox delivery starts: if the DO stops mid-delivery,
 * this alarm resumes it. A delivery that completes in time disarms it again.
 */
const OUTBOX_GRACE_MS = 1_000;
const OUTBOX_BATCH = 64;
const encoder = new TextEncoder();

/** Hibernatable WebSocket Watch attachment (survives DO eviction). */
interface WsAttachment {
  stream: number;
  spec: WatchStreamSpec;
  /** Absolute `timeoutSeconds` deadline (epoch ms), if any. */
  deadline: number | null;
  /**
   * When this client last received a resourceVersion: an event or a BOOKMARK (epoch ms).
   * Absent on a connection opened before this field existed, which survives a deploy.
   */
  rv_sent_at?: number;
}

interface ExecResult {
  http: HttpOutcome | null;
  frame: unknown;
  /** Namespaces whose facets this command queued operations for. */
  touched: string[];
}

interface ChunkedStream {
  kind: "chunked";
  /** The initial list, served one frame per read before any live frame. */
  initial: unknown[];
  next: number;
  /** Live frames committed after the Watch started, bounded by MAX_UNREAD_FRAMES. */
  live: Uint8Array[];
  /** No more frames: end the body once `live` is drained. */
  ended: boolean;
  wake: (() => void) | null;
  timers: ReturnType<typeof setTimeout>[];
  intervals: ReturnType<typeof setInterval>[];
}

type Stream = ChunkedStream | { kind: "ws"; ws: WebSocket };

/** Reads a request body, giving up (`null`) as soon as it grows past `max` bytes. */
async function readBodyLimited(request: Request, max: number): Promise<Uint8Array | null> {
  if (request.body === null) {
    return new Uint8Array(0);
  }
  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) {
      break;
    }
    total += value.byteLength;
    if (total > max) {
      await reader.cancel().catch(() => undefined);
      return null;
    }
    chunks.push(value);
  }
  const body = new Uint8Array(total);
  let at = 0;
  for (const c of chunks) {
    body.set(c, at);
    at += c.byteLength;
  }
  return body;
}

class ShellError extends Error {
  constructor(
    readonly status: number,
    message: string,
  ) {
    super(message);
  }
}

function statusBody(code: number, reason: string, message: string): Response {
  return Response.json(
    { kind: "Status", apiVersion: "v1", metadata: {}, status: "Failure", message, reason, code },
    { status: code },
  );
}

/** Constant-time string comparison for the admin token. */
function safeEqual(a: string, b: string): boolean {
  const x = encoder.encode(a);
  const y = encoder.encode(b);
  let diff = x.length ^ y.length;
  for (let i = 0; i < Math.max(x.length, y.length); i++) {
    diff |= (x[i] ?? 0) ^ (y[i] ?? 0);
  }
  return diff === 0;
}

export function adminAuthorized(env: Cloudflare.Env, request: Request): boolean {
  const configured = env.CORACLE_ADMIN_TOKEN;
  const presented = request.headers.get("x-coracle-admin");
  return Boolean(configured && presented !== null && safeEqual(configured, presented));
}

export class ClusterSupervisor extends DurableObject<Cloudflare.Env> {
  private readonly sql: SqlStorage;
  private guest: WasmGuest | null = null;
  private readonly streams = new Map<number, Stream>();
  private readonly deadlines = new Map<number, number>();
  private nextStream = 1;
  private readonly deliveries = new Map<string, Promise<void>>();
  /** Test hook: facets whose RPCs hang until released. */
  private readonly stalls = new Map<
    string,
    { promise: Promise<void>; release: () => void; waiting: number }
  >();
  /** Last known alarm time (`undefined` until read once from storage). */
  private alarmAt: number | null | undefined = undefined;

  constructor(ctx: DurableObjectState, env: Cloudflare.Env) {
    super(ctx, env);
    this.sql = ctx.storage.sql;
    migrate(this.sql);
    // An alarm the platform gave up on (after its retries) must not strand pending
    // work: any wake-up re-plans it from the durable deadlines.
    // Nothing may throw out of a `blockConcurrencyWhile()` callback: that resets the DO.
    void ctx.blockConcurrencyWhile(async () => {
      try {
        if ((await ctx.storage.getAlarm()) === null) {
          const at = this.plannedAlarm();
          if (at !== null) {
            await ctx.storage.setAlarm(at);
          }
        }
      } catch (e) {
        console.error(`coracle: could not restore the alarm: ${String(e)}`);
      }
    });
  }

  // -------------------------------------------------------------------------
  // Configuration (test hooks live in the DO's own KV)
  // -------------------------------------------------------------------------

  private controllers(): "auto" | "manual" {
    const mode = this.ctx.storage.kv.get<string>("controllers") ?? this.env.CORACLE_CONTROLLERS;
    return mode === "manual" ? "manual" : "auto";
  }

  /** Wall clock, or the deterministic test clock once one is configured. */
  private now(): number {
    return this.ctx.storage.kv.get<number>("manual_clock_ms") ?? Date.now();
  }

  // -------------------------------------------------------------------------
  // Runtime lifecycle
  // -------------------------------------------------------------------------

  private facet(ns: string): Fetcher<NamespaceFacet> {
    return this.ctx.facets.get<NamespaceFacet>(`ns-${ns}`, () => ({
      class: this.ctx.exports.NamespaceFacet,
    }));
  }

  /** Returns the live runtime, rebuilding it from the durable stores when needed. */
  private async runtime(): Promise<WasmGuest> {
    if (this.guest) {
      return this.guest;
    }
    // A failed rehydration (e.g. a facet `dump()` RPC failing) is caught inside the
    // callback and rethrown outside it: an exception escaping `blockConcurrencyWhile()`
    // resets the whole DO, which would skip `alarm()`'s own re-arming with backoff.
    const result = await this.ctx.blockConcurrencyWhile(
      async (): Promise<{ guest: WasmGuest } | { error: unknown }> => {
        try {
          return { guest: this.guest ?? (await this.rehydrate()) };
        } catch (error) {
          return { error };
        }
      },
    );
    if ("error" in result) {
      throw result.error;
    }
    return result.guest;
  }

  private async rehydrate(): Promise<WasmGuest> {
    this.alarmAt = await this.ctx.storage.getAlarm();
    const snap = readSnapshot(this.sql);
    const facets = [];
    for (const f of snap.facets) {
      this.assertReachable(f.ns);
      facets.push({ ...f, objects: await this.facet(f.ns).dump() });
    }
    // Hibernated WebSocket Watches resume only if they had seen every committed event;
    // otherwise the client must re-list (410), exactly like a pre-restart cursor.
    const restored: { stream: number; spec: WatchStreamSpec }[] = [];
    for (const ws of this.ctx.getWebSockets("watch")) {
      const att = ws.deserializeAttachment() as WsAttachment | null;
      if (!att) {
        continue;
      }
      if (att.spec.cursor < snap.rv) {
        this.sendGone(ws, att.spec.cursor, snap.rv);
        continue;
      }
      restored.push({ stream: att.stream, spec: att.spec });
      this.streams.set(att.stream, { kind: "ws", ws });
      if (att.deadline !== null) {
        this.deadlines.set(att.stream, att.deadline);
      }
      this.nextStream = Math.max(this.nextStream, att.stream + 1);
    }
    let roleBindings: unknown[] = [];
    if (this.env.CORACLE_ROLE_BINDINGS) {
      roleBindings = JSON.parse(this.env.CORACLE_ROLE_BINDINGS) as unknown[];
    }
    const guest = new WasmGuest(wasmModule);
    const resp = guest.parent({
      op: "init",
      now_ms: this.now(),
      tokens_csv: this.env.CORACLE_TOKENS ?? "",
      role_bindings: roleBindings,
      rv: snap.rv,
      cluster_objects: snap.clusterObjects,
      supervisor_state: snap.supervisorState,
      facets,
      pending_facet_ops: snap.pendingFacetOps,
      streams: restored,
    });
    if (resp.status === "error") {
      throw new ShellError(500, `parent runtime failed to start: ${resp.message}`);
    }
    this.guest = guest;
    this.commit(resp.effects);
    return guest;
  }

  /** Drops the runtime (a wasm trap, or a failed commit left memory ahead of disk). */
  private discardRuntime(): void {
    this.guest = null;
    for (const [id, s] of this.streams) {
      if (s.kind === "chunked") {
        this.closeStream(id);
      }
    }
  }

  /** Runs one command and commits its effects before returning. */
  private async exec(cmd: ParentCommand): Promise<ExecResult> {
    return this.execWith(await this.runtime(), cmd);
  }

  /** Synchronous: nothing else runs between the evaluation and its commit. */
  private execWith(guest: WasmGuest, cmd: ParentCommand): ExecResult {
    let resp: ReturnType<WasmGuest["parent"]>;
    try {
      resp = guest.parent(cmd);
    } catch (e) {
      this.discardRuntime();
      throw new ShellError(500, `parent runtime trapped: ${String(e)}`);
    }
    if (resp.status === "error") {
      throw new ShellError(resp.status_code, resp.message);
    }
    this.commit(resp.effects);
    return {
      http: resp.http,
      frame: resp.frame,
      touched: [...new Set(resp.effects.facet_ops.map((op) => op.ns))],
    };
  }

  private lastEffects: Effects | null = null;

  private commit(fx: Effects): void {
    const now = this.now();
    try {
      this.ctx.storage.transactionSync(() => applyEffects(this.sql, fx, now));
    } catch (e) {
      this.discardRuntime();
      throw new ShellError(500, `failed to persist effects: ${String(e)}`);
    }
    this.lastEffects = fx;
    // The alarm that covers what this commit made durable (a new Lease deadline, an
    // intent, undelivered outbox rows) must be durable with it: `setAlarm` is issued
    // with no await after `transactionSync`, so the DO's write coalescing commits both
    // atomically, before any RPC starts or the Parent can stop.
    const armed = this.armEarly(fx.facet_ops.length > 0);
    this.fanOut(fx.frames);
    for (const ns of new Set(fx.facet_ops.map((op) => op.ns))) {
      void this.deliver(ns, armed);
    }
  }

  /**
   * Moves the alarm earlier if the durable deadlines (or, while facet operations are
   * in flight, a short safety net) need it sooner. Never moves it later: the exact
   * re-plan is `rearm()`'s, once the in-flight work settled.
   */
  private armEarly(delivering: boolean): Promise<void> {
    const planned = this.plannedAlarm();
    const candidates = [planned, delivering ? Date.now() + OUTBOX_GRACE_MS : null].filter(
      (t): t is number => t !== null,
    );
    if (candidates.length === 0) {
      return Promise.resolve();
    }
    const at = Math.min(...candidates);
    if (this.alarmAt !== undefined && this.alarmAt !== null && this.alarmAt <= at) {
      return Promise.resolve();
    }
    this.alarmAt = at;
    return this.ctx.storage.setAlarm(at);
  }

  // -------------------------------------------------------------------------
  // Outbox delivery to the Child Facets (P3)
  // -------------------------------------------------------------------------

  /** Serializes deliveries per facet, so operations reach each facet in commit order. */
  private deliver(ns: string, armed?: Promise<void>): Promise<void> {
    const prev = this.deliveries.get(ns) ?? Promise.resolve();
    const next = prev
      .then(() => armed)
      .then(() => this.deliverNow(ns))
      .catch(() => undefined);
    this.deliveries.set(ns, next);
    return next;
  }

  private async deliverNow(ns: string): Promise<void> {
    for (;;) {
      const rows = this.sql
        .exec<{ seq: number; op: string; row_json: string | null; next_attempt_at: number }>(
          "SELECT seq, op, row_json, next_attempt_at FROM outbox WHERE ns = ? ORDER BY seq LIMIT ?",
          ns,
          OUTBOX_BATCH,
        )
        .toArray();
      // FIFO per facet: a head entry still backing off holds back everything behind it
      // (new writes included) until its retry time; the alarm resumes it then.
      const head = rows[0];
      if (head === undefined || head.next_attempt_at > this.now()) {
        return;
      }
      let i = 0;
      while (i < rows.length) {
        const first = rows[i];
        if (!first) {
          break;
        }
        const op = decodeOutboxOp(first);
        let lastSeq = first.seq;
        try {
          this.assertReachable(ns);
          await this.stalled(ns);
          if (op.op === "put" || op.op === "delete") {
            const batch: FacetRowOp[] = [];
            while (i < rows.length) {
              const r = rows[i];
              if (!r) {
                break;
              }
              const o = decodeOutboxOp(r);
              if (o.op === "put") {
                batch.push({ op: "put", row: o.row });
              } else if (o.op === "delete") {
                batch.push({ op: "delete", key: o.key });
              } else {
                break;
              }
              lastSeq = r.seq;
              i++;
            }
            await this.facet(ns).apply(batch);
          } else {
            await this.applyLifecycle(op);
            i++;
          }
        } catch {
          const attempts =
            this.sql
              .exec<{ a: number | null }>("SELECT MAX(attempts) AS a FROM outbox WHERE ns = ?", ns)
              .one().a ?? 0;
          this.sql.exec(
            "UPDATE outbox SET attempts = ?, next_attempt_at = ? WHERE ns = ?",
            attempts + 1,
            this.now() + backoff(attempts + 1),
            ns,
          );
          await this.rearm();
          return;
        }
        this.sql.exec("DELETE FROM outbox WHERE ns = ? AND seq <= ?", ns, lastSeq);
      }
    }
  }

  private async applyLifecycle(op: FacetOp): Promise<void> {
    const name = `ns-${op.ns}`;
    switch (op.op) {
      case "ensure":
      case "recover":
        await this.facet(op.ns).ensure();
        return;
      case "abort":
        // Discards the facet's memory (and wasm instance); its SQLite is preserved.
        this.ctx.facets.abort(name, new Error("coracle: facet abort()"));
        return;
      case "drop":
        this.ctx.facets.delete(name);
        return;
      default:
        return;
    }
  }

  /** Delivers every facet's due (or, with `force`, every) outbox entry. */
  private async deliverAll(force: boolean): Promise<void> {
    const due = this.sql
      .exec<{ ns: string }>(
        force
          ? "SELECT DISTINCT ns FROM outbox"
          : "SELECT DISTINCT ns FROM outbox WHERE next_attempt_at <= ?",
        ...(force ? [] : [this.now()]),
      )
      .toArray();
    if (force) {
      this.sql.exec("UPDATE outbox SET next_attempt_at = ?", this.now());
    }
    await Promise.all(due.map((r) => this.deliver(r.ns)));
  }

  // -------------------------------------------------------------------------
  // Controllers and the on-demand alarm
  // -------------------------------------------------------------------------

  /** Facet intent replay, Lease expiry -> NotReady, single-bind scheduling. */
  private async tick(): Promise<{ pending: number; touched: string[] }> {
    const now = this.now();
    const { touched } = await this.exec({ op: "tick", now_ms: now });
    markLeasesSwept(this.sql, now);
    const pending = this.lastEffects?.pending_intents ?? 0;
    if (pending > 0) {
      deferPendingIntents(this.sql, this.now());
    }
    return { pending, touched };
  }

  /**
   * `ctx.facets.abort()` is a restart, not an outage: the next `get()` starts the facet
   * again from its preserved SQLite. In `auto` mode the alarm probes every aborted
   * facet and, once it answers, recovers it in the runtime, which replays the intents
   * queued for it (P3). (`manual` mode leaves recovery to the test script, as Adapter 2
   * does, so Scenario 6 stays deterministic.)
   */
  private async restartAbortedFacets(): Promise<void> {
    // Only facets whose own probe is due; each backs off independently.
    for (const ns of dueFacetProbes(this.sql, this.now())) {
      try {
        this.assertReachable(ns);
        await this.facet(ns).ensure();
      } catch {
        deferFacetProbe(this.sql, ns, this.now());
        continue;
      }
      await this.exec({ op: "facet_recover", now_ms: this.now(), ns });
    }
  }

  /** Test hook: a stalled facet's RPCs hang (neither answer nor fail) until released. */
  private async stalled(ns: string): Promise<void> {
    const stall = this.stalls.get(ns);
    if (stall) {
      stall.waiting++;
      await stall.promise;
    }
  }

  /** Test hook: a partitioned facet's RPCs fail (simulated network/RPC failure). */
  private assertReachable(ns: string): void {
    if (this.ctx.storage.kv.get<boolean>(`partition:${ns}`)) {
      throw new Error(`facet ns-${ns} is partitioned`);
    }
  }

  /**
   * Arms exactly one alarm at the earliest deadline, or none (never an empty alarm).
   * Deadlines are in the runtime clock; the alarm is scheduled the same distance ahead
   * on the wall clock, so a deterministic test clock never fires stale alarms.
   */
  private async rearm(): Promise<void> {
    const wall = this.plannedAlarm();
    const current = await this.ctx.storage.getAlarm();
    if (wall === null) {
      this.alarmAt = null;
      if (current !== null) {
        await this.ctx.storage.deleteAlarm();
      }
      return;
    }
    this.alarmAt = wall;
    if (current !== wall) {
      await this.ctx.storage.setAlarm(wall);
    }
  }

  /** Wall-clock time of the earliest durable or in-memory deadline, or `null`. */
  private plannedAlarm(): number | null {
    const now = this.now();
    const candidates: number[] = [];
    if (this.controllers() === "auto") {
      const t = nextDeadline(this.sql);
      if (t !== null) {
        candidates.push(t);
      }
    } else {
      // Manual controllers: only undelivered outbox entries are retried automatically.
      const t = this.sql
        .exec<{ t: number | null }>("SELECT MIN(next_attempt_at) AS t FROM outbox")
        .one().t;
      if (t !== null) {
        candidates.push(t);
      }
    }
    for (const d of this.deadlines.values()) {
      candidates.push(d);
    }
    if (candidates.length === 0) {
      return null;
    }
    return Date.now() + Math.max(0, Math.min(...candidates) - now);
  }

  override async alarm(): Promise<void> {
    // The alarm being handled is spent; `rearm()` below plans the next one.
    this.alarmAt = null;
    try {
      await this.runAlarm();
      this.ctx.storage.kv.delete("alarm_failures");
    } catch (e) {
      // Never leave pending work to the platform's bounded retries: re-arm ourselves,
      // with backoff, for as long as the handler keeps failing.
      const failures = (this.ctx.storage.kv.get<number>("alarm_failures") ?? 0) + 1;
      this.ctx.storage.kv.put("alarm_failures", failures);
      this.alarmAt = Date.now() + backoff(failures);
      await this.ctx.storage.setAlarm(this.alarmAt);
      console.error(`coracle: alarm failed (${failures}): ${String(e)}`);
    }
  }

  private async runAlarm(): Promise<void> {
    await this.runtime();
    // Watches past their `timeoutSeconds` end before the controllers commit anything.
    this.closeExpiredStreams();
    if (this.controllers() === "auto") {
      await this.restartAbortedFacets();
      await this.tick();
    }
    await this.deliverAll(false);
    await this.rearm();
  }

  // -------------------------------------------------------------------------
  // Watch streams
  // -------------------------------------------------------------------------

  private sendGone(ws: WebSocket, requested: number, current: number): void {
    try {
      ws.send(
        JSON.stringify({
          type: "ERROR",
          object: {
            kind: "Status",
            apiVersion: "v1",
            metadata: {},
            status: "Failure",
            message: `too old resource version: ${requested} (${current})`,
            reason: "Expired",
            code: 410,
          },
        }),
      );
      ws.close(1000, "expired");
    } catch {
      // Already closed.
    }
  }

  private fanOut(all: StreamFrames[]): void {
    for (const sf of all) {
      const s = this.streams.get(sf.stream);
      if (!s) {
        continue;
      }
      for (const frame of sf.frames) {
        this.send(sf.stream, frame);
      }
      if (s.kind === "ws") {
        const att = s.ws.deserializeAttachment() as WsAttachment | null;
        if (att) {
          const now = this.now();
          let sentAt = att.rv_sent_at;
          if (sf.frames.length > 0) {
            sentAt = now;
          } else if (sf.in_scope && sentAt === undefined) {
            // Not on a commit elsewhere: it would decide when the first BOOKMARK is due.
            sentAt = now;
          } else if (
            sf.in_scope &&
            att.spec.allow_bookmarks &&
            sentAt !== undefined &&
            now - sentAt >= BOOKMARK_INTERVAL_MS
          ) {
            // The resourceVersion only moves on commits, so a periodic BOOKMARK needs no
            // timer or alarm (either would keep the DO from hibernating): a commit of the
            // watched kind and namespace that the selector filtered out sends it. Commits
            // elsewhere never do, so the frame's timing says nothing about them.
            this.sendBookmark(sf.stream);
            sentAt = now;
          }
          s.ws.serializeAttachment({
            ...att,
            spec: { ...att.spec, cursor: sf.cursor },
            rv_sent_at: sentAt,
          });
        }
      }
      if (sf.close) {
        this.closeStream(sf.stream);
      }
    }
  }

  private sendBookmark(id: number): void {
    const resp = this.guest?.parent({ op: "watch_bookmark", stream: id });
    if (resp?.status === "ok" && resp.frame !== null) {
      this.send(id, resp.frame);
    }
  }

  private closeExpiredStreams(): void {
    const now = this.now();
    for (const [id, deadline] of this.deadlines) {
      if (deadline <= now) {
        this.expireStream(id);
      }
    }
  }

  /**
   * `timeoutSeconds` ends the Watch at its deadline: frames a chunked client has not
   * read by then are dropped (it resumes from the last RV it saw).
   */
  private expireStream(id: number): void {
    const s = this.streams.get(id);
    if (s?.kind === "chunked") {
      s.initial = [];
      s.next = 0;
      s.live.length = 0;
    }
    this.closeStream(id);
  }

  private send(id: number, frame: unknown): void {
    const s = this.streams.get(id);
    if (!s) {
      return;
    }
    const deadline = this.deadlines.get(id);
    if (deadline !== undefined && deadline <= this.now()) {
      // Past `timeoutSeconds`: the Watch ends instead of carrying newer events.
      this.expireStream(id);
      return;
    }
    const text = JSON.stringify(frame);
    if (s.kind === "ws") {
      try {
        s.ws.send(text);
      } catch {
        this.closeStream(id);
      }
      return;
    }
    if (s.live.length >= MAX_UNREAD_FRAMES) {
      // A client that stopped reading cannot grow the DO's memory without bound. The
      // frames it already has queued are contiguous, so it resumes from the last one.
      this.closeStream(id);
      return;
    }
    s.live.push(encoder.encode(`${text}\n`));
    s.wake?.();
  }

  private closeStream(id: number): void {
    const s = this.streams.get(id);
    if (!s) {
      return;
    }
    this.streams.delete(id);
    this.deadlines.delete(id);
    if (s.kind === "chunked") {
      for (const t of s.timers) {
        clearTimeout(t);
      }
      for (const t of s.intervals) {
        clearInterval(t);
      }
      s.ended = true;
      s.wake?.();
    } else {
      try {
        s.ws.close(1000, "watch closed");
      } catch {
        // Already closed.
      }
    }
    if (this.guest) {
      try {
        const resp = this.guest.parent({ op: "watch_close", stream: id });
        if (resp.status === "ok") {
          this.commit(resp.effects);
        }
      } catch {
        this.discardRuntime();
      }
    }
  }

  private startWatch(
    request: Request,
    out: Extract<HttpOutcome, { kind: "watch" }>,
    now: number,
  ): Response {
    const deadline = out.timeout_secs === null ? null : now + out.timeout_secs * 1000;
    if (request.headers.get("upgrade")?.toLowerCase() === "websocket") {
      const pair = new WebSocketPair();
      const [client, server] = Object.values(pair) as [WebSocket, WebSocket];
      this.ctx.acceptWebSocket(server, ["watch"]);
      const att: WsAttachment = {
        stream: out.stream,
        spec: out.spec,
        deadline,
        rv_sent_at: now,
      };
      server.serializeAttachment(att);
      this.streams.set(out.stream, { kind: "ws", ws: server });
      if (deadline !== null) {
        this.deadlines.set(out.stream, deadline);
      }
      if (deadline !== null && deadline <= now) {
        // Already past `timeoutSeconds` (e.g. 0): the Watch ends without any frame.
        this.closeStream(out.stream);
      } else {
        for (const f of out.initial) {
          server.send(JSON.stringify(f));
        }
      }
      return new Response(null, { status: 101, webSocket: client });
    }
    // Already past `timeoutSeconds` (e.g. 0): the Watch ends without any frame.
    const expired = out.timeout_secs === 0;
    const stream: ChunkedStream = {
      kind: "chunked",
      initial: expired ? [] : out.initial,
      next: 0,
      live: [],
      ended: false,
      wake: null,
      timers: [],
      intervals: [],
    };
    this.streams.set(out.stream, stream);
    if (expired) {
      this.closeStream(out.stream);
    }
    const id = out.stream;
    const readable = new ReadableStream<Uint8Array>(
      {
        pull: async (controller) => {
          for (;;) {
            const deadline = this.deadlines.get(id);
            if (deadline !== undefined && deadline <= this.now()) {
              // Read after `timeoutSeconds`: nothing more is handed out.
              this.expireStream(id);
            }
            if (stream.next < stream.initial.length) {
              const f = stream.initial[stream.next];
              stream.initial[stream.next] = null;
              stream.next++;
              controller.enqueue(encoder.encode(`${JSON.stringify(f)}\n`));
              return;
            }
            const frame = stream.live.shift();
            if (frame) {
              controller.enqueue(frame);
              return;
            }
            if (stream.ended) {
              controller.close();
              return;
            }
            await new Promise<void>((resolve) => {
              stream.wake = resolve;
            });
            stream.wake = null;
          }
        },
        cancel: () => this.closeStream(id),
      },
      { highWaterMark: 0 },
    );
    if (expired) {
      return new Response(readable, { headers: { "content-type": "application/json" } });
    }
    if (out.timeout_secs !== null) {
      stream.timers.push(
        setTimeout(() => {
          this.expireStream(out.stream);
        }, out.timeout_secs * 1000),
      );
      // Also a deadline the alarm and every send check, should the timer run late.
      this.deadlines.set(out.stream, now + out.timeout_secs * 1000);
    }
    if (out.allow_bookmarks) {
      stream.intervals.push(setInterval(() => this.sendBookmark(out.stream), BOOKMARK_INTERVAL_MS));
    }
    return new Response(readable, { headers: { "content-type": "application/json" } });
  }

  override async webSocketMessage(): Promise<void> {
    // Watch is server -> client only; client messages are ignored.
  }

  override async webSocketClose(ws: WebSocket): Promise<void> {
    const att = ws.deserializeAttachment() as WsAttachment | null;
    if (att) {
      this.closeStream(att.stream);
    }
  }

  override async webSocketError(ws: WebSocket): Promise<void> {
    await this.webSocketClose(ws);
  }

  // -------------------------------------------------------------------------
  // HTTP
  // -------------------------------------------------------------------------

  override async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    try {
      if (url.pathname.startsWith("/_coracle/admin/")) {
        return await this.admin(request, url);
      }
      return await this.api(request, url);
    } catch (e) {
      if (e instanceof ShellError) {
        return statusBody(e.status, e.status === 500 ? "InternalError" : "Invalid", e.message);
      }
      return statusBody(500, "InternalError", String(e));
    }
  }

  private async api(request: Request, url: URL): Promise<Response> {
    const maxBody = Number(this.env.CORACLE_MAX_BODY_BYTES ?? DEFAULT_MAX_BODY_BYTES);
    const declared = Number(request.headers.get("content-length") ?? "0");
    if (declared > maxBody) {
      return statusBody(413, "RequestEntityTooLarge", "request body is too large");
    }
    const body = await readBodyLimited(request, maxBody);
    if (body === null) {
      return statusBody(413, "RequestEntityTooLarge", "request body is too large");
    }
    const auth = request.headers.get("authorization");
    // Rehydration restores hibernated Watch ids first, so a new id never reuses one.
    const guest = await this.runtime();
    // From here, id allocation, evaluation, commit and Watch registration run in one
    // synchronous step: no other request can commit (and fan frames out) in between.
    const now = this.now();
    const stream = this.nextStream++;
    const { http, touched } = this.execWith(guest, {
      op: "http",
      now_ms: now,
      method: request.method.toUpperCase(),
      path: url.pathname,
      query: url.search.length > 1 ? url.search.slice(1) : null,
      authorization_b64: auth === null ? null : toBase64(byteStringToBytes(auth)),
      content_type: request.headers.get("content-type"),
      body_b64: toBase64(body),
      stream,
    });
    if (!http) {
      throw new ShellError(500, "parent runtime returned no HTTP outcome");
    }
    // The runtime registered the Watch inside `exec`: register it here too before any
    // await, so frames committed by concurrent requests follow the initial list.
    const watch = http.kind === "watch" ? this.startWatch(request, http, now) : null;
    const mutating = !["GET", "HEAD", "OPTIONS"].includes(request.method.toUpperCase());
    const mine = new Set(touched);
    if (mutating && http.kind === "json" && http.status < 400 && this.controllers() === "auto") {
      for (const ns of (await this.tick()).touched) {
        mine.add(ns);
      }
    }
    // Wait only for this request's own facets: a slow facet elsewhere must not hold
    // back answers the Parent has already committed.
    await Promise.all([...mine].map((ns) => this.deliveries.get(ns)));
    await this.rearm();
    switch (http.kind) {
      case "json":
        return new Response(JSON.stringify(http.body), {
          status: http.status,
          headers: { "content-type": "application/json" },
        });
      case "text":
        return new Response(http.body, {
          status: http.status,
          headers: { "content-type": "text/plain; charset=utf-8" },
        });
      case "not_allowed":
        return new Response(JSON.stringify(http.body), {
          status: 405,
          headers: { "content-type": "application/json", allow: http.allow },
        });
      case "watch":
        return watch as Response;
      default:
        throw new ShellError(500, "unknown HTTP outcome");
    }
  }

  // -------------------------------------------------------------------------
  // Test-only admin API (fault injection, deterministic clock and controllers)
  // -------------------------------------------------------------------------

  private async admin(request: Request, url: URL): Promise<Response> {
    if (!adminAuthorized(this.env, request)) {
      return statusBody(404, "NotFound", "the server could not find the requested resource");
    }
    const parts = url.pathname.slice("/_coracle/admin/".length).split("/");
    const post = request.method === "POST";
    const [head, ns, action] = parts;
    if (post && head === "config") {
      const cfg = (await request.json()) as { controllers?: string; clock_ms?: number };
      if (cfg.controllers === "auto" || cfg.controllers === "manual") {
        this.ctx.storage.kv.put("controllers", cfg.controllers);
      }
      if (typeof cfg.clock_ms === "number") {
        this.ctx.storage.kv.put("manual_clock_ms", cfg.clock_ms);
      }
      await this.rearm();
      return Response.json(await this.state());
    }
    if (post && head === "clock" && ns === "advance") {
      const ms = Number(url.searchParams.get("ms") ?? "0");
      const cur = this.ctx.storage.kv.get<number>("manual_clock_ms");
      if (cur === undefined || !Number.isSafeInteger(ms) || ms < 0) {
        return statusBody(400, "BadRequest", "manual clock is not configured");
      }
      // Moving the clock does not re-plan the alarm: an alarm armed for a deadline the
      // clock has now passed stays armed, exactly as a real alarm would have fired then.
      this.ctx.storage.kv.put("manual_clock_ms", cur + ms);
      return Response.json({ now: cur + ms });
    }
    if (post && head === "tick") {
      const { pending } = await this.tick();
      await Promise.all(this.deliveries.values());
      await this.rearm();
      return Response.json({ pending_intents: pending });
    }
    if (post && head === "alarm") {
      await this.alarm();
      return Response.json(await this.state());
    }
    if (post && head === "flush") {
      await this.deliverAll(true);
      await this.rearm();
      return Response.json(await this.state());
    }
    if (post && head === "restart") {
      this.discardRuntime();
      return Response.json({ restarted: true });
    }
    if (head === "state") {
      return Response.json(await this.state());
    }
    if (head === "facets" && ns && /^[a-z0-9]([-a-z0-9]*[a-z0-9])?$/.test(ns)) {
      if (post && (action === "abort" || action === "recover")) {
        await this.exec({
          op: action === "abort" ? "facet_abort" : "facet_recover",
          now_ms: this.now(),
          ns,
        });
        await Promise.all(this.deliveries.values());
        await this.rearm();
        return Response.json(await this.state());
      }
      if (post && action === "stall") {
        const on = url.searchParams.get("on") === "true";
        if (on && !this.stalls.has(ns)) {
          let release = () => {};
          const promise = new Promise<void>((r) => {
            release = r;
          });
          this.stalls.set(ns, { promise, release, waiting: 0 });
        } else if (!on) {
          this.stalls.get(ns)?.release();
          this.stalls.delete(ns);
        }
        return Response.json({ stalled: on });
      }
      if (post && action === "partition") {
        const on = url.searchParams.get("on") === "true";
        if (on) {
          this.ctx.storage.kv.put(`partition:${ns}`, true);
        } else {
          this.ctx.storage.kv.delete(`partition:${ns}`);
        }
        return Response.json({ partitioned: on });
      }
      if (!post && action === "stats") {
        const stats: FacetStats = await this.facet(ns).stats();
        return Response.json(stats);
      }
      if (!post && action === "rows") {
        return Response.json(await this.facet(ns).dump());
      }
    }
    return statusBody(404, "NotFound", "unknown admin endpoint");
  }

  private async state(): Promise<Record<string, unknown>> {
    const one = (q: string) => this.sql.exec<{ n: number }>(q).one().n;
    return {
      rv: this.sql.exec<{ value: number }>("SELECT value FROM meta_kv WHERE key = 'rv'").one()
        .value,
      outbox: one("SELECT COUNT(*) AS n FROM outbox"),
      pending_intents: one("SELECT COUNT(*) AS n FROM pending_intents"),
      facets: this.sql.exec("SELECT ns, alive, abort_count FROM facets ORDER BY ns").toArray(),
      alarm: await this.ctx.storage.getAlarm(),
      next_deadline: nextDeadline(this.sql),
      controllers: this.controllers(),
      now: this.now(),
      streams: this.streams.size,
      stalled_rpcs: [...this.stalls.values()].reduce((n, s) => n + s.waiting, 0),
    };
  }
}
