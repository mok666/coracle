// Child Namespace Facet: one `ctx.facets` Durable Object per Kubernetes Namespace.
//
// Symmetric to Adapter 2's wasmtime Child Facet (`facets/ns-<name>.sqlite`): an isolated
// instance of the same coracle-wasm binary validates every write before it reaches the
// facet's own, independent SQLite database. `ctx.facets.abort()` discards this object's
// memory (including the wasm instance and its `eval_count`) while the SQLite survives;
// `ctx.facets.delete()` removes both.

import { DurableObject } from "cloudflare:workers";
import wasmModule from "../build/coracle_wasm.wasm";
import { WasmGuest } from "./guest";
import type { Row, RowKey } from "./protocol";

/** Row operation delivered by the Parent Supervisor's outbox, in commit order. */
export type FacetRowOp = { op: "put"; row: Row } | { op: "delete"; key: RowKey };

export interface FacetStats {
  /** Wall-clock time this instance started (changes after `abort()`). */
  booted_at: number;
  /** Guest evaluations in this instance's linear memory (0 after `abort()`). */
  eval_count: number;
  rows: number;
}

export class NamespaceFacet extends DurableObject<Cloudflare.Env> {
  private readonly bootedAt = Date.now();
  private guestInstance: WasmGuest | null = null;

  constructor(ctx: DurableObjectState, env: Cloudflare.Env) {
    super(ctx, env);
    ctx.storage.sql.exec(
      `CREATE TABLE IF NOT EXISTS objects (
         kind TEXT NOT NULL,
         namespace TEXT NOT NULL,
         name TEXT NOT NULL,
         json TEXT NOT NULL,
         rv INTEGER NOT NULL,
         PRIMARY KEY (kind, namespace, name)
       )`,
    );
  }

  private guest(): WasmGuest {
    this.guestInstance ??= new WasmGuest(wasmModule);
    return this.guestInstance;
  }

  /** `ctx.facets.get()` liveness probe: starts the facet without touching its guest. */
  ensure(): { booted_at: number } {
    return { booted_at: this.bootedAt };
  }

  /**
   * Applies an ordered batch idempotently (P3): a replayed batch converges to the same
   * rows, and a put never moves a row back to an older resourceVersion.
   */
  apply(ops: FacetRowOp[]): number {
    const sql = this.ctx.storage.sql;
    for (const op of ops) {
      if (op.op === "delete") {
        sql.exec(
          "DELETE FROM objects WHERE kind = ? AND namespace = ? AND name = ?",
          op.key.kind,
          op.key.namespace,
          op.key.name,
        );
        continue;
      }
      const verdict = this.guest().facet({
        op: "validate_and_check_cas",
        object: JSON.parse(op.row.json),
        expected_rv: null,
        current_rv: null,
      });
      if (verdict.status !== "ok") {
        throw new Error(`facet guest rejected ${op.row.kind}/${op.row.name}`);
      }
      sql.exec(
        `INSERT INTO objects (kind, namespace, name, json, rv) VALUES (?, ?, ?, ?, ?)
         ON CONFLICT(kind, namespace, name) DO UPDATE SET json = excluded.json, rv = excluded.rv
         WHERE excluded.rv >= objects.rv`,
        op.row.kind,
        op.row.namespace,
        op.row.name,
        op.row.json,
        op.row.rv,
      );
    }
    return ops.length;
  }

  /** Durable rows, read back by a restarting Parent Supervisor. */
  dump(): string[] {
    return this.ctx.storage.sql
      .exec<{ json: string }>("SELECT json FROM objects ORDER BY kind, namespace, name")
      .toArray()
      .map((r) => r.json);
  }

  stats(): FacetStats {
    const res = this.guest().facet({ op: "stats" });
    const rows = this.ctx.storage.sql
      .exec<{ n: number }>("SELECT COUNT(*) AS n FROM objects")
      .one().n;
    return {
      booted_at: this.bootedAt,
      eval_count: res.status === "stats" ? res.eval_count : -1,
      rows,
    };
  }
}
