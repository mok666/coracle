// JSON protocol spoken with the coracle-wasm binary (`crates/coracle-wasm/src/parent.rs`
// and `crates/coracle-wasm/src/lib.rs`). The shell never interprets Kubernetes objects:
// it only stores the rows and forwards the frames the Rust core produces.

export interface RowKey {
  kind: string;
  namespace: string;
  name: string;
}

export interface Row extends RowKey {
  /** Serialized `KubeObject` (identical to Adapter 2's SQLite rows). */
  json: string;
  rv: number;
  /** Node Lease expiry (epoch ms): the indexed dead-man deadline. */
  expires_at: number | null;
}

export type ClusterOp = { op: "put"; row: Row } | { op: "delete"; key: RowKey };

export type FacetOp =
  | { op: "ensure"; ns: string }
  | { op: "put"; ns: string; row: Row }
  | { op: "delete"; ns: string; key: RowKey }
  | { op: "abort"; ns: string }
  | { op: "recover"; ns: string }
  | { op: "drop"; ns: string };

export interface StreamFrames {
  stream: number;
  frames: unknown[];
  close: boolean;
  cursor: number;
  /** An event of the watched kind and namespace was processed, even if filtered out. */
  in_scope: boolean;
}

export interface Effects {
  rv: number | null;
  cluster_ops: ClusterOp[];
  supervisor_state: string | null;
  pending_intents: number;
  facet_ops: FacetOp[];
  frames: StreamFrames[];
}

/** Serialized Watch stream (kept as a hibernatable WebSocket attachment). */
export interface WatchStreamSpec {
  caller: unknown;
  kind: string;
  namespace: string | null;
  field_selector: string | null;
  label_selector: string | null;
  allow_bookmarks: boolean;
  cursor: number;
}

export type HttpOutcome =
  | { kind: "json"; status: number; body: unknown }
  | { kind: "text"; status: number; body: string }
  | { kind: "not_allowed"; allow: string; body: unknown }
  | {
      kind: "watch";
      stream: number;
      initial: unknown[];
      timeout_secs: number | null;
      allow_bookmarks: boolean;
      spec: WatchStreamSpec;
    };

export type ParentResponse =
  | { status: "ok"; effects: Effects; http: HttpOutcome | null; frame: unknown | null }
  | { status: "error"; status_code: number; message: string };

export interface FacetSnapshot {
  ns: string;
  alive: boolean;
  abort_count: number;
  objects: string[];
}

export type ParentCommand =
  | {
      op: "init";
      now_ms: number;
      tokens_csv: string;
      role_bindings: unknown[];
      rv: number;
      cluster_objects: string[];
      supervisor_state: string | null;
      facets: FacetSnapshot[];
      pending_facet_ops: FacetOp[];
      streams: { stream: number; spec: WatchStreamSpec }[];
    }
  | {
      op: "http";
      now_ms: number;
      method: string;
      path: string;
      query: string | null;
      authorization_b64: string | null;
      content_type: string | null;
      body_b64: string;
      stream: number;
    }
  | { op: "tick"; now_ms: number }
  | { op: "facet_abort"; now_ms: number; ns: string }
  | { op: "facet_recover"; now_ms: number; ns: string }
  | { op: "watch_restore"; stream: number; spec: WatchStreamSpec }
  | { op: "watch_close"; stream: number }
  | { op: "watch_bookmark"; stream: number };

/** Child Facet guest request (`FacetEvalRequest`). */
export type FacetEvalRequest =
  | {
      op: "validate_and_check_cas";
      object: unknown;
      expected_rv: number | null;
      current_rv: number | null;
    }
  | { op: "stats" };

export type FacetEvalResponse =
  | { status: "ok" }
  | { status: "stats"; abi_version: number; eval_count: number }
  | { status: "filtered"; objects: unknown[] }
  | { status: "error"; status_code: number; error: unknown };

/** Guest ABI version this shell speaks (`CORACLE_WASM_ABI_VERSION`). */
export const CORACLE_WASM_ABI_VERSION = 1;
