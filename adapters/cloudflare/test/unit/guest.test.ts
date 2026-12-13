import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { byteStringToBytes, toBase64, WasmGuest } from "../../src/guest";
import type { ParentResponse } from "../../src/protocol";

// The package is typed for workerd, whose `WebAssembly.Module` is declared abstract.
const Module = WebAssembly.Module as unknown as new (bytes: Uint8Array) => WebAssembly.Module;
const wasm = new Module(
  readFileSync(join(import.meta.dirname, "..", "..", "build", "coracle_wasm.wasm")),
);
const TOKENS = 'admin-token-0123456789,admin,1,"system:masters"\n';

function ok(resp: ParentResponse) {
  if (resp.status !== "ok") {
    throw new Error(`guest error ${resp.status_code}: ${resp.message}`);
  }
  return resp;
}

function boot(): WasmGuest {
  const guest = new WasmGuest(wasm);
  ok(
    guest.parent({
      op: "init",
      now_ms: 1_000,
      tokens_csv: TOKENS,
      role_bindings: [],
      rv: 0,
      cluster_objects: [],
      supervisor_state: null,
      facets: [],
      pending_facet_ops: [],
      streams: [],
    }),
  );
  return guest;
}

function http(guest: WasmGuest, method: string, path: string, body?: unknown) {
  const raw =
    body === undefined ? new Uint8Array() : new TextEncoder().encode(JSON.stringify(body));
  return ok(
    guest.parent({
      op: "http",
      now_ms: 2_000,
      method,
      path,
      query: null,
      authorization_b64: toBase64(byteStringToBytes("Bearer admin-token-0123456789")),
      content_type: "application/json",
      body_b64: toBase64(raw),
      stream: 1,
    }),
  );
}

describe("coracle-wasm bridge", () => {
  it("has zero imports and speaks ABI 1", () => {
    expect(WebAssembly.Module.imports(wasm)).toHaveLength(0);
    expect(() => new WasmGuest(wasm)).not.toThrow();
  });

  it("journals a Namespace write as a cluster row plus a facet ensure", () => {
    const guest = boot();
    const resp = http(guest, "POST", "/api/v1/namespaces", {
      apiVersion: "v1",
      kind: "Namespace",
      metadata: { name: "default" },
    });
    expect(resp.http).toMatchObject({ kind: "json", status: 201 });
    expect(resp.effects.rv).toBe(1);
    expect(resp.effects.cluster_ops).toHaveLength(1);
    expect(resp.effects.facet_ops).toEqual([{ op: "ensure", ns: "default" }]);
  });

  it("round-trips large payloads through the 8-byte mailbox", () => {
    const guest = boot();
    http(guest, "POST", "/api/v1/namespaces", {
      apiVersion: "v1",
      kind: "Namespace",
      metadata: { name: "big" },
    });
    const value = "x".repeat(200_000);
    const resp = http(guest, "POST", "/api/v1/namespaces/big/configmaps", {
      apiVersion: "v1",
      kind: "ConfigMap",
      metadata: { name: "c" },
      data: { v: value },
    });
    expect(resp.http).toMatchObject({ kind: "json", status: 201 });
    const put = resp.effects.facet_ops[0];
    expect(put?.op).toBe("put");
    expect(put && put.op === "put" && put.row.json.includes(value)).toBe(true);
  });

  it("runs the Child Facet guest independently (own linear memory)", () => {
    const a = new WasmGuest(wasm);
    const b = new WasmGuest(wasm);
    a.facet({ op: "stats" });
    a.facet({ op: "stats" });
    expect(a.facet({ op: "stats" })).toMatchObject({ status: "stats", eval_count: 3 });
    expect(b.facet({ op: "stats" })).toMatchObject({ status: "stats", eval_count: 1 });
  });

  it("rejects malformed commands without trapping", () => {
    const guest = new WasmGuest(wasm);
    const resp = guest.parent({ op: "tick", now_ms: 1 });
    expect(resp.status).toBe("error");
  });

  it("encodes header ByteStrings byte for byte", () => {
    expect(toBase64(byteStringToBytes("Bearer ÿ"))).toBe(btoa("Bearer ÿ"));
  });
});
