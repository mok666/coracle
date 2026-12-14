import { describe, expect, it } from "vitest";
import type { FacetOp } from "../../src/protocol";
import { backoff, decodeOutboxOp, encodeOutboxOp } from "../../src/store";

describe("outbox encoding", () => {
  it("stores a put's object JSON once, unescaped, and round-trips it", () => {
    const json = JSON.stringify({ spec: { args: ['say "hi"', "C:\\path"] } });
    const op: FacetOp = {
      op: "put",
      ns: "default",
      row: { kind: "Pod", namespace: "default", name: "p", json, rv: 7, expires_at: null },
    };
    const stored = encodeOutboxOp(op);
    expect(stored.row_json).toBe(json);
    expect(stored.op).not.toContain("spec");
    expect(decodeOutboxOp(stored)).toEqual(op);
  });

  it("keeps other operations whole", () => {
    const op: FacetOp = {
      op: "delete",
      ns: "default",
      key: { kind: "Pod", namespace: "default", name: "p" },
    };
    const stored = encodeOutboxOp(op);
    expect(stored.row_json).toBeNull();
    expect(decodeOutboxOp(stored)).toEqual(op);
  });
});

describe("retry backoff", () => {
  it("starts at 1 s, doubles, and caps at 60 s", () => {
    expect([1, 2, 3, 4, 7, 20].map(backoff)).toEqual([1_000, 2_000, 4_000, 8_000, 60_000, 60_000]);
  });
});
