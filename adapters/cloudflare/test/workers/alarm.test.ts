// The Parent Supervisor's on-demand alarm() contract, on real workerd Durable Objects,
// ctx.facets and DO SQLite:
// (1) an idle cluster never arms an alarm (no empty re-arming),
// (2) Node Lease heartbeats push the alarm back (dead-man switch) and the alarm turns an
//     expired Node NotReady, then disarms,
// (3) pending Parent -> Child Facet intents and undelivered outbox entries are retried
//     by the alarm with backoff, converge, and the alarm is then cleared.

import { env, runDurableObjectAlarm, runInDurableObject } from "cloudflare:test";
import { describe, expect, it } from "vitest";

const ADMIN = "Bearer admin-token-0123456789";
const NODE1 = "Bearer node1-token-0123456789";
const START = 1_765_584_000_000;
const LEASES = "/apis/coordination.k8s.io/v1/namespaces/kube-node-lease/leases";

function cluster(name: string) {
  return env.CLUSTER.get(env.CLUSTER.idFromName(name));
}

type Stub = ReturnType<typeof cluster>;

async function call(stub: Stub, method: string, path: string, token: string, body?: unknown) {
  const resp = await stub.fetch(`https://coracle.test${path}`, {
    method,
    headers: { authorization: token, "content-type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  return { status: resp.status, body: (await resp.json()) as Record<string, unknown> };
}

async function admin(stub: Stub, path: string, body?: unknown) {
  const resp = await stub.fetch(`https://coracle.test/_coracle/admin/${path}`, {
    method: path === "state" ? "GET" : "POST",
    headers: { "x-coracle-admin": env.CORACLE_ADMIN_TOKEN ?? "" },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  expect(resp.status).toBe(200);
  return (await resp.json()) as Record<string, unknown>;
}

async function alarmAt(stub: Stub): Promise<number | null> {
  return runInDurableObject(stub, (_, state) => state.storage.getAlarm());
}

async function bootstrap(stub: Stub) {
  await admin(stub, "config", { controllers: "auto", clock_ms: START });
  for (const ns of ["default", "kube-node-lease"]) {
    const r = await call(stub, "POST", "/api/v1/namespaces", ADMIN, {
      apiVersion: "v1",
      kind: "Namespace",
      metadata: { name: ns },
    });
    expect(r.status).toBe(201);
  }
}

describe("on-demand alarm()", () => {
  it("(1) never arms an alarm when nothing is pending", async () => {
    const stub = cluster("alarm-idle");
    await bootstrap(stub);
    const cm = await call(stub, "POST", "/api/v1/namespaces/default/configmaps", ADMIN, {
      apiVersion: "v1",
      kind: "ConfigMap",
      metadata: { name: "c" },
      data: { k: "v" },
    });
    expect(cm.status).toBe(201);
    expect(await alarmAt(stub)).toBeNull();
    expect(await runDurableObjectAlarm(stub)).toBe(false);
    const state = await admin(stub, "state");
    expect(state).toMatchObject({ outbox: 0, pending_intents: 0, alarm: null });
  });

  it("(2) Lease heartbeats push the alarm back; expiry turns the Node NotReady", async () => {
    const stub = cluster("alarm-lease");
    await bootstrap(stub);
    expect(
      (
        await call(stub, "POST", "/api/v1/nodes", NODE1, {
          apiVersion: "v1",
          kind: "Node",
          metadata: { name: "node-1" },
          status: { conditions: [{ type: "Ready", status: "True" }] },
        })
      ).status,
    ).toBe(201);
    const lease = await call(stub, "POST", LEASES, NODE1, {
      apiVersion: "coordination.k8s.io/v1",
      kind: "Lease",
      metadata: { name: "node-1", namespace: "kube-node-lease" },
      spec: { holderIdentity: "node-1", leaseDurationSeconds: 40 },
    });
    expect(lease.status).toBe(201);
    expect(await alarmAt(stub)).not.toBeNull();
    // Deadlines are in the runtime clock: renewTime + leaseDuration (+1 ms).
    expect(await admin(stub, "state")).toMatchObject({ next_deadline: START + 40_001 });

    // Heartbeat at +30s: the dead-man deadline moves 30s later.
    await admin(stub, "clock/advance?ms=30000");
    const renewed = await call(stub, "PUT", `${LEASES}/node-1`, NODE1, lease.body);
    expect(renewed.status).toBe(200);
    expect(await alarmAt(stub)).not.toBeNull();
    expect(await admin(stub, "state")).toMatchObject({ next_deadline: START + 70_001 });

    // The kubelet goes silent: only now does the alarm fire and mark the Node NotReady.
    await admin(stub, "clock/advance?ms=41000");
    expect(await alarmAt(stub)).not.toBeNull();
    // A request landing after the expiry but before the alarm must not disarm it: it
    // re-plans the alarm for "now", which workerd may already have run by the time we
    // force it, so only the outcome is checked.
    expect((await call(stub, "GET", "/api/v1/nodes/node-1", ADMIN)).status).toBe(200);
    await runDurableObjectAlarm(stub);
    const node = await call(stub, "GET", "/api/v1/nodes/node-1", ADMIN);
    const conditions = (node.body.status as { conditions: { status: string }[] }).conditions;
    expect(conditions[0]?.status).toBe("False");
    // Nothing is left to watch: the alarm is not re-armed.
    expect(await alarmAt(stub)).toBeNull();
  });

  it("(3a) a pending intent for an aborted facet is retried by the alarm until it converges", async () => {
    const stub = cluster("alarm-intent");
    await bootstrap(stub);
    const pod = await call(stub, "POST", "/api/v1/namespaces/default/pods", ADMIN, {
      apiVersion: "v1",
      kind: "Pod",
      metadata: { name: "p" },
      spec: { containers: [{ name: "c", image: "nginx" }] },
    });
    expect(pod.status).toBe(201);
    await admin(stub, "facets/default/abort");
    const del = await call(stub, "DELETE", "/api/v1/namespaces/default/pods/p", ADMIN);
    expect(del.status).toBe(202);
    expect(await admin(stub, "state")).toMatchObject({ pending_intents: 1 });
    expect(await alarmAt(stub)).not.toBeNull();

    // Once its probe is due (1 s), the alarm restarts the aborted facet (its SQLite was
    // kept) and replays the intent.
    await admin(stub, "clock/advance?ms=1000");
    expect(await runDurableObjectAlarm(stub)).toBe(true);
    expect((await call(stub, "GET", "/api/v1/namespaces/default/pods/p", ADMIN)).status).toBe(404);
    expect(await admin(stub, "state")).toMatchObject({ pending_intents: 0, outbox: 0 });
    expect(await alarmAt(stub)).toBeNull();
  });

  it("(3c) an aborted facet is probed and recovered by the alarm even with nothing else pending", async () => {
    const stub = cluster("alarm-probe");
    await bootstrap(stub);
    await admin(stub, "facets/default/abort");
    const down = await admin(stub, "state");
    expect(down).toMatchObject({ outbox: 0, pending_intents: 0 });
    // The probe is the only deadline: 1 s after the abort (runtime clock).
    expect((down.next_deadline as number) - (down.now as number)).toBe(1_000);
    expect(await alarmAt(stub)).not.toBeNull();

    await admin(stub, "clock/advance?ms=1000");
    expect(await runDurableObjectAlarm(stub)).toBe(true);
    const up = await admin(stub, "state");
    expect(up.facets).toContainEqual({ ns: "default", alive: 1, abort_count: 1 });
    expect(up).toMatchObject({ next_deadline: null });
    expect(await alarmAt(stub)).toBeNull();
  });

  it("(3d) each aborted facet backs off on its own", async () => {
    const stub = cluster("alarm-probe-backoff");
    await bootstrap(stub);
    await admin(stub, "facets/default/partition?on=true");
    await admin(stub, "facets/default/abort");
    // default's probes fail while it is partitioned: 1 s, then 2 s, then 4 s ...
    for (const wait of [1_000, 2_000]) {
      await admin(stub, `clock/advance?ms=${wait}`);
      expect(await runDurableObjectAlarm(stub)).toBe(true);
    }
    const st = await admin(stub, "state");
    expect((st.next_deadline as number) - (st.now as number)).toBe(4_000);

    // A facet aborted now starts its own backoff at 1 s, not default's 4 s.
    await admin(stub, "facets/kube-node-lease/abort");
    const both = await admin(stub, "state");
    expect((both.next_deadline as number) - (both.now as number)).toBe(1_000);
    await admin(stub, "clock/advance?ms=1000");
    expect(await runDurableObjectAlarm(stub)).toBe(true);
    const after = await admin(stub, "state");
    expect(after.facets).toContainEqual({ ns: "kube-node-lease", alive: 1, abort_count: 1 });
    expect(after.facets).toContainEqual({ ns: "default", alive: 0, abort_count: 1 });
    expect((after.next_deadline as number) - (after.now as number)).toBe(3_000);
  });

  it("(3b) undelivered facet writes are retried with backoff, then the alarm is cleared", async () => {
    const stub = cluster("alarm-outbox");
    await bootstrap(stub);
    await admin(stub, "facets/default/partition?on=true");
    const cm = await call(stub, "POST", "/api/v1/namespaces/default/configmaps", ADMIN, {
      apiVersion: "v1",
      kind: "ConfigMap",
      metadata: { name: "c" },
      data: { k: "v" },
    });
    // The write is durable in the Parent (outbox) and served from it immediately.
    expect(cm.status).toBe(201);
    expect((await call(stub, "GET", "/api/v1/namespaces/default/configmaps/c", ADMIN)).status).toBe(
      200,
    );
    // The first failed delivery is retried 1 s later (runtime clock).
    const first = await admin(stub, "state");
    expect(first).toMatchObject({ outbox: 1 });
    expect((first.next_deadline as number) - (first.now as number)).toBe(1_000);
    expect(await alarmAt(stub)).not.toBeNull();

    // Still partitioned: each failed retry doubles the wait.
    await admin(stub, "clock/advance?ms=60000");
    expect(await runDurableObjectAlarm(stub)).toBe(true);
    const second = await admin(stub, "state");
    expect(second).toMatchObject({ outbox: 1 });
    expect((second.next_deadline as number) - (second.now as number)).toBe(2_000);
    expect(await alarmAt(stub)).not.toBeNull();

    // A new write to the same facet does not jump the backed-off queue head.
    const cm2 = await call(stub, "POST", "/api/v1/namespaces/default/configmaps", ADMIN, {
      apiVersion: "v1",
      kind: "ConfigMap",
      metadata: { name: "c2" },
      data: { k: "v" },
    });
    expect(cm2.status).toBe(201);
    const third = await admin(stub, "state");
    expect(third).toMatchObject({ outbox: 2 });
    expect((third.next_deadline as number) - (third.now as number)).toBe(2_000);

    // Healed: the next alarm delivers the write to the facet's own SQLite and disarms.
    await admin(stub, "facets/default/partition?on=false");
    await admin(stub, "clock/advance?ms=60000");
    expect(await runDurableObjectAlarm(stub)).toBe(true);
    expect(await admin(stub, "state")).toMatchObject({ outbox: 0 });
    const rows = await stub.fetch("https://coracle.test/_coracle/admin/facets/default/rows", {
      headers: { "x-coracle-admin": env.CORACLE_ADMIN_TOKEN ?? "" },
    });
    const stored = (await rows.json()) as string[];
    expect(stored.some((r) => r.includes('"c"'))).toBe(true);
    expect(stored.some((r) => r.includes('"c2"'))).toBe(true);
    expect(await alarmAt(stub)).toBeNull();
  });

  it("(3e) a facet dump() failing while the Parent rehydrates re-arms the alarm", async () => {
    const stub = cluster("alarm-dump");
    await bootstrap(stub);
    await admin(stub, "facets/default/partition?on=true");
    const cm = await call(stub, "POST", "/api/v1/namespaces/default/configmaps", ADMIN, {
      apiVersion: "v1",
      kind: "ConfigMap",
      metadata: { name: "c" },
      data: { k: "v" },
    });
    expect(cm.status).toBe(201);
    // The Parent's runtime is gone; rebuilding it needs default's dump(), which fails.
    await admin(stub, "restart");
    await admin(stub, "clock/advance?ms=60000");
    expect(await runDurableObjectAlarm(stub)).toBe(true);
    // The failure stayed inside alarm(): the DO was not reset and the alarm is re-armed.
    expect(await alarmAt(stub)).not.toBeNull();
    expect(
      await runInDurableObject(stub, (_, state) => state.storage.kv.get<number>("alarm_failures")),
    ).toBe(1);

    // Healed: the next alarm rehydrates, delivers the write and disarms.
    await admin(stub, "facets/default/partition?on=false");
    expect(await runDurableObjectAlarm(stub)).toBe(true);
    expect(await admin(stub, "state")).toMatchObject({ outbox: 0 });
    expect(
      await runInDurableObject(stub, (_, state) => state.storage.kv.get<number>("alarm_failures")),
    ).toBeUndefined();
    expect(await alarmAt(stub)).toBeNull();
  });
});
