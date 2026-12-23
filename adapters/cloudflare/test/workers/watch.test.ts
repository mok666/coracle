// Watch delivery on the Parent Supervisor's chunked HTTP Watch:
// - writes that race the Watch's own start are delivered after the initial list,
// - an initial list larger than the live-frame bound is delivered in full, and
// - a hibernation-restored Watch id is never reused by a new Watch.
// On the hibernatable WebSocket Watch: a client whose selector filters everything out
// still receives a periodic BOOKMARK, without any timer or alarm.

import { env, runInDurableObject } from "cloudflare:test";
import { describe, expect, it } from "vitest";

const ADMIN = "Bearer admin-token-0123456789";
const CM = "/api/v1/namespaces/default/configmaps";

function cluster(name: string) {
  return env.CLUSTER.get(env.CLUSTER.idFromName(name));
}

type Stub = ReturnType<typeof cluster>;

async function post(stub: Stub, path: string, body: unknown): Promise<number> {
  const resp = await stub.fetch(`https://coracle.test${path}`, {
    method: "POST",
    headers: { authorization: ADMIN, "content-type": "application/json" },
    body: JSON.stringify(body),
  });
  await resp.arrayBuffer();
  return resp.status;
}

async function bootstrap(stub: Stub) {
  const cfg = await stub.fetch("https://coracle.test/_coracle/admin/config", {
    method: "POST",
    headers: { "x-coracle-admin": env.CORACLE_ADMIN_TOKEN ?? "" },
    body: JSON.stringify({ controllers: "auto", clock_ms: 1_765_584_000_000 }),
  });
  await cfg.arrayBuffer();
  expect(cfg.status).toBe(200);
  expect(
    await post(stub, "/api/v1/namespaces", {
      apiVersion: "v1",
      kind: "Namespace",
      metadata: { name: "default" },
    }),
  ).toBe(201);
}

async function state(stub: Stub): Promise<Record<string, unknown>> {
  const resp = await stub.fetch("https://coracle.test/_coracle/admin/state", {
    headers: { "x-coracle-admin": env.CORACLE_ADMIN_TOKEN ?? "" },
  });
  return (await resp.json()) as Record<string, unknown>;
}

async function admin(stub: Stub, path: string) {
  const resp = await stub.fetch(`https://coracle.test/_coracle/admin/${path}`, {
    method: "POST",
    headers: { "x-coracle-admin": env.CORACLE_ADMIN_TOKEN ?? "" },
  });
  await resp.arrayBuffer();
  expect(resp.status).toBe(200);
}

function configMap(name: string) {
  return { apiVersion: "v1", kind: "ConfigMap", metadata: { name }, data: { k: "v" } };
}

/** Reads newline-delimited Watch events until `n` arrived. */
async function readEvents(body: ReadableStream<Uint8Array>, n: number) {
  const reader = body.getReader();
  const decoder = new TextDecoder();
  const events: { type: string; object: { metadata: { name: string } } }[] = [];
  let buf = "";
  while (events.length < n) {
    const { done, value } = await reader.read();
    if (done) {
      break;
    }
    buf += decoder.decode(value, { stream: true });
    let nl = buf.indexOf("\n");
    while (nl >= 0) {
      events.push(JSON.parse(buf.slice(0, nl)));
      buf = buf.slice(nl + 1);
      nl = buf.indexOf("\n");
    }
  }
  await reader.cancel();
  return events;
}

describe("chunked Watch", () => {
  it("delivers writes that race the Watch start after its initial list", async () => {
    const stub = cluster("watch-race");
    await bootstrap(stub);
    expect(await post(stub, CM, configMap("before"))).toBe(201);
    const [watch, status] = await Promise.all([
      stub.fetch(`https://coracle.test${CM}?watch=true`, {
        headers: { authorization: ADMIN },
      }),
      post(stub, CM, configMap("during")),
    ]);
    expect(status).toBe(201);
    expect(watch.status).toBe(200);
    expect(await post(stub, CM, configMap("after"))).toBe(201);
    const events = await readEvents(watch.body as ReadableStream<Uint8Array>, 3);
    const names = events.filter((e) => e.type === "ADDED").map((e) => e.object.metadata.name);
    expect(names).toContain("during");
    expect(names).toContain("after");
    expect(names.indexOf("after")).toBe(names.length - 1);
  });

  it("ends a Watch already past timeoutSeconds=0 without sending its initial list", async () => {
    const stub = cluster("watch-timeout-zero");
    await bootstrap(stub);
    expect(await post(stub, CM, configMap("c"))).toBe(201);
    const watch = await stub.fetch(`https://coracle.test${CM}?watch=true&timeoutSeconds=0`, {
      headers: { authorization: ADMIN },
    });
    expect(watch.status).toBe(200);
    expect(await watch.text()).toBe("");
  });

  it("ends a chunked Watch at its deadline even if its timer has not run yet", async () => {
    const stub = cluster("watch-deadline");
    await bootstrap(stub);
    expect(await post(stub, CM, configMap("early"))).toBe(201);
    const watch = await stub.fetch(`https://coracle.test${CM}?watch=true&timeoutSeconds=30`, {
      headers: { authorization: ADMIN },
    });
    expect(watch.status).toBe(200);
    // The runtime clock passes the deadline long before the 30 s wall-clock timer.
    await admin(stub, "clock/advance?ms=31000");
    expect(await post(stub, CM, configMap("late"))).toBe(201);
    const text = await watch.text();
    expect(text).not.toContain('"late"');
  });

  it("hands out nothing once read after the deadline, before any timer, alarm or send", async () => {
    const stub = cluster("watch-deadline-read");
    await bootstrap(stub);
    for (let i = 0; i < 20; i++) {
      expect(await post(stub, CM, configMap(`unread-${i}`))).toBe(201);
    }
    const watch = await stub.fetch(`https://coracle.test${CM}?watch=true&timeoutSeconds=30`, {
      headers: { authorization: ADMIN },
    });
    expect(watch.status).toBe(200);
    await admin(stub, "clock/advance?ms=31000");
    // The transport pulls one frame ahead when the response starts (before the
    // deadline); every read after the deadline hands out nothing.
    const lines = (await watch.text()).split("\n").filter((l) => l !== "");
    expect(lines.length).toBeLessThanOrEqual(1);
  });

  it("answers a write in one namespace while another namespace's facet hangs", async () => {
    const stub = cluster("watch-stalled-facet");
    await bootstrap(stub);
    expect(
      await post(stub, "/api/v1/namespaces", {
        apiVersion: "v1",
        kind: "Namespace",
        metadata: { name: "other" },
      }),
    ).toBe(201);
    await admin(stub, "facets/default/stall?on=true");
    // This write's own delivery hangs, so its answer waits ...
    const stuck = post(stub, CM, configMap("stuck"));
    for (let i = 0; i < 100 && (await state(stub)).stalled_rpcs === 0; i++) {
      await new Promise((r) => setTimeout(r, 10));
    }
    expect((await state(stub)).stalled_rpcs).toBe(1);
    // ... but a committed write elsewhere is answered at once.
    expect(await post(stub, "/api/v1/namespaces/other/configmaps", configMap("free"))).toBe(201);
    await admin(stub, "facets/default/stall?on=false");
    expect(await stuck).toBe(201);
  });

  it("delivers an initial list larger than the unread-frame bound in full", async () => {
    const stub = cluster("watch-big-initial");
    await bootstrap(stub);
    const total = 1_100;
    for (let i = 0; i < total; i++) {
      expect(await post(stub, CM, configMap(`c-${i}`))).toBe(201);
    }
    const watch = await stub.fetch(`https://coracle.test${CM}?watch=true`, {
      headers: { authorization: ADMIN },
    });
    expect(watch.status).toBe(200);
    const events = await readEvents(watch.body as ReadableStream<Uint8Array>, total);
    expect(events.filter((e) => e.type === "ADDED")).toHaveLength(total);
  }, 120_000);
});

describe("WebSocket Watch bookmarks", () => {
  type Frame = {
    type: string;
    object: { metadata: { name?: string; resourceVersion: string }; data?: unknown };
  };

  async function openWatch(stub: Stub, query: string): Promise<Frame[]> {
    const resp = await stub.fetch(`https://coracle.test${CM}?watch=true${query}`, {
      headers: { authorization: ADMIN, upgrade: "websocket" },
    });
    expect(resp.status).toBe(101);
    const ws = resp.webSocket as WebSocket;
    const frames: Frame[] = [];
    ws.addEventListener("message", (e) => {
      frames.push(JSON.parse(e.data as string));
    });
    ws.accept();
    return frames;
  }

  async function until(done: () => boolean) {
    for (let i = 0; i < 200 && !done(); i++) {
      await new Promise((r) => setTimeout(r, 10));
    }
  }

  const ONLY_MINE = "&fieldSelector=metadata.name%3Dmine";

  it("sends one BOOKMARK per interval to a client that sees no events", async () => {
    const stub = cluster("ws-bookmark");
    await bootstrap(stub);
    const asked = await openWatch(stub, `${ONLY_MINE}&allowWatchBookmarks=true`);
    const silent = await openWatch(stub, ONLY_MINE);

    // Inside the interval, filtered-out commits send nothing.
    expect(await post(stub, CM, configMap("a"))).toBe(201);
    await admin(stub, "clock/advance?ms=31000");
    expect(await post(stub, CM, configMap("b"))).toBe(201);
    await until(() => asked.length > 0);
    expect(asked.map((f) => f.type)).toEqual(["BOOKMARK"]);
    // A BOOKMARK carries a resourceVersion and no object data (P6).
    expect(asked[0]?.object.metadata.name ?? "").toBe("");
    expect(asked[0]?.object.data).toBeUndefined();
    const first = Number(asked[0]?.object.metadata.resourceVersion);

    // The interval starts again, and survives a rebuild of the runtime.
    expect(await post(stub, CM, configMap("c"))).toBe(201);
    await admin(stub, "restart");
    expect(await post(stub, CM, configMap("d"))).toBe(201);
    await admin(stub, "clock/advance?ms=31000");
    expect(await post(stub, CM, configMap("e"))).toBe(201);
    // The matching event is last, so nothing sent before it can still be missing.
    expect(await post(stub, CM, configMap("mine"))).toBe(201);
    await until(() => asked.length >= 3 && silent.length >= 1);
    expect(asked.map((f) => f.type)).toEqual(["BOOKMARK", "BOOKMARK", "ADDED"]);
    const rvs = asked.map((f) => Number(f.object.metadata.resourceVersion));
    expect(rvs[1]).toBeGreaterThan(first);
    expect(rvs[2]).toBeGreaterThan(rvs[1] as number);
    // A client that did not ask for bookmarks gets none.
    expect(silent.map((f) => f.type)).toEqual(["ADDED"]);
  });

  it("never signals writes outside the watched kind and namespace", async () => {
    const stub = cluster("ws-bookmark-scope");
    await bootstrap(stub);
    const asked = await openWatch(stub, `${ONLY_MINE}&allowWatchBookmarks=true`);
    await admin(stub, "clock/advance?ms=31000");
    // Another kind, the same kind in another namespace, another kind in this namespace.
    expect(
      await post(stub, "/api/v1/namespaces", {
        apiVersion: "v1",
        kind: "Namespace",
        metadata: { name: "other" },
      }),
    ).toBe(201);
    expect(await post(stub, "/api/v1/namespaces/other/configmaps", configMap("x"))).toBe(201);
    expect(
      await post(stub, "/api/v1/namespaces/default/secrets", {
        apiVersion: "v1",
        kind: "Secret",
        metadata: { name: "s" },
      }),
    ).toBe(201);
    // Frames keep their order: had one of those writes sent a BOOKMARK, it would be first.
    expect(await post(stub, CM, configMap("mine"))).toBe(201);
    await until(() => asked.length >= 1);
    expect(asked.map((f) => f.type)).toEqual(["ADDED"]);
  });

  it("starts the interval of a connection whose attachment predates it", async () => {
    const stub = cluster("ws-bookmark-legacy");
    await bootstrap(stub);
    const asked = await openWatch(stub, `${ONLY_MINE}&allowWatchBookmarks=true`);
    await runInDurableObject(stub, (_, state) => {
      for (const ws of state.getWebSockets("watch")) {
        const { rv_sent_at: _dropped, ...legacy } = ws.deserializeAttachment();
        ws.serializeAttachment(legacy);
      }
    });
    // A write elsewhere does not start it: "a", 31 s later, would already send one.
    expect(
      await post(stub, "/api/v1/namespaces", {
        apiVersion: "v1",
        kind: "Namespace",
        metadata: { name: "other" },
      }),
    ).toBe(201);
    await admin(stub, "clock/advance?ms=31000");
    expect(await post(stub, CM, configMap("a"))).toBe(201);
    await admin(stub, "clock/advance?ms=31000");
    expect(await post(stub, CM, configMap("b"))).toBe(201);
    expect(await post(stub, CM, configMap("mine"))).toBe(201);
    await until(() => asked.length >= 2);
    expect(asked.map((f) => f.type)).toEqual(["BOOKMARK", "ADDED"]);
  });
});
