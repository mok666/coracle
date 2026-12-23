#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Kubernetes API contract regressions for Adapter 2 (Copilot review round 2).
//!
//! Each test drives the real HTTP server, real `wasmtime` Child Facets and real SQLite
//! files, and pins one contract that the previous implementation violated:
//! verb-exact authorization for PUT / PATCH / Watch, DELETE for every Plan 0001 resource
//! including cascading Namespace deletion, kubelet Lease updates that keep metadata/spec,
//! lossless Pod specs, strategic-merge directives, durable delete intents that survive
//! restarts and never hit a re-created object, and Watch streams that release their
//! resources on client disconnect and never block shutdown.

mod common;

use common::*;
use coracle_local::{start_server, RunningServer, StandaloneConfig};
use coracle_ports::{FacetId, FacetIntent, FacetSupervisorPort, KubeObject, StateStorePort};
use reqwest::Client;
use serde_json::{json, Value};
use std::path::Path;
use std::time::Duration;
use tempfile::TempDir;

const CMS: &str = "/api/v1/namespaces/default/configmaps";
const PODS: &str = "/api/v1/namespaces/default/pods";
const LEASES: &str = "/apis/coordination.k8s.io/v1/namespaces/kube-node-lease/leases";

fn rbac_config(dir: &Path) -> StandaloneConfig {
    let mut cfg = test_config(dir);
    cfg.role_bindings = single_verb_bindings();
    cfg
}

async fn boot(
    cfg: StandaloneConfig,
    http: &Client,
    create_default: bool,
) -> (RunningServer, String) {
    let srv = start_server(cfg).await.unwrap();
    let base = srv.base_url();
    if create_default {
        assert_eq!(
            post(
                http,
                &format!("{base}/api/v1/namespaces"),
                ADMIN,
                &ns_obj("default")
            )
            .await
            .status(),
            201
        );
    }
    (srv, base)
}

async fn json_of(resp: reqwest::Response, want: u16, what: &str) -> Value {
    let code = resp.status().as_u16();
    let body: Value = resp.json().await.unwrap_or(Value::Null);
    assert_eq!(code, want, "{what}: {body}");
    body
}

fn advance_clock(srv: &RunningServer, ms: u64) {
    srv.runtime()
        .cp
        .lock()
        .unwrap()
        .clock_mut()
        .advance(ms)
        .unwrap();
}

async fn delete(http: &Client, url: &str, token: &str) -> reqwest::Response {
    auth(http.delete(url), token).send().await.unwrap()
}

/// Drains a Watch until `pred` matches a frame (or panics after `timeout`).
async fn wait_frame(
    reader: &mut WatchReader,
    timeout: Duration,
    pred: impl Fn(&Value) -> bool,
) -> Value {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        let Some(ev) = reader.next(left).await else {
            panic!("expected watch frame did not arrive");
        };
        if pred(&ev) {
            return ev;
        }
    }
}

// ---------------------------------------------------------------------------
// #4 / #15 / #17: verb-exact authorization
// ---------------------------------------------------------------------------

/// PATCH needs exactly `patch`, PUT exactly `update`, and a Watch from "now" exactly
/// `watch` (the synthetic initial ADDED events need no extra `list`).
#[tokio::test]
async fn put_patch_and_watch_are_authorized_by_their_own_verb_only() {
    let dir = TempDir::new().unwrap();
    let http = Client::new();
    let (srv, base) = boot(rbac_config(dir.path()), &http, true).await;
    let created = json_of(
        post(
            &http,
            &format!("{base}{CMS}"),
            ADMIN,
            &cm_obj("default", "cfg", &[("k", "v0")], &[]),
        )
        .await,
        201,
        "create",
    )
    .await;
    let item = format!("{base}{CMS}/cfg");

    // patch-only user: PATCH works (no get/update needed) ...
    let patched = json_of(
        patch(
            &http,
            &item,
            USER_PATCH,
            MERGE,
            &json!({"data": {"k": "v1"}}),
        )
        .await,
        200,
        "patch by patch-only user",
    )
    .await;
    assert_eq!(patched["data"]["k"], "v1");
    assert!(rv_of(&patched) > rv_of(&created));
    // ... but PUT and GET are still denied.
    let mut body = cm_obj("default", "cfg", &[("k", "nope")], &[]);
    body["metadata"]["resourceVersion"] = json!(rv_of(&patched).to_string());
    assert_eq!(put(&http, &item, USER_PATCH, &body).await.status(), 403);
    assert_eq!(get(&http, &item, USER_PATCH).await.status(), 403);

    // update-only user: PUT works with a valid RV and no get permission ...
    let mut body = cm_obj("default", "cfg", &[("k", "v2")], &[]);
    body["metadata"]["resourceVersion"] = json!(rv_of(&patched).to_string());
    let updated = json_of(
        put(&http, &item, USER_UPDATE, &body).await,
        200,
        "put by update-only user",
    )
    .await;
    assert_eq!(updated["data"]["k"], "v2");
    // ... a stale RV is still a CAS conflict (not a 403) ...
    assert_eq!(put(&http, &item, USER_UPDATE, &body).await.status(), 409);
    // ... and PATCH is denied without `patch`.
    assert_eq!(
        patch(
            &http,
            &item,
            USER_UPDATE,
            MERGE,
            &json!({"data": {"k": "x"}})
        )
        .await
        .status(),
        403
    );
    // get+update (no patch): PATCH is still denied — it is not emulated via get+update.
    assert_eq!(
        patch(
            &http,
            &item,
            USER_GET_UPDATE,
            MERGE,
            &json!({"data": {"k": "x"}})
        )
        .await
        .status(),
        403
    );

    // watch-only user: initial-state Watch (no RV, RV=0) works and lists current objects.
    for q in ["watch=true", "watch=true&resourceVersion=0"] {
        let resp = get(&http, &format!("{base}{CMS}?{q}"), USER_WATCH).await;
        assert_eq!(resp.status(), 200, "{q}");
        let mut r = WatchReader::new(resp);
        let ev = r.next(Duration::from_secs(5)).await.expect("initial ADDED");
        assert_eq!(ev["type"], "ADDED");
        assert_eq!(ev["object"]["data"]["k"], "v2");
    }
    // ... but it can neither LIST nor watch outside its namespace.
    assert_eq!(
        get(&http, &format!("{base}{CMS}"), USER_WATCH)
            .await
            .status(),
        403
    );
    assert_eq!(
        get(
            &http,
            &format!("{base}/api/v1/configmaps?watch=true"),
            USER_WATCH
        )
        .await
        .status(),
        403
    );
    // Anonymous / unbound users stay denied (fail closed).
    assert_eq!(
        patch(&http, &item, USER_RO, MERGE, &json!({}))
            .await
            .status(),
        403
    );
    srv.shutdown().await;
}

// ---------------------------------------------------------------------------
// #13 / #14: DELETE
// ---------------------------------------------------------------------------

/// DELETE works for every Plan 0001 namespaced resource with `delete` authorization,
/// emits Watch `DELETED`, and honours Finalizers.
#[tokio::test]
async fn delete_is_served_for_configmaps_secrets_services_and_serviceaccounts() {
    let dir = TempDir::new().unwrap();
    let http = Client::new();
    let (srv, base) = boot(test_config(dir.path()), &http, true).await;
    let objects = [
        ("configmaps", cm_obj("default", "obj", &[("k", "v")], &[])),
        ("secrets", secret_obj("default", "obj", "k", b"TOP_SECRET")),
        (
            "services",
            json!({"apiVersion": "v1", "kind": "Service",
                   "metadata": {"name": "obj", "namespace": "default"},
                   "spec": {"clusterIP": "10.0.0.9", "ports": [{"port": 80}]}}),
        ),
        (
            "serviceaccounts",
            json!({"apiVersion": "v1", "kind": "ServiceAccount",
                   "metadata": {"name": "obj", "namespace": "default"}}),
        ),
    ];
    for (plural, obj) in objects {
        let coll = format!("{base}/api/v1/namespaces/default/{plural}");
        let created = json_of(post(&http, &coll, ADMIN, &obj).await, 201, plural).await;
        let w = get(
            &http,
            &format!("{coll}?watch=true&resourceVersion={}", rv_of(&created)),
            ADMIN,
        )
        .await;
        let mut reader = WatchReader::new(w);
        // Unauthorized deletes are refused and change nothing.
        assert_eq!(
            delete(&http, &format!("{coll}/obj"), USER_RO)
                .await
                .status(),
            403
        );
        assert_eq!(
            delete(&http, &format!("{coll}/obj"), NODE_A).await.status(),
            403
        );
        let gone = json_of(
            delete(&http, &format!("{coll}/obj"), ADMIN).await,
            200,
            plural,
        )
        .await;
        assert!(rv_of(&gone) > rv_of(&created));
        assert!(!gone.to_string().contains("TOP_SECRET") || plural == "secrets");
        assert_eq!(
            get(&http, &format!("{coll}/obj"), ADMIN).await.status(),
            404
        );
        let ev = wait_frame(&mut reader, Duration::from_secs(5), |e| {
            e["type"] != "BOOKMARK"
        })
        .await;
        assert_eq!(ev["type"], "DELETED", "{plural}");
        assert_eq!(ev["object"]["metadata"]["name"], "obj");
        assert_eq!(rv_of(&ev["object"]), rv_of(&gone));
        assert_eq!(
            delete(&http, &format!("{coll}/obj"), ADMIN).await.status(),
            404
        );
    }

    // Finalizers: DELETE only marks the object; dropping the last finalizer removes it.
    let mut cm = cm_obj("default", "guarded", &[("k", "v")], &[]);
    cm["metadata"]["finalizers"] = json!(["example.com/keep"]);
    json_of(
        post(&http, &format!("{base}{CMS}"), ADMIN, &cm).await,
        201,
        "create guarded",
    )
    .await;
    let marked = json_of(
        delete(&http, &format!("{base}{CMS}/guarded"), ADMIN).await,
        200,
        "mark",
    )
    .await;
    assert!(marked["metadata"]["deletionTimestamp"].is_string());
    assert_eq!(
        get(&http, &format!("{base}{CMS}/guarded"), ADMIN)
            .await
            .status(),
        200
    );
    json_of(
        patch(
            &http,
            &format!("{base}{CMS}/guarded"),
            ADMIN,
            MERGE,
            &json!({"metadata": {"finalizers": null}}),
        )
        .await,
        200,
        "release finalizer",
    )
    .await;
    assert_eq!(
        get(&http, &format!("{base}{CMS}/guarded"), ADMIN)
            .await
            .status(),
        404
    );

    // Discovery advertises the verb.
    let v1 = json_of(
        get(&http, &format!("{base}/api/v1"), ADMIN).await,
        200,
        "discovery",
    )
    .await;
    for name in [
        "configmaps",
        "secrets",
        "services",
        "serviceaccounts",
        "namespaces",
        "pods",
    ] {
        let r = v1["resources"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["name"] == name)
            .unwrap();
        assert!(
            r["verbs"].as_array().unwrap().contains(&json!("delete")),
            "{name}"
        );
    }
    srv.shutdown().await;
}

/// Namespace DELETE: Terminating, creation forbidden, Pods honour Finalizers, every
/// object gets `DELETED`, the Child Facet SQLite is removed, the drain survives a
/// restart, and the name can be reused afterwards.
#[tokio::test]
async fn namespace_delete_cascades_through_the_child_facet_lifecycle() {
    let dir = TempDir::new().unwrap();
    let http = Client::new();
    let (srv, base) = boot(test_config(dir.path()), &http, false).await;
    let ns_url = format!("{base}/api/v1/namespaces");
    json_of(
        post(&http, &ns_url, ADMIN, &ns_obj("team")).await,
        201,
        "ns",
    )
    .await;
    let team = |p: &str| format!("{base}/api/v1/namespaces/team/{p}");
    json_of(
        post(
            &http,
            &team("configmaps"),
            ADMIN,
            &cm_obj("team", "c", &[("k", "v")], &[]),
        )
        .await,
        201,
        "cm",
    )
    .await;
    json_of(
        post(
            &http,
            &team("secrets"),
            ADMIN,
            &secret_obj("team", "s", "k", b"x"),
        )
        .await,
        201,
        "secret",
    )
    .await;
    json_of(
        post(
            &http,
            &team("pods"),
            ADMIN,
            &pod_obj("team", "free", &[], &[]),
        )
        .await,
        201,
        "pod",
    )
    .await;
    json_of(
        post(
            &http,
            &team("pods"),
            ADMIN,
            &pod_obj("team", "held", &["example.com/hold"], &[]),
        )
        .await,
        201,
        "pod",
    )
    .await;
    let facet_file = dir.path().join("facets").join("ns-team.sqlite");
    assert!(facet_file.exists());

    let w = get(
        &http,
        &format!("{base}/api/v1/configmaps?watch=true"),
        ADMIN,
    )
    .await;
    let mut cm_watch = WatchReader::new(w);
    wait_frame(&mut cm_watch, Duration::from_secs(5), |e| {
        e["type"] == "ADDED"
    })
    .await;
    let w = get(&http, &format!("{ns_url}?watch=true"), ADMIN).await;
    assert_eq!(w.status(), 200);
    let mut ns_watch = WatchReader::new(w);
    wait_frame(&mut ns_watch, Duration::from_secs(5), |e| {
        e["type"] == "ADDED" && e["object"]["metadata"]["name"] == "team"
    })
    .await;

    // Unauthorized: denied.
    assert_eq!(
        delete(&http, &format!("{ns_url}/team"), USER_RO)
            .await
            .status(),
        403
    );
    assert_eq!(
        delete(&http, &format!("{ns_url}/team"), NODE_A)
            .await
            .status(),
        403
    );

    let term = json_of(
        delete(&http, &format!("{ns_url}/team"), ADMIN).await,
        200,
        "delete ns",
    )
    .await;
    assert_eq!(term["status"]["phase"], "Terminating");
    assert!(term["metadata"]["deletionTimestamp"].is_string());
    // Non-Pod objects and finalizer-free Pods are gone; the held Pod is terminating.
    assert_eq!(get(&http, &team("configmaps/c"), ADMIN).await.status(), 404);
    assert_eq!(get(&http, &team("secrets/s"), ADMIN).await.status(), 404);
    assert_eq!(get(&http, &team("pods/free"), ADMIN).await.status(), 404);
    let held = json_of(get(&http, &team("pods/held"), ADMIN).await, 200, "held").await;
    assert!(held["metadata"]["deletionTimestamp"].is_string());
    let ev = wait_frame(&mut cm_watch, Duration::from_secs(5), |e| {
        e["type"] == "DELETED"
    })
    .await;
    assert_eq!(ev["object"]["metadata"]["namespace"], "team");
    // The Namespace Watch observes the transition to Terminating.
    let ev = wait_frame(&mut ns_watch, Duration::from_secs(5), |e| {
        e["object"]["metadata"]["name"] == "team"
    })
    .await;
    assert_eq!(ev["type"], "MODIFIED");
    assert_eq!(ev["object"]["status"]["phase"], "Terminating");
    drop(ns_watch);
    // NamespaceLifecycle: no new objects while Terminating.
    assert_eq!(
        post(
            &http,
            &team("configmaps"),
            ADMIN,
            &cm_obj("team", "late", &[], &[])
        )
        .await
        .status(),
        403
    );

    // The drain is durable across a Parent Supervisor restart.
    srv.shutdown().await;
    let (srv, base) = boot(test_config(dir.path()), &http, false).await;
    let ns_url = format!("{base}/api/v1/namespaces");
    let team = |p: &str| format!("{base}/api/v1/namespaces/team/{p}");
    assert!(srv
        .runtime()
        .cp
        .lock()
        .unwrap()
        .pending_intents()
        .iter()
        .any(|i| matches!(i, FacetIntent::DeleteNamespace { name, .. } if name == "team")));
    let still = json_of(
        get(&http, &format!("{ns_url}/team"), ADMIN).await,
        200,
        "ns",
    )
    .await;
    assert_eq!(still["status"]["phase"], "Terminating");
    // A fresh Watch after the restart must see the final DELETED of the Namespace.
    // (History does not survive a restart, so it starts "now" with a synthetic ADDED.)
    let w = get(&http, &format!("{ns_url}?watch=true"), ADMIN).await;
    assert_eq!(w.status(), 200);
    let mut ns_watch = WatchReader::new(w);
    let ev = wait_frame(&mut ns_watch, Duration::from_secs(5), |e| {
        e["object"]["metadata"]["name"] == "team"
    })
    .await;
    assert_eq!(ev["type"], "ADDED");
    assert_eq!(ev["object"]["status"]["phase"], "Terminating");

    // Releasing the last finalizer lets the reconciler finish the cascade.
    json_of(
        patch(
            &http,
            &team("pods/held"),
            ADMIN,
            MERGE,
            &json!({"metadata": {"finalizers": null}}),
        )
        .await,
        200,
        "release",
    )
    .await;
    srv.runtime().cp.lock().unwrap().reconcile_facets().unwrap();
    assert_eq!(
        get(&http, &format!("{ns_url}/team"), ADMIN).await.status(),
        404
    );
    let ev = wait_frame(&mut ns_watch, Duration::from_secs(5), |e| {
        e["object"]["metadata"]["name"] == "team"
    })
    .await;
    assert_eq!(ev["type"], "DELETED");
    drop(ns_watch);
    assert_eq!(get(&http, &team("pods/held"), ADMIN).await.status(), 404);
    assert!(!facet_file.exists(), "Child Facet SQLite must be deleted");
    {
        let cp = srv.runtime().cp.lock().unwrap();
        assert!(cp.pending_intents().is_empty());
        assert!(!cp
            .facets()
            .active_facets()
            .contains(&FacetId::Namespace("team".to_owned())));
    }
    // The name is reusable and starts empty.
    json_of(
        post(&http, &ns_url, ADMIN, &ns_obj("team")).await,
        201,
        "recreate",
    )
    .await;
    let list = json_of(get(&http, &team("configmaps"), ADMIN).await, 200, "list").await;
    assert!(list["items"].as_array().unwrap().is_empty());
    srv.shutdown().await;
}

// ---------------------------------------------------------------------------
// #16: kubelet Lease updates
// ---------------------------------------------------------------------------

/// PUT/PATCH of a `kube-node-lease` Lease keep the request's metadata and spec, stamp
/// `renewTime` from the server clock and keep the Node Ready.
#[tokio::test]
async fn node_lease_updates_keep_metadata_and_spec() {
    let dir = TempDir::new().unwrap();
    let http = Client::new();
    let (srv, base) = boot(test_config(dir.path()), &http, false).await;
    json_of(
        post(
            &http,
            &format!("{base}/api/v1/nodes"),
            NODE_A,
            &node_obj("node-a"),
        )
        .await,
        201,
        "node",
    )
    .await;
    let mut lease = lease_obj("kube-node-lease", "node-a", 40);
    lease["metadata"]["labels"] = json!({"team": "infra"});
    let created = json_of(
        post(&http, &format!("{base}{LEASES}"), NODE_A, &lease).await,
        201,
        "lease",
    )
    .await;
    let item = format!("{base}{LEASES}/node-a");
    let start_ms = 1_765_584_000_000u64;
    assert_eq!(
        created["spec"]["renewTime"],
        coracle_local::wire::format_micro_time(start_ms),
        "create stamps the server clock"
    );
    // Advance the server clock before every write: each write must stamp *its own*
    // server time (not echo the stored or the requested renewTime).
    advance_clock(&srv, 5_000);
    let server_now = json!(coracle_local::wire::format_micro_time(start_ms + 5_000));

    let mut body = created.clone();
    body["metadata"]["labels"] = json!({"team": "infra", "zone": "z1"});
    body["metadata"]["annotations"] = json!({"note": "kept"});
    body["spec"]["holderIdentity"] = json!("node-a-kubelet");
    body["spec"]["leaseDurationSeconds"] = json!(50);
    body["spec"]["renewTime"] = json!("2001-01-01T00:00:00.000000Z");
    let updated = json_of(put(&http, &item, NODE_A, &body).await, 200, "put lease").await;
    assert_eq!(
        updated["metadata"]["labels"],
        json!({"team": "infra", "zone": "z1"})
    );
    assert_eq!(updated["spec"]["holderIdentity"], "node-a-kubelet");
    assert_eq!(updated["spec"]["leaseDurationSeconds"], 50);
    assert_eq!(
        updated["spec"]["renewTime"], server_now,
        "renewTime comes from the server clock"
    );
    assert_eq!(updated["metadata"]["uid"], created["metadata"]["uid"]);
    assert!(rv_of(&updated) > rv_of(&created));
    assert_eq!(
        json_of(get(&http, &item, NODE_A).await, 200, "get lease").await["spec"]["renewTime"],
        server_now
    );

    advance_clock(&srv, 7_000);
    let patched = json_of(
        patch(
            &http,
            &item,
            NODE_A,
            STRATEGIC,
            &json!({"metadata": {"labels": {"extra": "1"}}}),
        )
        .await,
        200,
        "patch lease",
    )
    .await;
    assert_eq!(patched["metadata"]["labels"]["zone"], "z1");
    assert_eq!(patched["metadata"]["labels"]["extra"], "1");
    let patched_now = json!(coracle_local::wire::format_micro_time(start_ms + 12_000));
    assert_eq!(
        patched["spec"]["renewTime"], patched_now,
        "PATCH stamps its own time"
    );
    assert_eq!(
        json_of(get(&http, &item, NODE_A).await, 200, "get lease").await["spec"]["renewTime"],
        patched_now
    );
    assert_eq!(patched["spec"]["holderIdentity"], "node-a-kubelet");
    // Stale RV is a conflict; another node cannot touch it.
    assert_eq!(put(&http, &item, NODE_A, &body).await.status(), 409);
    assert_eq!(
        patch(&http, &item, NODE_B, MERGE, &json!({}))
            .await
            .status(),
        403
    );
    let node = json_of(
        get(&http, &format!("{base}/api/v1/nodes/node-a"), ADMIN).await,
        200,
        "node",
    )
    .await;
    let ready = node["status"]["conditions"]
        .as_array()
        .unwrap()
        .iter()
        .any(|c| c["type"] == "Ready" && c["status"] == "True");
    assert!(ready);
    srv.shutdown().await;
}

// ---------------------------------------------------------------------------
// #6 / #11 / #12: wire format and strategic merge
// ---------------------------------------------------------------------------

/// The full Pod spec (image, command, ports, probes, ...) round-trips through POST,
/// GET, LIST and Watch.
#[tokio::test]
async fn pod_spec_is_preserved_losslessly_for_kubelet() {
    let dir = TempDir::new().unwrap();
    let http = Client::new();
    let (srv, base) = boot(test_config(dir.path()), &http, true).await;
    let container = json!({
        "name": "web", "image": "registry.example/nginx:1.27",
        "command": ["nginx"], "args": ["-g", "daemon off;"],
        "ports": [{"containerPort": 8080, "protocol": "TCP"}],
        "resources": {"requests": {"cpu": "50m"}},
        "livenessProbe": {"httpGet": {"path": "/healthz", "port": 8080}}
    });
    let body = json!({
        "apiVersion": "v1", "kind": "Pod",
        "metadata": {"name": "web", "namespace": "default"},
        "spec": {"containers": [container], "restartPolicy": "Never", "dnsPolicy": "ClusterFirst"}
    });
    // Every field the client sent is kept; kube-apiserver's container defaults are added.
    let mut expected = container.clone();
    expected["imagePullPolicy"] = json!("IfNotPresent");
    expected["terminationMessagePath"] = json!("/dev/termination-log");
    expected["terminationMessagePolicy"] = json!("File");
    let w = get(&http, &format!("{base}{PODS}?watch=true"), ADMIN).await;
    let mut reader = WatchReader::new(w);
    let created = json_of(
        post(&http, &format!("{base}{PODS}"), ADMIN, &body).await,
        201,
        "pod",
    )
    .await;
    assert_eq!(created["spec"]["containers"][0], expected);
    let got = json_of(
        get(&http, &format!("{base}{PODS}/web"), ADMIN).await,
        200,
        "get",
    )
    .await;
    assert_eq!(got["spec"]["containers"][0], expected);
    assert_eq!(got["spec"]["restartPolicy"], "Never");
    let list = json_of(
        get(&http, &format!("{base}{PODS}"), ADMIN).await,
        200,
        "list",
    )
    .await;
    assert_eq!(
        list["items"][0]["spec"]["containers"][0]["image"],
        "registry.example/nginx:1.27"
    );
    let ev = wait_frame(&mut reader, Duration::from_secs(5), |e| {
        e["type"] == "ADDED"
    })
    .await;
    assert_eq!(ev["object"]["spec"]["containers"][0], expected);
    // A label PATCH leaves the spec intact.
    let patched = json_of(
        patch(
            &http,
            &format!("{base}{PODS}/web"),
            ADMIN,
            MERGE,
            &json!({"metadata": {"labels": {"a": "b"}}}),
        )
        .await,
        200,
        "patch",
    )
    .await;
    assert_eq!(patched["spec"]["containers"][0], expected);
    srv.shutdown().await;
}

/// `{"$patch": "delete"}` on a map removes the field; `[{"$patch": "replace"}, ...]`
/// replaces a whole merge-keyed list.
#[tokio::test]
async fn strategic_merge_directives_over_http() {
    let dir = TempDir::new().unwrap();
    let http = Client::new();
    let (srv, base) = boot(test_config(dir.path()), &http, true).await;
    json_of(
        post(
            &http,
            &format!("{base}{CMS}"),
            ADMIN,
            &cm_obj("default", "lab", &[("k", "v")], &[("a", "1"), ("b", "2")]),
        )
        .await,
        201,
        "cm",
    )
    .await;
    let out = json_of(
        patch(
            &http,
            &format!("{base}{CMS}/lab"),
            ADMIN,
            STRATEGIC,
            &json!({"metadata": {"labels": {"$patch": "delete"}}}),
        )
        .await,
        200,
        "delete labels",
    )
    .await;
    assert!(
        out["metadata"]["labels"]
            .as_object()
            .is_none_or(serde_json::Map::is_empty),
        "{out}"
    );

    let mut node = node_obj("node-a");
    node["status"]["conditions"] = json!([
        {"type": "Ready", "status": "False"},
        {"type": "DiskPressure", "status": "True"}
    ]);
    json_of(
        post(&http, &format!("{base}/api/v1/nodes"), NODE_A, &node).await,
        201,
        "node",
    )
    .await;
    let out = json_of(
        patch(
            &http,
            &format!("{base}/api/v1/nodes/node-a/status"),
            NODE_A,
            STRATEGIC,
            &json!({"status": {"conditions": [{"$patch": "replace"}, {"type": "Ready", "status": "True"}]}}),
        )
        .await,
        200,
        "replace conditions",
    )
    .await;
    assert_eq!(
        out["status"]["conditions"],
        json!([{"type": "Ready", "status": "True"}])
    );
    srv.shutdown().await;
}

// ---------------------------------------------------------------------------
// #1 / #9: durable delete intents across restarts
// ---------------------------------------------------------------------------

/// A durable delete intent replayed after restart never deletes a *re-created* Pod of
/// the same name (uid / creation-RV identity check), e.g. when persisting the
/// Supervisor state failed after the original Pod was already removed.
#[tokio::test]
async fn replayed_delete_intent_never_hits_a_recreated_pod() {
    let dir = TempDir::new().unwrap();
    let http = Client::new();
    let (srv, base) = boot(test_config(dir.path()), &http, true).await;
    let pods = format!("{base}{PODS}");
    let old = json_of(
        post(
            &http,
            &pods,
            ADMIN,
            &pod_obj("default", "app", &["example.com/f"], &[]),
        )
        .await,
        201,
        "pod",
    )
    .await;
    json_of(
        delete(&http, &format!("{pods}/app"), ADMIN).await,
        200,
        "delete",
    )
    .await;
    // Snapshot of the durable state *with* the old Pod's MarkDeleting intent.
    let stale = srv.runtime().cp.lock().unwrap().supervisor_state();
    assert!(stale
        .intents
        .iter()
        .any(|i| matches!(i, FacetIntent::MarkDeleting { name, .. } if name == "app")));
    json_of(
        patch(
            &http,
            &format!("{pods}/app"),
            ADMIN,
            MERGE,
            &json!({"metadata": {"finalizers": null}}),
        )
        .await,
        200,
        "release",
    )
    .await;
    srv.runtime().cp.lock().unwrap().reconcile_facets().unwrap();
    assert_eq!(
        get(&http, &format!("{pods}/app"), ADMIN).await.status(),
        404
    );
    let new = json_of(
        post(&http, &pods, ADMIN, &pod_obj("default", "app", &[], &[])).await,
        201,
        "recreate",
    )
    .await;
    assert_ne!(new["metadata"]["uid"], old["metadata"]["uid"]);
    srv.shutdown().await;

    // Simulate the lost save: the stale intents are what the next process restores.
    {
        let conn = rusqlite::Connection::open(dir.path().join("cluster.sqlite")).unwrap();
        conn.execute(
            "UPDATE supervisor_state SET json = ?1 WHERE id = 1",
            rusqlite::params![serde_json::to_string(&stale).unwrap()],
        )
        .unwrap();
    }
    let (srv, base) = boot(test_config(dir.path()), &http, false).await;
    let pods = format!("{base}{PODS}");
    let now = json_of(
        get(&http, &format!("{pods}/app"), ADMIN).await,
        200,
        "recreated pod survives",
    )
    .await;
    assert_eq!(now["metadata"]["uid"], new["metadata"]["uid"]);
    assert!(now["metadata"]["deletionTimestamp"].is_null());
    assert!(srv
        .runtime()
        .cp
        .lock()
        .unwrap()
        .pending_intents()
        .is_empty());
    srv.shutdown().await;
}

/// MarkDeleting stays queued until physical deletion: even if the last finalizer
/// removal reached the Child Facet SQLite but the process died before `FinalizeDelete`
/// was persisted, the restarted Supervisor still garbage-collects the Pod.
#[tokio::test]
async fn delete_intent_survives_crash_between_finalizer_removal_and_finalize_delete() {
    let dir = TempDir::new().unwrap();
    let http = Client::new();
    let (srv, base) = boot(test_config(dir.path()), &http, true).await;
    let pods = format!("{base}{PODS}");
    json_of(
        post(
            &http,
            &pods,
            ADMIN,
            &pod_obj("default", "job", &["example.com/f"], &[]),
        )
        .await,
        201,
        "pod",
    )
    .await;
    json_of(
        delete(&http, &format!("{pods}/job"), ADMIN).await,
        200,
        "delete",
    )
    .await;
    {
        let mut cp = srv.runtime().cp.lock().unwrap();
        // Repeated reconciles keep the intent while the finalizer remains.
        cp.reconcile_facets().unwrap();
        cp.reconcile_facets().unwrap();
        assert!(cp
            .pending_intents()
            .iter()
            .any(|i| matches!(i, FacetIntent::MarkDeleting { name, .. } if name == "job")));
        // Crash window: the child SQLite already holds the finalizer-free Pod, but no
        // FinalizeDelete was ever enqueued.
        let facet = FacetId::Namespace("default".to_owned());
        let key = coracle_ports::ResourceKey::namespaced(
            coracle_ports::ResourceKind::Pod,
            "default",
            "job",
        );
        let Some(KubeObject::Pod(mut pod)) = cp.facets().facet_get(&facet, &key).unwrap() else {
            panic!("pod must exist");
        };
        pod.meta.finalizers.clear();
        let rv = cp.store().current_rv();
        pod.meta.resource_version = rv;
        cp.facets_mut()
            .facet_put(&facet, KubeObject::Pod(pod))
            .unwrap();
        assert!(!cp
            .pending_intents()
            .iter()
            .any(|i| matches!(i, FacetIntent::FinalizeDelete { .. })));
    }
    srv.shutdown().await;
    let (srv, base) = boot(test_config(dir.path()), &http, false).await;
    assert_eq!(
        get(&http, &format!("{base}{PODS}/job"), ADMIN)
            .await
            .status(),
        404,
        "restart must finish the accepted delete"
    );
    assert!(srv
        .runtime()
        .cp
        .lock()
        .unwrap()
        .pending_intents()
        .is_empty());
    srv.shutdown().await;
}

// ---------------------------------------------------------------------------
// #5 / #19: Watch stream lifecycle
// ---------------------------------------------------------------------------

fn subscribers(srv: &RunningServer) -> usize {
    srv.runtime()
        .cp
        .lock()
        .unwrap()
        .watch_bus()
        .subscriber_count()
}

/// A client that disconnects from an idle Watch (no timeout, no bookmarks, no matching
/// events) releases its pump task and broadcast subscription.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn disconnected_idle_watch_releases_its_pump() {
    let dir = TempDir::new().unwrap();
    let http = Client::new();
    let (srv, base) = boot(test_config(dir.path()), &http, true).await;
    let baseline = subscribers(&srv);
    let mut streams = Vec::new();
    for _ in 0..5 {
        let resp = get(
            &http,
            &format!("{base}{CMS}?watch=true&resourceVersion=1"),
            ADMIN,
        )
        .await;
        assert_eq!(resp.status(), 200);
        streams.push(resp);
    }
    assert_eq!(subscribers(&srv), baseline + 5);
    drop(streams);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while subscribers(&srv) != baseline {
        assert!(
            tokio::time::Instant::now() < deadline,
            "idle watch pumps leaked after disconnect: {} subscribers",
            subscribers(&srv)
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    srv.shutdown().await;
}

/// Publishes 128 large MODIFIED events (`payload_kib` each) — far more than a stalled
/// Watch's frame queue plus socket buffers can hold.
fn flood_configmap(srv: &RunningServer, payload_kib: usize) {
    let mut cp = srv.runtime().cp.lock().unwrap();
    let admin = coracle_ports::CallerIdentity::ClusterAdmin;
    let key = coracle_ports::ResourceKey::namespaced(
        coracle_ports::ResourceKind::ConfigMap,
        "default",
        "big",
    );
    let payload = "x".repeat(payload_kib * 1024);
    for i in 0..128 {
        let KubeObject::ConfigMap(mut cm) = cp.get(&admin, &key).unwrap() else {
            unreachable!()
        };
        cm.data.insert("k".to_owned(), format!("{i}{payload}"));
        let rv = cm.meta.resource_version;
        cp.update_cas(&admin, KubeObject::ConfigMap(cm), rv)
            .unwrap();
    }
}

async fn wait_subscribers(rt: &coracle_local::StandaloneRuntime, want: usize, within: Duration) {
    let deadline = tokio::time::Instant::now() + within;
    loop {
        let n = rt.cp.lock().unwrap().watch_bus().subscriber_count();
        if n == want {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "watch pump still subscribed ({n} != {want}) after {within:?}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// A client that stops reading (TCP and frame buffers full) cannot block graceful
/// shutdown: the pump's *blocked send* is cancelled by the shutdown signal itself —
/// observed well before the connection force-close grace period (3 s) could kick in.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stalled_watch_client_does_not_block_shutdown() {
    let dir = TempDir::new().unwrap();
    let http = Client::new();
    let (srv, base) = boot(test_config(dir.path()), &http, true).await;
    let created = json_of(
        post(
            &http,
            &format!("{base}{CMS}"),
            ADMIN,
            &cm_obj("default", "big", &[("k", "")], &[]),
        )
        .await,
        201,
        "cm",
    )
    .await;
    let baseline = subscribers(&srv);
    // Open a Watch and never read from it (the receiver stays open throughout).
    let stalled = get(
        &http,
        &format!("{base}{CMS}?watch=true&resourceVersion={}", rv_of(&created)),
        ADMIN,
    )
    .await;
    assert_eq!(stalled.status(), 200);
    flood_configmap(&srv, 512);
    // The pump is alive and blocked in `send` (queue full, client not reading).
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(subscribers(&srv), baseline + 1);

    let rt = srv.runtime().clone();
    let started = tokio::time::Instant::now();
    let stopping = tokio::spawn(srv.shutdown());
    // Cancelled by the shutdown signal, not by the 3 s force-close of connections.
    wait_subscribers(&rt, baseline, Duration::from_millis(1_500)).await;
    assert!(started.elapsed() < Duration::from_secs(3));
    drop(rt);
    tokio::time::timeout(Duration::from_secs(15), stopping)
        .await
        .expect("shutdown must not hang on a stalled Watch client")
        .unwrap();
    drop(stalled);
}

/// `timeoutSeconds` also bounds a *blocked* send: a stalled client cannot keep its pump
/// (and broadcast subscription) alive past the deadline while the server keeps running.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stalled_watch_send_is_bounded_by_timeout_seconds() {
    let dir = TempDir::new().unwrap();
    let http = Client::new();
    let (srv, base) = boot(test_config(dir.path()), &http, true).await;
    let created = json_of(
        post(
            &http,
            &format!("{base}{CMS}"),
            ADMIN,
            &cm_obj("default", "big", &[("k", "")], &[]),
        )
        .await,
        201,
        "cm",
    )
    .await;
    // Publish first (slow in debug builds), then open the stalled Watch from before the
    // flood: the history replay (~26 MiB, within the retained-bytes bound) immediately
    // fills every buffer, so the short deadline is reached while `send` is blocked.
    flood_configmap(&srv, 200);
    let baseline = subscribers(&srv);
    let requested = tokio::time::Instant::now();
    let stalled = get(
        &http,
        &format!(
            "{base}{CMS}?watch=true&timeoutSeconds=3&resourceVersion={}",
            rv_of(&created)
        ),
        ADMIN,
    )
    .await;
    assert_eq!(stalled.status(), 200);
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(subscribers(&srv), baseline + 1, "pump blocked in send");
    // No shutdown: only the deadline can release it.
    let rt = srv.runtime().clone();
    wait_subscribers(&rt, baseline, Duration::from_secs(8)).await;
    // The deadline itself released it: not earlier than 3 s, and not much later.
    let held = requested.elapsed();
    assert!(
        (Duration::from_secs(3)..Duration::from_secs(6)).contains(&held),
        "timeoutSeconds=3 ended the Watch after {held:?}"
    );
    drop(rt);
    drop(stalled);
    srv.shutdown().await;
}

/// Once `timeoutSeconds` has passed nothing more is queued, even though the stream has
/// free buffer slots: a Watch that is already over (`0`) never sends its initial list.
/// Repeated, because the bug was a race between the deadline and the free slot.
#[tokio::test]
async fn watch_past_its_deadline_queues_no_frame() {
    let dir = TempDir::new().unwrap();
    let http = Client::new();
    let (srv, base) = boot(test_config(dir.path()), &http, true).await;
    for i in 0..4 {
        json_of(
            post(
                &http,
                &format!("{base}{CMS}"),
                ADMIN,
                &cm_obj("default", &format!("c{i}"), &[], &[]),
            )
            .await,
            201,
            "cm",
        )
        .await;
    }
    for round in 0..30 {
        let resp = get(
            &http,
            &format!("{base}{CMS}?watch=true&timeoutSeconds=0&allowWatchBookmarks=true"),
            ADMIN,
        )
        .await;
        assert_eq!(resp.status(), 200);
        assert_eq!(resp.text().await.unwrap(), "", "round {round}");
    }
    srv.shutdown().await;
}
