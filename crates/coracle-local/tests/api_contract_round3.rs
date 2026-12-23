#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Kubernetes API contract regressions for Adapter 2 (CodeRabbit review round 3).
//!
//! Real HTTP(S) server, real `wasmtime` Child Facets, real SQLite files: the TLS
//! endpoint that client-go trusts through the generated kubeconfig, LIST / Watch
//! `resourceVersion` bounds, RV-ordered initial Watch events, finalizer-only edits of
//! `spec: {}` Pods in one write, heartbeat-Lease finalizer release and startup
//! configuration validation.

mod common;

use common::*;
use coracle_local::{start_server, RunningServer, StandaloneConfig};
use reqwest::Client;
use serde_json::{json, Value};
use std::path::Path;
use std::time::Duration;
use tempfile::TempDir;

const CMS: &str = "/api/v1/namespaces/default/configmaps";
const PODS: &str = "/api/v1/namespaces/default/pods";
const LEASES: &str = "/apis/coordination.k8s.io/v1/namespaces/kube-node-lease/leases";

async fn boot(cfg: StandaloneConfig, http: &Client) -> (RunningServer, String) {
    let srv = start_server(cfg).await.unwrap();
    let base = srv.base_url();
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
    (srv, base)
}

async fn json_of(resp: reqwest::Response, want: u16, what: &str) -> Value {
    let code = resp.status().as_u16();
    let body: Value = resp.json().await.unwrap_or(Value::Null);
    assert_eq!(code, want, "{what}: {body}");
    body
}

async fn delete(http: &Client, url: &str, token: &str) -> reqwest::Response {
    auth(http.delete(url), token).send().await.unwrap()
}

fn config(dir: &Path) -> StandaloneConfig {
    test_config(dir)
}

/// The TLS endpoint: clients that trust the CA embedded in the generated kubeconfig
/// authenticate with their bearer token; untrusted or plain-HTTP clients cannot connect.
#[tokio::test]
async fn tls_endpoint_is_trusted_through_the_generated_kubeconfig() {
    let dir = TempDir::new().unwrap();
    let mut cfg = config(dir.path());
    // The self-signed material is minted by the server itself, under the data-dir lock.
    cfg.self_signed_tls = Some(Vec::new());
    let srv = start_server(cfg).await.unwrap();
    let base = srv.base_url();
    assert!(base.starts_with("https://127.0.0.1:"));
    let on_disk =
        std::fs::read_to_string(coracle_local::tls::self_signed_ca_path(dir.path())).unwrap();
    assert_eq!(srv.ca_pem(), Some(on_disk.as_str()));

    // Build the client exactly from the kubeconfig a kubelet would load.
    let kc: serde_yaml::Value = serde_yaml::from_str(&coracle_local::generate_kubeconfig(
        &base,
        NODE_A,
        "coracle-standalone",
        srv.ca_pem(),
    ))
    .unwrap();
    let server = kc["clusters"][0]["cluster"]["server"].as_str().unwrap();
    let ca_b64 = kc["clusters"][0]["cluster"]["certificate-authority-data"]
        .as_str()
        .unwrap();
    use base64::Engine as _;
    let ca = base64::engine::general_purpose::STANDARD
        .decode(ca_b64)
        .unwrap();
    let token = kc["users"][0]["user"]["token"].as_str().unwrap();
    let trusted = Client::builder()
        .tls_built_in_root_certs(false)
        .add_root_certificate(reqwest::Certificate::from_pem(&ca).unwrap())
        .build()
        .unwrap();
    // Admin bootstrap over TLS, then the kubelet registers its Node and Lease.
    assert_eq!(
        post(
            &trusted,
            &format!("{server}/api/v1/namespaces"),
            ADMIN,
            &ns_obj("default")
        )
        .await
        .status(),
        201
    );
    assert_eq!(
        post(
            &trusted,
            &format!("{server}/api/v1/nodes"),
            token,
            &node_obj("node-a")
        )
        .await
        .status(),
        201
    );
    assert_eq!(
        post(
            &trusted,
            &format!("{server}{LEASES}"),
            token,
            &lease_obj("kube-node-lease", "node-a", 40)
        )
        .await
        .status(),
        201
    );
    // No token: anonymous 403 (authentication is what TLS enables, not bypasses).
    assert_eq!(
        trusted
            .get(format!("{server}/version"))
            .send()
            .await
            .unwrap()
            .status(),
        403
    );
    // A client that does not trust Coracle's CA cannot complete the handshake.
    let untrusted = Client::builder()
        .tls_built_in_root_certs(false)
        .build()
        .unwrap();
    assert!(untrusted
        .get(format!("{server}/healthz"))
        .send()
        .await
        .is_err());
    // Plain HTTP to the TLS port never reaches the API.
    let plain = format!("http://{}/healthz", srv.local_addr());
    let res = Client::new()
        .get(plain)
        .timeout(Duration::from_secs(5))
        .send()
        .await;
    assert!(res.map_or(true, |r| !r.status().is_success()));
    srv.shutdown().await;
}

/// Startup validation happens before any listener or state: a zero controller interval
/// would panic inside tokio after `/readyz` reported ok.
#[tokio::test]
async fn zero_controller_interval_is_rejected_at_startup() {
    let dir = TempDir::new().unwrap();
    let mut cfg = config(dir.path());
    cfg.controller_interval = Some(Duration::ZERO);
    let err = start_server(cfg).await.unwrap_err();
    assert!(err.to_string().contains("controller_interval"), "{err}");
    assert!(!dir.path().join("cluster.sqlite").exists());
}

/// LIST honours `resourceVersion` / `resourceVersionMatch`; a Watch never starts at a
/// future RV (so it can never bookmark one).
#[tokio::test]
async fn list_and_watch_enforce_resource_version_bounds() {
    let dir = TempDir::new().unwrap();
    let http = Client::new();
    let (srv, base) = boot(config(dir.path()), &http).await;
    for name in ["a", "b"] {
        json_of(
            post(
                &http,
                &format!("{base}{CMS}"),
                ADMIN,
                &cm_obj("default", name, &[], &[]),
            )
            .await,
            201,
            name,
        )
        .await;
    }
    let list = json_of(
        get(&http, &format!("{base}{CMS}"), ADMIN).await,
        200,
        "list",
    )
    .await;
    let current: u64 = list["metadata"]["resourceVersion"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    let future = current + 10;
    let q = |qs: &str| format!("{base}{CMS}?{qs}");
    let st = json_of(
        get(
            &http,
            &q(&format!(
                "resourceVersion={future}&resourceVersionMatch=NotOlderThan"
            )),
            ADMIN,
        )
        .await,
        504,
        "future NotOlderThan",
    )
    .await;
    assert_eq!(st["reason"], "Timeout");
    json_of(
        get(&http, &q(&format!("resourceVersion={future}")), ADMIN).await,
        504,
        "future (no match)",
    )
    .await;
    json_of(
        get(
            &http,
            &q(&format!(
                "resourceVersion={current}&resourceVersionMatch=NotOlderThan"
            )),
            ADMIN,
        )
        .await,
        200,
        "current NotOlderThan",
    )
    .await;
    json_of(
        get(
            &http,
            &q(&format!(
                "resourceVersion={current}&resourceVersionMatch=Exact"
            )),
            ADMIN,
        )
        .await,
        200,
        "current Exact",
    )
    .await;
    json_of(
        get(
            &http,
            &q(&format!(
                "resourceVersion={}&resourceVersionMatch=Exact",
                current - 1
            )),
            ADMIN,
        )
        .await,
        410,
        "older Exact",
    )
    .await;
    json_of(
        get(
            &http,
            &q("resourceVersion=1&resourceVersionMatch=Bogus"),
            ADMIN,
        )
        .await,
        400,
        "unknown match",
    )
    .await;
    json_of(
        get(&http, &q("resourceVersionMatch=NotOlderThan"), ADMIN).await,
        400,
        "match without rv",
    )
    .await;
    // Watch from a future RV: rejected up front (no 200 stream, no bookmark at RV 20).
    json_of(
        get(
            &http,
            &q(&format!(
                "watch=true&allowWatchBookmarks=true&resourceVersion={future}"
            )),
            ADMIN,
        )
        .await,
        504,
        "future watch",
    )
    .await;
    srv.shutdown().await;
}

/// The synthetic initial `ADDED` events of a Watch from "now" arrive in increasing RV
/// order (not SQLite name order).
#[tokio::test]
async fn initial_watch_events_are_in_rv_order() {
    let dir = TempDir::new().unwrap();
    let http = Client::new();
    let (srv, base) = boot(config(dir.path()), &http).await;
    for name in ["z", "m", "a"] {
        json_of(
            post(
                &http,
                &format!("{base}{CMS}"),
                ADMIN,
                &cm_obj("default", name, &[], &[]),
            )
            .await,
            201,
            name,
        )
        .await;
    }
    let mut w = WatchReader::new(get(&http, &format!("{base}{CMS}?watch=true"), ADMIN).await);
    let mut seen = Vec::new();
    for _ in 0..3 {
        let ev = w.next(Duration::from_secs(5)).await.unwrap();
        assert_eq!(ev["type"], "ADDED");
        seen.push((
            rv_of(&ev["object"]),
            ev["object"]["metadata"]["name"]
                .as_str()
                .unwrap()
                .to_owned(),
        ));
    }
    assert!(seen.windows(2).all(|p| p[0].0 < p[1].0), "{seen:?}");
    assert_eq!(
        seen.iter().map(|s| s.1.as_str()).collect::<Vec<_>>(),
        ["z", "m", "a"]
    );
    srv.shutdown().await;
}

/// A terminating `spec: {}` Pod can drop its Finalizers with a metadata-only PATCH
/// (the re-encoded spec is not augmented), and several Finalizers are removed in one
/// write (one RV, one MODIFIED), after which the Pod is garbage collected.
#[tokio::test]
async fn finalizer_only_patch_on_empty_spec_pod_is_one_write() {
    let dir = TempDir::new().unwrap();
    let http = Client::new();
    let (srv, base) = boot(config(dir.path()), &http).await;
    let pod = json!({
        "apiVersion": "v1", "kind": "Pod",
        "metadata": {"name": "bare", "namespace": "default",
                     "finalizers": ["example.com/a", "example.com/b"]},
        "spec": {}
    });
    json_of(
        post(&http, &format!("{base}{PODS}"), ADMIN, &pod).await,
        201,
        "pod",
    )
    .await;
    let item = format!("{base}{PODS}/bare");
    let term = json_of(delete(&http, &item, ADMIN).await, 200, "delete").await;
    assert!(term["metadata"]["deletionTimestamp"].is_string());
    let from = rv_of(&term);
    let mut w = WatchReader::new(
        get(
            &http,
            &format!("{base}{PODS}?watch=true&resourceVersion={from}"),
            ADMIN,
        )
        .await,
    );
    let released = json_of(
        patch(
            &http,
            &item,
            ADMIN,
            MERGE,
            &json!({"metadata": {"finalizers": null}}),
        )
        .await,
        200,
        "finalizer-only patch",
    )
    .await;
    assert_eq!(rv_of(&released), from + 1, "both removals in one write");
    assert!(released["spec"].get("containers").is_none());
    let ev = w.next(Duration::from_secs(5)).await.unwrap();
    assert_eq!(ev["type"], "MODIFIED");
    assert_eq!(ev["object"]["metadata"]["finalizers"], Value::Null);
    srv.runtime().cp.lock().unwrap().reconcile_facets().unwrap();
    let ev = w.next(Duration::from_secs(5)).await.unwrap();
    assert_eq!(ev["type"], "DELETED", "no intermediate MODIFIED");
    assert_eq!(get(&http, &item, ADMIN).await.status(), 404);
    srv.shutdown().await;
}

/// Releasing the last Finalizer of a terminating heartbeat Lease through the kubelet's
/// own PUT completes its deletion (it is not stored as a finalizer-less terminating
/// Lease, and the release is not a heartbeat).
#[tokio::test]
async fn heartbeat_lease_finalizer_release_completes_deletion() {
    let dir = TempDir::new().unwrap();
    let http = Client::new();
    let (srv, base) = boot(config(dir.path()), &http).await;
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
    lease["metadata"]["finalizers"] = json!(["example.com/hold"]);
    json_of(
        post(&http, &format!("{base}{LEASES}"), NODE_A, &lease).await,
        201,
        "lease",
    )
    .await;
    let item = format!("{base}{LEASES}/node-a");
    let term = json_of(delete(&http, &item, ADMIN).await, 200, "delete lease").await;
    assert!(term["metadata"]["deletionTimestamp"].is_string());
    // The Lease expires and the Node turns NotReady before the Finalizer is released.
    {
        let mut cp = srv.runtime().cp.lock().unwrap();
        cp.clock_mut().advance(60_000).unwrap();
        assert_eq!(cp.reconcile_leases().unwrap(), vec!["node-a".to_owned()]);
    }
    let node_url = format!("{base}/api/v1/nodes/node-a");
    let ready = |node: &Value| node["status"]["conditions"][0]["status"].clone();
    let mut body = term.clone();
    body["metadata"]["finalizers"] = json!([]);
    json_of(put(&http, &item, NODE_A, &body).await, 200, "release").await;
    assert_eq!(get(&http, &item, ADMIN).await.status(), 404);
    let node = json_of(get(&http, &node_url, ADMIN).await, 200, "node").await;
    assert_eq!(ready(&node), "False", "the release is not a heartbeat");
    // A plain heartbeat on a fresh Lease still works.
    json_of(
        post(
            &http,
            &format!("{base}{LEASES}"),
            NODE_A,
            &lease_obj("kube-node-lease", "node-a", 40),
        )
        .await,
        201,
        "re-create lease",
    )
    .await;
    let node = json_of(get(&http, &node_url, ADMIN).await, 200, "node").await;
    assert_eq!(ready(&node), "True", "a new Lease is a heartbeat");
    srv.shutdown().await;
}

/// A real kubelet exits unless it can initialize its `storage.k8s.io/v1` CSINode: the
/// group is discoverable, a Node creates / reads / updates only the CSINode carrying its
/// own name (NodeRestriction), and `spec.drivers` round-trips losslessly.
#[tokio::test]
async fn kubelet_manages_only_its_own_csinode() {
    let dir = TempDir::new().unwrap();
    let http = Client::new();
    let (srv, base) = boot(config(dir.path()), &http).await;
    let groups = json_of(
        get(&http, &format!("{base}/apis"), NODE_A).await,
        200,
        "apis",
    )
    .await;
    assert!(
        groups["groups"]
            .as_array()
            .unwrap()
            .iter()
            .any(|g| g["name"] == "storage.k8s.io"),
        "{groups}"
    );
    let res = json_of(
        get(&http, &format!("{base}/apis/storage.k8s.io/v1"), NODE_A).await,
        200,
        "storage discovery",
    )
    .await;
    assert_eq!(res["resources"][0]["name"], "csinodes", "{res}");

    let coll = format!("{base}/apis/storage.k8s.io/v1/csinodes");
    let csi = |name: &str| {
        json!({
            "apiVersion": "storage.k8s.io/v1", "kind": "CSINode",
            "metadata": {"name": name,
                "annotations": {"storage.alpha.kubernetes.io/migrated-plugins": "kubernetes.io/x"}},
            "spec": {"drivers": []},
        })
    };
    let created = json_of(
        post(&http, &coll, NODE_A, &csi("node-a")).await,
        201,
        "create own",
    )
    .await;
    assert_eq!(created["kind"], "CSINode");
    let migrated = json!({"storage.alpha.kubernetes.io/migrated-plugins": "kubernetes.io/x"});
    assert_eq!(
        created["metadata"]["annotations"], migrated,
        "annotations are stored"
    );
    let mut cur = json_of(
        get(&http, &format!("{coll}/node-a"), NODE_A).await,
        200,
        "get own",
    )
    .await;
    cur["spec"]["drivers"] =
        json!([{"name": "csi.example.com", "nodeID": "node-a", "topologyKeys": null}]);
    let updated = json_of(
        put(&http, &format!("{coll}/node-a"), NODE_A, &cur).await,
        200,
        "update own",
    )
    .await;
    assert_eq!(
        updated["spec"]["drivers"][0]["name"], "csi.example.com",
        "{updated}"
    );
    assert_eq!(
        updated["spec"]["drivers"][0]["nodeID"], "node-a",
        "{updated}"
    );
    assert_eq!(updated["metadata"]["annotations"], migrated);

    // A PATCH that names the resourceVersion it was decided on (as the annotation restore
    // of the rollback runbook does) never overwrites a later writer.
    let body = |rv: &Value, value: &str| json!({"metadata": {"resourceVersion": rv, "annotations": {"example.com/k": value}}});
    let read_rv = updated["metadata"]["resourceVersion"].clone();
    let own = format!("{coll}/node-a");
    let newer = json_of(
        patch(&http, &own, ADMIN, MERGE, &body(&read_rv, "newer")).await,
        200,
        "patch at the current resourceVersion",
    )
    .await;
    assert_eq!(newer["metadata"]["annotations"]["example.com/k"], "newer");
    json_of(
        patch(
            &http,
            &own,
            ADMIN,
            MERGE,
            &body(&read_rv, "from an old backup"),
        )
        .await,
        409,
        "patch at a stale resourceVersion",
    )
    .await;
    let kept = json_of(get(&http, &own, ADMIN).await, 200, "after the conflict").await;
    assert_eq!(kept, newer, "a refused patch changes nothing");

    // Another Node's CSINode, a listing, and a malformed spec are refused.
    json_of(
        post(&http, &coll, NODE_A, &csi("node-b")).await,
        403,
        "create other",
    )
    .await;
    json_of(
        post(&http, &coll, ADMIN, &csi("node-b")).await,
        201,
        "admin creates node-b",
    )
    .await;
    json_of(
        get(&http, &format!("{coll}/node-b"), NODE_A).await,
        403,
        "get other",
    )
    .await;
    json_of(get(&http, &coll, NODE_A).await, 403, "list").await;
    let mut bad = csi("node-c");
    bad["spec"]["drivers"] = json!("x");
    json_of(
        post(&http, &coll, ADMIN, &bad).await,
        400,
        "drivers not a list",
    )
    .await;
    srv.shutdown().await;
}
