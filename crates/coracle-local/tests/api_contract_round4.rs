#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Kubernetes API contract regressions for Adapter 2 (CodeRabbit re-review 6320680309).
//!
//! Real HTTP server, real `wasmtime` Child Facets, real SQLite files: `dryRun` is
//! refused instead of silently mutating, empty DELETE preconditions are rejected
//! instead of becoming unconditional, Pods whose `spec` was omitted (or `null`) can
//! release their Finalizers, and Finalizer diffs keep the stored order.

mod common;

use common::*;
use coracle_local::{start_server, RunningServer, StandaloneConfig};
use reqwest::Client;
use serde_json::{json, Value};
use std::path::Path;
use tempfile::TempDir;

const CMS: &str = "/api/v1/namespaces/default/configmaps";
const PODS: &str = "/api/v1/namespaces/default/pods";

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

async fn delete_with(http: &Client, url: &str, body: &Value) -> reqwest::Response {
    auth(http.delete(url), ADMIN)
        .json(body)
        .send()
        .await
        .unwrap()
}

fn config(dir: &Path) -> StandaloneConfig {
    test_config(dir)
}

/// `DeleteOptions.dryRun` is not implemented, so a dry-run DELETE is refused with 400
/// before anything is deleted; an empty `dryRun` list is an ordinary DELETE.
#[tokio::test]
async fn dry_run_delete_is_refused_and_deletes_nothing() {
    let dir = TempDir::new().unwrap();
    let http = Client::new();
    let (srv, base) = boot(config(dir.path()), &http).await;
    json_of(
        post(
            &http,
            &format!("{base}{CMS}"),
            ADMIN,
            &cm_obj("default", "keep", &[], &[]),
        )
        .await,
        201,
        "create",
    )
    .await;
    let item = format!("{base}{CMS}/keep");
    for body in [
        json!({"kind": "DeleteOptions", "apiVersion": "v1", "dryRun": ["All"]}),
        json!({"dryRun": "All"}),
    ] {
        json_of(
            delete_with(&http, &item, &body).await,
            400,
            "dry-run delete",
        )
        .await;
        assert_eq!(get(&http, &item, ADMIN).await.status(), 200, "{body}");
    }
    // `?dryRun=All` is refused on every mutating verb, before authorization side effects.
    json_of(
        auth(http.delete(format!("{item}?dryRun=All")), ADMIN)
            .send()
            .await
            .unwrap(),
        400,
        "dry-run query delete",
    )
    .await;
    json_of(
        post(
            &http,
            &format!("{base}{CMS}?dryRun=All"),
            ADMIN,
            &cm_obj("default", "ghost", &[], &[]),
        )
        .await,
        400,
        "dry-run create",
    )
    .await;
    assert_eq!(
        get(&http, &format!("{base}{CMS}/ghost"), ADMIN)
            .await
            .status(),
        404
    );
    json_of(
        patch(
            &http,
            &format!("{item}?dryRun=All"),
            ADMIN,
            MERGE,
            &json!({"data": {"k": "v"}}),
        )
        .await,
        400,
        "dry-run patch",
    )
    .await;
    let cur = json_of(get(&http, &item, ADMIN).await, 200, "get").await;
    assert!(cur.get("data").is_none_or(|d| d.get("k").is_none()));
    // An empty list means "not a dry run".
    json_of(
        delete_with(&http, &item, &json!({"dryRun": []})).await,
        200,
        "delete",
    )
    .await;
    assert_eq!(get(&http, &item, ADMIN).await.status(), 404);
    srv.shutdown().await;
}

/// An empty `preconditions.uid` / `preconditions.resourceVersion` is invalid (400),
/// never silently treated as "no precondition".
#[tokio::test]
async fn empty_delete_preconditions_are_rejected() {
    let dir = TempDir::new().unwrap();
    let http = Client::new();
    let (srv, base) = boot(config(dir.path()), &http).await;
    for name in ["cm", "pod"] {
        let (path, obj) = if name == "cm" {
            (CMS, cm_obj("default", name, &[], &[]))
        } else {
            (PODS, pod_obj("default", name, &[], &[]))
        };
        json_of(
            post(&http, &format!("{base}{path}"), ADMIN, &obj).await,
            201,
            name,
        )
        .await;
        let item = format!("{base}{path}/{name}");
        for pre in [json!({"uid": ""}), json!({"resourceVersion": ""})] {
            json_of(
                delete_with(&http, &item, &json!({"preconditions": pre})).await,
                400,
                "empty precondition",
            )
            .await;
            assert_eq!(get(&http, &item, ADMIN).await.status(), 200, "{pre}");
        }
    }
    srv.shutdown().await;
}

/// A Pod created with `spec` omitted or `null` stores the same empty wire spec as
/// `spec: {}`, so after DELETE its Finalizers can be released by a metadata-only PATCH
/// and by a PUT of the object as read (no spurious "spec changed" 422).
#[tokio::test]
async fn pods_with_an_omitted_spec_can_release_their_finalizers() {
    let dir = TempDir::new().unwrap();
    let http = Client::new();
    let (srv, base) = boot(config(dir.path()), &http).await;
    for (name, spec) in [("omitted", None), ("null-spec", Some(Value::Null))] {
        let mut pod = json!({
            "apiVersion": "v1", "kind": "Pod",
            "metadata": {"name": name, "namespace": "default",
                         "finalizers": ["example.com/a", "example.com/b"]},
        });
        if let Some(s) = spec {
            pod["spec"] = s;
        }
        json_of(
            post(&http, &format!("{base}{PODS}"), ADMIN, &pod).await,
            201,
            name,
        )
        .await;
        let item = format!("{base}{PODS}/{name}");
        let term = json_of(
            auth(http.delete(&item), ADMIN).send().await.unwrap(),
            200,
            "delete",
        )
        .await;
        assert!(term["metadata"]["deletionTimestamp"].is_string());

        // Metadata-only PATCH drops one Finalizer.
        json_of(
            patch(
                &http,
                &item,
                ADMIN,
                MERGE,
                &json!({"metadata": {"finalizers": ["example.com/b"]}}),
            )
            .await,
            200,
            "finalizer-only patch",
        )
        .await;
        // PUT of the object as read, minus the last Finalizer.
        let mut cur = json_of(get(&http, &item, ADMIN).await, 200, "get").await;
        cur["metadata"]["finalizers"] = json!([]);
        json_of(
            put(&http, &item, ADMIN, &cur).await,
            200,
            "finalizer-only put",
        )
        .await;
        srv.runtime().cp.lock().unwrap().reconcile_facets().unwrap();
        assert_eq!(
            get(&http, &item, ADMIN).await.status(),
            404,
            "{name} collected"
        );
    }
    srv.shutdown().await;
}

/// Finalizer diffs are set-based but order-preserving: removing a scattered subset of
/// a long list keeps the survivors in their stored order.
#[tokio::test]
async fn finalizer_removal_keeps_the_stored_order() {
    let dir = TempDir::new().unwrap();
    let http = Client::new();
    let (srv, base) = boot(config(dir.path()), &http).await;
    let all: Vec<String> = (0..2_000).map(|i| format!("example.com/f{i:05}")).collect();
    let mut pod = pod_obj("default", "many", &[], &[]);
    pod["metadata"]["finalizers"] = json!(all);
    json_of(
        post(&http, &format!("{base}{PODS}"), ADMIN, &pod).await,
        201,
        "create",
    )
    .await;
    let item = format!("{base}{PODS}/many");
    let keep: Vec<&String> = all.iter().filter(|f| !f.ends_with('7')).collect();
    let started = std::time::Instant::now();
    let released = json_of(
        patch(
            &http,
            &item,
            ADMIN,
            MERGE,
            &json!({"metadata": {"finalizers": keep}}),
        )
        .await,
        200,
        "remove a subset",
    )
    .await;
    assert!(started.elapsed() < std::time::Duration::from_secs(10));
    assert_eq!(released["metadata"]["finalizers"], json!(keep));
    srv.shutdown().await;
}

/// The kubelet admits Pods against the `allocatable` it reads back from the API server:
/// the reported Node status (capacity, allocatable, addresses, nodeInfo) round-trips
/// through create and the `status` subresource, while the core keeps owning the
/// conditions and the main resource cannot rewrite status.
#[tokio::test]
async fn node_status_capacity_round_trips_for_kubelet_admission() {
    let dir = TempDir::new().unwrap();
    let http = Client::new();
    let (srv, base) = boot(config(dir.path()), &http).await;
    let mut node = node_obj("node-a");
    node["status"] = json!({
        "capacity": {"cpu": "4", "memory": "16Gi", "pods": "110"},
        "allocatable": {"cpu": "4", "memory": "15Gi", "pods": "110"},
        "addresses": [{"type": "InternalIP", "address": "10.0.0.5"}],
        "nodeInfo": {"kubeletVersion": "v1.34.0"},
        "conditions": [{"type": "Ready", "status": "False"}]
    });
    let created = json_of(
        post(&http, &format!("{base}/api/v1/nodes"), NODE_A, &node).await,
        201,
        "register",
    )
    .await;
    assert_eq!(created["status"]["allocatable"]["pods"], "110");
    let item = format!("{base}/api/v1/nodes/node-a");
    // kubelet-style strategic-merge status PATCH changes allocatable only.
    let patched = json_of(
        patch(
            &http,
            &format!("{item}/status"),
            NODE_A,
            STRATEGIC,
            &json!({"status": {"allocatable": {"pods": "100"}}}),
        )
        .await,
        200,
        "status patch",
    )
    .await;
    assert_eq!(patched["status"]["allocatable"]["pods"], "100");
    assert_eq!(patched["status"]["capacity"]["pods"], "110");
    assert_eq!(patched["status"]["nodeInfo"]["kubeletVersion"], "v1.34.0");
    // The main resource never mutates status.
    let mut cur = json_of(get(&http, &item, ADMIN).await, 200, "get").await;
    cur["status"]["allocatable"]["pods"] = json!("0");
    let put_back = json_of(put(&http, &item, ADMIN, &cur).await, 200, "put").await;
    assert_eq!(put_back["status"]["allocatable"]["pods"], "100");
    srv.shutdown().await;
}
