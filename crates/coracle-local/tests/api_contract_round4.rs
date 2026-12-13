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

/// The `dryRun` check decodes the query like the handlers do: a percent-encoded key is
/// still refused, on create and on delete, and nothing is stored or removed.
#[tokio::test]
async fn percent_encoded_dry_run_key_is_refused() {
    let dir = TempDir::new().unwrap();
    let http = Client::new();
    let (srv, base) = boot(config(dir.path()), &http).await;
    for key in ["%64ryRun", "dry%52un", "%64%72%79%52%75%6E"] {
        json_of(
            post(
                &http,
                &format!("{base}{CMS}?{key}=All"),
                ADMIN,
                &cm_obj("default", "ghost", &[], &[]),
            )
            .await,
            400,
            key,
        )
        .await;
        assert_eq!(
            get(&http, &format!("{base}{CMS}/ghost"), ADMIN)
                .await
                .status(),
            404,
            "{key}"
        );
    }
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
    json_of(
        auth(http.delete(format!("{item}?%64ryRun=All")), ADMIN)
            .send()
            .await
            .unwrap(),
        400,
        "encoded dry-run delete",
    )
    .await;
    assert_eq!(get(&http, &item, ADMIN).await.status(), 200);
    srv.shutdown().await;
}

/// A terminating Pod stored by an older build, whose non-empty spec lacks the defaults
/// a current decode adds, can still release its Finalizers with a metadata-only PATCH
/// and with a PUT of the object as read.
#[tokio::test]
async fn pod_stored_without_defaults_can_release_its_finalizers() {
    use coracle_ports::{CallerIdentity, KubeObject, ObjectMeta, Pod, PodPhase, PodSpec};
    let dir = TempDir::new().unwrap();
    let http = Client::new();
    let (srv, base) = boot(config(dir.path()), &http).await;
    for (name, release_with_put) in [("old-patch", false), ("old-put", true)] {
        let mut meta = ObjectMeta::new(name, Some("default".to_owned()));
        meta.finalizers = vec!["example.com/a".to_owned()];
        let pod = Pod {
            meta,
            spec: PodSpec {
                node_name: None,
                service_account_name: "default".to_owned(),
                referenced_secrets: Vec::new(),
                referenced_config_maps: vec!["c".to_owned()],
                containers: vec!["app".to_owned()],
                wire_spec_json: r#"{"containers":[{"image":"busybox:1.36","name":"app"}],"volumes":[{"configMap":{"name":"c"},"name":"cfg"}]}"#.to_owned(),
            },
            phase: PodPhase::Pending,
        };
        srv.runtime()
            .cp
            .lock()
            .unwrap()
            .create(&CallerIdentity::ClusterAdmin, KubeObject::Pod(pod))
            .unwrap();
        let item = format!("{base}{PODS}/{name}");
        json_of(
            auth(http.delete(&item), ADMIN).send().await.unwrap(),
            200,
            "delete",
        )
        .await;
        if release_with_put {
            let mut cur = json_of(get(&http, &item, ADMIN).await, 200, "get").await;
            cur["metadata"]["finalizers"] = json!([]);
            json_of(
                put(&http, &item, ADMIN, &cur).await,
                200,
                "finalizer-only put",
            )
            .await;
        } else {
            json_of(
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
        }
        srv.runtime().cp.lock().unwrap().reconcile_facets().unwrap();
        assert_eq!(get(&http, &item, ADMIN).await.status(), 404, "{name}");
    }
    srv.shutdown().await;
}
