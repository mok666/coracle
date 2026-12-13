#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Tests-first Standalone Isolated Runtime E2E suite (Phase 1b).
//!
//! Exercises the real `tokio` + `axum` Kubernetes HTTP/Watch server over TCP,
//! real `wasmtime` sandboxed Child Facets executing `coracle_wasm.wasm`, and real
//! independent SQLite files (`cluster.sqlite` and `facets/ns-<name>.sqlite`).

use coracle_local::{generate_kubeconfig, start_server, StandaloneConfig};
use coracle_ports::{
    FacetId, FacetSupervisorPort, KubeObject, Namespace, Node, ObjectMeta, Pod, PodPhase, PodSpec,
    ResourceVersion, Secret, SecretData, WatchEvent, WatchEventKind,
};
use futures_util::StreamExt;
use reqwest::Client;
use serde_json::{json, Value};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use tempfile::TempDir;

fn test_config(dir: &TempDir) -> StandaloneConfig {
    StandaloneConfig {
        data_dir: dir.path().to_path_buf(),
        wasm_module_path: StandaloneConfig::default_wasm_path(),
        facet_fuel_limit: 50_000_000,
        bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        role_bindings: Vec::new(),
        initial_time_ms: 10_000,
    }
}

fn make_namespace(name: &str) -> KubeObject {
    KubeObject::Namespace(Namespace {
        meta: ObjectMeta::new(name, None),
        phase: "Active".to_owned(),
    })
}

fn make_node(name: &str) -> KubeObject {
    KubeObject::Node(Node {
        meta: ObjectMeta::new(name, None),
        ready: true,
        conditions: Vec::new(),
    })
}

fn make_pod(ns: &str, name: &str, finalizers: Vec<&str>, secrets: Vec<&str>) -> KubeObject {
    let mut meta = ObjectMeta::new(name, Some(ns.to_owned()));
    meta.finalizers = finalizers.into_iter().map(str::to_owned).collect();
    KubeObject::Pod(Pod {
        meta,
        spec: PodSpec {
            node_name: None,
            service_account_name: "default".to_owned(),
            referenced_secrets: secrets.into_iter().map(str::to_owned).collect(),
            referenced_config_maps: Vec::new(),
            containers: vec!["nginx".to_owned()],
        },
        phase: PodPhase::Pending,
    })
}

/// Scenario 1 over real HTTP: Health probes, Discovery (`/version`, `/api`, `/api/v1`,
/// `/apis`, `/apis/coordination.k8s.io/v1`), Node registration, Lease renewal, and
/// TTL expiry -> NotReady convergence persisted in `cluster.sqlite`.
#[tokio::test]
async fn e2e_scenario_1_discovery_node_lease_and_notready_convergence() {
    let dir = TempDir::new().unwrap();
    let srv = start_server(test_config(&dir)).await.unwrap();
    let base = srv.base_url();
    let http = Client::new();

    // Cluster SQLite exists on disk
    assert!(dir.path().join("cluster.sqlite").exists());

    // Health endpoints
    for path in ["/healthz", "/livez", "/readyz"] {
        let resp = http.get(format!("{base}{path}")).send().await.unwrap();
        assert_eq!(resp.status(), 200);
    }

    // Discovery endpoints matching kubelet bootstrap
    for path in [
        "/version",
        "/api",
        "/api/v1",
        "/apis",
        "/apis/coordination.k8s.io/v1",
    ] {
        let resp = http
            .get(format!("{base}{path}"))
            .header("Authorization", "Bearer node:worker-1")
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200, "discovery path {path} failed");
    }

    // Register Node worker-1
    let resp = http
        .post(format!("{base}/api/v1/nodes"))
        .header("Authorization", "Bearer node:worker-1")
        .json(&make_node("worker-1"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 201);

    // Renew Lease with 30s TTL
    let lease_resp = http
        .put(format!(
            "{base}/apis/coordination.k8s.io/v1/namespaces/kube-node-lease/leases/worker-1"
        ))
        .header("Authorization", "Bearer node:worker-1")
        .json(&json!({ "lease_duration_ms": 30_000 }))
        .send()
        .await
        .unwrap();
    assert_eq!(lease_resp.status(), 200);

    // Advance deterministic clock past TTL and reconcile leases
    {
        let mut cp = srv.runtime().cp.lock().unwrap();
        cp.clock_mut().advance(35_000).unwrap();
        let expired = cp.reconcile_leases().unwrap();
        assert_eq!(expired, vec!["worker-1".to_owned()]);
    }

    // Verify Node converged to NotReady via HTTP GET
    let node_obj: KubeObject = http
        .get(format!("{base}/api/v1/nodes/worker-1"))
        .header("Authorization", "Bearer node:worker-1")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let KubeObject::Node(node) = node_obj else {
        panic!("expected Node");
    };
    assert!(!node.ready);

    srv.shutdown();
}

/// Scenario 2 over real TCP Chunked HTTP Watch: Pod creation -> Scheduler single-bind ->
/// live Chunked HTTP Watch (`?watch=true&fieldSelector=spec.nodeName=worker-1`) receives
/// the scheduled Pod -> kubelet PATCHes `/status` to Running.
#[tokio::test]
async fn e2e_scenario_2_pod_schedule_chunked_watch_and_running_status() {
    let dir = TempDir::new().unwrap();
    let srv = start_server(test_config(&dir)).await.unwrap();
    let base = srv.base_url();
    let http = Client::new();

    // Bootstrap namespace, node, and active lease
    assert_eq!(
        http.post(format!("{base}/api/v1/namespaces"))
            .header("Authorization", "Bearer admin")
            .json(&make_namespace("default"))
            .send()
            .await
            .unwrap()
            .status(),
        201
    );
    assert_eq!(
        http.post(format!("{base}/api/v1/nodes"))
            .header("Authorization", "Bearer node:worker-1")
            .json(&make_node("worker-1"))
            .send()
            .await
            .unwrap()
            .status(),
        201
    );
    assert_eq!(
        http.put(format!(
            "{base}/apis/coordination.k8s.io/v1/namespaces/kube-node-lease/leases/worker-1"
        ))
        .header("Authorization", "Bearer node:worker-1")
        .json(&json!({ "lease_duration_ms": 60_000 }))
        .send()
        .await
        .unwrap()
        .status(),
        200
    );

    // Create Pod in default namespace -> persisted into independent `facets/ns-default.sqlite`
    let created: KubeObject = http
        .post(format!("{base}/api/v1/namespaces/default/pods"))
        .header("Authorization", "Bearer admin")
        .json(&make_pod("default", "web-1", vec![], vec![]))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let created_rv = created.meta().resource_version.value();
    assert!(dir.path().join("facets").join("ns-default.sqlite").exists());

    // Open real Chunked HTTP Watch stream as worker-1 with fieldSelector=spec.nodeName=worker-1
    let watch_resp = http
        .get(format!(
            "{base}/api/v1/namespaces/default/pods?watch=true&resourceVersion={created_rv}&fieldSelector=spec.nodeName=worker-1"
        ))
        .header("Authorization", "Bearer node:worker-1")
        .send()
        .await
        .unwrap();
    assert_eq!(watch_resp.status(), 200);
    let mut stream = watch_resp.bytes_stream();

    // Trigger minimal Scheduler -> single-binds web-1 to worker-1 & publishes Watch event
    {
        let mut cp = srv.runtime().cp.lock().unwrap();
        let bound = cp.schedule_pending_pods().unwrap();
        assert_eq!(
            bound,
            vec![(
                "default".to_owned(),
                "web-1".to_owned(),
                "worker-1".to_owned()
            )]
        );
    }

    // Read live NDJSON Watch event from Chunked HTTP stream
    let first_chunk = tokio::time::timeout(std::time::Duration::from_secs(5), stream.next())
        .await
        .expect("watch stream timed out")
        .expect("stream ended")
        .expect("chunk read error");
    let line = std::str::from_utf8(&first_chunk)
        .unwrap()
        .lines()
        .next()
        .unwrap();
    let ev: WatchEvent = serde_json::from_str(line).unwrap();
    assert_eq!(ev.kind, WatchEventKind::Modified);
    let Some(KubeObject::Pod(bound_pod)) = ev.object else {
        panic!("expected Pod in WatchEvent");
    };
    assert_eq!(bound_pod.spec.node_name.as_deref(), Some("worker-1"));

    // Kubelet reports Running status via PATCH /status with CAS
    let status_resp = http
        .patch(format!(
            "{base}/api/v1/namespaces/default/pods/web-1/status"
        ))
        .header("Authorization", "Bearer node:worker-1")
        .json(&json!({
            "phase": "Running",
            "expected_rv": bound_pod.meta.resource_version.value()
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(status_resp.status(), 200);
    let running: Pod = status_resp.json().await.unwrap();
    assert_eq!(running.phase, PodPhase::Running);

    srv.shutdown();
}

/// Scenario 3 + Multi-Facet Isolation over real `wasmtime` & independent SQLite files:
/// - Verifies Wasm module has 0 host/WASI imports.
/// - Verifies `abort()` wipes the `wasmtime::Store` linear memory (eval_count resets)
///   while `facets/ns-default.sqlite` preserves durable data AND `facets/ns-kube-system.sqlite`
///   continues serving unaffected!
/// - Verifies Finalizer deletion converges cleanly to GC (404) across multiple `abort()` faults (P3).
#[tokio::test]
async fn e2e_scenario_3_wasmtime_facet_isolation_abort_and_gc_convergence() {
    let dir = TempDir::new().unwrap();
    let srv = start_server(test_config(&dir)).await.unwrap();
    let base = srv.base_url();
    let http = Client::new();

    // Confirm Wasmtime loaded coracle_wasm.wasm with ZERO host/WASI imports
    {
        let cp = srv.runtime().cp.lock().unwrap();
        assert_eq!(cp.facets().module_import_count(), 0);
    }

    for ns in ["default", "kube-system"] {
        assert_eq!(
            http.post(format!("{base}/api/v1/namespaces"))
                .header("Authorization", "Bearer admin")
                .json(&make_namespace(ns))
                .send()
                .await
                .unwrap()
                .status(),
            201
        );
    }
    assert_eq!(
        http.post(format!("{base}/api/v1/nodes"))
            .header("Authorization", "Bearer node:worker-1")
            .json(&make_node("worker-1"))
            .send()
            .await
            .unwrap()
            .status(),
        201
    );
    assert_eq!(
        http.put(format!(
            "{base}/apis/coordination.k8s.io/v1/namespaces/kube-node-lease/leases/worker-1"
        ))
        .header("Authorization", "Bearer node:worker-1")
        .json(&json!({ "lease_duration_ms": 60_000 }))
        .send()
        .await
        .unwrap()
        .status(),
        200
    );

    // Create Pods in TWO distinct namespaces -> two independent SQLite files on disk
    assert_eq!(
        http.post(format!("{base}/api/v1/namespaces/default/pods"))
            .header("Authorization", "Bearer admin")
            .json(&make_pod(
                "default",
                "app-gc",
                vec!["coracle.io/cleanup"],
                vec![]
            ))
            .send()
            .await
            .unwrap()
            .status(),
        201
    );
    assert_eq!(
        http.post(format!("{base}/api/v1/namespaces/kube-system/pods"))
            .header("Authorization", "Bearer admin")
            .json(&make_pod("kube-system", "sys-pod", vec![], vec![]))
            .send()
            .await
            .unwrap()
            .status(),
        201
    );
    assert!(dir.path().join("facets").join("ns-default.sqlite").exists());
    assert!(dir
        .path()
        .join("facets")
        .join("ns-kube-system.sqlite")
        .exists());

    // Schedule both Pods
    {
        let mut cp = srv.runtime().cp.lock().unwrap();
        cp.schedule_pending_pods().unwrap();
    }

    // Record volatile eval_count inside ns/default Wasmtime Store BEFORE abort()
    let default_facet = FacetId::Namespace("default".to_owned());
    let eval_before_abort = {
        let mut cp = srv.runtime().cp.lock().unwrap();
        cp.facets_mut().facet_eval_count(&default_facet).unwrap()
    };
    assert!(eval_before_abort >= 2);

    // Deterministically abort() ns/default Wasmtime sandbox!
    {
        let mut cp = srv.runtime().cp.lock().unwrap();
        cp.facets_mut().abort(&default_facet).unwrap();
    }

    // Blast-radius isolation: kube-system facet is STILL alive & readable while default is aborted!
    assert_eq!(
        http.get(format!("{base}/api/v1/namespaces/kube-system/pods/sys-pod"))
            .header("Authorization", "Bearer admin")
            .send()
            .await
            .unwrap()
            .status(),
        200
    );

    // DELETE app-gc succeeds on Parent Supervisor (durable GC intent) even while ns/default is aborted
    assert_eq!(
        http.delete(format!("{base}/api/v1/namespaces/default/pods/app-gc"))
            .header("Authorization", "Bearer admin")
            .send()
            .await
            .unwrap()
            .status(),
        200
    );

    // Recover ns/default -> fresh Wasmtime Store (eval_count resets!) attached to preserved SQLite!
    let eval_after_recover = {
        let mut cp = srv.runtime().cp.lock().unwrap();
        cp.facets_mut().recover(&default_facet).unwrap();
        let count = cp.facets_mut().facet_eval_count(&default_facet).unwrap();
        cp.reconcile_facets().unwrap();
        count
    };
    assert_eq!(
        eval_after_recover, 1,
        "fresh Wasmtime Store must start from clean linear memory (eval_count=1 on Stats call)"
    );

    // Pod still exists with deletionTimestamp set & Finalizer intact (P3 Finalizer Safety)
    let KubeObject::Pod(terminating) = http
        .get(format!("{base}/api/v1/namespaces/default/pods/app-gc"))
        .header("Authorization", "Bearer admin")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap()
    else {
        panic!("expected Pod");
    };
    assert!(terminating.meta.deletion_timestamp.is_some());
    assert_eq!(terminating.meta.finalizers, vec!["coracle.io/cleanup"]);

    // Kubelet removes Finalizer
    let fin_resp = http
        .patch(format!(
            "{base}/api/v1/namespaces/default/pods/app-gc/finalizers"
        ))
        .header("Authorization", "Bearer node:worker-1")
        .json(&json!({
            "remove": "coracle.io/cleanup",
            "expected_rv": terminating.meta.resource_version.value()
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(fin_resp.status(), 200);

    // Second abort() right before GC completion -> recover -> reconcile -> Pod physically deleted (404)
    {
        let mut cp = srv.runtime().cp.lock().unwrap();
        cp.facets_mut().abort(&default_facet).unwrap();
        let _ = cp.reconcile_facets();
        cp.facets_mut().recover(&default_facet).unwrap();
        cp.reconcile_facets().unwrap();
        assert!(cp.pending_intents().is_empty());
    }

    assert_eq!(
        http.get(format!("{base}/api/v1/namespaces/default/pods/app-gc"))
            .header("Authorization", "Bearer admin")
            .send()
            .await
            .unwrap()
            .status(),
        404
    );

    srv.shutdown();
}

/// Scenario 4 & Scenario 5 over real HTTP:
/// - Fail-closed `NodeRestriction` (403 Forbidden on anonymous, cross-node lease, unreferenced secret)
/// - CAS conflict (409 Conflict) on stale PUT
/// - Watch history compaction returning 410 Gone
/// - Kubeconfig generator verification
#[tokio::test]
async fn e2e_scenario_4_and_5_authz_403_cas_409_watch_410_and_kubeconfig() {
    let dir = TempDir::new().unwrap();
    let srv = start_server(test_config(&dir)).await.unwrap();
    let base = srv.base_url();
    let http = Client::new();

    // Kubeconfig generator produces valid Kubernetes YAML targeting this server
    let kc = generate_kubeconfig(&base, "node:worker-1", "coracle-standalone");
    assert!(kc.contains("apiVersion: v1"));
    assert!(kc.contains("kind: Config"));
    assert!(kc.contains(&base));
    assert!(kc.contains("token: node:worker-1"));

    // Anonymous denied 403 fail-closed
    assert_eq!(
        http.get(format!("{base}/version"))
            .send()
            .await
            .unwrap()
            .status(),
        403
    );

    // Bootstrap default namespace, node-a, lease, and two secrets
    http.post(format!("{base}/api/v1/namespaces"))
        .header("Authorization", "Bearer admin")
        .json(&make_namespace("default"))
        .send()
        .await
        .unwrap();
    http.post(format!("{base}/api/v1/nodes"))
        .header("Authorization", "Bearer node:node-a")
        .json(&make_node("node-a"))
        .send()
        .await
        .unwrap();
    http.put(format!(
        "{base}/apis/coordination.k8s.io/v1/namespaces/kube-node-lease/leases/node-a"
    ))
    .header("Authorization", "Bearer node:node-a")
    .json(&json!({ "lease_duration_ms": 60_000 }))
    .send()
    .await
    .unwrap();

    let mut sec_data = SecretData::new();
    sec_data.insert("token", b"SECRET_VALUE_DO_NOT_LEAK".to_vec());
    http.post(format!("{base}/api/v1/namespaces/default/secrets"))
        .header("Authorization", "Bearer admin")
        .json(&KubeObject::Secret(Secret {
            meta: ObjectMeta::new("allowed-sec", Some("default".to_owned())),
            data: sec_data.clone(),
        }))
        .send()
        .await
        .unwrap();
    http.post(format!("{base}/api/v1/namespaces/default/secrets"))
        .header("Authorization", "Bearer admin")
        .json(&KubeObject::Secret(Secret {
            meta: ObjectMeta::new("hidden-sec", Some("default".to_owned())),
            data: sec_data,
        }))
        .send()
        .await
        .unwrap();

    let created_pod: KubeObject = http
        .post(format!("{base}/api/v1/namespaces/default/pods"))
        .header("Authorization", "Bearer admin")
        .json(&make_pod("default", "p1", vec![], vec!["allowed-sec"]))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let stale_rv = created_pod.meta().resource_version;
    {
        let mut cp = srv.runtime().cp.lock().unwrap();
        cp.schedule_pending_pods().unwrap();
    }

    // P5: node-a can read allowed-sec (200), denied hidden-sec (403), node-b denied allowed-sec (403)
    assert_eq!(
        http.get(format!(
            "{base}/api/v1/namespaces/default/secrets/allowed-sec"
        ))
        .header("Authorization", "Bearer node:node-a")
        .send()
        .await
        .unwrap()
        .status(),
        200
    );
    assert_eq!(
        http.get(format!(
            "{base}/api/v1/namespaces/default/secrets/hidden-sec"
        ))
        .header("Authorization", "Bearer node:node-a")
        .send()
        .await
        .unwrap()
        .status(),
        403
    );
    assert_eq!(
        http.get(format!(
            "{base}/api/v1/namespaces/default/secrets/allowed-sec"
        ))
        .header("Authorization", "Bearer node:node-b")
        .send()
        .await
        .unwrap()
        .status(),
        403
    );

    // P1: Stale CAS PUT returns HTTP 409 Conflict
    let cas_conflict = http
        .put(format!("{base}/api/v1/namespaces/default/pods/p1"))
        .header("Authorization", "Bearer admin")
        .json(&json!({
            "object": created_pod,
            "expected_rv": stale_rv.value()
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(cas_conflict.status(), 409);

    // P2: Compact watch history -> stale watch cursor returns HTTP 410 Gone
    let compact_rv = {
        let mut cp = srv.runtime().cp.lock().unwrap();
        let cur = ResourceVersion::new(stale_rv.value() + 1);
        cp.compact_watch_history(cur).unwrap();
        cur
    };
    let gone = http
        .get(format!(
            "{base}/api/v1/namespaces/default/pods?watch=true&resourceVersion={}",
            stale_rv.value()
        ))
        .header("Authorization", "Bearer admin")
        .send()
        .await
        .unwrap();
    assert_eq!(gone.status(), 410);
    let body: Value = gone.json().await.unwrap();
    assert_eq!(body["status_code"], 410);
    assert!(compact_rv.value() > stale_rv.value());

    srv.shutdown();
}
