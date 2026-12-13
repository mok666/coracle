#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Standalone Isolated Runtime E2E suite (Phase 1b) over the standard Kubernetes wire format.
//!
//! Exercises the real `tokio` + `axum` Kubernetes HTTP/Watch server over TCP,
//! real `wasmtime` sandboxed Child Facets executing `coracle_wasm.wasm`, and real
//! independent SQLite files (`cluster.sqlite` and `facets/ns-<name>.sqlite`).

mod common;

use common::*;
use coracle_local::start_server;
use coracle_ports::{FacetId, FacetSupervisorPort, ResourceVersion};
use reqwest::Client;
use serde_json::json;
use std::time::Duration;
use tempfile::TempDir;

const LEASES: &str = "/apis/coordination.k8s.io/v1/namespaces/kube-node-lease/leases";

/// Scenario 1: health, discovery (standard APIGroupList), Node registration, kubelet-style
/// Lease bootstrap (GET 404 -> POST -> PUT with RV), TTL expiry -> NotReady.
#[tokio::test]
async fn e2e_scenario_1_discovery_node_lease_and_notready_convergence() {
    let dir = TempDir::new().unwrap();
    let srv = start_server(test_config(dir.path())).await.unwrap();
    let base = srv.base_url();
    let http = Client::new();
    assert!(dir.path().join("cluster.sqlite").exists());

    for path in ["/healthz", "/livez", "/readyz"] {
        assert_eq!(
            http.get(format!("{base}{path}"))
                .send()
                .await
                .unwrap()
                .status(),
            200
        );
    }
    for path in [
        "/version",
        "/api",
        "/api/v1",
        "/apis",
        "/apis/coordination.k8s.io",
        "/apis/coordination.k8s.io/v1",
    ] {
        let resp = get(&http, &format!("{base}{path}"), NODE_W1).await;
        assert_eq!(resp.status(), 200, "discovery path {path} failed");
    }
    let groups: serde_json::Value = get(&http, &format!("{base}/apis"), NODE_W1)
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(groups["kind"], "APIGroupList");
    let g = &groups["groups"][0];
    assert_eq!(g["name"], "coordination.k8s.io");
    assert_eq!(g["versions"][0]["groupVersion"], "coordination.k8s.io/v1");
    assert_eq!(g["preferredVersion"]["version"], "v1");

    let resp = post(
        &http,
        &format!("{base}/api/v1/nodes"),
        NODE_W1,
        &node_obj("worker-1"),
    )
    .await;
    assert_eq!(resp.status(), 201);
    let node: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(node["kind"], "Node");
    assert_eq!(node["apiVersion"], "v1");

    // kubelet Lease bootstrap: GET 404 -> POST create -> PUT renew with CAS
    assert_eq!(
        get(&http, &format!("{base}{LEASES}/worker-1"), NODE_W1)
            .await
            .status(),
        404
    );
    let created = post(
        &http,
        &format!("{base}{LEASES}"),
        NODE_W1,
        &lease_obj("kube-node-lease", "worker-1", 30),
    )
    .await;
    assert_eq!(created.status(), 201);
    let created: serde_json::Value = created.json().await.unwrap();
    assert_eq!(created["spec"]["leaseDurationSeconds"], 30);
    let mut renew = created.clone();
    renew["spec"]["leaseDurationSeconds"] = json!(30);
    let renewed = put(&http, &format!("{base}{LEASES}/worker-1"), NODE_W1, &renew).await;
    assert_eq!(renewed.status(), 200);
    let renewed: serde_json::Value = renewed.json().await.unwrap();
    assert!(rv_of(&renewed) > rv_of(&created));
    // Stale RV renewal -> 409
    assert_eq!(
        put(&http, &format!("{base}{LEASES}/worker-1"), NODE_W1, &renew)
            .await
            .status(),
        409
    );

    {
        let mut cp = srv.runtime().cp.lock().unwrap();
        cp.clock_mut().advance(35_000).unwrap();
        let expired = cp.reconcile_leases().unwrap();
        assert_eq!(expired, vec!["worker-1".to_owned()]);
    }
    let node: serde_json::Value = get(&http, &format!("{base}/api/v1/nodes/worker-1"), NODE_W1)
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(node["status"]["conditions"][0]["type"], "Ready");
    assert_eq!(node["status"]["conditions"][0]["status"], "False");

    srv.shutdown().await;
}

/// Scenario 2: Pod create -> Scheduler single-bind -> node Watch
/// (`fieldSelector=spec.nodeName=worker-1`) sees the Pod *enter* its set as ADDED ->
/// kubelet updates `/status` with a standard merge patch.
#[tokio::test]
async fn e2e_scenario_2_pod_schedule_chunked_watch_and_running_status() {
    let dir = TempDir::new().unwrap();
    let srv = start_server(test_config(dir.path())).await.unwrap();
    let base = srv.base_url();
    let http = Client::new();

    assert_eq!(
        post(
            &http,
            &format!("{base}/api/v1/namespaces"),
            ADMIN,
            &ns_obj("default")
        )
        .await
        .status(),
        201
    );
    assert_eq!(
        post(
            &http,
            &format!("{base}/api/v1/nodes"),
            NODE_W1,
            &node_obj("worker-1")
        )
        .await
        .status(),
        201
    );
    assert_eq!(
        post(
            &http,
            &format!("{base}{LEASES}"),
            NODE_W1,
            &lease_obj("kube-node-lease", "worker-1", 60)
        )
        .await
        .status(),
        201
    );

    let created: serde_json::Value = post(
        &http,
        &format!("{base}/api/v1/namespaces/default/pods"),
        ADMIN,
        &pod_obj("default", "web-1", &[], &[]),
    )
    .await
    .json()
    .await
    .unwrap();
    assert_eq!(created["kind"], "Pod");
    assert_eq!(created["status"]["phase"], "Pending");
    let created_rv = rv_of(&created);
    assert!(dir.path().join("facets").join("ns-default.sqlite").exists());

    let watch_resp = get(
        &http,
        &format!("{base}/api/v1/pods?watch=true&resourceVersion={created_rv}&fieldSelector=spec.nodeName%3Dworker-1"),
        NODE_W1,
    )
    .await;
    assert_eq!(watch_resp.status(), 200);
    let mut w = WatchReader::new(watch_resp);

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

    let ev = w.next(Duration::from_secs(5)).await.expect("watch frame");
    assert_eq!(
        ev["type"], "ADDED",
        "pod entering the nodeName selector is ADDED: {ev}"
    );
    assert_eq!(ev["object"]["kind"], "Pod");
    assert_eq!(ev["object"]["spec"]["nodeName"], "worker-1");
    let bound_rv = rv_of(&ev["object"]);

    let status = patch(
        &http,
        &format!("{base}/api/v1/namespaces/default/pods/web-1/status"),
        NODE_W1,
        MERGE,
        &json!({"metadata": {"resourceVersion": bound_rv.to_string()}, "status": {"phase": "Running"}}),
    )
    .await;
    assert_eq!(status.status(), 200);
    let running: serde_json::Value = status.json().await.unwrap();
    assert_eq!(running["status"]["phase"], "Running");

    let ev = w.next(Duration::from_secs(5)).await.expect("watch frame");
    assert_eq!(ev["type"], "MODIFIED");
    assert_eq!(ev["object"]["status"]["phase"], "Running");

    srv.shutdown().await;
}

/// Scenario 3: Wasmtime facet isolation, abort/recover, durable delete intent and
/// finalizer-gated GC convergence over standard JSON merge patch.
#[tokio::test]
async fn e2e_scenario_3_wasmtime_facet_isolation_abort_and_gc_convergence() {
    let dir = TempDir::new().unwrap();
    let srv = start_server(test_config(dir.path())).await.unwrap();
    let base = srv.base_url();
    let http = Client::new();

    {
        let cp = srv.runtime().cp.lock().unwrap();
        assert_eq!(cp.facets().module_import_count(), 0);
    }
    for ns in ["default", "kube-system"] {
        assert_eq!(
            post(
                &http,
                &format!("{base}/api/v1/namespaces"),
                ADMIN,
                &ns_obj(ns)
            )
            .await
            .status(),
            201
        );
    }
    assert_eq!(
        post(
            &http,
            &format!("{base}/api/v1/nodes"),
            NODE_W1,
            &node_obj("worker-1")
        )
        .await
        .status(),
        201
    );
    assert_eq!(
        post(
            &http,
            &format!("{base}{LEASES}"),
            NODE_W1,
            &lease_obj("kube-node-lease", "worker-1", 60)
        )
        .await
        .status(),
        201
    );
    assert_eq!(
        post(
            &http,
            &format!("{base}/api/v1/namespaces/default/pods"),
            ADMIN,
            &pod_obj("default", "app-gc", &["coracle.io/cleanup"], &[])
        )
        .await
        .status(),
        201
    );
    assert_eq!(
        post(
            &http,
            &format!("{base}/api/v1/namespaces/kube-system/pods"),
            ADMIN,
            &pod_obj("kube-system", "sys-pod", &[], &[])
        )
        .await
        .status(),
        201
    );
    assert!(dir
        .path()
        .join("facets")
        .join("ns-kube-system.sqlite")
        .exists());

    {
        let mut cp = srv.runtime().cp.lock().unwrap();
        cp.schedule_pending_pods().unwrap();
    }
    let default_facet = FacetId::Namespace("default".to_owned());
    let eval_before_abort = {
        let mut cp = srv.runtime().cp.lock().unwrap();
        cp.facets_mut().facet_eval_count(&default_facet).unwrap()
    };
    assert!(eval_before_abort >= 2);
    {
        let mut cp = srv.runtime().cp.lock().unwrap();
        cp.facets_mut().abort(&default_facet).unwrap();
    }

    // Blast radius: kube-system still served; default returns 503
    assert_eq!(
        get(
            &http,
            &format!("{base}/api/v1/namespaces/kube-system/pods/sys-pod"),
            ADMIN
        )
        .await
        .status(),
        200
    );
    assert_eq!(
        get(
            &http,
            &format!("{base}/api/v1/namespaces/default/pods/app-gc"),
            ADMIN
        )
        .await
        .status(),
        503
    );

    // DELETE accepted durably while the facet is aborted (202 + persisted intent)
    let del = auth(
        http.delete(format!("{base}/api/v1/namespaces/default/pods/app-gc")),
        ADMIN,
    )
    .send()
    .await
    .unwrap();
    assert_eq!(del.status(), 202);

    let eval_after_recover = {
        let mut cp = srv.runtime().cp.lock().unwrap();
        cp.facets_mut().recover(&default_facet).unwrap();
        let count = cp.facets_mut().facet_eval_count(&default_facet).unwrap();
        cp.reconcile_facets().unwrap();
        count
    };
    assert_eq!(
        eval_after_recover, 1,
        "fresh Wasmtime Store must start from clean linear memory"
    );

    let terminating: serde_json::Value = get(
        &http,
        &format!("{base}/api/v1/namespaces/default/pods/app-gc"),
        ADMIN,
    )
    .await
    .json()
    .await
    .unwrap();
    assert!(terminating["metadata"]["deletionTimestamp"].is_string());
    assert_eq!(
        terminating["metadata"]["finalizers"],
        json!(["coracle.io/cleanup"])
    );

    // kubelet removes the finalizer with a standard JSON merge patch + RV precondition
    let fin = patch(
        &http,
        &format!("{base}/api/v1/namespaces/default/pods/app-gc"),
        NODE_W1,
        MERGE,
        &json!({"metadata": {"finalizers": null, "resourceVersion": rv_of(&terminating).to_string()}}),
    )
    .await;
    assert_eq!(fin.status(), 200);

    {
        let mut cp = srv.runtime().cp.lock().unwrap();
        cp.facets_mut().abort(&default_facet).unwrap();
        let _ = cp.reconcile_facets();
        cp.facets_mut().recover(&default_facet).unwrap();
        cp.reconcile_facets().unwrap();
        assert!(cp.pending_intents().is_empty());
    }
    assert_eq!(
        get(
            &http,
            &format!("{base}/api/v1/namespaces/default/pods/app-gc"),
            ADMIN
        )
        .await
        .status(),
        404
    );

    srv.shutdown().await;
}

/// Scenarios 4 & 5: 401/403 fail-closed, CAS 409 via standard PUT, Watch 410, kubeconfig.
#[tokio::test]
async fn e2e_scenario_4_and_5_authz_403_cas_409_watch_410_and_kubeconfig() {
    let dir = TempDir::new().unwrap();
    let srv = start_server(test_config(dir.path())).await.unwrap();
    let base = srv.base_url();
    let http = Client::new();

    let kc: serde_yaml::Value = serde_yaml::from_str(&coracle_local::generate_kubeconfig(
        &base,
        NODE_A,
        "coracle-standalone",
        None,
    ))
    .unwrap();
    assert_eq!(
        kc["clusters"][0]["cluster"]["server"].as_str(),
        Some(base.as_str())
    );
    assert_eq!(kc["users"][0]["user"]["token"].as_str(), Some(NODE_A));

    assert_eq!(
        http.get(format!("{base}/version"))
            .send()
            .await
            .unwrap()
            .status(),
        403
    );
    assert_eq!(
        get(&http, &format!("{base}/version"), "admin")
            .await
            .status(),
        401
    );

    post(
        &http,
        &format!("{base}/api/v1/namespaces"),
        ADMIN,
        &ns_obj("default"),
    )
    .await;
    post(
        &http,
        &format!("{base}/api/v1/nodes"),
        NODE_A,
        &node_obj("node-a"),
    )
    .await;
    post(
        &http,
        &format!("{base}{LEASES}"),
        NODE_A,
        &lease_obj("kube-node-lease", "node-a", 60),
    )
    .await;
    post(
        &http,
        &format!("{base}/api/v1/namespaces/default/secrets"),
        ADMIN,
        &secret_obj(
            "default",
            "allowed-sec",
            "token",
            b"SECRET_VALUE_DO_NOT_LEAK",
        ),
    )
    .await;
    post(
        &http,
        &format!("{base}/api/v1/namespaces/default/secrets"),
        ADMIN,
        &secret_obj(
            "default",
            "hidden-sec",
            "token",
            b"SECRET_VALUE_DO_NOT_LEAK",
        ),
    )
    .await;
    let created_pod: serde_json::Value = post(
        &http,
        &format!("{base}/api/v1/namespaces/default/pods"),
        ADMIN,
        &pod_obj("default", "p1", &[], &["allowed-sec"]),
    )
    .await
    .json()
    .await
    .unwrap();
    let stale_rv = rv_of(&created_pod);
    {
        let mut cp = srv.runtime().cp.lock().unwrap();
        cp.schedule_pending_pods().unwrap();
    }

    assert_eq!(
        get(
            &http,
            &format!("{base}/api/v1/namespaces/default/secrets/allowed-sec"),
            NODE_A
        )
        .await
        .status(),
        200
    );
    assert_eq!(
        get(
            &http,
            &format!("{base}/api/v1/namespaces/default/secrets/hidden-sec"),
            NODE_A
        )
        .await
        .status(),
        403
    );
    assert_eq!(
        get(
            &http,
            &format!("{base}/api/v1/namespaces/default/secrets/allowed-sec"),
            NODE_B
        )
        .await
        .status(),
        403
    );

    // P1: standard PUT with a stale metadata.resourceVersion -> 409
    let mut stale = created_pod.clone();
    stale["metadata"]["labels"] = json!({"x": "y"});
    let cas = put(
        &http,
        &format!("{base}/api/v1/namespaces/default/pods/p1"),
        ADMIN,
        &stale,
    )
    .await;
    assert_eq!(cas.status(), 409);
    let body: serde_json::Value = cas.json().await.unwrap();
    assert_eq!(body["kind"], "Status");
    assert_eq!(body["code"], 409);
    assert_eq!(body["reason"], "Conflict");

    // P2: compaction -> stale cursor 410 Gone with a standard Status body
    {
        let mut cp = srv.runtime().cp.lock().unwrap();
        cp.compact_watch_history(ResourceVersion::new(stale_rv + 1))
            .unwrap();
    }
    let gone = get(
        &http,
        &format!("{base}/api/v1/namespaces/default/pods?watch=true&resourceVersion={stale_rv}"),
        ADMIN,
    )
    .await;
    assert_eq!(gone.status(), 410);
    let body: serde_json::Value = gone.json().await.unwrap();
    assert_eq!(body["code"], 410);
    assert_eq!(body["reason"], "Expired");

    srv.shutdown().await;
}

/// LIST returns a standard `<Kind>List` with a string `metadata.resourceVersion`, every
/// LIST route (not only Pods) honours `?watch=true`, and the all-namespace routes exist.
#[tokio::test]
async fn e2e_list_dto_all_namespace_routes_and_watch_on_every_kind() {
    let dir = TempDir::new().unwrap();
    let srv = start_server(test_config(dir.path())).await.unwrap();
    let base = srv.base_url();
    let http = Client::new();

    post(
        &http,
        &format!("{base}/api/v1/namespaces"),
        ADMIN,
        &ns_obj("a"),
    )
    .await;
    post(
        &http,
        &format!("{base}/api/v1/namespaces"),
        ADMIN,
        &ns_obj("b"),
    )
    .await;
    for ns in ["a", "b"] {
        let svc = json!({"apiVersion": "v1", "kind": "Service", "metadata": {"name": "svc", "namespace": ns},
                         "spec": {"clusterIP": "10.0.0.1", "ports": [{"port": 80}]}});
        assert_eq!(
            post(
                &http,
                &format!("{base}/api/v1/namespaces/{ns}/services"),
                ADMIN,
                &svc
            )
            .await
            .status(),
            201
        );
    }
    let list: serde_json::Value = get(&http, &format!("{base}/api/v1/services"), ADMIN)
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(list["kind"], "ServiceList");
    assert_eq!(list["apiVersion"], "v1");
    assert!(list["metadata"]["resourceVersion"].is_string());
    assert_eq!(list["items"].as_array().unwrap().len(), 2);
    assert_eq!(list["items"][0]["kind"], "Service");
    // node may list services cluster-wide (kubelet service cache)
    assert_eq!(
        get(&http, &format!("{base}/api/v1/services"), NODE_W1)
            .await
            .status(),
        200
    );
    let pods: serde_json::Value = get(&http, &format!("{base}/api/v1/pods"), ADMIN)
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(pods["kind"], "PodList");

    let list_rv = rv_of(&list);
    for (path, body) in [
        ("/api/v1/nodes", node_obj("n1")),
        (
            "/api/v1/namespaces/a/configmaps",
            cm_obj("a", "cm", &[("k", "v")], &[]),
        ),
    ] {
        let resp = get(
            &http,
            &format!("{base}{path}?watch=true&resourceVersion={list_rv}"),
            ADMIN,
        )
        .await;
        assert_eq!(resp.status(), 200);
        let mut w = WatchReader::new(resp);
        assert_eq!(
            post(&http, &format!("{base}{path}"), ADMIN, &body)
                .await
                .status(),
            201
        );
        let ev = w.next(Duration::from_secs(5)).await.expect("watch frame");
        assert_eq!(ev["type"], "ADDED", "{path}: {ev}");
    }

    srv.shutdown().await;
}

/// Watch without resourceVersion starts with synthetic ADDED for current state; a label
/// selector reports leaving the set as DELETED and entering it as ADDED; bookmarks are
/// RV-only frames.
#[tokio::test]
async fn e2e_watch_selector_transitions_and_initial_state() {
    let dir = TempDir::new().unwrap();
    let srv = start_server(test_config(dir.path())).await.unwrap();
    let base = srv.base_url();
    let http = Client::new();
    post(
        &http,
        &format!("{base}/api/v1/namespaces"),
        ADMIN,
        &ns_obj("app"),
    )
    .await;
    let cm: serde_json::Value = post(
        &http,
        &format!("{base}/api/v1/namespaces/app/configmaps"),
        ADMIN,
        &cm_obj("app", "c1", &[], &[("tier", "web")]),
    )
    .await
    .json()
    .await
    .unwrap();

    let resp = get(
        &http,
        &format!("{base}/api/v1/namespaces/app/configmaps?watch=true&labelSelector=tier%3Dweb"),
        ADMIN,
    )
    .await;
    let mut w = WatchReader::new(resp);
    let ev = w.next(Duration::from_secs(5)).await.unwrap();
    assert_eq!(ev["type"], "ADDED");
    assert_eq!(rv_of(&ev["object"]), rv_of(&cm));

    // Leave the selected set -> DELETED
    let left = patch(
        &http,
        &format!("{base}/api/v1/namespaces/app/configmaps/c1"),
        ADMIN,
        MERGE,
        &json!({"metadata": {"labels": {"tier": "db"}}}),
    )
    .await;
    assert_eq!(left.status(), 200);
    let ev = w.next(Duration::from_secs(5)).await.unwrap();
    assert_eq!(ev["type"], "DELETED", "{ev}");
    // Re-enter -> ADDED
    patch(
        &http,
        &format!("{base}/api/v1/namespaces/app/configmaps/c1"),
        ADMIN,
        STRATEGIC,
        &json!({"metadata": {"labels": {"tier": "web"}}}),
    )
    .await;
    let ev = w.next(Duration::from_secs(5)).await.unwrap();
    assert_eq!(ev["type"], "ADDED", "{ev}");
    // Modify while inside -> MODIFIED
    patch(
        &http,
        &format!("{base}/api/v1/namespaces/app/configmaps/c1"),
        ADMIN,
        JSONPATCH,
        &json!([{"op": "add", "path": "/data/k", "value": "v"}]),
    )
    .await;
    let ev = w.next(Duration::from_secs(5)).await.unwrap();
    assert_eq!(ev["type"], "MODIFIED", "{ev}");
    assert_eq!(ev["object"]["data"]["k"], "v");

    // Bookmark frames from history replay carry only kind + RV
    let resp = get(&http, &format!("{base}/api/v1/namespaces/app/configmaps?watch=true&resourceVersion={}&allowWatchBookmarks=true", rv_of(&cm)), ADMIN).await;
    let mut w = WatchReader::new(resp);
    let mut saw_bookmark = false;
    while let Some(ev) = w.next(Duration::from_secs(2)).await {
        if ev["type"] == "BOOKMARK" {
            saw_bookmark = true;
            assert!(ev["object"]["metadata"]["resourceVersion"].is_string());
            assert!(ev["object"].get("data").is_none());
            break;
        }
    }
    assert!(saw_bookmark);

    srv.shutdown().await;
}

/// Background controllers (real wall clock) schedule Pods without any test-side core calls.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_background_controllers_schedule_with_system_clock() {
    let dir = TempDir::new().unwrap();
    let mut cfg = test_config(dir.path());
    cfg.clock = coracle_local::ClockMode::System;
    cfg.controller_interval = Some(Duration::from_millis(50));
    let srv = start_server(cfg).await.unwrap();
    let base = srv.base_url();
    let http = Client::new();
    post(
        &http,
        &format!("{base}/api/v1/namespaces"),
        ADMIN,
        &ns_obj("default"),
    )
    .await;
    post(
        &http,
        &format!("{base}/api/v1/nodes"),
        NODE_W1,
        &node_obj("worker-1"),
    )
    .await;
    // The request carries a clearly stale renewTime; the server must stamp its own
    // wall-clock time, observed between the instants just before and after the call.
    let wall_ms = || {
        u64::try_from(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_millis(),
        )
        .unwrap()
    };
    let mut lease = lease_obj("kube-node-lease", "worker-1", 40);
    lease["spec"]["renewTime"] = serde_json::json!("2001-01-01T00:00:00.000000Z");
    let before_ms = wall_ms();
    let created: serde_json::Value = post(&http, &format!("{base}{LEASES}"), NODE_W1, &lease)
        .await
        .json()
        .await
        .unwrap();
    let after_ms = wall_ms();
    let stamped =
        coracle_local::wire::parse_time(created["spec"]["renewTime"].as_str().unwrap()).unwrap();
    assert!(
        (before_ms..=after_ms).contains(&stamped),
        "renewTime {stamped} must be the server wall clock within [{before_ms}, {after_ms}]"
    );
    post(
        &http,
        &format!("{base}/api/v1/namespaces/default/pods"),
        ADMIN,
        &pod_obj("default", "auto", &[], &[]),
    )
    .await;

    let mut bound = None;
    for _ in 0..100 {
        let pod: serde_json::Value = get(
            &http,
            &format!("{base}/api/v1/namespaces/default/pods/auto"),
            ADMIN,
        )
        .await
        .json()
        .await
        .unwrap();
        if let Some(n) = pod["spec"]["nodeName"].as_str() {
            bound = Some(n.to_owned());
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(bound.as_deref(), Some("worker-1"));
    // The stored Lease keeps the server-stamped (not the requested) renewTime.
    let lease: serde_json::Value = get(&http, &format!("{base}{LEASES}/worker-1"), NODE_W1)
        .await
        .json()
        .await
        .unwrap();
    let stored =
        coracle_local::wire::parse_time(lease["spec"]["renewTime"].as_str().unwrap()).unwrap();
    assert!(stored >= stamped && stored <= wall_ms());
    srv.shutdown().await;
}
