#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Red Team attack suite against the Standalone (Adapter 2) HTTP boundary.
//!
//! Every attack runs over real TCP against the real server, real `wasmtime` facets and
//! real SQLite files. Each test asserts both the rejection status and that no state or
//! file-system side effect leaked, and that the server is still healthy afterwards
//! (zero panics).

mod common;

use common::*;
use coracle_local::start_server;
use coracle_ports::StateStorePort;
use reqwest::Client;
use serde_json::{json, Value};
use std::time::Duration;
use tempfile::TempDir;

const LEASES: &str = "/apis/coordination.k8s.io/v1/namespaces/kube-node-lease/leases";

async fn healthy(http: &Client, base: &str) {
    assert_eq!(
        http.get(format!("{base}/healthz"))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
}

async fn bootstrap(http: &Client, base: &str) {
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
    for (tok, n) in [(NODE_A, "node-a"), (NODE_B, "node-b")] {
        assert_eq!(
            post(http, &format!("{base}/api/v1/nodes"), tok, &node_obj(n))
                .await
                .status(),
            201
        );
        assert_eq!(
            post(
                http,
                &format!("{base}{LEASES}"),
                tok,
                &lease_obj("kube-node-lease", n, 60)
            )
            .await
            .status(),
            201
        );
    }
}

fn list_files(dir: &std::path::Path) -> Vec<String> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                stack.push(p);
            } else {
                out.push(
                    p.strip_prefix(dir)
                        .unwrap()
                        .to_string_lossy()
                        .replace('\\', "/"),
                );
            }
        }
    }
    out.sort();
    out
}

/// Authentication spoofing: the old fixed credentials, unregistered nodes, empty, malformed,
/// truncated, extended and bit-flipped tokens are all rejected (401), anonymous is 403.
#[tokio::test]
async fn redteam_authentication_spoofing_is_rejected() {
    let dir = TempDir::new().unwrap();
    let srv = start_server(test_config(dir.path())).await.unwrap();
    let base = srv.base_url();
    let http = Client::new();

    let mut flipped = ADMIN.as_bytes().to_vec();
    flipped[5] ^= 0x01;
    let flipped = String::from_utf8(flipped).unwrap();
    let truncated = &ADMIN[..ADMIN.len() - 1];
    let extended = format!("{ADMIN}x");
    let long = "a".repeat(10_000);
    let bad_tokens = [
        "admin",
        "node:evil",
        "node:node-a",
        "user:root",
        "",
        " ",
        truncated,
        extended.as_str(),
        flipped.as_str(),
        long.as_str(),
    ];
    for tok in bad_tokens {
        let resp = http
            .get(format!("{base}/api/v1/namespaces"))
            .header("Authorization", format!("Bearer {tok}"))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 401, "token {tok:?} must be rejected");
        let body: Value = resp.json().await.unwrap();
        assert_eq!(body["kind"], "Status");
        assert_eq!(body["reason"], "Unauthorized");
    }
    for header in ["Basic YWRtaW46YWRtaW4=", ADMIN, "Bearer", "Token abc"] {
        let resp = http
            .get(format!("{base}/api/v1/namespaces"))
            .header("Authorization", header)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 401, "header {header:?}");
    }
    // Anonymous: fail-closed 403 on every resource kind, including writes.
    for path in [
        "/api/v1/namespaces",
        "/api/v1/nodes",
        "/api/v1/pods",
        "/apis/coordination.k8s.io/v1/leases",
    ] {
        assert_eq!(
            http.get(format!("{base}{path}"))
                .send()
                .await
                .unwrap()
                .status(),
            403,
            "{path}"
        );
    }
    assert_eq!(
        http.post(format!("{base}/api/v1/namespaces"))
            .json(&ns_obj("pwn"))
            .send()
            .await
            .unwrap()
            .status(),
        403
    );
    // A valid token is case-insensitive on the scheme only.
    let resp = http
        .get(format!("{base}/api/v1/namespaces"))
        .header("Authorization", format!("bearer {ADMIN}"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    // No namespace was created by any spoofed request.
    let list: Value = get(&http, &format!("{base}/api/v1/namespaces"), ADMIN)
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(list["items"].as_array().unwrap().len(), 0);
    healthy(&http, &base).await;
    srv.shutdown().await;
}

/// URL path vs body confusion on POST/PUT/PATCH: kind, apiVersion, namespace and name.
#[tokio::test]
async fn redteam_path_body_confusion_is_rejected_400() {
    let dir = TempDir::new().unwrap();
    let srv = start_server(test_config(dir.path())).await.unwrap();
    let base = srv.base_url();
    let http = Client::new();
    bootstrap(&http, &base).await;
    post(
        &http,
        &format!("{base}/api/v1/namespaces"),
        ADMIN,
        &ns_obj("other"),
    )
    .await;
    let cm: Value = post(
        &http,
        &format!("{base}/api/v1/namespaces/default/configmaps"),
        ADMIN,
        &cm_obj("default", "cm1", &[("k", "v")], &[]),
    )
    .await
    .json()
    .await
    .unwrap();

    // POST: namespace smuggling, kind smuggling, apiVersion smuggling
    let cases: Vec<(String, Value)> = vec![
        (
            format!("{base}/api/v1/namespaces/default/configmaps"),
            cm_obj("other", "x", &[], &[]),
        ),
        (
            format!("{base}/api/v1/namespaces/default/configmaps"),
            secret_obj("default", "x", "k", b"v"),
        ),
        (
            format!("{base}/api/v1/namespaces/default/pods"),
            json!({"apiVersion": "apps/v1", "kind": "Pod", "metadata": {"name": "x"}}),
        ),
        (
            format!("{base}/api/v1/nodes"),
            json!({"apiVersion": "v1", "kind": "Node", "metadata": {"name": "x", "namespace": "default"}}),
        ),
        (
            format!("{base}{LEASES}"),
            json!({"apiVersion": "v1", "kind": "Lease", "metadata": {"name": "node-a"}}),
        ),
    ];
    for (url, body) in &cases {
        let resp = post(&http, url, ADMIN, body).await;
        assert_eq!(resp.status(), 400, "POST {url} {body}");
    }
    // PUT: name / namespace / kind mismatch against the URL
    let mut renamed = cm.clone();
    renamed["metadata"]["name"] = json!("cm2");
    let mut moved = cm.clone();
    moved["metadata"]["namespace"] = json!("other");
    let mut rekinded = cm.clone();
    rekinded["kind"] = json!("Secret");
    for body in [&renamed, &moved, &rekinded] {
        let resp = put(
            &http,
            &format!("{base}/api/v1/namespaces/default/configmaps/cm1"),
            ADMIN,
            body,
        )
        .await;
        assert_eq!(resp.status(), 400, "PUT {body}");
    }
    let mut node_b = node_obj("node-b");
    node_b["metadata"]["resourceVersion"] = json!("1");
    assert_eq!(
        put(
            &http,
            &format!("{base}/api/v1/nodes/node-a"),
            ADMIN,
            &node_b
        )
        .await
        .status(),
        400
    );
    // PATCH: rewriting the identity through the patch document
    for (ct, body) in [
        (MERGE, json!({"metadata": {"name": "cm2"}})),
        (MERGE, json!({"metadata": {"namespace": "other"}})),
        (STRATEGIC, json!({"kind": "Secret"})),
        (
            JSONPATCH,
            json!([{"op": "replace", "path": "/metadata/name", "value": "zzz"}]),
        ),
    ] {
        let resp = patch(
            &http,
            &format!("{base}/api/v1/namespaces/default/configmaps/cm1"),
            ADMIN,
            ct,
            &body,
        )
        .await;
        assert_eq!(resp.status(), 400, "PATCH {ct} {body}");
    }
    // Unsupported patch media type
    assert_eq!(
        patch(
            &http,
            &format!("{base}/api/v1/namespaces/default/configmaps/cm1"),
            ADMIN,
            "application/json",
            &json!({})
        )
        .await
        .status(),
        415
    );
    // Nothing leaked into the other namespace, cm1 unchanged.
    let other: Value = get(
        &http,
        &format!("{base}/api/v1/namespaces/other/configmaps"),
        ADMIN,
    )
    .await
    .json()
    .await
    .unwrap();
    assert!(other["items"].as_array().unwrap().is_empty());
    let now: Value = get(
        &http,
        &format!("{base}/api/v1/namespaces/default/configmaps/cm1"),
        ADMIN,
    )
    .await
    .json()
    .await
    .unwrap();
    assert_eq!(rv_of(&now), rv_of(&cm));
    assert_eq!(
        get(&http, &format!("{base}/api/v1/nodes/node-b"), ADMIN)
            .await
            .status(),
        200
    );
    healthy(&http, &base).await;
    srv.shutdown().await;
}

/// Namespace / name path traversal never escapes `facets/` nor creates files.
#[tokio::test]
async fn redteam_path_traversal_is_rejected_without_fs_escape() {
    // A test-private outer directory: the data directory is its child, so "escape"
    // targets are checked inside an isolated tree (never a shared fixed path).
    let outer = TempDir::new().unwrap();
    let data = outer.path().join("data");
    std::fs::create_dir_all(&data).unwrap();
    let srv = start_server(test_config(&data)).await.unwrap();
    let base = srv.base_url();
    let http = Client::new();
    bootstrap(&http, &base).await;
    let before = list_files(&data);

    // (Literal `..` / `%2E%2E` segments are normalized away by the HTTP client (WHATWG URL),
    // so only percent-encoded traversal reaches the server.)
    let evil_ns = [
        "..%2Fcluster",
        "a%2Fb",
        "a%00b",
        "%2E%2E%2F%2E%2E%2Fescape",
        "UPPER",
        "a%5Cb",
        "-x",
    ];
    for ns in evil_ns {
        for (method, path) in [
            ("GET", format!("/api/v1/namespaces/{ns}/pods")),
            ("POST", format!("/api/v1/namespaces/{ns}/configmaps")),
            ("GET", format!("/api/v1/namespaces/{ns}/secrets/x")),
        ] {
            let url = format!("{base}{path}");
            let resp = match method {
                "GET" => get(&http, &url, ADMIN).await,
                _ => post(&http, &url, ADMIN, &cm_obj("default", "x", &[], &[])).await,
            };
            let code = resp.status().as_u16();
            assert!(code == 400 || code == 404, "{method} {path} -> {code}");
        }
    }
    // Body-level traversal through metadata.namespace on a Namespace create
    for name in ["../cluster", "a/b", "..", "a\u{0}b"] {
        let resp = post(
            &http,
            &format!("{base}/api/v1/namespaces"),
            ADMIN,
            &ns_obj(name),
        )
        .await;
        let code = resp.status().as_u16();
        assert!(code == 400 || code == 422, "namespace {name:?} -> {code}");
    }
    // Item names
    for name in ["..%2Fx", "a%2Fb", "%00"] {
        let code = get(
            &http,
            &format!("{base}/api/v1/namespaces/default/configmaps/{name}"),
            ADMIN,
        )
        .await
        .status()
        .as_u16();
        assert!(code == 400 || code == 404, "{name} -> {code}");
    }
    let after = list_files(&data);
    let new_files: Vec<_> = after.iter().filter(|f| !before.contains(f)).collect();
    assert!(
        new_files
            .iter()
            .all(|f| f.starts_with("facets/ns-default.sqlite") || f.starts_with("cluster.sqlite")),
        "unexpected files created: {new_files:?}"
    );
    assert!(!outer.path().join("escape").exists());
    // Nothing at all was created next to the data directory.
    let siblings: Vec<_> = std::fs::read_dir(outer.path())
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(siblings, vec![std::ffi::OsString::from("data")]);
    healthy(&http, &base).await;
    srv.shutdown().await;
}

/// The kubelet's Node informer lists and watches `fieldSelector=metadata.name=<self>`.
/// NodeRestriction allows exactly that, and the conjunction never leaks another Node
/// (`metadata.name=node-a,metadata.name=node-b` matches nothing).
#[tokio::test]
async fn redteam_node_informer_sees_only_its_own_node() {
    let dir = TempDir::new().unwrap();
    let srv = start_server(test_config(dir.path())).await.unwrap();
    let base = srv.base_url();
    let http = Client::new();
    bootstrap(&http, &base).await;
    let list: Value = {
        let resp = get(
            &http,
            &format!("{base}/api/v1/nodes?fieldSelector=metadata.name%3Dnode-a"),
            NODE_A,
        )
        .await;
        assert_eq!(resp.status().as_u16(), 200);
        resp.json().await.unwrap()
    };
    let names: Vec<&str> = list["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|n| n["metadata"]["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, vec!["node-a"]);
    let both: Value = get(
        &http,
        &format!(
            "{base}/api/v1/nodes?fieldSelector=metadata.name%3Dnode-a%2Cmetadata.name%3Dnode-b"
        ),
        NODE_A,
    )
    .await
    .json()
    .await
    .unwrap();
    assert_eq!(both["items"].as_array().unwrap().len(), 0, "{both}");
    // The watch starts with the snapshot of its own Node only.
    let resp = get(
        &http,
        &format!(
            "{base}/api/v1/nodes?watch=true&fieldSelector=metadata.name%3Dnode-a&timeoutSeconds=1"
        ),
        NODE_A,
    )
    .await;
    assert_eq!(resp.status().as_u16(), 200);
    let body = resp.text().await.unwrap();
    let frames: Vec<Value> = body
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let seen: Vec<(&str, &str, &str)> = frames
        .iter()
        .map(|f| {
            (
                f["type"].as_str().unwrap(),
                f["object"]["kind"].as_str().unwrap(),
                f["object"]["metadata"]["name"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(seen, [("ADDED", "Node", "node-a")], "{body}");
    assert!(!body.contains("\"node-b\""), "{body}");
    srv.shutdown().await;
}

/// NodeRestriction: node-a against node-b's Node, Lease, Pod and unreferenced Secrets,
/// plus a spec mutation that would self-grant Secret access.
#[tokio::test]
async fn redteam_node_restriction_cross_node_attacks_are_403() {
    let dir = TempDir::new().unwrap();
    let srv = start_server(test_config(dir.path())).await.unwrap();
    let base = srv.base_url();
    let http = Client::new();
    bootstrap(&http, &base).await;
    post(
        &http,
        &format!("{base}/api/v1/namespaces/default/secrets"),
        ADMIN,
        &secret_obj("default", "b-secret", "k", b"TOP_SECRET_B"),
    )
    .await;
    post(
        &http,
        &format!("{base}/api/v1/namespaces/default/secrets"),
        ADMIN,
        &secret_obj("default", "unref", "k", b"TOP_SECRET_U"),
    )
    .await;
    post(
        &http,
        &format!("{base}/api/v1/namespaces/default/pods"),
        ADMIN,
        &pod_obj("default", "pod-a", &[], &[]),
    )
    .await;
    post(
        &http,
        &format!("{base}/api/v1/namespaces/default/pods"),
        ADMIN,
        &pod_obj("default", "pod-b", &[], &["b-secret"]),
    )
    .await;
    {
        let mut cp = srv.runtime().cp.lock().unwrap();
        cp.schedule_pending_pods().unwrap();
    }
    let pod_a: Value = get(
        &http,
        &format!("{base}/api/v1/namespaces/default/pods/pod-a"),
        ADMIN,
    )
    .await
    .json()
    .await
    .unwrap();
    let pod_b: Value = get(
        &http,
        &format!("{base}/api/v1/namespaces/default/pods/pod-b"),
        ADMIN,
    )
    .await
    .json()
    .await
    .unwrap();
    assert_eq!(pod_a["spec"]["nodeName"], "node-a");
    assert_eq!(pod_b["spec"]["nodeName"], "node-b");

    let node_b: Value = get(&http, &format!("{base}/api/v1/nodes/node-b"), ADMIN)
        .await
        .json()
        .await
        .unwrap();
    let lease_b: Value = get(&http, &format!("{base}{LEASES}/node-b"), ADMIN)
        .await
        .json()
        .await
        .unwrap();
    type Attack<'a> = (&'a str, String, Option<(&'a str, Value)>);
    let attacks: Vec<Attack<'_>> = vec![
        ("GET", "/api/v1/nodes/node-b".into(), None),
        (
            "PUT",
            "/api/v1/nodes/node-b".into(),
            Some(("", node_b.clone())),
        ),
        (
            "PATCH",
            "/api/v1/nodes/node-b/status".into(),
            Some((
                MERGE,
                json!({"status": {"conditions": [{"type": "Ready", "status": "False"}]}}),
            )),
        ),
        (
            "POST",
            "/api/v1/nodes".into(),
            Some(("", node_obj("node-c"))),
        ),
        ("GET", format!("{LEASES}/node-b"), None),
        (
            "PUT",
            format!("{LEASES}/node-b"),
            Some(("", lease_b.clone())),
        ),
        (
            "POST",
            LEASES.to_owned(),
            Some(("", lease_obj("kube-node-lease", "node-c", 60))),
        ),
        ("GET", "/api/v1/namespaces/default/pods/pod-b".into(), None),
        (
            "PATCH",
            "/api/v1/namespaces/default/pods/pod-b/status".into(),
            Some((MERGE, json!({"status": {"phase": "Failed"}}))),
        ),
        (
            "DELETE",
            "/api/v1/namespaces/default/pods/pod-a".into(),
            None,
        ),
        (
            "GET",
            "/api/v1/namespaces/default/secrets/b-secret".into(),
            None,
        ),
        (
            "GET",
            "/api/v1/namespaces/default/secrets/unref".into(),
            None,
        ),
        ("GET", "/api/v1/namespaces/default/secrets".into(), None),
        ("GET", "/api/v1/pods".into(), None),
        // Node list/watch: only a positive metadata.name=<self> selector is allowed.
        ("GET", "/api/v1/nodes".into(), None),
        ("GET", "/api/v1/nodes?watch=true".into(), None),
        (
            "GET",
            "/api/v1/nodes?fieldSelector=metadata.name%3Dnode-b".into(),
            None,
        ),
        (
            "GET",
            "/api/v1/nodes?watch=true&fieldSelector=metadata.name%3Dnode-b".into(),
            None,
        ),
        (
            "GET",
            "/api/v1/nodes?fieldSelector=metadata.name%21%3Dnode-a".into(),
            None,
        ),
        (
            "GET",
            "/api/v1/pods?fieldSelector=spec.nodeName%3Dnode-b".into(),
            None,
        ),
        (
            "GET",
            "/api/v1/pods?watch=true&fieldSelector=spec.nodeName%3Dnode-b".into(),
            None,
        ),
        (
            "GET",
            "/api/v1/namespaces/default/secrets?watch=true".into(),
            None,
        ),
        (
            "POST",
            "/api/v1/namespaces/default/pods".into(),
            Some(("", pod_obj("default", "evil", &[], &["unref"]))),
        ),
        // Self-granting Secret access by mutating its own bound Pod's spec
        (
            "PATCH",
            "/api/v1/namespaces/default/pods/pod-a".into(),
            Some((
                MERGE,
                json!({"spec": {"volumes": [{"name": "x", "secret": {"secretName": "unref"}}]}}),
            )),
        ),
        (
            "PATCH",
            "/api/v1/namespaces/default/pods/pod-a".into(),
            Some((
                JSONPATCH,
                json!([{"op": "add", "path": "/metadata/labels", "value": {"pwn": "1"}}]),
            )),
        ),
    ];
    for (method, path, body) in attacks {
        let url = format!("{base}{path}");
        let resp = match (method, body) {
            ("GET", _) => get(&http, &url, NODE_A).await,
            ("DELETE", _) => auth(http.delete(&url), NODE_A).send().await.unwrap(),
            ("POST", Some((_, b))) => post(&http, &url, NODE_A, &b).await,
            ("PUT", Some((_, b))) => put(&http, &url, NODE_A, &b).await,
            ("PATCH", Some((ct, b))) => patch(&http, &url, NODE_A, ct, &b).await,
            _ => unreachable!(),
        };
        let code = resp.status().as_u16();
        let text = resp.text().await.unwrap();
        assert_eq!(
            code, 403,
            "{method} {path} must be forbidden, got {code}: {text}"
        );
        assert!(!text.contains("TOP_SECRET"), "secret leaked via {path}");
    }
    // Spec mutation did not persist; node-b untouched; secret still unreachable.
    let pod_a_now: Value = get(
        &http,
        &format!("{base}/api/v1/namespaces/default/pods/pod-a"),
        ADMIN,
    )
    .await
    .json()
    .await
    .unwrap();
    // The Pod was created with `volumes: []` (now preserved losslessly); the node's
    // attempt to mount `unref` never landed.
    assert!(pod_a_now["spec"]["volumes"]
        .as_array()
        .is_none_or(|v| v.iter().all(|vol| vol["secret"]["secretName"] != "unref")));
    assert_eq!(rv_of(&pod_a_now), rv_of(&pod_a));
    let node_b_now: Value = get(&http, &format!("{base}/api/v1/nodes/node-b"), ADMIN)
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(rv_of(&node_b_now), rv_of(&node_b));
    // Positive control: node-a can still do its legitimate work.
    assert_eq!(
        get(
            &http,
            &format!("{base}/api/v1/namespaces/default/pods/pod-a"),
            NODE_A
        )
        .await
        .status(),
        200
    );
    assert_eq!(
        patch(
            &http,
            &format!("{base}/api/v1/namespaces/default/pods/pod-a/status"),
            NODE_A,
            MERGE,
            &json!({"status": {"phase": "Running"}})
        )
        .await
        .status(),
        200
    );
    healthy(&http, &base).await;
    srv.shutdown().await;
}

/// Oversized payloads, malformed JSON, hostile nesting, bad RVs/selectors: never panic.
#[tokio::test]
async fn redteam_malformed_and_oversized_payloads_are_rejected_without_panic() {
    let dir = TempDir::new().unwrap();
    let mut cfg = test_config(dir.path());
    cfg.max_request_body_bytes = 64 * 1024;
    let srv = start_server(cfg).await.unwrap();
    let base = srv.base_url();
    let http = Client::new();
    bootstrap(&http, &base).await;
    let url = format!("{base}/api/v1/namespaces/default/configmaps");

    let huge = cm_obj("default", "huge", &[("k", &"x".repeat(200 * 1024))], &[]);
    assert_eq!(post(&http, &url, ADMIN, &huge).await.status(), 413);

    let deep = format!("{}1{}", "[".repeat(5_000), "]".repeat(5_000));
    let raw_bodies: Vec<Vec<u8>> = vec![
        b"{".to_vec(),
        b"not json".to_vec(),
        b"".to_vec(),
        b"null".to_vec(),
        b"[]".to_vec(),
        b"\"str\"".to_vec(),
        vec![0xff, 0xfe, 0x00],
        deep.into_bytes(),
        br#"{"kind":"ConfigMap","metadata":"x"}"#.to_vec(),
        br#"{"kind":"ConfigMap","metadata":{"name":7}}"#.to_vec(),
        br#"{"kind":"ConfigMap","metadata":{"name":"a","labels":{"k":1}}}"#.to_vec(),
        br#"{"kind":"ConfigMap","metadata":{"name":"a","resourceVersion":"-1"}}"#.to_vec(),
        br#"{"kind":"ConfigMap","metadata":{"name":"a","resourceVersion":"18446744073709551616"}}"#
            .to_vec(),
        br#"{"kind":"ConfigMap","metadata":{"name":"a"},"data":{"k":{"nested":true}}}"#.to_vec(),
    ];
    for body in raw_bodies {
        let resp = auth(http.post(&url), ADMIN)
            .header("Content-Type", "application/json")
            .body(body.clone())
            .send()
            .await
            .unwrap();
        let code = resp.status().as_u16();
        assert!(
            code == 400 || code == 422 || code == 413,
            "body {:?} -> {code}",
            String::from_utf8_lossy(&body[..body.len().min(40)])
        );
    }
    // Hostile secret payload / pod spec / lease values
    for (path, body) in [
        (
            "/api/v1/namespaces/default/secrets",
            json!({"kind": "Secret", "metadata": {"name": "s"}, "data": {"k": "!!!notbase64"}}),
        ),
        (
            "/api/v1/namespaces/default/pods",
            json!({"kind": "Pod", "metadata": {"name": "p"}, "spec": {"containers": [{"image": "x"}]}}),
        ),
        (
            "/api/v1/namespaces/default/pods",
            json!({"kind": "Pod", "metadata": {"name": "p"}, "status": {"phase": "Exploded"}}),
        ),
        (
            LEASES,
            json!({"kind": "Lease", "apiVersion": "coordination.k8s.io/v1", "metadata": {"name": "n"}, "spec": {"leaseDurationSeconds": -5}}),
        ),
        (
            LEASES,
            json!({"kind": "Lease", "apiVersion": "coordination.k8s.io/v1", "metadata": {"name": "n"}, "spec": {"leaseDurationSeconds": u64::MAX}}),
        ),
        (
            LEASES,
            json!({"kind": "Lease", "apiVersion": "coordination.k8s.io/v1", "metadata": {"name": "n"}, "spec": {"renewTime": "yesterday"}}),
        ),
        (
            "/api/v1/namespaces/default/services",
            json!({"kind": "Service", "metadata": {"name": "s"}, "spec": {"ports": [{"port": 70000}]}}),
        ),
    ] {
        let code = post(&http, &format!("{base}{path}"), ADMIN, &body)
            .await
            .status()
            .as_u16();
        assert_eq!(code, 400, "{path} {body}");
    }
    // Hostile query strings
    for q in [
        "resourceVersion=abc",
        "resourceVersion=-1",
        "watch=true&resourceVersion=xyz",
        "fieldSelector=%3D%3D%3D",
        "labelSelector=,,,",
        "watch=true&timeoutSeconds=-3",
        "fieldSelector=spec.nodeName",
    ] {
        let code = get(&http, &format!("{url}?{q}"), ADMIN)
            .await
            .status()
            .as_u16();
        assert!(code == 400 || code == 422, "?{q} -> {code}");
    }
    // Patch bombs
    let mut nested = json!(1);
    for _ in 0..100 {
        nested = json!({ "a": nested });
    }
    post(&http, &url, ADMIN, &cm_obj("default", "target", &[], &[])).await;
    let code = patch(&http, &format!("{url}/target"), ADMIN, MERGE, &nested)
        .await
        .status()
        .as_u16();
    assert!(code == 400 || code == 422, "patch bomb -> {code}");
    let code = patch(
        &http,
        &format!("{url}/target"),
        ADMIN,
        JSONPATCH,
        &json!([{"op": "remove", "path": "/metadata/labels/zzz/999"}]),
    )
    .await
    .status()
    .as_u16();
    assert_eq!(code, 422);
    healthy(&http, &base).await;
    srv.shutdown().await;
}

/// Wasmtime fuel exhaustion inside a Child Facet is contained (no panic, no partial write).
#[tokio::test]
async fn redteam_wasmtime_fuel_exhaustion_is_contained() {
    let dir = TempDir::new().unwrap();
    let mut cfg = test_config(dir.path());
    cfg.facet_fuel_limit = 2_000;
    let srv = start_server(cfg).await.unwrap();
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
    let resp = post(
        &http,
        &format!("{base}/api/v1/namespaces/default/configmaps"),
        ADMIN,
        &cm_obj("default", "c", &[("k", &"v".repeat(4096))], &[]),
    )
    .await;
    let code = resp.status().as_u16();
    assert!(
        (400..600).contains(&code) && code != 201,
        "fuel exhaustion must fail closed, got {code}"
    );
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["kind"], "Status");
    // Nothing persisted, server alive, cluster-scoped Parent paths unaffected.
    let list: Value = get(
        &http,
        &format!("{base}/api/v1/namespaces/default/configmaps"),
        ADMIN,
    )
    .await
    .json()
    .await
    .unwrap();
    assert!(list["items"].as_array().unwrap().is_empty());
    assert_eq!(
        post(
            &http,
            &format!("{base}/api/v1/nodes"),
            NODE_A,
            &node_obj("node-a")
        )
        .await
        .status(),
        201
    );
    healthy(&http, &base).await;
    srv.shutdown().await;
}

/// High-contention CAS: N concurrent PUTs with the same RV -> exactly one 200, rest 409;
/// RVs stay strictly monotonic (P1).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn redteam_concurrent_cas_storm_has_exactly_one_winner() {
    let dir = TempDir::new().unwrap();
    let srv = start_server(test_config(dir.path())).await.unwrap();
    let base = srv.base_url();
    let http = Client::new();
    bootstrap(&http, &base).await;
    let url = format!("{base}/api/v1/namespaces/default/configmaps");
    let cm: Value = post(
        &http,
        &url,
        ADMIN,
        &cm_obj("default", "hot", &[("n", "0")], &[]),
    )
    .await
    .json()
    .await
    .unwrap();

    let mut tasks = Vec::new();
    for i in 0..32 {
        let http = http.clone();
        let mut body = cm.clone();
        body["data"]["n"] = json!(i.to_string());
        let target = format!("{url}/hot");
        tasks.push(tokio::spawn(async move {
            put(&http, &target, ADMIN, &body).await.status().as_u16()
        }));
    }
    let mut codes = Vec::new();
    for t in tasks {
        codes.push(t.await.unwrap());
    }
    assert_eq!(codes.iter().filter(|c| **c == 200).count(), 1, "{codes:?}");
    assert_eq!(codes.iter().filter(|c| **c == 409).count(), 31, "{codes:?}");

    // Concurrent creates of the same name: exactly one 201.
    let mut tasks = Vec::new();
    for _ in 0..16 {
        let http = http.clone();
        let u = url.clone();
        tasks.push(tokio::spawn(async move {
            post(&http, &u, ADMIN, &cm_obj("default", "race", &[], &[]))
                .await
                .status()
                .as_u16()
        }));
    }
    let mut created = 0;
    for t in tasks {
        match t.await.unwrap() {
            201 => created += 1,
            409 => {}
            other => panic!("unexpected {other}"),
        }
    }
    assert_eq!(created, 1);
    let after: Value = get(&http, &format!("{url}/hot"), ADMIN)
        .await
        .json()
        .await
        .unwrap();
    assert!(rv_of(&after) > rv_of(&cm));
    healthy(&http, &base).await;
    srv.shutdown().await;
}

/// Secret values never leak through errors, Watch bookmarks or Debug output.
#[tokio::test]
async fn redteam_secret_values_never_leak() {
    let dir = TempDir::new().unwrap();
    let srv = start_server(test_config(dir.path())).await.unwrap();
    let base = srv.base_url();
    let http = Client::new();
    bootstrap(&http, &base).await;
    let url = format!("{base}/api/v1/namespaces/default/secrets");
    let s: Value = post(
        &http,
        &url,
        ADMIN,
        &secret_obj("default", "s1", "pw", b"HUNTER2-LEAK-CANARY"),
    )
    .await
    .json()
    .await
    .unwrap();
    // Conflict error body
    let mut stale = s.clone();
    stale["metadata"]["resourceVersion"] = json!("1");
    let text = put(&http, &format!("{url}/s1"), ADMIN, &stale)
        .await
        .text()
        .await
        .unwrap();
    assert!(!text.contains("HUNTER2"));
    assert!(!text.contains("SFVOVEVSMi1MRUFLLUNBTkFSWQ"));
    // Duplicate create: rejected with a 409 Status that carries neither the plaintext
    // nor the base64 form of the value.
    let resp = post(
        &http,
        &url,
        ADMIN,
        &secret_obj("default", "s1", "pw", b"HUNTER2-LEAK-CANARY"),
    )
    .await;
    assert_eq!(resp.status(), 409);
    let text = resp.text().await.unwrap();
    let status: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(status["kind"], "Status");
    assert_eq!(status["code"], 409);
    assert!(!text.contains("HUNTER2"));
    assert!(!text.contains("SFVOVEVSMi1MRUFLLUNBTkFSWQ"));
    // Bookmark frames carry only RV metadata
    let resp = get(
        &http,
        &format!(
            "{url}?watch=true&resourceVersion={}&allowWatchBookmarks=true",
            rv_of(&s) - 1
        ),
        ADMIN,
    )
    .await;
    assert_eq!(resp.status(), 200);
    let mut w = WatchReader::new(resp);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let mut saw_bookmark = false;
    while let Some(ev) = w
        .next(deadline.saturating_duration_since(tokio::time::Instant::now()))
        .await
    {
        if ev["type"] == "BOOKMARK" {
            assert!(!ev.to_string().contains("SFVOVEVS"));
            assert!(!ev.to_string().contains("HUNTER2"));
            assert!(ev["object"].get("data").is_none());
            saw_bookmark = true;
            break;
        }
    }
    assert!(
        saw_bookmark,
        "the Secret Watch must deliver its BOOKMARK frame"
    );
    // Debug of the runtime never prints secret bytes
    let dbg = format!("{:?}", srv.runtime());
    assert!(!dbg.contains("HUNTER2"));
    assert!(!dbg.contains(ADMIN));
    srv.shutdown().await;
}

/// Generated kubeconfig parses as real YAML with the exact structure kubectl expects,
/// and hostile values cannot inject keys.
#[test]
fn redteam_kubeconfig_is_real_yaml_and_injection_safe() {
    let kc = coracle_local::generate_kubeconfig(
        "https://10.0.0.1:6443",
        "tok-123",
        "coracle",
        Some("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"),
    );
    let v: serde_yaml::Value = serde_yaml::from_str(&kc).unwrap();
    assert_eq!(v["apiVersion"].as_str(), Some("v1"));
    assert_eq!(v["kind"].as_str(), Some("Config"));
    assert_eq!(v["clusters"][0]["name"].as_str(), Some("coracle"));
    assert_eq!(
        v["clusters"][0]["cluster"]["server"].as_str(),
        Some("https://10.0.0.1:6443")
    );
    // The CA is embedded so client-go verifies the https endpoint (and only then sends
    // the bearer token).
    let ca = v["clusters"][0]["cluster"]["certificate-authority-data"]
        .as_str()
        .unwrap();
    use base64::Engine as _;
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(ca)
        .unwrap();
    assert!(String::from_utf8(decoded)
        .unwrap()
        .starts_with("-----BEGIN CERTIFICATE-----"));
    assert_eq!(v["users"][0]["name"].as_str(), Some("coracle-client"));
    assert_eq!(v["users"][0]["user"]["token"].as_str(), Some("tok-123"));
    assert_eq!(
        v["contexts"][0]["context"]["cluster"].as_str(),
        Some("coracle")
    );
    assert_eq!(
        v["contexts"][0]["context"]["user"].as_str(),
        Some("coracle-client")
    );
    assert_eq!(v["current-context"].as_str(), Some("coracle"));
    // Indentation is real nesting, not column-0 keys
    assert!(kc.contains("\n  cluster:\n    server: "));
    assert!(v.get("server").is_none() && v.get("token").is_none());

    let evil_token = "x\"\n  injected: true\nkind: Evil #";
    let kc = coracle_local::generate_kubeconfig("http://h:1", evil_token, "n: {a}", None);
    let v: serde_yaml::Value = serde_yaml::from_str(&kc).unwrap();
    assert_eq!(v["kind"].as_str(), Some("Config"));
    assert_eq!(v["users"][0]["user"]["token"].as_str(), Some(evil_token));
    assert!(v["users"][0]["user"].get("injected").is_none());
    assert_eq!(v["current-context"].as_str(), Some("n: {a}"));
}

// ---------------------------------------------------------------------------
// Round 2 (Copilot review 6319568744) attack regressions
// ---------------------------------------------------------------------------

/// JSON Patch `copy` amplification: a ~1 KiB request that would double the document
/// 40 times is rejected with 413 *before* the intermediate document is built; the object
/// is untouched and the server stays healthy (review #2).
#[tokio::test]
async fn redteam_json_patch_copy_amplification_is_rejected_413() {
    let dir = TempDir::new().unwrap();
    let srv = start_server(test_config(dir.path())).await.unwrap();
    let base = srv.base_url();
    let http = Client::new();
    bootstrap(&http, &base).await;
    let url = format!("{base}/api/v1/namespaces/default/configmaps");
    let created: Value = post(
        &http,
        &url,
        ADMIN,
        &cm_obj("default", "amp", &[("seed", &"x".repeat(128))], &[]),
    )
    .await
    .json()
    .await
    .unwrap();
    let ops: Vec<Value> = (0..40)
        .map(|i| json!({"op": "copy", "from": "/data", "path": format!("/data/copy{i}")}))
        .collect();
    let body = Value::Array(ops);
    assert!(serde_json::to_vec(&body).unwrap().len() < 4096);
    let started = std::time::Instant::now();
    let resp = patch(&http, &format!("{url}/amp"), ADMIN, JSONPATCH, &body).await;
    assert_eq!(resp.status(), 413);
    let status: Value = resp.json().await.unwrap();
    assert_eq!(status["kind"], "Status");
    assert_eq!(status["reason"], "RequestEntityTooLarge");
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "amplification must be cut off early"
    );
    // Too many operations are rejected outright as well.
    let many: Vec<Value> = (0..10_001)
        .map(|_| json!({"op": "test", "path": "/data/seed", "value": "nope"}))
        .collect();
    let resp = patch(
        &http,
        &format!("{url}/amp"),
        ADMIN,
        JSONPATCH,
        &Value::Array(many),
    )
    .await;
    assert_eq!(resp.status(), 413);
    let now: Value = get(&http, &format!("{url}/amp"), ADMIN)
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(rv_of(&now), rv_of(&created));
    assert_eq!(now["data"].as_object().unwrap().len(), 1);
    healthy(&http, &base).await;
    srv.shutdown().await;
}

/// `timeoutSeconds` that cannot be represented as a deadline is a 400 up front — never a
/// 200 followed by a panicking Watch pump (review #18).
#[tokio::test]
async fn redteam_watch_timeout_overflow_is_rejected_400() {
    let dir = TempDir::new().unwrap();
    let srv = start_server(test_config(dir.path())).await.unwrap();
    let base = srv.base_url();
    let http = Client::new();
    bootstrap(&http, &base).await;
    for t in [
        u64::MAX.to_string(),
        (u64::MAX / 2).to_string(),
        (u64::MAX / 1000).to_string(),
        (7 * 24 * 60 * 60 + 1).to_string(),
    ] {
        let resp = get(
            &http,
            &format!("{base}/api/v1/namespaces/default/configmaps?watch=true&timeoutSeconds={t}"),
            ADMIN,
        )
        .await;
        assert_eq!(resp.status(), 400, "timeoutSeconds={t}");
        let status: Value = resp.json().await.unwrap();
        assert_eq!(status["kind"], "Status");
        assert_eq!(status["code"], 400);
    }
    // The documented maximum is still accepted (deadline computed with checked_add).
    let resp = get(
        &http,
        &format!(
            "{base}/api/v1/namespaces/default/configmaps?watch=true&timeoutSeconds={}",
            7 * 24 * 60 * 60
        ),
        ADMIN,
    )
    .await;
    assert_eq!(resp.status(), 200);
    drop(resp);
    // A sane timeout still works and the server is unharmed.
    let resp = get(
        &http,
        &format!("{base}/api/v1/namespaces/default/configmaps?watch=true&timeoutSeconds=0"),
        ADMIN,
    )
    .await;
    assert_eq!(resp.status(), 200);
    healthy(&http, &base).await;
    srv.shutdown().await;
}

/// A guest trap (fuel exhaustion at *every* point of a request, including inside
/// `coracle_facet_eval` while the guest mailbox lock is held) never leaves a poisoned
/// instance behind: the namespace keeps accepting writes immediately, without
/// `recover()`, and the facet's SQLite data survives (review #20).
#[tokio::test]
async fn redteam_trapped_guest_instance_is_replaced() {
    let dir = TempDir::new().unwrap();
    let srv = start_server(test_config(dir.path())).await.unwrap();
    let base = srv.base_url();
    let http = Client::new();
    bootstrap(&http, &base).await;
    let url = format!("{base}/api/v1/namespaces/default/configmaps");
    assert_eq!(
        post(
            &http,
            &url,
            ADMIN,
            &cm_obj("default", "keep", &[("k", "v")], &[])
        )
        .await
        .status(),
        201
    );
    let facet = coracle_ports::FacetId::Namespace("default".to_owned());
    // Sweep the fuel budget so traps land in reset, chunk push, eval (lock held) and read.
    let mut fuel = 1u64;
    let mut traps = 0u64;
    let mut i = 0usize;
    while fuel < 20_000_000 {
        let trapped = {
            let mut cp = srv.runtime().cp.lock().unwrap();
            cp.facets_mut()
                .inject_fuel_exhaustion(&facet, fuel)
                .is_err()
        };
        if trapped {
            traps += 1;
        }
        // The very next write must succeed on a healthy, replaced instance.
        let resp = post(
            &http,
            &url,
            ADMIN,
            &cm_obj("default", &format!("after-{i}"), &[("k", "v")], &[]),
        )
        .await;
        assert_eq!(
            resp.status(),
            201,
            "write after trap at fuel {fuel} must succeed: {}",
            resp.text().await.unwrap()
        );
        fuel = fuel.saturating_mul(3);
        i += 1;
    }
    assert!(
        traps >= 5,
        "the sweep must actually trap the guest ({traps})"
    );
    {
        let cp = srv.runtime().cp.lock().unwrap();
        assert_eq!(cp.facets().facet_trap_count(&facet), traps);
        assert!(coracle_ports::FacetSupervisorPort::is_alive(
            cp.facets(),
            &facet
        ));
    }
    let keep = get(&http, &format!("{url}/keep"), ADMIN).await;
    assert_eq!(keep.status(), 200, "durable SQLite state survives traps");
    healthy(&http, &base).await;
    srv.shutdown().await;
}

/// Names that would later be unusable as Child Facet identities are rejected at POST, and
/// a store that already contains one (written by an older build) cannot brick restart
/// (review #3).
#[tokio::test]
async fn redteam_invalid_object_names_cannot_brick_restart() {
    let dir = TempDir::new().unwrap();
    let srv = start_server(test_config(dir.path())).await.unwrap();
    let base = srv.base_url();
    let http = Client::new();
    bootstrap(&http, &base).await;
    let too_long = "a".repeat(64);
    for bad in ["foo.bar", "Foo", "-a", "a-", too_long.as_str(), "a_b"] {
        let resp = post(
            &http,
            &format!("{base}/api/v1/namespaces"),
            ADMIN,
            &ns_obj(bad),
        )
        .await;
        assert_eq!(resp.status(), 422, "namespace name {bad:?}");
    }
    for bad in ["a..b", ".a", "a.", "a.-b", "UPPER", "a_b"] {
        let resp = post(
            &http,
            &format!("{base}/api/v1/namespaces/default/configmaps"),
            ADMIN,
            &cm_obj("default", bad, &[], &[]),
        )
        .await;
        assert_eq!(resp.status(), 422, "object name {bad:?}");
    }
    // Valid DNS subdomain names are still accepted for namespaced objects.
    assert_eq!(
        post(
            &http,
            &format!("{base}/api/v1/namespaces/default/configmaps"),
            ADMIN,
            &cm_obj("default", "kube-root-ca.crt", &[], &[]),
        )
        .await
        .status(),
        201
    );
    srv.shutdown().await;

    // Simulate a legacy store holding a Namespace name that is not a DNS label.
    {
        let conn = rusqlite::Connection::open(dir.path().join("cluster.sqlite")).unwrap();
        let legacy = coracle_ports::KubeObject::Namespace(coracle_ports::Namespace {
            meta: coracle_ports::ObjectMeta::new("legacy.bad", None),
            phase: "Active".to_owned(),
        });
        conn.execute(
            "INSERT INTO objects (kind, namespace, name, json) VALUES ('Namespace', '', 'legacy.bad', ?1)",
            rusqlite::params![serde_json::to_string(&legacy).unwrap()],
        )
        .unwrap();
    }
    let srv = start_server(test_config(dir.path()))
        .await
        .expect("restart must survive a legacy invalid Namespace name");
    let base = srv.base_url();
    healthy(&http, &base).await;
    let resp = get(
        &http,
        &format!("{base}/api/v1/namespaces/default/configmaps/kube-root-ca.crt"),
        ADMIN,
    )
    .await;
    assert_eq!(resp.status(), 200);
    srv.shutdown().await;
}

// ---------------------------------------------------------------------------
// Round 3 (CodeRabbit review 6319971983) attack regressions
// ---------------------------------------------------------------------------

async fn delete_with(http: &Client, url: &str, token: &str, body: &Value) -> reqwest::Response {
    auth(http.delete(url), token)
        .json(body)
        .send()
        .await
        .unwrap()
}

/// A controller holding a stale uid / resourceVersion cannot delete the replacement
/// object (ConfigMap or Namespace) that now owns the name: 409 and nothing changes.
#[tokio::test]
async fn redteam_stale_delete_preconditions_cannot_hit_a_replacement() {
    let dir = TempDir::new().unwrap();
    let srv = start_server(test_config(dir.path())).await.unwrap();
    let base = srv.base_url();
    let http = Client::new();
    bootstrap(&http, &base).await;
    let url = format!("{base}/api/v1/namespaces/default/configmaps");
    let old: Value = post(&http, &url, ADMIN, &cm_obj("default", "c", &[], &[]))
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(
        auth(http.delete(format!("{url}/c")), ADMIN)
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    let replacement: Value = post(&http, &url, ADMIN, &cm_obj("default", "c", &[], &[]))
        .await
        .json()
        .await
        .unwrap();
    for pre in [
        json!({"uid": old["metadata"]["uid"]}),
        json!({"resourceVersion": old["metadata"]["resourceVersion"]}),
    ] {
        let body = json!({"apiVersion": "v1", "kind": "DeleteOptions", "preconditions": pre});
        let resp = delete_with(&http, &format!("{url}/c"), ADMIN, &body).await;
        assert_eq!(resp.status(), 409, "{pre}");
        let status: Value = resp.json().await.unwrap();
        assert_eq!(status["reason"], "Conflict");
    }
    let still: Value = get(&http, &format!("{url}/c"), ADMIN)
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(still["metadata"]["uid"], replacement["metadata"]["uid"]);
    // Malformed DeleteOptions are rejected before any effect.
    for bad in [
        json!([1]),
        json!({"preconditions": "x"}),
        json!({"kind": "Pod"}),
    ] {
        assert_eq!(
            delete_with(&http, &format!("{url}/c"), ADMIN, &bad)
                .await
                .status(),
            400,
            "{bad}"
        );
    }
    // Namespace: a stale uid never starts the cascade.
    let ns_url = format!("{base}/api/v1/namespaces/default");
    let body = json!({"kind": "DeleteOptions", "preconditions": {"uid": "uid-0"}});
    assert_eq!(
        delete_with(&http, &ns_url, ADMIN, &body).await.status(),
        409
    );
    assert_eq!(get(&http, &format!("{url}/c"), ADMIN).await.status(), 200);
    let ns: Value = get(&http, &ns_url, ADMIN).await.json().await.unwrap();
    assert_eq!(ns["status"]["phase"], "Active");
    // Matching preconditions delete.
    let body = json!({"kind": "DeleteOptions", "preconditions": {
        "uid": replacement["metadata"]["uid"],
        "resourceVersion": replacement["metadata"]["resourceVersion"]}});
    assert_eq!(
        delete_with(&http, &format!("{url}/c"), ADMIN, &body)
            .await
            .status(),
        200
    );
    healthy(&http, &base).await;
    srv.shutdown().await;
}

/// Namespace DELETE authority cannot bypass Finalizer holds: a held Secret survives the
/// cascade (terminating, data intact) until its owner releases it.
#[tokio::test]
async fn redteam_namespace_cascade_cannot_bypass_finalizer_holds() {
    let dir = TempDir::new().unwrap();
    let srv = start_server(test_config(dir.path())).await.unwrap();
    let base = srv.base_url();
    let http = Client::new();
    post(
        &http,
        &format!("{base}/api/v1/namespaces"),
        ADMIN,
        &ns_obj("vault"),
    )
    .await;
    let url = format!("{base}/api/v1/namespaces/vault/secrets");
    let mut sec = secret_obj("vault", "held", "k", b"KEEP");
    sec["metadata"]["finalizers"] = json!(["example.com/backup"]);
    assert_eq!(post(&http, &url, ADMIN, &sec).await.status(), 201);
    assert_eq!(
        auth(
            http.delete(format!("{base}/api/v1/namespaces/vault")),
            ADMIN
        )
        .send()
        .await
        .unwrap()
        .status(),
        200
    );
    for _ in 0..3 {
        let _ = srv.runtime().cp.lock().unwrap().reconcile_facets();
    }
    let held: Value = get(&http, &format!("{url}/held"), ADMIN)
        .await
        .json()
        .await
        .unwrap();
    assert!(held["metadata"]["deletionTimestamp"].is_string());
    assert_eq!(held["data"], sec["data"], "held data is intact");
    assert!(dir.path().join("facets").join("ns-vault.sqlite").exists());
    healthy(&http, &base).await;
    srv.shutdown().await;
}

/// CWE-200: a LIST asking for a future RV is authorized before it is compared, so a caller
/// without `list` learns nothing about the cluster's current RV from the `504`.
#[tokio::test]
async fn redteam_future_rv_list_never_discloses_the_current_rv() {
    let dir = TempDir::new().unwrap();
    let srv = start_server(test_config(dir.path())).await.unwrap();
    let base = srv.base_url();
    let http = Client::new();
    bootstrap(&http, &base).await;
    let secrets = format!("{base}/api/v1/namespaces/default/secrets");
    for query in [
        "resourceVersion=999999",
        "resourceVersion=999999&resourceVersionMatch=NotOlderThan",
        "resourceVersion=999999&resourceVersionMatch=Exact",
        "resourceVersion=1&resourceVersionMatch=Exact",
        "watch=true&resourceVersion=999999",
    ] {
        let url = format!("{secrets}?{query}");
        for resp in [
            http.get(&url).send().await.unwrap(),
            get(&http, &url, NODE_A).await,
        ] {
            assert_eq!(resp.status(), 403, "{query}");
            let body = resp.text().await.unwrap();
            assert!(!body.contains("999999"), "{query}: {body}");
            assert!(!body.contains("resource version"), "{query}: {body}");
        }
    }
    // An authorized caller still gets the retryable answer.
    let url = format!("{secrets}?resourceVersion=999999");
    assert_eq!(get(&http, &url, ADMIN).await.status(), 504);
    srv.shutdown().await;
}

/// Plain HTTP (bearer tokens in cleartext) is refused on a non-loopback bind before any
/// state is opened; TLS on the same address is accepted.
#[tokio::test]
async fn redteam_cleartext_listener_is_loopback_only() {
    let dir = TempDir::new().unwrap();
    let mut cfg = test_config(dir.path());
    cfg.bind_addr = "0.0.0.0:0".parse().unwrap();
    let err = start_server(cfg).await.unwrap_err();
    assert!(err.to_string().contains("plain HTTP"), "{err}");
    assert!(!dir.path().join("cluster.sqlite").exists());

    let mut cfg = test_config(dir.path());
    cfg.bind_addr = "0.0.0.0:0".parse().unwrap();
    cfg.tls = Some(coracle_local::tls::generate(&["localhost".to_owned()]).unwrap());
    let srv = start_server(cfg).await.unwrap();
    assert!(srv.base_url().starts_with("https://"));
    srv.shutdown().await;
}

/// A second Supervisor on the same data directory is rejected before it opens or
/// replays any state (no RV reuse, no snapshot overwrite); the first keeps serving.
#[tokio::test]
async fn redteam_second_supervisor_cannot_hijack_the_data_directory() {
    let dir = TempDir::new().unwrap();
    let first = start_server(test_config(dir.path())).await.unwrap();
    let base = first.base_url();
    let http = Client::new();
    bootstrap(&http, &base).await;
    let rv_before = first.runtime().cp.lock().unwrap().store().current_rv();

    let err = start_server(test_config(dir.path())).await.unwrap_err();
    assert!(err.to_string().contains("already in use"), "{err}");

    // The first process still allocates strictly increasing RVs.
    let cm: Value = post(
        &http,
        &format!("{base}/api/v1/namespaces/default/configmaps"),
        ADMIN,
        &cm_obj("default", "after", &[], &[]),
    )
    .await
    .json()
    .await
    .unwrap();
    assert!(rv_of(&cm) > rv_before.value());
    first.shutdown().await;
    // Ownership is released with the runtime: a successor can start.
    let second = start_server(test_config(dir.path())).await.unwrap();
    second.shutdown().await;
}

/// The lock belongs to the SQLite handles themselves: a caller that still holds a
/// clone of the control plane after `shutdown` keeps the directory locked, so no
/// successor can open the same `cluster.sqlite` concurrently. Dropping the clone frees it.
#[tokio::test]
async fn redteam_retained_control_plane_clone_keeps_the_data_directory_locked() {
    let dir = TempDir::new().unwrap();
    let first = start_server(test_config(dir.path())).await.unwrap();
    let retained = std::sync::Arc::clone(&first.runtime().cp);
    first.shutdown().await;

    let err = start_server(test_config(dir.path())).await.unwrap_err();
    assert!(err.to_string().contains("already in use"), "{err}");

    drop(retained);
    let second = start_server(test_config(dir.path())).await.unwrap();
    second.shutdown().await;
}

/// Self-signed TLS material lives under the data directory, so it is generated only
/// after the lock is taken: a process that loses the race neither mints nor overwrites
/// the CA the owner is serving.
#[tokio::test]
async fn redteam_lock_loser_never_touches_the_tls_material() {
    let dir = TempDir::new().unwrap();
    // Fresh directory owned by someone else: nothing may be created under tls/.
    let held = coracle_local::DataDirLock::acquire(dir.path()).unwrap();
    let mut cfg = test_config(dir.path());
    cfg.self_signed_tls = Some(Vec::new());
    let err = start_server(cfg).await.unwrap_err();
    assert!(err.to_string().contains("already in use"), "{err}");
    assert!(!coracle_local::tls::self_signed_dir(dir.path()).exists());
    drop(held);

    let mut cfg = test_config(dir.path());
    cfg.self_signed_tls = Some(Vec::new());
    let owner = start_server(cfg).await.unwrap();
    let ca_path = coracle_local::tls::self_signed_ca_path(dir.path());
    let ca_before = std::fs::read(&ca_path).unwrap();
    let mut cfg = test_config(dir.path());
    cfg.self_signed_tls = Some(vec!["other.example".to_owned()]);
    assert!(start_server(cfg).await.is_err());
    assert_eq!(
        std::fs::read(&ca_path).unwrap(),
        ca_before,
        "owner's CA intact"
    );
    assert_eq!(
        owner.ca_pem().map(str::as_bytes),
        Some(ca_before.as_slice())
    );
    owner.shutdown().await;
}

/// A guest module without the Coracle ABI (no exports) is rejected at startup — before
/// the listener reports ready — instead of failing on the first namespaced write.
#[tokio::test]
async fn redteam_wasm_without_the_guest_abi_is_rejected_at_startup() {
    let dir = TempDir::new().unwrap();
    let bogus = dir.path().join("empty.wasm");
    // Smallest valid module: magic + version, no imports, no exports.
    std::fs::write(&bogus, b"\0asm\x01\0\0\0").unwrap();
    let mut cfg = test_config(&dir.path().join("data"));
    cfg.wasm_module_path = bogus;
    let err = start_server(cfg).await.unwrap_err();
    assert!(err.to_string().contains("coracle_abi_version"), "{err}");
}

/// NodeRestriction derives Secret / ConfigMap access from *every* delivered Pod field
/// (initContainers, projected volume sources): the bound node can read exactly those
/// and nothing else.
#[tokio::test]
async fn redteam_node_reads_only_refs_from_init_and_projected_sources() {
    let dir = TempDir::new().unwrap();
    let srv = start_server(test_config(dir.path())).await.unwrap();
    let base = srv.base_url();
    let http = Client::new();
    bootstrap(&http, &base).await;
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
        &lease_obj("kube-node-lease", "node-a", 3600),
    )
    .await;
    let secrets = format!("{base}/api/v1/namespaces/default/secrets");
    let cms = format!("{base}/api/v1/namespaces/default/configmaps");
    for name in ["init-sec", "proj-sec", "other-sec"] {
        post(
            &http,
            &secrets,
            ADMIN,
            &secret_obj("default", name, "k", b"v"),
        )
        .await;
    }
    post(&http, &cms, ADMIN, &cm_obj("default", "proj-cm", &[], &[])).await;
    let pod = json!({
        "apiVersion": "v1", "kind": "Pod",
        "metadata": {"name": "p", "namespace": "default"},
        "spec": {
            "containers": [{"name": "app", "image": "nginx"}],
            "initContainers": [{"name": "init", "image": "busybox",
                "env": [{"name": "X", "valueFrom": {"secretKeyRef": {"name": "init-sec", "key": "k"}}}]}],
            "volumes": [{"name": "proj", "projected": {"sources": [
                {"secret": {"name": "proj-sec"}}, {"configMap": {"name": "proj-cm"}}]}}]
        }
    });
    assert_eq!(
        post(
            &http,
            &format!("{base}/api/v1/namespaces/default/pods"),
            ADMIN,
            &pod
        )
        .await
        .status(),
        201
    );
    let scheduled = srv
        .runtime()
        .cp
        .lock()
        .unwrap()
        .schedule_pending_pods()
        .unwrap();
    assert_eq!(scheduled.len(), 1);
    assert_eq!(
        get(&http, &format!("{secrets}/init-sec"), NODE_A)
            .await
            .status(),
        200
    );
    assert_eq!(
        get(&http, &format!("{secrets}/proj-sec"), NODE_A)
            .await
            .status(),
        200
    );
    assert_eq!(
        get(&http, &format!("{cms}/proj-cm"), NODE_A).await.status(),
        200
    );
    assert_eq!(
        get(&http, &format!("{secrets}/other-sec"), NODE_A)
            .await
            .status(),
        403
    );
    assert_eq!(
        get(&http, &format!("{secrets}/proj-sec"), NODE_B)
            .await
            .status(),
        403
    );
    healthy(&http, &base).await;
    srv.shutdown().await;
}

/// The kubeconfig generator reads tokens from a file (or stdin), never from argv; an
/// empty or multi-line token source is refused.
#[test]
fn redteam_kubeconfig_token_comes_from_a_protected_source() {
    let dir = TempDir::new().unwrap();
    let f = dir.path().join("token");
    std::fs::write(&f, "node-token-0123456789\n").unwrap();
    assert_eq!(
        coracle_local::read_token_source(f.to_str().unwrap()).unwrap(),
        "node-token-0123456789"
    );
    std::fs::write(&f, "\n").unwrap();
    assert!(coracle_local::read_token_source(f.to_str().unwrap()).is_err());
    std::fs::write(&f, "a-token\nsecond-token\n").unwrap();
    assert!(coracle_local::read_token_source(f.to_str().unwrap()).is_err());
}
