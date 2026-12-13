//! Shared helpers for the Standalone (Adapter 2) integration suites.
#![allow(dead_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use coracle_local::{ClockMode, StandaloneConfig, StaticTokenAuthenticator};
use coracle_ports::{CallerIdentity, RbacRule, ResourceKind, RoleBinding, Verb};
use reqwest::{Client, RequestBuilder, Response};
use serde_json::{json, Value};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;

pub const ADMIN: &str = "test-admin-token-0123456789abcdef";
pub const NODE_W1: &str = "test-node-worker-1-token-0123456789";
pub const NODE_A: &str = "test-node-node-a-token-0123456789ab";
pub const NODE_B: &str = "test-node-node-b-token-0123456789ab";
pub const USER_RO: &str = "test-user-readonly-token-0123456789";
/// RBAC users holding exactly one verb on ConfigMaps in `default`.
pub const USER_PATCH: &str = "test-user-patch-only-token-0123456789";
pub const USER_UPDATE: &str = "test-user-update-only-token-012345678";
pub const USER_WATCH: &str = "test-user-watch-only-token-0123456789";
/// RBAC user with `get` + `update` (but no `patch`) on ConfigMaps in `default`.
pub const USER_GET_UPDATE: &str = "test-user-get-update-token-012345678";

fn user(name: &str) -> CallerIdentity {
    CallerIdentity::User {
        username: name.to_owned(),
        groups: Vec::new(),
    }
}

/// Role bindings for the single-verb RBAC users above.
pub fn single_verb_bindings() -> Vec<RoleBinding> {
    let rule = |verbs: Vec<Verb>| RbacRule {
        verbs,
        resources: vec![ResourceKind::ConfigMap],
        namespaces: Some(vec!["default".to_owned()]),
    };
    vec![
        RoleBinding {
            subject: user("patcher"),
            rules: vec![rule(vec![Verb::Patch])],
        },
        RoleBinding {
            subject: user("updater"),
            rules: vec![rule(vec![Verb::Update])],
        },
        RoleBinding {
            subject: user("watcher"),
            rules: vec![rule(vec![Verb::Watch])],
        },
        RoleBinding {
            subject: user("get-updater"),
            rules: vec![rule(vec![Verb::Get, Verb::Update])],
        },
    ]
}

pub fn authenticator() -> StaticTokenAuthenticator {
    StaticTokenAuthenticator::new(vec![
        (ADMIN.to_owned(), CallerIdentity::ClusterAdmin),
        (
            NODE_W1.to_owned(),
            CallerIdentity::Node("worker-1".to_owned()),
        ),
        (NODE_A.to_owned(), CallerIdentity::Node("node-a".to_owned())),
        (NODE_B.to_owned(), CallerIdentity::Node("node-b".to_owned())),
        (
            USER_RO.to_owned(),
            CallerIdentity::User {
                username: "readonly".to_owned(),
                groups: Vec::new(),
            },
        ),
        (USER_PATCH.to_owned(), user("patcher")),
        (USER_UPDATE.to_owned(), user("updater")),
        (USER_WATCH.to_owned(), user("watcher")),
        (USER_GET_UPDATE.to_owned(), user("get-updater")),
    ])
    .unwrap()
}

/// Deterministic test configuration: manual clock, controllers off (tests drive the core).
pub fn test_config(dir: &Path) -> StandaloneConfig {
    let mut cfg = StandaloneConfig::new(dir.to_path_buf(), authenticator());
    cfg.bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    cfg.clock = ClockMode::Manual(1_765_584_000_000);
    cfg.controller_interval = None;
    cfg
}

pub fn ns_obj(name: &str) -> Value {
    json!({"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": name}})
}

pub fn node_obj(name: &str) -> Value {
    json!({
        "apiVersion": "v1", "kind": "Node", "metadata": {"name": name},
        "status": {"conditions": [{"type": "Ready", "status": "True"}]}
    })
}

pub fn lease_obj(ns: &str, name: &str, secs: u64) -> Value {
    json!({
        "apiVersion": "coordination.k8s.io/v1", "kind": "Lease",
        "metadata": {"name": name, "namespace": ns},
        "spec": {"holderIdentity": name, "leaseDurationSeconds": secs,
                 "renewTime": "2026-12-13T00:00:00.000000Z"}
    })
}

pub fn pod_obj(ns: &str, name: &str, finalizers: &[&str], secrets: &[&str]) -> Value {
    let volumes: Vec<Value> = secrets
        .iter()
        .map(|s| json!({"name": format!("v-{s}"), "secret": {"secretName": s}}))
        .collect();
    json!({
        "apiVersion": "v1", "kind": "Pod",
        "metadata": {"name": name, "namespace": ns, "finalizers": finalizers},
        "spec": {"containers": [{"name": "nginx", "image": "nginx"}], "volumes": volumes}
    })
}

pub fn cm_obj(ns: &str, name: &str, data: &[(&str, &str)], labels: &[(&str, &str)]) -> Value {
    let d: serde_json::Map<String, Value> = data
        .iter()
        .map(|(k, v)| ((*k).to_owned(), json!(v)))
        .collect();
    let l: serde_json::Map<String, Value> = labels
        .iter()
        .map(|(k, v)| ((*k).to_owned(), json!(v)))
        .collect();
    json!({
        "apiVersion": "v1", "kind": "ConfigMap",
        "metadata": {"name": name, "namespace": ns, "labels": l},
        "data": d
    })
}

pub fn secret_obj(ns: &str, name: &str, key: &str, raw: &[u8]) -> Value {
    use base64::Engine as _;
    json!({
        "apiVersion": "v1", "kind": "Secret",
        "metadata": {"name": name, "namespace": ns},
        "data": {key: base64::engine::general_purpose::STANDARD.encode(raw)}
    })
}

pub fn rv_of(v: &Value) -> u64 {
    v["metadata"]["resourceVersion"]
        .as_str()
        .unwrap_or_else(|| panic!("resourceVersion must be a string: {v}"))
        .parse()
        .unwrap()
}

pub fn auth(rb: RequestBuilder, token: &str) -> RequestBuilder {
    rb.header("Authorization", format!("Bearer {token}"))
}

pub async fn post(http: &Client, url: &str, token: &str, body: &Value) -> Response {
    auth(http.post(url), token).json(body).send().await.unwrap()
}

pub async fn put(http: &Client, url: &str, token: &str, body: &Value) -> Response {
    auth(http.put(url), token).json(body).send().await.unwrap()
}

pub async fn patch(http: &Client, url: &str, token: &str, ct: &str, body: &Value) -> Response {
    auth(http.patch(url), token)
        .header("Content-Type", ct)
        .body(serde_json::to_vec(body).unwrap())
        .send()
        .await
        .unwrap()
}

pub async fn get(http: &Client, url: &str, token: &str) -> Response {
    auth(http.get(url), token).send().await.unwrap()
}

pub const MERGE: &str = "application/merge-patch+json";
pub const STRATEGIC: &str = "application/strategic-merge-patch+json";
pub const JSONPATCH: &str = "application/json-patch+json";

/// Result of polling a Watch stream.
pub enum Polled {
    Frame(Value),
    Timeout,
    End,
}

/// Incremental NDJSON frame reader over a chunked Watch response.
pub struct WatchReader {
    stream:
        std::pin::Pin<Box<dyn futures_util::Stream<Item = reqwest::Result<bytes::Bytes>> + Send>>,
    buf: Vec<u8>,
}

impl WatchReader {
    pub fn new(resp: Response) -> Self {
        Self {
            stream: Box::pin(resp.bytes_stream()),
            buf: Vec::new(),
        }
    }

    /// Next frame, or `None` on end-of-stream / timeout.
    pub async fn next(&mut self, timeout: std::time::Duration) -> Option<Value> {
        match self.poll(timeout).await {
            Polled::Frame(v) => Some(v),
            Polled::Timeout | Polled::End => None,
        }
    }

    /// Next frame, distinguishing an idle stream from a closed one.
    pub async fn poll(&mut self, timeout: std::time::Duration) -> Polled {
        use futures_util::StreamExt;
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            if let Some(pos) = self.buf.iter().position(|b| *b == b'\n') {
                let line: Vec<u8> = self.buf.drain(..=pos).collect();
                return Polled::Frame(serde_json::from_slice(&line[..line.len() - 1]).unwrap());
            }
            match tokio::time::timeout_at(deadline, self.stream.next()).await {
                Ok(Some(Ok(chunk))) => self.buf.extend_from_slice(&chunk),
                Ok(Some(Err(_)) | None) => return Polled::End,
                Err(_) => return Polled::Timeout,
            }
        }
    }
}
