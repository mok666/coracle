#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Adapter 1 (`workerd`) E2E and Scenario 6 (dual-adapter equivalence, Invariant P7).
//!
//! One Kubernetes operation script — Scenarios 1-5 plus Red Team probes and deterministic
//! Child Facet `abort()` / Parent restart fault injection — runs against
//!
//! - Adapter 1: Cloudflare Workers + Durable Objects + `ctx.facets` on a real `workerd`
//!   (`wrangler dev --env e2e`, URL in `CORACLE_WORKERD_URL`), and
//! - Adapter 2: the Standalone runtime (`axum` + `wasmtime` facets + per-facet SQLite).
//!
//! Every step asserts the expected Kubernetes outcome, so the `workerd` run alone is the
//! Adapter 1 E2E. Scenario 6 then requires the two transcripts (status codes, response
//! bodies, Watch frames) to be identical, and every write's `resourceVersion` to be
//! strictly increasing (P1). Both adapters run with a deterministic manual clock and
//! controllers driven only by the script.
//!
//! Without `CORACLE_WORKERD_URL` the tests print a notice and pass (the
//! `adapters/cloudflare` CI job always sets it).

mod common;

use common::{Polled, WatchReader};
use coracle_local::{start_server, RunningServer, StandaloneConfig, StaticTokenAuthenticator};
use coracle_ports::{
    CallerIdentity, FacetId, FacetSupervisorPort, RbacRule, ResourceKind, RoleBinding, Verb,
};
use reqwest::{Client, Method};
use serde_json::{json, Value};
use std::path::PathBuf;
use std::time::Duration;
use tempfile::TempDir;

/// Same tokens as `adapters/cloudflare/wrangler.jsonc` `env.e2e.vars.CORACLE_TOKENS`.
const TOKENS_CSV: &str = "admin-token-0123456789,admin,1,\"system:masters\"\n\
node1-token-0123456789,system:node:node-1,2,\"system:nodes\"\n\
node2-token-0123456789,system:node:node-2,3,\"system:nodes\"\n\
alice-token-0123456789,alice,4,\"dev\"\n";
const ADMIN: &str = "admin-token-0123456789";
const NODE1: &str = "node1-token-0123456789";
const NODE2: &str = "node2-token-0123456789";
const ALICE: &str = "alice-token-0123456789";
/// `env.e2e.vars.CORACLE_ADMIN_TOKEN` (test-only fault-injection API).
const WORKERD_ADMIN: &str = "e2e-admin-token-not-for-production";
const START_MS: u64 = 1_765_584_000_000;
const LEASES: &str = "/apis/coordination.k8s.io/v1/namespaces/kube-node-lease/leases";

/// Same as `env.e2e.vars.CORACLE_ROLE_BINDINGS`: alice may read ConfigMaps in `default`.
fn role_bindings() -> Vec<RoleBinding> {
    vec![RoleBinding {
        subject: CallerIdentity::User {
            username: "alice".to_owned(),
            groups: vec!["dev".to_owned()],
        },
        rules: vec![RbacRule {
            verbs: vec![Verb::Get, Verb::List, Verb::Watch],
            resources: vec![ResourceKind::ConfigMap],
            namespaces: Some(vec!["default".to_owned()]),
        }],
    }]
}

fn workerd_url() -> Option<String> {
    std::env::var("CORACLE_WORKERD_URL")
        .ok()
        .filter(|s| !s.is_empty())
        .map(|s| s.trim_end_matches('/').to_owned())
}

fn unique_cluster(tag: &str) -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    format!("{tag}-{}-{nanos}", std::process::id())
}

/// One adapter under test.
enum Target {
    Standalone {
        dir: TempDir,
        srv: Option<RunningServer>,
    },
    Workerd {
        base: String,
        cluster: String,
    },
}

fn standalone_config(dir: PathBuf) -> StandaloneConfig {
    let mut cfg =
        StandaloneConfig::new(dir, StaticTokenAuthenticator::from_csv(TOKENS_CSV).unwrap());
    cfg.bind_addr = "127.0.0.1:0".parse().unwrap();
    cfg.clock = coracle_local::ClockMode::Manual(START_MS);
    cfg.controller_interval = None;
    cfg.role_bindings = role_bindings();
    cfg
}

impl Target {
    async fn standalone() -> Self {
        let dir = TempDir::new().unwrap();
        let srv = start_server(standalone_config(dir.path().to_path_buf()))
            .await
            .unwrap();
        Self::Standalone {
            dir,
            srv: Some(srv),
        }
    }

    async fn workerd(base: String, http: &Client) -> Self {
        let t = Self::Workerd {
            base,
            cluster: unique_cluster("e2e"),
        };
        let resp = t
            .admin(http, Method::POST, "config")
            .json(&json!({"controllers": "manual", "clock_ms": START_MS}))
            .send()
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            200,
            "workerd admin API must be enabled (--env e2e)"
        );
        t
    }

    fn name(&self) -> &'static str {
        match self {
            Self::Standalone { .. } => "standalone",
            Self::Workerd { .. } => "workerd",
        }
    }

    fn base(&self) -> String {
        match self {
            Self::Standalone { srv, .. } => srv.as_ref().unwrap().base_url(),
            Self::Workerd { base, .. } => base.clone(),
        }
    }

    fn request(&self, http: &Client, method: Method, path: &str) -> reqwest::RequestBuilder {
        let rb = http.request(method, format!("{}{path}", self.base()));
        match self {
            Self::Standalone { .. } => rb,
            Self::Workerd { cluster, .. } => rb
                .header("x-coracle-cluster", cluster)
                .header("x-coracle-admin", WORKERD_ADMIN),
        }
    }

    fn admin(&self, http: &Client, method: Method, path: &str) -> reqwest::RequestBuilder {
        self.request(http, method, &format!("/_coracle/admin/{path}"))
    }

    async fn admin_ok(&self, http: &Client, path: &str) -> Value {
        let resp = self.admin(http, Method::POST, path).send().await.unwrap();
        assert_eq!(resp.status(), 200, "admin {path}");
        resp.json().await.unwrap()
    }

    fn with_cp<R>(
        &self,
        f: impl FnOnce(&mut coracle_local::server::StandaloneControlPlane) -> R,
    ) -> R {
        let Self::Standalone { srv, .. } = self else {
            unreachable!()
        };
        let mut cp = srv.as_ref().unwrap().runtime().cp.lock().unwrap();
        f(&mut cp)
    }

    /// Controllers: facet intent replay, Lease expiry -> NotReady, single-bind scheduler.
    async fn tick(&self, http: &Client) {
        match self {
            Self::Standalone { .. } => self.with_cp(|cp| {
                let _ = cp.reconcile_facets();
                let _ = cp.reconcile_leases();
                let _ = cp.schedule_pending_pods();
            }),
            Self::Workerd { .. } => {
                self.admin_ok(http, "tick").await;
            }
        }
    }

    async fn advance(&self, http: &Client, ms: u64) {
        match self {
            Self::Standalone { .. } => self.with_cp(|cp| {
                cp.clock_mut().advance(ms).unwrap();
            }),
            Self::Workerd { .. } => {
                self.admin_ok(http, &format!("clock/advance?ms={ms}")).await;
            }
        }
    }

    async fn abort(&self, http: &Client, ns: &str) {
        match self {
            Self::Standalone { .. } => self.with_cp(|cp| {
                cp.facets_mut()
                    .abort(&FacetId::Namespace(ns.to_owned()))
                    .unwrap();
            }),
            Self::Workerd { .. } => {
                self.admin_ok(http, &format!("facets/{ns}/abort")).await;
            }
        }
    }

    async fn recover(&self, http: &Client, ns: &str) {
        match self {
            Self::Standalone { .. } => self.with_cp(|cp| {
                cp.facets_mut()
                    .recover(&FacetId::Namespace(ns.to_owned()))
                    .unwrap();
                let _ = cp.reconcile_facets();
            }),
            Self::Workerd { .. } => {
                self.admin_ok(http, &format!("facets/{ns}/recover")).await;
            }
        }
    }

    /// Restarts the Parent Supervisor from its durable state (P3 crash recovery).
    async fn restart_parent(&mut self, http: &Client) {
        match self {
            Self::Standalone { dir, srv } => {
                let now = {
                    let cp = srv.as_ref().unwrap().runtime().cp.lock().unwrap();
                    coracle_ports::ClockPort::now_millis(cp.clock())
                };
                srv.take().unwrap().shutdown().await;
                let mut cfg = standalone_config(dir.path().to_path_buf());
                cfg.clock = coracle_local::ClockMode::Manual(now);
                *srv = Some(start_server(cfg).await.unwrap());
            }
            Self::Workerd { .. } => {
                self.admin_ok(http, "restart").await;
            }
        }
    }

    async fn shutdown(self) {
        if let Self::Standalone { srv: Some(srv), .. } = self {
            srv.shutdown().await;
        }
    }
}

/// One recorded step of the script.
#[derive(Debug, Clone, PartialEq)]
struct Step {
    label: String,
    status: u16,
    body: Value,
}

/// Records every step and checks the expected outcome as it goes.
struct Script<'a> {
    t: &'a mut Target,
    http: Client,
    steps: Vec<Step>,
    /// RVs returned by successful writes, in order (must be strictly increasing).
    write_rvs: Vec<u64>,
}

fn rv_in(v: &Value) -> Option<u64> {
    v["metadata"]["resourceVersion"].as_str()?.parse().ok()
}

/// RV a successful write answered with (every write must report one):
/// - `202` (deletion accepted, finalizers pending): `details.resourceVersion`,
/// - a completed deletion's `Status` (`Success`): none, and only for `DELETE`,
/// - anything else: `metadata.resourceVersion`.
fn write_rv(method: &Method, status: u16, v: &Value) -> Option<u64> {
    let parsed = |rv: &Value| -> u64 {
        rv.as_str()
            .and_then(|s| s.parse().ok())
            .unwrap_or_else(|| panic!("a successful write must report a numeric RV: {status} {v}"))
    };
    if status == 202 {
        return Some(parsed(&v["details"]["resourceVersion"]));
    }
    if *method == Method::DELETE && v["kind"] == "Status" && v["status"] == "Success" {
        return None;
    }
    Some(parsed(&v["metadata"]["resourceVersion"]))
}

impl Script<'_> {
    #[allow(clippy::too_many_arguments)]
    async fn call(
        &mut self,
        label: &str,
        method: Method,
        path: &str,
        token: Option<&str>,
        content_type: Option<&str>,
        body: Option<Vec<u8>>,
        expect: u16,
    ) -> Value {
        let mut rb = self.t.request(&self.http, method.clone(), path);
        if let Some(tok) = token {
            rb = rb.header("Authorization", format!("Bearer {tok}"));
        }
        if let Some(ct) = content_type {
            rb = rb.header("Content-Type", ct);
        }
        if let Some(b) = body {
            rb = rb.body(b);
        }
        let resp = rb.send().await.unwrap();
        let status = resp.status().as_u16();
        let text = resp.text().await.unwrap();
        let mut body: Value = serde_json::from_str(&text).unwrap_or(Value::String(text));
        assert_eq!(
            status,
            expect,
            "[{}] {label}: {method} {path} -> {status} {body}",
            self.t.name()
        );
        if let Some(obj) = body.as_object_mut() {
            // The only adapter-specific field: `/version` names the platform.
            obj.remove("platform");
        }
        let mutating = method != Method::GET;
        if mutating && (200..300).contains(&status) {
            if let Some(rv) = write_rv(&method, status, &body) {
                self.write_rvs.push(rv);
            }
        }
        self.steps.push(Step {
            label: label.to_owned(),
            status,
            body: body.clone(),
        });
        body
    }

    async fn get(&mut self, label: &str, path: &str, token: &str, expect: u16) -> Value {
        self.call(label, Method::GET, path, Some(token), None, None, expect)
            .await
    }

    async fn post(
        &mut self,
        label: &str,
        path: &str,
        token: &str,
        body: &Value,
        expect: u16,
    ) -> Value {
        self.call(
            label,
            Method::POST,
            path,
            Some(token),
            Some("application/json"),
            Some(serde_json::to_vec(body).unwrap()),
            expect,
        )
        .await
    }

    async fn put(
        &mut self,
        label: &str,
        path: &str,
        token: &str,
        body: &Value,
        expect: u16,
    ) -> Value {
        self.call(
            label,
            Method::PUT,
            path,
            Some(token),
            Some("application/json"),
            Some(serde_json::to_vec(body).unwrap()),
            expect,
        )
        .await
    }

    async fn patch(
        &mut self,
        label: &str,
        path: &str,
        token: &str,
        ct: &str,
        body: &Value,
        expect: u16,
    ) -> Value {
        self.call(
            label,
            Method::PATCH,
            path,
            Some(token),
            Some(ct),
            Some(serde_json::to_vec(body).unwrap()),
            expect,
        )
        .await
    }

    async fn delete(&mut self, label: &str, path: &str, token: &str, expect: u16) -> Value {
        self.call(label, Method::DELETE, path, Some(token), None, None, expect)
            .await
    }

    async fn watch(&mut self, label: &str, path: &str, token: &str) -> WatchReader {
        let resp = self
            .t
            .request(&self.http, Method::GET, path)
            .header("Authorization", format!("Bearer {token}"))
            .send()
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            200,
            "[{}] {label}: watch {path}",
            self.t.name()
        );
        self.steps.push(Step {
            label: label.to_owned(),
            status: 200,
            body: Value::Null,
        });
        WatchReader::new(resp)
    }

    /// Reads at least `n` frames, then every further frame until the stream is idle.
    async fn frames(&mut self, label: &str, w: &mut WatchReader, n: usize) -> Vec<Value> {
        let mut out = Vec::new();
        loop {
            let wait = if out.len() < n {
                Duration::from_secs(10)
            } else {
                Duration::from_millis(500)
            };
            match w.poll(wait).await {
                Polled::Frame(f) => out.push(f),
                Polled::Timeout => break,
                // No Watch in the script sets `timeoutSeconds`: the server must keep it open.
                Polled::End => panic!("[{}] {label}: the watch ended after {out:?}", self.t.name()),
            }
        }
        assert!(
            out.len() >= n,
            "[{}] {label}: expected {n} watch frames, got {out:?}",
            self.t.name()
        );
        self.steps.push(Step {
            label: label.to_owned(),
            status: 200,
            body: Value::Array(out.clone()),
        });
        out
    }

    fn note(&mut self, label: &str) {
        self.steps.push(Step {
            label: label.to_owned(),
            status: 0,
            body: Value::Null,
        });
    }
}

fn ns_obj(name: &str) -> Value {
    json!({"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": name}})
}

fn node_obj(name: &str) -> Value {
    json!({
        "apiVersion": "v1", "kind": "Node", "metadata": {"name": name},
        "status": {"conditions": [{"type": "Ready", "status": "True"}]}
    })
}

fn lease_obj(name: &str, secs: u64) -> Value {
    json!({
        "apiVersion": "coordination.k8s.io/v1", "kind": "Lease",
        "metadata": {"name": name, "namespace": "kube-node-lease"},
        "spec": {"holderIdentity": name, "leaseDurationSeconds": secs,
                 "renewTime": "2026-12-13T00:00:00.000000Z"}
    })
}

fn pod_obj(ns: &str, name: &str, finalizers: &[&str], secrets: &[&str]) -> Value {
    let volumes: Vec<Value> = secrets
        .iter()
        .map(|s| json!({"name": format!("v-{s}"), "secret": {"secretName": s}}))
        .collect();
    json!({
        "apiVersion": "v1", "kind": "Pod",
        "metadata": {"name": name, "namespace": ns, "finalizers": finalizers},
        "spec": {"containers": [{"name": "app", "image": "nginx"}], "volumes": volumes}
    })
}

fn cm_obj(ns: &str, name: &str, v: &str) -> Value {
    json!({"apiVersion": "v1", "kind": "ConfigMap",
           "metadata": {"name": name, "namespace": ns, "labels": {"app": "web"}},
           "data": {"key": v}})
}

fn secret_obj(ns: &str, name: &str) -> Value {
    // base64("s3cr3t-value")
    json!({"apiVersion": "v1", "kind": "Secret", "metadata": {"name": name, "namespace": ns},
           "data": {"password": "czNjcjN0LXZhbHVl"}})
}

const MERGE: &str = "application/merge-patch+json";
const STRATEGIC: &str = "application/strategic-merge-patch+json";
const JSONPATCH: &str = "application/json-patch+json";

/// The shared Kubernetes operation script: Scenarios 1-5, Red Team, fault injection.
#[allow(clippy::too_many_lines)]
async fn run_script(t: &mut Target) -> (Vec<Step>, Vec<u64>) {
    let http = Client::new();
    let mut s = Script {
        t,
        http: http.clone(),
        steps: Vec::new(),
        write_rvs: Vec::new(),
    };

    // ---- Scenario 1: discovery, Node registration, Lease heartbeat, NotReady ----------
    for p in ["/healthz", "/livez", "/readyz"] {
        s.call(p, Method::GET, p, None, None, None, 200).await;
    }
    for p in [
        "/version",
        "/api",
        "/api/v1",
        "/apis",
        "/apis/coordination.k8s.io",
        "/apis/coordination.k8s.io/v1",
        "/apis/storage.k8s.io",
        "/apis/storage.k8s.io/v1",
    ] {
        s.get(p, p, NODE1, 200).await;
    }
    s.get("empty bearer token -> 401", "/api/v1", "", 401).await;
    s.call(
        "no credentials -> 403",
        Method::GET,
        "/api/v1/nodes",
        None,
        None,
        None,
        403,
    )
    .await;
    s.get(
        "unknown token -> 401",
        "/api/v1/nodes",
        "forged-token-0123456789",
        401,
    )
    .await;
    for ns in ["default", "kube-node-lease", "team"] {
        s.post(
            &format!("create ns {ns}"),
            "/api/v1/namespaces",
            ADMIN,
            &ns_obj(ns),
            201,
        )
        .await;
    }
    s.post(
        "node-1 registers",
        "/api/v1/nodes",
        NODE1,
        &node_obj("node-1"),
        201,
    )
    .await;
    s.post(
        "node-1 cannot register node-2",
        "/api/v1/nodes",
        NODE1,
        &node_obj("node-2"),
        403,
    )
    .await;
    s.post(
        "node-2 registers",
        "/api/v1/nodes",
        NODE2,
        &node_obj("node-2"),
        201,
    )
    .await;
    s.get(
        "lease bootstrap GET 404",
        &format!("{LEASES}/node-1"),
        NODE1,
        404,
    )
    .await;
    let lease = s
        .post("lease create", LEASES, NODE1, &lease_obj("node-1", 40), 201)
        .await;
    s.post(
        "node-1 cannot create node-2's lease",
        LEASES,
        NODE1,
        &lease_obj("node-2", 40),
        403,
    )
    .await;
    s.post("node-2 lease", LEASES, NODE2, &lease_obj("node-2", 40), 201)
        .await;
    let renewed = s
        .put(
            "lease renew (CAS)",
            &format!("{LEASES}/node-1"),
            NODE1,
            &lease,
            200,
        )
        .await;
    s.put(
        "stale lease renew -> 409",
        &format!("{LEASES}/node-1"),
        NODE1,
        &lease,
        409,
    )
    .await;
    s.t.advance(&http, 30_000).await;
    s.note("clock +30s");
    s.put(
        "lease renew at +30s",
        &format!("{LEASES}/node-1"),
        NODE1,
        &renewed,
        200,
    )
    .await;
    s.t.advance(&http, 20_000).await;
    s.t.tick(&http).await;
    s.note("clock +20s, controllers: node-2 lease expired");
    let n2 = s
        .get("node-2 NotReady", "/api/v1/nodes/node-2", ADMIN, 200)
        .await;
    assert_eq!(n2["status"]["conditions"][0]["status"], "False", "{n2}");
    let n1 = s
        .get("node-1 still Ready", "/api/v1/nodes/node-1", ADMIN, 200)
        .await;
    assert_eq!(n1["status"]["conditions"][0]["status"], "True", "{n1}");

    // ---- Scenario 2: Pod create -> single-bind -> node Watch -> Running --------------
    let mut w = s
        .watch(
            "node-1 watches its pods",
            "/api/v1/pods?watch=true&fieldSelector=spec.nodeName%3Dnode-1&allowWatchBookmarks=false",
            NODE1,
        )
        .await;
    s.post(
        "secret s-ref",
        "/api/v1/namespaces/default/secrets",
        ADMIN,
        &secret_obj("default", "s-ref"),
        201,
    )
    .await;
    s.post(
        "secret s-other",
        "/api/v1/namespaces/default/secrets",
        ADMIN,
        &secret_obj("default", "s-other"),
        201,
    )
    .await;
    s.post(
        "pod web-1",
        "/api/v1/namespaces/default/pods",
        ADMIN,
        &pod_obj("default", "web-1", &["coracle.io/cleanup"], &["s-ref"]),
        201,
    )
    .await;
    s.t.tick(&http).await;
    s.note("scheduler");
    let ev = s.frames("web-1 ADDED to node-1's watch", &mut w, 1).await;
    assert_eq!(ev[0]["type"], "ADDED");
    assert_eq!(ev[0]["object"]["spec"]["nodeName"], "node-1");
    let bound_rv = rv_in(&ev[0]["object"]).unwrap();
    s.patch(
        "kubelet status Running",
        "/api/v1/namespaces/default/pods/web-1/status",
        NODE1,
        MERGE,
        &json!({"metadata": {"resourceVersion": bound_rv.to_string()}, "status": {"phase": "Running"}}),
        200,
    )
    .await;
    let ev = s.frames("web-1 MODIFIED Running", &mut w, 1).await;
    assert_eq!(ev[0]["object"]["status"]["phase"], "Running");

    // ---- Scenario 4: NodeRestriction / RBAC fail-closed, Secret isolation -------------
    s.get(
        "node-1 reads referenced secret",
        "/api/v1/namespaces/default/secrets/s-ref",
        NODE1,
        200,
    )
    .await;
    let denied = s
        .get(
            "node-1 unreferenced secret -> 403",
            "/api/v1/namespaces/default/secrets/s-other",
            NODE1,
            403,
        )
        .await;
    assert!(
        !denied.to_string().contains("czNjcjN0"),
        "P6: no secret data in errors"
    );
    s.get(
        "node-2 reads node-1's secret -> 403",
        "/api/v1/namespaces/default/secrets/s-ref",
        NODE2,
        403,
    )
    .await;
    s.get(
        "node-1 lists all secrets -> 403",
        "/api/v1/namespaces/default/secrets",
        NODE1,
        403,
    )
    .await;
    s.patch(
        "node-1 patches pod spec -> 403",
        "/api/v1/namespaces/default/pods/web-1",
        NODE1,
        MERGE,
        &json!({"metadata": {"labels": {"x": "y"}}}),
        403,
    )
    .await;
    s.post(
        "cm c1",
        "/api/v1/namespaces/default/configmaps",
        ADMIN,
        &cm_obj("default", "c1", "v1"),
        201,
    )
    .await;
    s.get(
        "alice reads cm (RBAC allow)",
        "/api/v1/namespaces/default/configmaps/c1",
        ALICE,
        200,
    )
    .await;
    s.get(
        "alice reads secret -> 403",
        "/api/v1/namespaces/default/secrets/s-ref",
        ALICE,
        403,
    )
    .await;
    s.post(
        "alice creates cm -> 403",
        "/api/v1/namespaces/default/configmaps",
        ALICE,
        &cm_obj("default", "x", "v"),
        403,
    )
    .await;
    s.get(
        "alice cm in team -> 403",
        "/api/v1/namespaces/team/configmaps",
        ALICE,
        403,
    )
    .await;

    // ---- Scenario 5: CAS 409, LIST/Watch RV semantics ---------------------------------
    let c1 = s
        .get(
            "get c1",
            "/api/v1/namespaces/default/configmaps/c1",
            ADMIN,
            200,
        )
        .await;
    let mut c1v2 = c1.clone();
    c1v2["data"]["key"] = json!("v2");
    s.put(
        "update c1 (CAS)",
        "/api/v1/namespaces/default/configmaps/c1",
        ADMIN,
        &c1v2,
        200,
    )
    .await;
    s.put(
        "stale update c1 -> 409",
        "/api/v1/namespaces/default/configmaps/c1",
        ADMIN,
        &c1v2,
        409,
    )
    .await;
    s.patch(
        "strategic patch c1",
        "/api/v1/namespaces/default/configmaps/c1",
        ADMIN,
        STRATEGIC,
        &json!({"data": {"extra": "1"}}),
        200,
    )
    .await;
    s.patch(
        "json patch test-op fails -> 422",
        "/api/v1/namespaces/default/configmaps/c1",
        ADMIN,
        JSONPATCH,
        &json!([{"op": "test", "path": "/data/key", "value": "nope"}]),
        422,
    )
    .await;
    s.get(
        "list with labelSelector",
        "/api/v1/namespaces/default/configmaps?labelSelector=app%3Dweb",
        ADMIN,
        200,
    )
    .await;
    s.get(
        "list Exact stale -> 410",
        "/api/v1/namespaces/default/configmaps?resourceVersion=1&resourceVersionMatch=Exact",
        ADMIN,
        410,
    )
    .await;
    s.get(
        "list future RV -> 504",
        "/api/v1/namespaces/default/configmaps?resourceVersion=999999",
        ADMIN,
        504,
    )
    .await;
    let mut wr = s
        .watch(
            "watch resume from rv=1",
            "/api/v1/namespaces/default/configmaps?watch=true&resourceVersion=1",
            ADMIN,
        )
        .await;
    let resumed = s
        .frames("resumed history (c1 ADDED, MODIFIED x2)", &mut wr, 3)
        .await;
    let history: Vec<(&str, &str)> = resumed
        .iter()
        .map(|f| {
            (
                f["type"].as_str().unwrap_or_default(),
                f["object"]["metadata"]["name"].as_str().unwrap_or_default(),
            )
        })
        .collect();
    assert_eq!(
        history,
        [("ADDED", "c1"), ("MODIFIED", "c1"), ("MODIFIED", "c1")],
        "{resumed:?}"
    );
    let rvs: Vec<u64> = resumed
        .iter()
        .map(|f| rv_in(&f["object"]).expect("watch event carries an RV"))
        .collect();
    assert!(
        rvs.windows(2).all(|w| w[0] < w[1]),
        "resumed history is in RV order: {rvs:?}"
    );
    drop(wr);

    // ---- Scenario 3: Finalizer + facet abort() + durable intent + GC convergence -----
    s.post(
        "pod team/sys",
        "/api/v1/namespaces/team/pods",
        ADMIN,
        &pod_obj("team", "sys", &[], &[]),
        201,
    )
    .await;
    s.t.abort(&http, "default").await;
    s.note("abort(default)");
    s.get(
        "team unaffected by default's abort",
        "/api/v1/namespaces/team/pods/sys",
        ADMIN,
        200,
    )
    .await;
    s.get(
        "default facet unavailable -> 503",
        "/api/v1/namespaces/default/pods/web-1",
        ADMIN,
        503,
    )
    .await;
    s.delete(
        "delete web-1 while aborted -> 202",
        "/api/v1/namespaces/default/pods/web-1",
        ADMIN,
        202,
    )
    .await;
    s.t.recover(&http, "default").await;
    s.note("recover(default)");
    let term = s
        .get(
            "web-1 terminating",
            "/api/v1/namespaces/default/pods/web-1",
            ADMIN,
            200,
        )
        .await;
    assert!(term["metadata"]["deletionTimestamp"].is_string(), "{term}");
    let ev = s.frames("watch sees deletionTimestamp", &mut w, 1).await;
    assert_eq!(ev[0]["type"], "MODIFIED");
    s.patch(
        "kubelet removes finalizer",
        "/api/v1/namespaces/default/pods/web-1",
        NODE1,
        JSONPATCH,
        &json!([{"op": "remove", "path": "/metadata/finalizers"}]),
        200,
    )
    .await;
    s.t.tick(&http).await;
    s.note("controllers: GC");
    s.get(
        "web-1 garbage-collected -> 404",
        "/api/v1/namespaces/default/pods/web-1",
        ADMIN,
        404,
    )
    .await;
    // The same controller pass also binds team/sys onto node-1 (node-2 is NotReady).
    let ev = s
        .frames(
            "watch: finalizer removal, DELETED, team/sys bound",
            &mut w,
            3,
        )
        .await;
    let types: Vec<&str> = ev.iter().filter_map(|f| f["type"].as_str()).collect();
    assert_eq!(types, ["MODIFIED", "DELETED", "ADDED"], "{ev:?}");
    assert_eq!(ev[2]["object"]["metadata"]["name"], "sys");
    drop(w);

    // Parent Supervisor crash/restart: durable state survives, history horizon rises.
    let before = s
        .get(
            "list before restart",
            "/api/v1/namespaces/default/configmaps",
            ADMIN,
            200,
        )
        .await;
    s.t.restart_parent(&http).await;
    s.note("parent restart");
    let after = s
        .get(
            "list after restart",
            "/api/v1/namespaces/default/configmaps",
            ADMIN,
            200,
        )
        .await;
    assert_eq!(before, after);
    s.get(
        "watch resume below restart horizon -> 410",
        "/api/v1/namespaces/default/configmaps?watch=true&resourceVersion=2",
        ADMIN,
        410,
    )
    .await;

    // Cascading Namespace deletion through the Child Facet drain.
    s.delete("delete ns team", "/api/v1/namespaces/team", ADMIN, 200)
        .await;
    for i in 0..3 {
        s.t.tick(&http).await;
        s.note(&format!("controllers: ns drain {i}"));
    }
    s.get(
        "team pod gone",
        "/api/v1/namespaces/team/pods/sys",
        ADMIN,
        404,
    )
    .await;
    s.get("ns team gone", "/api/v1/namespaces/team", ADMIN, 404)
        .await;

    // ---- Red Team: path/body confusion, traversal, dry-run, methods -------------------
    s.get(
        "traversal namespace -> 400",
        "/api/v1/namespaces/..%2Fcluster/configmaps",
        ADMIN,
        400,
    )
    .await;
    s.post(
        "kind confusion -> 400",
        "/api/v1/namespaces/default/secrets",
        ADMIN,
        &cm_obj("default", "confused", "v"),
        400,
    )
    .await;
    s.post(
        "namespace mismatch -> 400",
        "/api/v1/namespaces/default/configmaps",
        ADMIN,
        &cm_obj("team", "mismatch", "v"),
        400,
    )
    .await;
    s.call(
        "malformed json -> 400",
        Method::POST,
        "/api/v1/namespaces/default/configmaps",
        Some(ADMIN),
        Some("application/json"),
        Some(b"{not json".to_vec()),
        400,
    )
    .await;
    s.post(
        "dryRun refused -> 400",
        "/api/v1/namespaces/default/configmaps?dryRun=All",
        ADMIN,
        &cm_obj("default", "dry", "v"),
        400,
    )
    .await;
    s.call(
        "DeleteOptions dryRun refused -> 400",
        Method::DELETE,
        "/api/v1/namespaces/default/configmaps/c1",
        Some(ADMIN),
        Some("application/json"),
        Some(br#"{"kind":"DeleteOptions","dryRun":["All"]}"#.to_vec()),
        400,
    )
    .await;
    s.call(
        "DeleteOptions uid precondition mismatch -> 409",
        Method::DELETE,
        "/api/v1/namespaces/default/configmaps/c1",
        Some(ADMIN),
        Some("application/json"),
        Some(br#"{"kind":"DeleteOptions","preconditions":{"uid":"uid-999"}}"#.to_vec()),
        409,
    )
    .await;
    s.get("unknown path -> 404", "/api/v1/widgets", ADMIN, 404)
        .await;
    s.call(
        "unsupported method -> 405",
        Method::DELETE,
        "/api/v1/nodes/node-1",
        Some(ADMIN),
        None,
        None,
        405,
    )
    .await;
    let resp =
        s.t.request(&s.http, Method::DELETE, "/api/v1/nodes/node-1")
            .header("Authorization", format!("Bearer {ADMIN}"))
            .send()
            .await
            .unwrap();
    assert_eq!(
        resp.headers().get("allow").and_then(|v| v.to_str().ok()),
        Some("GET, HEAD, PUT, PATCH"),
        "[{}] 405 names the allowed methods",
        s.t.name()
    );
    s.patch(
        "unsupported patch type -> 415",
        "/api/v1/namespaces/default/configmaps/c1",
        ADMIN,
        "application/apply-patch+yaml",
        &json!({}),
        415,
    )
    .await;
    // ---- Shared rules added in Phase 2a -----------------------------------------------
    s.get(
        "unauthorized list with a future RV -> 403, not a 504 naming the current RV",
        "/api/v1/namespaces/default/secrets?resourceVersion=999999",
        ALICE,
        403,
    )
    .await;
    let ended = s
        .get(
            "watch already past timeoutSeconds=0 sends nothing",
            "/api/v1/namespaces/default/configmaps?watch=true&timeoutSeconds=0",
            ADMIN,
            200,
        )
        .await;
    assert_eq!(ended, "");
    let csi = s
        .post(
            "CSINode annotations are stored",
            "/apis/storage.k8s.io/v1/csinodes",
            NODE1,
            &json!({
                "apiVersion": "storage.k8s.io/v1", "kind": "CSINode",
                "metadata": {"name": "node-1", "annotations": {
                    "storage.alpha.kubernetes.io/migrated-plugins": "kubernetes.io/x"}},
                "spec": {"drivers": []},
            }),
            201,
        )
        .await;
    assert!(csi["metadata"]["annotations"].is_object(), "{csi}");
    let csi_patch = json!({"metadata": {
        "resourceVersion": csi["metadata"]["resourceVersion"],
        "annotations": {"example.com/k": "v"}}});
    for (what, want) in [
        (
            "CSINode annotations patched at the resourceVersion read",
            200,
        ),
        (
            "CSINode annotations patched at a stale resourceVersion",
            409,
        ),
    ] {
        s.patch(
            what,
            "/apis/storage.k8s.io/v1/csinodes/node-1",
            ADMIN,
            MERGE,
            &csi_patch,
            want,
        )
        .await;
    }
    let mut vol = pod_obj("default", "volumes", &[], &["s1"]);
    vol["spec"]["volumes"].as_array_mut().unwrap().push(
        json!({"name": "tok", "projected": {"sources": [
            {"serviceAccountToken": {"path": "token"}}
        ]}}),
    );
    let vol = s
        .post(
            "volume defaults",
            "/api/v1/namespaces/default/pods",
            ADMIN,
            &vol,
            201,
        )
        .await;
    let volumes = vol["spec"]["volumes"].as_array().unwrap();
    assert_eq!(volumes[0]["secret"]["defaultMode"], 420, "{vol}");
    let token = &volumes[1]["projected"]["sources"][0]["serviceAccountToken"];
    assert_eq!(token["expirationSeconds"], 3600, "{vol}");
    s.patch(
        "json patch: add at the root replaces the document",
        "/api/v1/namespaces/default/configmaps/c1",
        ADMIN,
        JSONPATCH,
        &json!([{"op": "add", "path": "", "value": cm_obj("default", "c1", "root")}]),
        200,
    )
    .await;
    s.delete(
        "delete c1",
        "/api/v1/namespaces/default/configmaps/c1",
        ADMIN,
        200,
    )
    .await;
    s.get("final pods list", "/api/v1/pods", ADMIN, 200).await;
    s.get("final nodes list", "/api/v1/nodes", ADMIN, 200).await;
    s.get("final leases list", LEASES, ADMIN, 200).await;
    s.get("final namespaces list", "/api/v1/namespaces", ADMIN, 200)
        .await;
    s.get("final secrets list", "/api/v1/secrets", ADMIN, 200)
        .await;

    (s.steps, s.write_rvs)
}

fn assert_strictly_increasing(name: &str, rvs: &[u64]) {
    for w in rvs.windows(2) {
        assert!(
            w[0] < w[1],
            "[{name}] P1: write RVs must strictly increase: {rvs:?}"
        );
    }
}

/// Adapter 1 E2E on a real `workerd`: Scenarios 1-5, Red Team and fault injection.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn workerd_scenarios_1_to_5_red_team_and_facet_faults() {
    let Some(base) = workerd_url() else {
        eprintln!("CORACLE_WORKERD_URL is not set: skipping the workerd E2E");
        return;
    };
    let http = Client::new();
    let mut t = Target::workerd(base, &http).await;
    let (_, rvs) = run_script(&mut t).await;
    assert_strictly_increasing("workerd", &rvs);

    // The Child Facet is a real ctx.facets Durable Object with its own SQLite and its
    // own coracle-wasm instance: abort() resets its memory, never its rows.
    let stats = |t: &Target| t.admin(&http, Method::GET, "facets/default/stats").send();
    let before: Value = stats(&t).await.unwrap().json().await.unwrap();
    assert!(before["rows"].as_u64().unwrap() >= 2, "{before}");
    t.abort(&http, "default").await;
    t.recover(&http, "default").await;
    let after: Value = stats(&t).await.unwrap().json().await.unwrap();
    assert_eq!(
        after["rows"], before["rows"],
        "abort() preserves the facet SQLite"
    );
    // The old instance had validated several writes; a restarted one has validated
    // only the recovery's own (millisecond clocks cannot tell two instances apart).
    assert!(
        before["eval_count"].as_u64().unwrap() > 1,
        "the facet served writes before abort(): {before}"
    );
    assert_eq!(
        after["eval_count"], 1,
        "abort() restarts the facet from clean linear memory"
    );
    let state: Value = t
        .admin(&http, Method::GET, "state")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        state["outbox"], 0,
        "every facet operation was delivered: {state}"
    );
    assert_eq!(state["pending_intents"], 0, "{state}");
}

/// Scenario 6: the same script on both adapters yields identical transcripts.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn scenario_6_dual_adapter_equivalence() {
    let Some(base) = workerd_url() else {
        eprintln!("CORACLE_WORKERD_URL is not set: skipping Scenario 6");
        return;
    };
    let http = Client::new();
    let mut a1 = Target::workerd(base, &http).await;
    let mut a2 = Target::standalone().await;
    let (t1, rv1) = run_script(&mut a1).await;
    let (t2, rv2) = run_script(&mut a2).await;
    a2.shutdown().await;
    assert_strictly_increasing("workerd", &rv1);
    assert_strictly_increasing("standalone", &rv2);
    assert_eq!(t1.len(), t2.len());
    let mut diverged = Vec::new();
    for (s1, s2) in t1.iter().zip(&t2) {
        if s1 != s2 {
            diverged.push(format!(
                "{}:\n  workerd    {} {}\n  standalone {} {}",
                s1.label, s1.status, s1.body, s2.status, s2.body
            ));
        }
    }
    assert!(
        diverged.is_empty(),
        "Scenario 6: adapters diverged in {} step(s):\n{}",
        diverged.len(),
        diverged.join("\n")
    );
    assert_eq!(rv1, rv2, "identical resourceVersion sequences");
    eprintln!(
        "Scenario 6: {} steps identical on workerd (Cloudflare DO/Facets) and standalone (wasmtime); {} writes, final RV {}",
        t1.len(),
        rv1.len(),
        rv1.last().copied().unwrap_or_default()
    );
}
