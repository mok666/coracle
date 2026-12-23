#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Model-Based state-machine destruction testing (MBT / chaos) for Adapter 2.
//!
//! A deterministic seeded generator drives long random operation sequences against the
//! **real** HTTP server, **real** `wasmtime` Child Facets and **real** SQLite files, in the
//! standard Kubernetes wire format, while a reference model predicts every response.
//! Operations include Create / Get / Put (fresh + stale) / Patch (merge, strategic,
//! JSON) / Delete / Finalizer removal / reconcile ticks / Watch compaction / facet
//! `abort()` + `recover()` / `delete()` of an *unloaded* facet / **Parent Supervisor
//! process restart** with facet and intent restore / Watch fan-out bursts that force the
//! broadcast `Lagged` path / ConfigMap DELETE / full Namespace delete cascades / guest
//! traps (fuel exhaustion at arbitrary points) / the crash window between the last
//! Finalizer removal reaching the Child Facet and `FinalizeDelete` being persisted /
//! same-name Pod re-creation racing a durable delete intent (uid identity).
//!
//! After **every** step the harness checks:
//! - P1: every mutation's `resourceVersion` is strictly greater than any seen before.
//! - P2: a reflector-style observer (LIST + Watch, re-LIST on `ERROR`/close) has
//!   strictly increasing RVs and its cache equals the model; stale cursors get `410`.
//! - P3: finalizers are never bypassed; accepted deletes survive aborts and restarts.
//! - P5: an unrelated node identity is denied (`403`).
//! - P6: the server stays healthy (no panic) and errors are standard `Status` objects.
//! - Wire contract: `apiVersion`/`kind`, string `metadata.resourceVersion`, `<Kind>List`.
//!
//! Seeds and length: `CORACLE_MBT_SEEDS` (comma separated, default `1,2,3`) and
//! `CORACLE_MBT_STEPS` (default `120`). A failure prints the seed and step for replay.

mod common;

use common::*;
use coracle_local::{start_server, RunningServer, StandaloneConfig};
use coracle_ports::{
    CallerIdentity, FacetId, FacetSupervisorPort, KubeObject, ResourceKey, ResourceKind,
    ResourceVersion, StateStorePort, WatchBusPort,
};
use reqwest::Client;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::Path;
use std::time::Duration;
use tempfile::TempDir;

const NAMESPACES: [&str; 2] = ["alpha", "beta"];
const CM_NAMES: [&str; 5] = ["c0", "c1", "c2", "c3", "c4"];
const POD_NAMES: [&str; 4] = ["p0", "p1", "p2", "p3"];
const FIN: &str = "coracle.io/guard";
const NS_FIN: &str = "coracle.io/ns-guard";
/// Runs at least this long exercise every chaos class; shorter replays
/// (`CORACLE_MBT_STEPS`) only check the operations they ran and the final state.
const FULL_COVERAGE_STEPS: usize = 120;
const BURST: usize = 40;

/// xorshift64* — tiny deterministic PRNG (no external dependency).
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1)
    }
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
    fn pick<'a, T>(&mut self, xs: &'a [T]) -> &'a T {
        &xs[self.below(xs.len())]
    }
    fn chance(&mut self, pct: u64) -> bool {
        self.next() % 100 < pct
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CmModel {
    rv: u64,
    value: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct PodModel {
    exists: bool,
    has_finalizer: bool,
    deleting: bool,
    /// A delete accepted while the facet was aborted (durable Parent intent, by name).
    pending_delete: bool,
    /// RV the pending delete was accepted at: it only targets incarnations created before.
    pending_rv: u64,
    /// Creation RV of the current incarnation (encoded in its server-assigned uid).
    created_rv: u64,
}

#[derive(Debug, Default)]
struct Model {
    cms: BTreeMap<(String, String), CmModel>,
    pods: BTreeMap<String, PodModel>,
    alpha_alive: bool,
    max_rv: u64,
}

impl Model {
    /// Mirrors `ControlPlane::reconcile_facets` for the `alpha` Pods.
    fn reconcile(&mut self) {
        if !self.alpha_alive {
            return;
        }
        for p in self.pods.values_mut() {
            if p.pending_delete {
                p.pending_delete = false;
                // uid identity: a delete never applies to a later same-name incarnation.
                if p.exists && p.created_rv < p.pending_rv {
                    if p.has_finalizer {
                        p.deleting = true;
                    } else {
                        *p = PodModel::default();
                    }
                }
            }
            if p.exists && p.deleting && !p.has_finalizer {
                *p = PodModel::default();
            }
        }
    }
}

/// Reflector: LIST + Watch with re-LIST on ERROR / stream close (client-go contract).
struct Observer {
    reader: Option<WatchReader>,
    cache: BTreeMap<(String, String), (u64, Value)>,
    last_rv: u64,
    relists: usize,
    frames: usize,
    /// Every RV delivered for `beta/burst` (proves no event is skipped on `Lagged`).
    burst_rvs: Vec<u64>,
}

impl Observer {
    fn new() -> Self {
        Self {
            reader: None,
            cache: BTreeMap::new(),
            last_rv: 0,
            relists: 0,
            frames: 0,
            burst_rvs: Vec::new(),
        }
    }

    async fn relist(&mut self, http: &Client, base: &str) -> bool {
        let resp = get(http, &format!("{base}/api/v1/configmaps"), ADMIN).await;
        if resp.status() != 200 {
            self.reader = None;
            return false;
        }
        let list: Value = resp.json().await.unwrap();
        assert_eq!(list["kind"], "ConfigMapList");
        let rv = rv_of(&list);
        self.cache.clear();
        for it in list["items"].as_array().unwrap() {
            assert!(rv_of(it) <= rv, "LIST item newer than list RV");
            let key = (
                it["metadata"]["namespace"].as_str().unwrap().to_owned(),
                it["metadata"]["name"].as_str().unwrap().to_owned(),
            );
            self.cache.insert(key, (rv_of(it), it.clone()));
        }
        self.last_rv = rv;
        let resp = get(
            http,
            &format!(
                "{base}/api/v1/configmaps?watch=true&resourceVersion={rv}&allowWatchBookmarks=true"
            ),
            ADMIN,
        )
        .await;
        if resp.status() != 200 {
            self.reader = None;
            return false;
        }
        self.reader = Some(WatchReader::new(resp));
        self.relists += 1;
        true
    }

    /// Drains pending frames; returns whether the observer is synced (stream alive).
    async fn drain(&mut self, http: &Client, base: &str) -> bool {
        if self.reader.is_none() && !self.relist(http, base).await {
            return false;
        }
        loop {
            let Some(reader) = self.reader.as_mut() else {
                return false;
            };
            match reader.poll(Duration::from_millis(80)).await {
                Polled::Timeout => return true,
                Polled::End => {
                    self.reader = None;
                    if !self.relist(http, base).await {
                        return false;
                    }
                }
                Polled::Frame(ev) => {
                    self.frames += 1;
                    let ty = ev["type"].as_str().unwrap().to_owned();
                    if ty == "ERROR" {
                        assert_eq!(ev["object"]["kind"], "Status");
                        self.reader = None;
                        if !self.relist(http, base).await {
                            return false;
                        }
                        continue;
                    }
                    let obj = &ev["object"];
                    let rv = rv_of(obj);
                    if ty == "BOOKMARK" {
                        assert!(obj.get("data").is_none(), "bookmark leaked payload");
                        assert!(rv >= self.last_rv);
                        self.last_rv = rv;
                        continue;
                    }
                    assert!(
                        rv > self.last_rv,
                        "P2 violated: watch RV {rv} not > {} ({ev})",
                        self.last_rv
                    );
                    self.last_rv = rv;
                    assert_eq!(obj["kind"], "ConfigMap");
                    assert_eq!(obj["apiVersion"], "v1");
                    let key = (
                        obj["metadata"]["namespace"].as_str().unwrap().to_owned(),
                        obj["metadata"]["name"].as_str().unwrap().to_owned(),
                    );
                    if key.0 == "beta" && key.1 == "burst" {
                        self.burst_rvs.push(rv);
                    }
                    match ty.as_str() {
                        "ADDED" | "MODIFIED" => {
                            self.cache.insert(key, (rv, obj.clone()));
                        }
                        "DELETED" => {
                            self.cache.remove(&key);
                        }
                        other => panic!("unexpected watch type {other}"),
                    }
                }
            }
        }
    }
}

struct Harness {
    seed: u64,
    step: usize,
    dir: TempDir,
    srv: Option<RunningServer>,
    base: String,
    http: Client,
    model: Model,
    observer: Observer,
    rng: Rng,
    restarts: usize,
    lag_bursts: usize,
    gone_checks: usize,
    unloaded_deletes: usize,
    aborts: usize,
    traps: usize,
    cm_deletes: usize,
    ns_cascades: usize,
    crash_windows: usize,
    precondition_deletes: usize,
    ns_finalizer_holds: usize,
    /// RVs of the last burst and the observer relist count when it started.
    pending_burst: Option<(Vec<u64>, usize)>,
    lag_verified: usize,
}

fn config(dir: &Path) -> StandaloneConfig {
    let mut cfg = test_config(dir);
    // Tiny live buffer: bursts are guaranteed to overflow it and exercise `Lagged`.
    cfg.watch_broadcast_capacity = 8;
    cfg.watch_history_limit = 400;
    cfg
}

impl Harness {
    fn ctx(&self) -> String {
        format!("[seed {} step {}]", self.seed, self.step)
    }

    fn cp(&self) -> std::sync::MutexGuard<'_, coracle_local::server::StandaloneControlPlane> {
        self.srv.as_ref().unwrap().runtime().cp.lock().unwrap()
    }

    fn see_rv(&mut self, rv: u64) {
        assert!(
            rv > self.model.max_rv,
            "{} P1 violated: rv {rv} <= {}",
            self.ctx(),
            self.model.max_rv
        );
        self.model.max_rv = rv;
    }

    fn url(&self, ns: &str, plural: &str) -> String {
        format!("{}/api/v1/namespaces/{ns}/{plural}", self.base)
    }

    async fn expect_status(&self, resp: reqwest::Response, want: u16, what: &str) -> Value {
        let code = resp.status().as_u16();
        let body: Value = resp.json().await.unwrap_or(Value::Null);
        assert_eq!(code, want, "{} {what}: got {code} body {body}", self.ctx());
        if code >= 400 {
            assert_eq!(
                body["kind"],
                "Status",
                "{} error must be a Status: {body}",
                self.ctx()
            );
            assert_eq!(body["code"].as_u64(), Some(u64::from(code)));
        } else {
            assert!(
                body["apiVersion"].is_string() || body["kind"] == "Status",
                "{} {body}",
                self.ctx()
            );
        }
        body
    }

    fn alive(&self, ns: &str) -> bool {
        ns != "alpha" || self.model.alpha_alive
    }

    async fn start(dir: &Path) -> (RunningServer, String) {
        let srv = start_server(config(dir)).await.unwrap();
        let base = srv.base_url();
        (srv, base)
    }

    // ---------------------------------------------------------------- operations

    async fn op_create_cm(&mut self) {
        let ns = (*self.rng.pick(&NAMESPACES)).to_owned();
        let name = (*self.rng.pick(&CM_NAMES)).to_owned();
        let value = format!("v{}", self.rng.next() % 1000);
        let resp = post(
            &self.http,
            &self.url(&ns, "configmaps"),
            ADMIN,
            &cm_obj(&ns, &name, &[("v", &value)], &[]),
        )
        .await;
        let key = (ns.clone(), name);
        if !self.alive(&ns) {
            self.expect_status(resp, 503, "create cm on aborted facet")
                .await;
        } else if self.model.cms.contains_key(&key) {
            self.expect_status(resp, 409, "duplicate create").await;
        } else {
            let body = self.expect_status(resp, 201, "create cm").await;
            let rv = rv_of(&body);
            self.see_rv(rv);
            self.model.cms.insert(key, CmModel { rv, value });
        }
    }

    async fn op_put_cm(&mut self) {
        let ns = (*self.rng.pick(&NAMESPACES)).to_owned();
        let name = (*self.rng.pick(&CM_NAMES)).to_owned();
        let key = (ns.clone(), name.clone());
        let stale = self.rng.chance(30);
        let value = format!("u{}", self.rng.next() % 1000);
        let mut body = cm_obj(&ns, &name, &[("v", &value)], &[]);
        let cur = self.model.cms.get(&key).cloned();
        if let Some(c) = &cur {
            let rv = if stale {
                c.rv.saturating_sub(1).max(1)
            } else {
                c.rv
            };
            body["metadata"]["resourceVersion"] = json!(rv.to_string());
        }
        let resp = put(
            &self.http,
            &format!("{}/{name}", self.url(&ns, "configmaps")),
            ADMIN,
            &body,
        )
        .await;
        match (self.alive(&ns), cur) {
            (false, _) => {
                self.expect_status(resp, 503, "put on aborted facet").await;
            }
            (true, None) => {
                self.expect_status(resp, 404, "put missing").await;
            }
            (true, Some(c)) if stale && c.rv > 1 => {
                self.expect_status(resp, 409, "stale put").await;
            }
            (true, Some(_)) => {
                let body = self.expect_status(resp, 200, "put").await;
                let rv = rv_of(&body);
                self.see_rv(rv);
                self.model.cms.insert(key, CmModel { rv, value });
            }
        }
    }

    async fn op_patch_cm(&mut self) {
        let ns = (*self.rng.pick(&NAMESPACES)).to_owned();
        let name = (*self.rng.pick(&CM_NAMES)).to_owned();
        let key = (ns.clone(), name.clone());
        let value = format!("p{}", self.rng.next() % 1000);
        let (ct, body) = match self.rng.below(3) {
            0 => (MERGE, json!({"data": {"v": value}})),
            1 => (STRATEGIC, json!({"data": {"v": value}})),
            _ => (
                JSONPATCH,
                json!([{"op": "replace", "path": "/data/v", "value": value}]),
            ),
        };
        let resp = patch(
            &self.http,
            &format!("{}/{name}", self.url(&ns, "configmaps")),
            ADMIN,
            ct,
            &body,
        )
        .await;
        if !self.alive(&ns) {
            self.expect_status(resp, 503, "patch on aborted facet")
                .await;
        } else if self.model.cms.contains_key(&key) {
            let body = self.expect_status(resp, 200, "patch").await;
            let rv = rv_of(&body);
            self.see_rv(rv);
            self.model.cms.insert(key, CmModel { rv, value });
        } else {
            self.expect_status(resp, 404, "patch missing").await;
        }
    }

    async fn op_create_pod(&mut self) {
        let name = (*self.rng.pick(&POD_NAMES)).to_owned();
        let fin = self.rng.chance(60);
        let fins: &[&str] = if fin { &[FIN] } else { &[] };
        let resp = post(
            &self.http,
            &self.url("alpha", "pods"),
            ADMIN,
            &pod_obj("alpha", &name, fins, &[]),
        )
        .await;
        let exists = self.model.pods.get(&name).is_some_and(|p| p.exists);
        if !self.model.alpha_alive {
            self.expect_status(resp, 503, "create pod on aborted facet")
                .await;
        } else if exists {
            self.expect_status(resp, 409, "duplicate pod").await;
        } else {
            let body = self.expect_status(resp, 201, "create pod").await;
            let rv = rv_of(&body);
            self.see_rv(rv);
            assert_eq!(
                body["metadata"]["uid"],
                json!(format!("uid-{rv}")),
                "{} uid must be server-assigned from the creation RV",
                self.ctx()
            );
            let p = self.model.pods.entry(name).or_default();
            p.exists = true;
            p.has_finalizer = fin;
            p.deleting = false;
            p.created_rv = rv;
        }
    }

    async fn op_delete_pod(&mut self) {
        let name = (*self.rng.pick(&POD_NAMES)).to_owned();
        let resp = auth(
            self.http
                .delete(format!("{}/{name}", self.url("alpha", "pods"))),
            ADMIN,
        )
        .send()
        .await
        .unwrap();
        let exists = self.model.pods.get(&name).is_some_and(|p| p.exists);
        if !self.model.alpha_alive {
            // Durable Parent intent accepted even though the Child Facet is down.
            let body = self
                .expect_status(resp, 202, "delete on aborted facet")
                .await;
            let rv: u64 = body["details"]["resourceVersion"]
                .as_str()
                .unwrap()
                .parse()
                .unwrap();
            let p = self.model.pods.entry(name).or_default();
            if !p.pending_delete {
                // A repeated delete of the same (unknown) incarnation re-uses the intent.
                p.pending_delete = true;
                p.pending_rv = rv;
            }
            self.model.reconcile();
        } else if exists {
            self.expect_status(resp, 200, "delete pod").await;
            let p = self.model.pods.entry(name).or_default();
            // The intent carries the live Pod's uid: it targets exactly this incarnation.
            p.pending_delete = true;
            p.pending_rv = u64::MAX;
            // An accepted delete runs a reconcile pass on the Parent.
            self.model.reconcile();
        } else {
            self.expect_status(resp, 404, "delete missing pod").await;
        }
    }

    async fn op_remove_finalizer(&mut self) {
        let name = (*self.rng.pick(&POD_NAMES)).to_owned();
        let url = format!("{}/{name}", self.url("alpha", "pods"));
        let resp = patch(
            &self.http,
            &url,
            ADMIN,
            MERGE,
            &json!({"metadata": {"finalizers": null}}),
        )
        .await;
        let state = self.model.pods.get(&name).cloned().unwrap_or_default();
        if !self.model.alpha_alive {
            self.expect_status(resp, 503, "finalizer patch on aborted facet")
                .await;
        } else if !state.exists {
            self.expect_status(resp, 404, "finalizer patch on missing pod")
                .await;
        } else {
            let body = self.expect_status(resp, 200, "finalizer removal").await;
            if state.has_finalizer {
                self.see_rv(rv_of(&body));
            }
            assert!(body["metadata"].get("finalizers").is_none());
            self.model.pods.get_mut(&name).unwrap().has_finalizer = false;
        }
    }

    fn op_reconcile(&mut self) {
        let _ = self.cp().reconcile_facets();
        self.model.reconcile();
    }

    fn op_abort_or_recover(&mut self) {
        let facet = FacetId::Namespace("alpha".to_owned());
        if self.model.alpha_alive {
            self.cp().facets_mut().abort(&facet).unwrap();
            self.model.alpha_alive = false;
            self.aborts += 1;
        } else {
            self.cp().facets_mut().recover(&facet).unwrap();
            self.model.alpha_alive = true;
        }
    }

    async fn op_compact_and_probe_gone(&mut self) {
        let back = 1 + (self.rng.next() % 6);
        let (current, compacted) = {
            let mut cp = self.cp();
            let current = cp.store().current_rv().value();
            let target = current.saturating_sub(back).max(1);
            cp.compact_watch_history(ResourceVersion::new(target))
                .unwrap();
            (current, cp.watch_bus().compacted_rv().value())
        };
        assert!(compacted <= current);
        self.probe_horizon(compacted).await;
    }

    /// Cursor below the horizon -> 410 `Expired`; at the horizon -> 200.
    async fn probe_horizon(&mut self, horizon: u64) {
        if horizon >= 1 {
            let resp = get(
                &self.http,
                &format!(
                    "{}/api/v1/configmaps?watch=true&resourceVersion={}",
                    self.base,
                    horizon - 1
                ),
                ADMIN,
            )
            .await;
            if horizon > 1 {
                let body = self.expect_status(resp, 410, "stale watch cursor").await;
                assert_eq!(body["reason"], "Expired");
                self.gone_checks += 1;
            }
        }
        let resp = get(
            &self.http,
            &format!(
                "{}/api/v1/configmaps?watch=true&resourceVersion={horizon}&timeoutSeconds=0",
                self.base
            ),
            ADMIN,
        )
        .await;
        assert_eq!(
            resp.status(),
            200,
            "{} watch at horizon must succeed",
            self.ctx()
        );
    }

    /// Publishes `BURST` updates under one lock without yielding: every live Watch pump
    /// (broadcast capacity 8) is guaranteed to hit `Lagged` and must replay from history.
    async fn op_lag_burst(&mut self) {
        // Sync the observer first so its live stream is open when the burst lands.
        let synced = self.observer.drain(&self.http, &self.base).await;
        let key = ("beta".to_owned(), "burst".to_owned());
        let mut burst_rvs = Vec::new();
        let rk = ResourceKey::namespaced(ResourceKind::ConfigMap, "beta", "burst");
        let mut last = None;
        {
            let mut cp = self.cp();
            let admin = CallerIdentity::ClusterAdmin;
            let mut obj = match cp.get(&admin, &rk) {
                Ok(o) => o,
                Err(_) => {
                    let mut meta = coracle_ports::ObjectMeta::new("burst", Some("beta".to_owned()));
                    meta.labels.clear();
                    let created = cp
                        .create(
                            &admin,
                            KubeObject::ConfigMap(coracle_ports::ConfigMap {
                                meta,
                                data: BTreeMap::new(),
                            }),
                        )
                        .unwrap();
                    last = Some((created.meta().resource_version.value(), String::new()));
                    created
                }
            };
            for i in 0..BURST {
                let KubeObject::ConfigMap(mut cm) = obj.clone() else {
                    unreachable!()
                };
                let value = format!("b{i}");
                cm.data.insert("v".to_owned(), value.clone());
                let expected = cm.meta.resource_version;
                obj = cp
                    .update_cas(&admin, KubeObject::ConfigMap(cm), expected)
                    .unwrap();
                burst_rvs.push(obj.meta().resource_version.value());
                last = Some((obj.meta().resource_version.value(), value));
            }
        }
        if let Some((rv, value)) = last {
            self.see_rv(rv);
            self.model.cms.insert(key, CmModel { rv, value });
        }
        if synced {
            self.pending_burst = Some((burst_rvs, self.observer.relists));
        }
        self.lag_bursts += 1;
    }

    /// `delete()` of a facet whose SQLite exists on disk but is not loaded in-process.
    fn op_unloaded_facet_delete(&mut self) {
        let ns = format!("scratch{}", self.unloaded_deletes);
        let path = self
            .dir
            .path()
            .join("facets")
            .join(format!("ns-{ns}.sqlite"));
        {
            let conn = rusqlite::Connection::open(&path).unwrap();
            conn.execute_batch(
                "CREATE TABLE objects (kind TEXT, namespace TEXT, name TEXT, json TEXT);
                 INSERT INTO objects VALUES ('ConfigMap', 'x', 'ghost', '{}');",
            )
            .unwrap();
        }
        let facet = FacetId::Namespace(ns);
        {
            let mut cp = self.cp();
            assert!(!cp.facets().is_loaded(&facet), "facet must not be loaded");
            cp.facets_mut().delete(&facet).unwrap();
            // Invalid names fail closed instead of touching the file system.
            assert!(cp
                .facets_mut()
                .delete(&FacetId::Namespace("../cluster".to_owned()))
                .is_err());
        }
        assert!(
            !path.exists(),
            "{} unloaded facet sqlite survived delete()",
            self.ctx()
        );
        self.unloaded_deletes += 1;
    }

    async fn op_delete_cm(&mut self) {
        let ns = (*self.rng.pick(&NAMESPACES)).to_owned();
        let name = (*self.rng.pick(&CM_NAMES)).to_owned();
        let resp = auth(
            self.http
                .delete(format!("{}/{name}", self.url(&ns, "configmaps"))),
            ADMIN,
        )
        .send()
        .await
        .unwrap();
        let key = (ns.clone(), name);
        if !self.alive(&ns) {
            self.expect_status(resp, 503, "delete cm on aborted facet")
                .await;
        } else if self.model.cms.contains_key(&key) {
            let body = self.expect_status(resp, 200, "delete cm").await;
            self.see_rv(rv_of(&body));
            self.model.cms.remove(&key);
            self.cm_deletes += 1;
        } else {
            self.expect_status(resp, 404, "delete missing cm").await;
        }
    }

    /// DeleteOptions preconditions: a stale uid / resourceVersion is a 409 that leaves the
    /// object untouched; matching preconditions delete it.
    async fn op_delete_cm_with_preconditions(&mut self) {
        let ns = "beta";
        let name = (*self.rng.pick(&CM_NAMES)).to_owned();
        let key = (ns.to_owned(), name.clone());
        let Some(m) = self.model.cms.get(&key).cloned() else {
            return;
        };
        let item = format!("{}/{name}", self.url(ns, "configmaps"));
        let current = self
            .expect_status(
                get(&self.http, &item, ADMIN).await,
                200,
                "get for precondition",
            )
            .await;
        let stale = if self.rng.chance(50) {
            json!({"uid": "uid-0"})
        } else {
            json!({"resourceVersion": (m.rv - 1).to_string()})
        };
        let resp = auth(self.http.delete(&item), ADMIN)
            .json(&json!({"kind": "DeleteOptions", "preconditions": stale}))
            .send()
            .await
            .unwrap();
        self.expect_status(resp, 409, "stale precondition delete")
            .await;
        if self.rng.chance(50) {
            let resp = auth(self.http.delete(&item), ADMIN)
                .json(&json!({"kind": "DeleteOptions", "preconditions": {
                    "uid": current["metadata"]["uid"],
                    "resourceVersion": current["metadata"]["resourceVersion"]}}))
                .send()
                .await
                .unwrap();
            let body = self
                .expect_status(resp, 200, "matching precondition delete")
                .await;
            self.see_rv(rv_of(&body));
            self.model.cms.remove(&key);
        }
        self.precondition_deletes += 1;
    }

    /// Fuel exhaustion at an arbitrary point of a guest request (possibly while the
    /// guest mailbox lock is held). The model is unaffected: the facet must keep serving.
    fn op_trap(&mut self) {
        let mut ns = (*self.rng.pick(&NAMESPACES)).to_owned();
        if !self.alive(&ns) {
            // `beta` is never aborted by the harness.
            "beta".clone_into(&mut ns);
        }
        // Log-uniform budget (1, 3, 9, ... 3^13) so traps land in every guest phase;
        // the first injection always traps.
        let fuel = if self.traps == 0 {
            1
        } else {
            3u64.pow(u32::try_from(self.rng.below(14)).unwrap())
        };
        let facet = FacetId::Namespace(ns);
        let trapped = self
            .cp()
            .facets_mut()
            .inject_fuel_exhaustion(&facet, fuel)
            .is_err();
        if trapped {
            self.traps += 1;
        }
    }

    /// Crash window of review #9: the last Finalizer removal reached the Child Facet
    /// SQLite, but the process died before `FinalizeDelete` was persisted. Only the
    /// retained `MarkDeleting` can finish the delete after restart.
    async fn op_crash_after_finalizer_write(&mut self) {
        if !self.model.alpha_alive {
            return;
        }
        let Some(name) = POD_NAMES.iter().find(|n| {
            self.model
                .pods
                .get(**n)
                .is_some_and(|p| p.exists && p.deleting && p.has_finalizer)
        }) else {
            return;
        };
        {
            let mut cp = self.cp();
            let facet = FacetId::Namespace("alpha".to_owned());
            let key = ResourceKey::namespaced(ResourceKind::Pod, "alpha", *name);
            let Some(KubeObject::Pod(mut pod)) = cp.facets().facet_get(&facet, &key).unwrap()
            else {
                panic!("model says pod {name} exists");
            };
            assert!(
                cp.pending_intents().iter().any(|i| matches!(
                    i,
                    coracle_ports::FacetIntent::MarkDeleting { name: n, .. } if n == name
                )),
                "MarkDeleting must be retained while finalizers remain"
            );
            pod.meta.finalizers.clear();
            cp.facets_mut()
                .facet_put(&facet, KubeObject::Pod(pod))
                .unwrap();
        }
        self.model.pods.get_mut(*name).unwrap().has_finalizer = false;
        self.crash_windows += 1;
        self.op_restart().await;
    }

    /// Full Namespace lifecycle: populate, DELETE (Terminating, creation forbidden, Pod
    /// finalizers honoured), release, converge (objects DELETED, facet SQLite removed).
    async fn op_namespace_cascade(&mut self) {
        let ns = "gamma";
        let ns_url = format!("{}/api/v1/namespaces", self.base);
        // Half of the cascades also put a Finalizer on the Namespace itself.
        let ns_held = self.rng.chance(50);
        let mut ns_body = ns_obj(ns);
        if ns_held {
            ns_body["metadata"]["finalizers"] = json!([NS_FIN]);
        }
        let body = self
            .expect_status(
                post(&self.http, &ns_url, ADMIN, &ns_body).await,
                201,
                "create gamma",
            )
            .await;
        self.see_rv(rv_of(&body));
        // A ConfigMap held by its own Finalizer: the cascade may only mark it.
        let mut held = cm_obj(ns, "h", &[("v", "h")], &[]);
        held["metadata"]["finalizers"] = json!([FIN]);
        let body = self
            .expect_status(
                post(&self.http, &self.url(ns, "configmaps"), ADMIN, &held).await,
                201,
                "gamma held cm",
            )
            .await;
        let rv = rv_of(&body);
        self.see_rv(rv);
        self.model.cms.insert(
            (ns.to_owned(), "h".to_owned()),
            CmModel {
                rv,
                value: "h".to_owned(),
            },
        );
        let body = self
            .expect_status(
                post(
                    &self.http,
                    &self.url(ns, "configmaps"),
                    ADMIN,
                    &cm_obj(ns, "g", &[("v", "g")], &[]),
                )
                .await,
                201,
                "gamma cm",
            )
            .await;
        let rv = rv_of(&body);
        self.see_rv(rv);
        self.model.cms.insert(
            (ns.to_owned(), "g".to_owned()),
            CmModel {
                rv,
                value: "g".to_owned(),
            },
        );
        let body = self
            .expect_status(
                post(
                    &self.http,
                    &self.url(ns, "pods"),
                    ADMIN,
                    &pod_obj(ns, "gp", &[FIN], &[]),
                )
                .await,
                201,
                "gamma pod",
            )
            .await;
        self.see_rv(rv_of(&body));
        // Let the observer see the ConfigMap before it disappears.
        self.observer.drain(&self.http, &self.base).await;

        let term = self
            .expect_status(
                auth(self.http.delete(format!("{ns_url}/{ns}")), ADMIN)
                    .send()
                    .await
                    .unwrap(),
                200,
                "delete gamma",
            )
            .await;
        assert_eq!(term["status"]["phase"], "Terminating", "{}", self.ctx());
        self.model.cms.remove(&(ns.to_owned(), "g".to_owned()));
        // The held ConfigMap survives the cascade, terminating (P3: no hold bypassed).
        let h = self
            .expect_status(
                get(
                    &self.http,
                    &format!("{}/h", self.url(ns, "configmaps")),
                    ADMIN,
                )
                .await,
                200,
                "held cm survives cascade",
            )
            .await;
        assert!(
            h["metadata"]["deletionTimestamp"].is_string(),
            "{}",
            self.ctx()
        );
        self.see_rv(rv_of(&h));
        self.model
            .cms
            .get_mut(&(ns.to_owned(), "h".to_owned()))
            .unwrap()
            .rv = rv_of(&h);
        self.expect_status(
            post(
                &self.http,
                &self.url(ns, "configmaps"),
                ADMIN,
                &cm_obj(ns, "late", &[], &[]),
            )
            .await,
            403,
            "create in terminating namespace",
        )
        .await;
        if self.rng.chance(50) {
            // The drain is durable across a restart.
            self.op_restart().await;
        }
        let ns_url = format!("{}/api/v1/namespaces", self.base);
        self.expect_status(
            get(&self.http, &format!("{ns_url}/{ns}"), ADMIN).await,
            200,
            "still terminating",
        )
        .await;
        let body = self
            .expect_status(
                patch(
                    &self.http,
                    &format!("{}/gp", self.url(ns, "pods")),
                    ADMIN,
                    MERGE,
                    &json!({"metadata": {"finalizers": null}}),
                )
                .await,
                200,
                "release gamma pod",
            )
            .await;
        self.see_rv(rv_of(&body));
        let _ = self.cp().reconcile_facets();
        self.model.reconcile();
        // Still held by the ConfigMap's Finalizer.
        let still = self
            .expect_status(
                get(&self.http, &format!("{ns_url}/{ns}"), ADMIN).await,
                200,
                "gamma held by cm",
            )
            .await;
        assert_eq!(still["status"]["phase"], "Terminating", "{}", self.ctx());
        let body = self
            .expect_status(
                patch(
                    &self.http,
                    &format!("{}/h", self.url(ns, "configmaps")),
                    ADMIN,
                    MERGE,
                    &json!({"metadata": {"finalizers": null}}),
                )
                .await,
                200,
                "release gamma cm",
            )
            .await;
        self.see_rv(rv_of(&body));
        self.model.cms.remove(&(ns.to_owned(), "h".to_owned()));
        let _ = self.cp().reconcile_facets();
        if ns_held {
            // Contents are gone, but the Namespace's own Finalizer still holds the name.
            let still = self
                .expect_status(
                    get(&self.http, &format!("{ns_url}/{ns}"), ADMIN).await,
                    200,
                    "gamma held by its own finalizer",
                )
                .await;
            assert_eq!(still["status"]["phase"], "Terminating", "{}", self.ctx());
            // The Child Facet goes first; only then is the Namespace's Finalizer awaited.
            assert!(
                !self.facet_file(ns).exists(),
                "{} facet sqlite outlived its drained namespace",
                self.ctx()
            );
            let body = self
                .expect_status(
                    patch(
                        &self.http,
                        &format!("{ns_url}/{ns}"),
                        ADMIN,
                        MERGE,
                        &json!({"metadata": {"finalizers": null}}),
                    )
                    .await,
                    200,
                    "release gamma namespace",
                )
                .await;
            assert_eq!(body["status"]["phase"], "Terminating", "{}", self.ctx());
            self.see_rv(rv_of(&body));
            let _ = self.cp().reconcile_facets();
            self.ns_finalizer_holds += 1;
        }
        self.expect_status(
            get(&self.http, &format!("{ns_url}/{ns}"), ADMIN).await,
            404,
            "gamma gone",
        )
        .await;
        assert!(
            !self.facet_file(ns).exists(),
            "{} gamma facet sqlite survived the cascade",
            self.ctx()
        );
        // Every RV allocated by the cascade is above everything seen so far.
        let current = self.cp().store().current_rv().value();
        assert!(current >= self.model.max_rv);
        self.model.max_rv = current;
        self.ns_cascades += 1;
    }

    fn facet_file(&self, ns: &str) -> std::path::PathBuf {
        let facets = self.dir.path().join("facets");
        facets.join(format!("ns-{ns}.sqlite"))
    }

    async fn op_restart(&mut self) {
        let srv = self.srv.take().unwrap();
        srv.shutdown().await;
        let (srv, base) = Self::start(self.dir.path()).await;
        self.srv = Some(srv);
        self.base = base;
        // Abort state is volatile; persisted intents are replayed at startup.
        self.model.alpha_alive = true;
        self.model.reconcile();
        self.restarts += 1;
        // Facets restored before serving: no data loss, duplicates still detected.
        let floor = self.cp().watch_bus().compacted_rv().value();
        assert!(
            floor >= self.model.max_rv,
            "{} restart horizon below persisted RV",
            self.ctx()
        );
        self.probe_horizon(floor).await;
        self.observer.reader = None;
    }

    // ---------------------------------------------------------------- invariants

    async fn check_invariants(&mut self) {
        // Health / panic-freedom.
        assert_eq!(
            self.http
                .get(format!("{}/healthz", self.base))
                .send()
                .await
                .unwrap()
                .status(),
            200
        );

        // GET + LIST per namespace vs model (wire contract included).
        for ns in NAMESPACES {
            let resp = get(&self.http, &self.url(ns, "configmaps"), ADMIN).await;
            if !self.alive(ns) {
                self.expect_status(resp, 503, "list on aborted facet").await;
                continue;
            }
            let list = self.expect_status(resp, 200, "list").await;
            assert_eq!(list["kind"], "ConfigMapList");
            let list_rv = rv_of(&list);
            let mut seen = BTreeMap::new();
            for it in list["items"].as_array().unwrap() {
                assert_eq!(it["kind"], "ConfigMap");
                assert!(rv_of(it) <= list_rv);
                seen.insert(
                    it["metadata"]["name"].as_str().unwrap().to_owned(),
                    (rv_of(it), it["data"]["v"].as_str().unwrap_or("").to_owned()),
                );
            }
            let expect: BTreeMap<String, (u64, String)> = self
                .model
                .cms
                .iter()
                .filter(|((n, _), _)| n == ns)
                .map(|((_, name), m)| (name.clone(), (m.rv, m.value.clone())))
                .collect();
            assert_eq!(seen, expect, "{} LIST {ns} diverged from model", self.ctx());
        }

        // Pods: finalizer safety and durable delete intents (P3).
        if self.model.alpha_alive {
            for name in POD_NAMES {
                let resp = get(
                    &self.http,
                    &format!("{}/{name}", self.url("alpha", "pods")),
                    ADMIN,
                )
                .await;
                let m = self.model.pods.get(name).cloned().unwrap_or_default();
                if m.exists {
                    let pod = self.expect_status(resp, 200, "get pod").await;
                    assert_eq!(pod["kind"], "Pod");
                    assert_eq!(
                        pod["metadata"]["finalizers"]
                            .as_array()
                            .is_some_and(|f| !f.is_empty()),
                        m.has_finalizer,
                        "{} pod {name} finalizers",
                        self.ctx()
                    );
                    assert_eq!(
                        pod["metadata"]["deletionTimestamp"].is_string(),
                        m.deleting,
                        "{} pod {name} deleting",
                        self.ctx()
                    );
                } else {
                    self.expect_status(resp, 404, "get absent pod").await;
                }
            }
        }

        // P5: an unrelated node can read nothing here.
        let resp = get(
            &self.http,
            &format!("{}/c0", self.url("beta", "configmaps")),
            NODE_B,
        )
        .await;
        self.expect_status(resp, 403, "node reading configmap")
            .await;

        // P2: reflector cache converges to the model. While every facet is alive the
        // reflector *must* (re)connect: a failed Watch start is a failure, not a skip.
        let synced = self.observer.drain(&self.http, &self.base).await;
        assert!(
            synced || !self.model.alpha_alive,
            "{} reflector could not resync although every facet is alive",
            self.ctx()
        );
        if synced {
            let cache: BTreeMap<(String, String), (u64, String)> = self
                .observer
                .cache
                .iter()
                .map(|(k, (rv, obj))| {
                    (
                        k.clone(),
                        (*rv, obj["data"]["v"].as_str().unwrap_or("").to_owned()),
                    )
                })
                .collect();
            let expect: BTreeMap<(String, String), (u64, String)> = self
                .model
                .cms
                .iter()
                .map(|(k, m)| (k.clone(), (m.rv, m.value.clone())))
                .collect();
            assert_eq!(
                cache,
                expect,
                "{} watch cache diverged from model",
                self.ctx()
            );
            if let Some((rvs, relists)) = self.pending_burst.take() {
                if relists == self.observer.relists {
                    // Same stream survived the overflow: every single event was delivered.
                    for rv in &rvs {
                        assert!(
                            self.observer.burst_rvs.contains(rv),
                            "{} Lagged watch silently dropped rv {rv}",
                            self.ctx()
                        );
                    }
                    self.lag_verified += 1;
                }
            }
        }
    }
}

async fn run_seed(seed: u64, steps: usize) {
    let dir = TempDir::new().unwrap();
    let (srv, base) = Harness::start(dir.path()).await;
    let http = Client::new();
    for ns in NAMESPACES {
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
    let mut h = Harness {
        seed,
        step: 0,
        dir,
        srv: Some(srv),
        base,
        http,
        model: Model {
            alpha_alive: true,
            max_rv: 2,
            ..Model::default()
        },
        observer: Observer::new(),
        rng: Rng::new(seed),
        restarts: 0,
        lag_bursts: 0,
        gone_checks: 0,
        unloaded_deletes: 0,
        aborts: 0,
        traps: 0,
        cm_deletes: 0,
        ns_cascades: 0,
        crash_windows: 0,
        precondition_deletes: 0,
        ns_finalizer_holds: 0,
        pending_burst: None,
        lag_verified: 0,
    };
    // Every 20th step is forced, the rest are random. The classes a full run must have
    // exercised (asserted below) come first, so FULL_COVERAGE_STEPS reaches all of them.
    let forced = [9usize, 10, 11, 12, 15, 17, 14, 16, 13, 8];
    const { assert!(FULL_COVERAGE_STEPS >= 6 * 20) };
    for step in 0..steps {
        h.step = step;
        let op = if step % 20 == 19 {
            forced[(step / 20) % forced.len()]
        } else {
            h.rng.below(18)
        };
        match op {
            0 | 1 => h.op_create_cm().await,
            2 => h.op_put_cm().await,
            3 => h.op_patch_cm().await,
            4 => h.op_create_pod().await,
            5 => h.op_delete_pod().await,
            6 => h.op_remove_finalizer().await,
            7 => h.op_reconcile(),
            8 => h.op_abort_or_recover(),
            9 => h.op_compact_and_probe_gone().await,
            10 => h.op_lag_burst().await,
            11 => h.op_unloaded_facet_delete(),
            12 => h.op_restart().await,
            13 => h.op_delete_cm_with_preconditions().await,
            14 => h.op_delete_cm().await,
            15 => h.op_trap(),
            16 => h.op_crash_after_finalizer_write().await,
            17 => h.op_namespace_cascade().await,
            _ => h.op_reconcile(),
        }
        h.check_invariants().await;
    }
    // Final convergence: recover, reconcile, restart once more, everything still consistent.
    if !h.model.alpha_alive {
        h.op_abort_or_recover();
    }
    h.op_reconcile();
    h.op_restart().await;
    h.check_invariants().await;
    // Only deletes still blocked by a Finalizer may remain queued (P3: MarkDeleting is
    // retained until physical deletion) — release them and everything must converge.
    {
        let pending = h.cp().pending_intents().to_vec();
        for intent in &pending {
            match intent {
                coracle_ports::FacetIntent::MarkDeleting { name, .. } => {
                    let m = h.model.pods.get(name.as_str()).cloned().unwrap_or_default();
                    assert!(
                        m.exists && m.deleting && m.has_finalizer,
                        "[seed {seed}] unexpected retained delete for {name}: {m:?}"
                    );
                }
                other => panic!("[seed {seed}] unexpected pending intent {other:?}"),
            }
        }
    }
    for name in POD_NAMES {
        if h.model
            .pods
            .get(name)
            .is_some_and(|p| p.exists && p.has_finalizer)
        {
            let resp = patch(
                &h.http,
                &format!("{}/{name}", h.url("alpha", "pods")),
                ADMIN,
                MERGE,
                &json!({"metadata": {"finalizers": null}}),
            )
            .await;
            let body = h.expect_status(resp, 200, "final finalizer release").await;
            h.see_rv(rv_of(&body));
            h.model.pods.get_mut(name).unwrap().has_finalizer = false;
        }
    }
    h.op_reconcile();
    h.check_invariants().await;
    assert!(
        h.cp().pending_intents().is_empty(),
        "[seed {seed}] intents must fully converge once the facet is alive"
    );
    assert!(h
        .model
        .pods
        .values()
        .all(|p| !p.pending_delete && !(p.deleting && !p.has_finalizer)));
    eprintln!(
        "MBT seed {seed}: {steps} steps OK — restarts={} aborts={} lag_bursts={} lag_verified={} gone_checks={} unloaded_deletes={} traps={} cm_deletes={} ns_cascades={} ns_finalizer_holds={} crash_windows={} precondition_deletes={} relists={} frames={}",
        h.restarts, h.aborts, h.lag_bursts, h.lag_verified, h.gone_checks, h.unloaded_deletes, h.traps, h.cm_deletes, h.ns_cascades, h.ns_finalizer_holds, h.crash_windows, h.precondition_deletes, h.observer.relists, h.observer.frames
    );
    if steps < FULL_COVERAGE_STEPS {
        // Short replay of a failing seed: the per-step invariants and the final
        // convergence above are the verdict; chaos-class coverage needs a full run.
        h.srv.take().unwrap().shutdown().await;
        return;
    }
    assert!(h.restarts >= 1 && h.lag_bursts >= 1 && h.unloaded_deletes >= 1 && h.gone_checks >= 1);
    assert!(
        h.ns_cascades >= 1,
        "[seed {seed}] namespace cascade never exercised"
    );
    assert!(
        h.traps >= 1,
        "[seed {seed}] guest trap recovery never exercised"
    );
    assert!(
        h.lag_verified >= 1,
        "[seed {seed}] the Lagged replay path was never verified"
    );
    h.srv.take().unwrap().shutdown().await;
}

fn seeds() -> Vec<u64> {
    std::env::var("CORACLE_MBT_SEEDS")
        .ok()
        .map(|s| s.split(',').filter_map(|x| x.trim().parse().ok()).collect())
        .filter(|v: &Vec<u64>| !v.is_empty())
        .unwrap_or_else(|| vec![1, 2, 3])
}

fn steps() -> usize {
    std::env::var("CORACLE_MBT_STEPS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(120)
}

/// Current-thread runtime on purpose: a burst published under the lock cannot be
/// interleaved with the Watch pump, which makes the `Lagged` path deterministic.
#[tokio::test]
async fn mbt_chaos_state_machine_destruction() {
    for seed in seeds() {
        run_seed(seed, steps()).await;
    }
}
