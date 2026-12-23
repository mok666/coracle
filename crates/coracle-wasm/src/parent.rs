//! Adapter 1 Parent Supervisor runtime (Cloudflare Cluster Durable Object).
//!
//! The Cluster DO's thin TypeScript shell runs this runtime inside the same
//! `coracle-wasm` `wasm32` binary that Adapter 2 runs in its `wasmtime` Child Facets.
//! The runtime executes `coracle-core` behind the shared `coracle-api` dispatcher with
//! in-memory, *journaled* ports:
//!
//! - [`JournalStore`] — cluster-scoped objects, the global `resourceVersion` and the
//!   durable supervisor state (pending `FacetIntent`s, single-bind table).
//! - [`MirrorFacets`] — a mirror of every Child Facet's rows. Writes are validated with
//!   the same guest evaluation the Child Facet runs (`eval_facet_request`) and journaled
//!   as ordered facet operations.
//! - [`StreamWatchBus`] — the shared bounded Watch history plus fresh events for the
//!   open Watch streams.
//!
//! Every command returns [`Effects`]: the cluster-store operations the shell commits to
//! the Cluster DO's SQLite and the facet operations it appends, in the same transaction,
//! to a durable outbox that is then delivered to the `ctx.facets` Child Facets (P3).
//! The runtime holds no state that is not either in those durable stores or
//! re-derivable from them, so the shell may drop and rebuild it at any time.

use coracle_api::http::{AdapterInfo, WatchStreamSpec};
use coracle_api::{dispatch, ApiOutcome, ApiRequest, BoundedWatchHistory, WatchStream};
use coracle_api::{wire::HttpError, StaticTokenAuthenticator};
use coracle_core::{is_dns_label, ControlPlane};
use coracle_ports::{
    ApiError, ClockPort, FacetId, FacetSupervisorPort, KubeObject, ResourceKey, ResourceKind,
    ResourceVersion, RoleBinding, StateStorePort, SupervisorState, WatchBusPort, WatchEvent,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

use crate::{eval_facet_request, FacetEvalRequest, FacetEvalResponse};

/// `/version` platform reported by Adapter 1.
const ADAPTER_INFO: AdapterInfo = AdapterInfo {
    platform: "coracle/cloudflare",
};

/// Stable storage name of a resource kind (same strings as Adapter 2's SQLite rows).
#[must_use]
pub const fn kind_str(kind: ResourceKind) -> &'static str {
    match kind {
        ResourceKind::Namespace => "Namespace",
        ResourceKind::Node => "Node",
        ResourceKind::Lease => "Lease",
        ResourceKind::Pod => "Pod",
        ResourceKind::Event => "Event",
        ResourceKind::ConfigMap => "ConfigMap",
        ResourceKind::Secret => "Secret",
        ResourceKind::Service => "Service",
        ResourceKind::ServiceAccount => "ServiceAccount",
        ResourceKind::CsiNode => "CSINode",
    }
}

/// Row key of a stored object (`namespace` is empty for cluster-scoped objects).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RowKey {
    pub kind: String,
    pub namespace: String,
    pub name: String,
}

impl RowKey {
    fn of(key: &ResourceKey) -> Self {
        Self {
            kind: kind_str(key.kind).to_owned(),
            namespace: key.namespace.clone().unwrap_or_default(),
            name: key.name.clone(),
        }
    }
}

/// One durable object row as the shell stores it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Row {
    #[serde(flatten)]
    pub key: RowKey,
    /// Serialized `KubeObject` (the same JSON Adapter 2 keeps in SQLite).
    pub json: String,
    pub rv: u64,
    /// Lease expiry (`renewTime + leaseDuration`, epoch ms) for Lease rows: the indexed
    /// deadline the shell arms its on-demand `alarm()` from (dead-man switch).
    pub expires_at: Option<u64>,
}

fn row_of(obj: &KubeObject) -> Result<Row, ApiError> {
    let json = serde_json::to_string(obj).map_err(|e| ApiError::Invalid {
        reason: format!("failed to serialize object: {e}"),
    })?;
    // Only Node heartbeats (`kube-node-lease`) drive the controllers' Lease expiry.
    let expires_at = match obj {
        KubeObject::Lease(l) if l.meta.namespace.as_deref() == Some("kube-node-lease") => {
            l.renew_time_ms.checked_add(l.lease_duration_ms)
        }
        _ => None,
    };
    Ok(Row {
        key: RowKey::of(&obj.key()),
        json,
        rv: obj.meta().resource_version.value(),
        expires_at,
    })
}

/// Cluster-store operation, committed in order by the shell.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum ClusterOp {
    Put { row: Row },
    Delete { key: RowKey },
}

/// Child Facet operation, appended to the durable outbox and delivered in order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum FacetOp {
    /// `ctx.facets.get()`: create (or start) the Child Facet.
    Ensure {
        ns: String,
    },
    Put {
        ns: String,
        row: Row,
    },
    Delete {
        ns: String,
        key: RowKey,
    },
    /// `ctx.facets.abort()`: drop the facet's in-memory state, keep its SQLite.
    Abort {
        ns: String,
    },
    /// Restart an aborted facet from its preserved SQLite.
    Recover {
        ns: String,
    },
    /// `ctx.facets.delete()`: remove the facet and its SQLite.
    Drop {
        ns: String,
    },
}

impl FacetOp {
    /// Namespace (Child Facet) this operation targets.
    #[must_use]
    pub fn namespace(&self) -> &str {
        match self {
            Self::Ensure { ns }
            | Self::Put { ns, .. }
            | Self::Delete { ns, .. }
            | Self::Abort { ns }
            | Self::Recover { ns }
            | Self::Drop { ns } => ns,
        }
    }
}

/// Durable consequences of one command, applied by the shell before it answers.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Effects {
    /// Global `resourceVersion` after the command, when it advanced.
    pub rv: Option<u64>,
    pub cluster_ops: Vec<ClusterOp>,
    /// New supervisor state (JSON), when it changed.
    pub supervisor_state: Option<String>,
    /// Number of pending Parent -> Child Facet intents after the command.
    pub pending_intents: usize,
    pub facet_ops: Vec<FacetOp>,
    /// Frames for open Watch streams, in commit order.
    pub frames: Vec<StreamFrames>,
}

/// Frames to send on one open Watch stream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamFrames {
    pub stream: u64,
    pub frames: Vec<Value>,
    /// The stream must be closed after these frames (e.g. an `ERROR` frame was sent).
    pub close: bool,
    /// The stream's state after these frames (for hibernated WebSocket attachments).
    pub cursor: u64,
    /// Whether any of the processed events is of the kind and namespace the stream
    /// watches, even if a selector left it out of `frames`. A shell may only answer such
    /// an event with a `BOOKMARK`: writes elsewhere must not be signalled.
    pub in_scope: bool,
}

// ---------------------------------------------------------------------------
// Journaled ports
// ---------------------------------------------------------------------------

/// Cluster-scoped store: in-memory objects + journal of durable operations.
#[derive(Debug, Default)]
pub struct JournalStore {
    rv: ResourceVersion,
    objects: BTreeMap<ResourceKey, KubeObject>,
    supervisor: Option<SupervisorState>,
    ops: Vec<ClusterOp>,
    rv_dirty: bool,
    supervisor_dirty: bool,
}

impl StateStorePort for JournalStore {
    fn current_rv(&self) -> ResourceVersion {
        self.rv
    }

    fn allocate_rv(&mut self) -> Result<ResourceVersion, ApiError> {
        let next = self.rv.checked_next()?;
        self.rv = next;
        self.rv_dirty = true;
        Ok(next)
    }

    fn get(&self, key: &ResourceKey) -> Result<Option<KubeObject>, ApiError> {
        Ok(self.objects.get(key).cloned())
    }

    fn list(
        &self,
        kind: ResourceKind,
        namespace: Option<&str>,
    ) -> Result<Vec<KubeObject>, ApiError> {
        Ok(self
            .objects
            .iter()
            .filter(|(k, _)| {
                k.kind == kind && (namespace.is_none() || k.namespace.as_deref() == namespace)
            })
            .map(|(_, v)| v.clone())
            .collect())
    }

    fn put(&mut self, obj: KubeObject) -> Result<(), ApiError> {
        let row = row_of(&obj)?;
        self.objects.insert(obj.key(), obj);
        self.ops.push(ClusterOp::Put { row });
        Ok(())
    }

    fn delete(&mut self, key: &ResourceKey) -> Result<Option<KubeObject>, ApiError> {
        let existing = self.objects.remove(key);
        if existing.is_some() {
            self.ops.push(ClusterOp::Delete {
                key: RowKey::of(key),
            });
        }
        Ok(existing)
    }

    fn save_supervisor_state(&mut self, state: &SupervisorState) -> Result<(), ApiError> {
        self.supervisor = Some(state.clone());
        self.supervisor_dirty = true;
        Ok(())
    }

    fn load_supervisor_state(&self) -> Result<Option<SupervisorState>, ApiError> {
        Ok(self.supervisor.clone())
    }
}

/// Watch bus: shared bounded history + fresh events for the open streams.
#[derive(Debug, Default)]
pub struct StreamWatchBus {
    history: BoundedWatchHistory,
    fresh: Vec<WatchEvent>,
}

impl WatchBusPort for StreamWatchBus {
    fn publish(&mut self, event: WatchEvent) -> Result<(), ApiError> {
        self.history.push(event.clone());
        self.fresh.push(event);
        Ok(())
    }

    fn compact_through(&mut self, rv: ResourceVersion) -> Result<(), ApiError> {
        self.history.set_floor(rv);
        Ok(())
    }

    fn compacted_rv(&self) -> ResourceVersion {
        self.history.compacted_rv()
    }

    fn events_since(&self, from_rv: ResourceVersion) -> Result<Vec<WatchEvent>, ApiError> {
        self.history.events_since(from_rv)
    }
}

/// Clock fed by the host on every command (never moves backwards).
#[derive(Debug, Default, Clone, Copy)]
pub struct HostClock {
    now_ms: u64,
}

impl HostClock {
    fn observe(&mut self, now_ms: u64) {
        self.now_ms = self.now_ms.max(now_ms);
    }
}

impl ClockPort for HostClock {
    fn now_millis(&self) -> u64 {
        self.now_ms
    }
}

#[derive(Debug, Clone, Default)]
struct MirrorSlot {
    alive: bool,
    abort_count: u64,
    rows: BTreeMap<ResourceKey, KubeObject>,
}

/// Mirror of the `ctx.facets` Child Facets with the exact `FacetSupervisorPort`
/// semantics of Adapter 2's `WasmtimeFacetSupervisor`; every durable change is
/// journaled as an ordered [`FacetOp`].
#[derive(Debug, Default)]
pub struct MirrorFacets {
    slots: BTreeMap<FacetId, MirrorSlot>,
    ops: Vec<FacetOp>,
}

fn facet_ns(facet: &FacetId) -> Result<&str, ApiError> {
    match facet {
        FacetId::Namespace(ns) if is_dns_label(ns) => Ok(ns),
        FacetId::Namespace(_) => Err(ApiError::Invalid {
            reason: "invalid namespace for Child Facet (must be an RFC 1123 DNS label)".to_owned(),
        }),
        FacetId::Cluster => Err(ApiError::Invalid {
            reason: "the cluster store is not a Child Facet".to_owned(),
        }),
    }
}

impl MirrorFacets {
    fn ensure_slot(&mut self, facet: &FacetId) -> Result<&mut MirrorSlot, ApiError> {
        let ns = facet_ns(facet)?.to_owned();
        if !self.slots.contains_key(facet) {
            self.slots.insert(
                facet.clone(),
                MirrorSlot {
                    alive: true,
                    ..MirrorSlot::default()
                },
            );
            self.ops.push(FacetOp::Ensure { ns });
        }
        self.slots
            .get_mut(facet)
            .ok_or_else(|| ApiError::FacetUnavailable {
                facet: facet.clone(),
            })
    }

    /// Fault injection / restore: the in-memory slot state of one facet.
    fn restore_slot(&mut self, ns: &str, alive: bool, abort_count: u64, rows: Vec<KubeObject>) {
        let slot = MirrorSlot {
            alive,
            abort_count,
            rows: rows.into_iter().map(|o| (o.key(), o)).collect(),
        };
        self.slots.insert(FacetId::Namespace(ns.to_owned()), slot);
    }
}

impl FacetSupervisorPort for MirrorFacets {
    fn get(&mut self, facet: &FacetId) -> Result<(), ApiError> {
        if self.ensure_slot(facet)?.alive {
            Ok(())
        } else {
            Err(ApiError::FacetUnavailable {
                facet: facet.clone(),
            })
        }
    }

    fn abort(&mut self, facet: &FacetId) -> Result<(), ApiError> {
        let ns = facet_ns(facet)?.to_owned();
        let slot = self.ensure_slot(facet)?;
        slot.alive = false;
        slot.abort_count = slot.abort_count.saturating_add(1);
        self.ops.push(FacetOp::Abort { ns });
        Ok(())
    }

    fn recover(&mut self, facet: &FacetId) -> Result<(), ApiError> {
        let ns = facet_ns(facet)?.to_owned();
        self.ensure_slot(facet)?.alive = true;
        self.ops.push(FacetOp::Recover { ns });
        Ok(())
    }

    fn delete(&mut self, facet: &FacetId) -> Result<(), ApiError> {
        let ns = facet_ns(facet)?.to_owned();
        self.slots.remove(facet);
        self.ops.push(FacetOp::Drop { ns });
        Ok(())
    }

    fn is_alive(&self, facet: &FacetId) -> bool {
        self.slots.get(facet).is_none_or(|s| s.alive)
    }

    fn facet_get(
        &self,
        facet: &FacetId,
        key: &ResourceKey,
    ) -> Result<Option<KubeObject>, ApiError> {
        let Some(slot) = self.slots.get(facet) else {
            return Ok(None);
        };
        if !slot.alive {
            return Err(ApiError::FacetUnavailable {
                facet: facet.clone(),
            });
        }
        Ok(slot.rows.get(key).cloned())
    }

    fn facet_list(&self, facet: &FacetId, kind: ResourceKind) -> Result<Vec<KubeObject>, ApiError> {
        let Some(slot) = self.slots.get(facet) else {
            return Ok(Vec::new());
        };
        if !slot.alive {
            return Err(ApiError::FacetUnavailable {
                facet: facet.clone(),
            });
        }
        Ok(slot
            .rows
            .iter()
            .filter(|(k, _)| k.kind == kind)
            .map(|(_, v)| v.clone())
            .collect())
    }

    fn facet_put(&mut self, facet: &FacetId, obj: KubeObject) -> Result<(), ApiError> {
        let ns = facet_ns(facet)?.to_owned();
        if !self.ensure_slot(facet)?.alive {
            return Err(ApiError::FacetUnavailable {
                facet: facet.clone(),
            });
        }
        // The same guest validation the Child Facet (and Adapter 2's wasmtime facet)
        // runs before it writes: a write it would reject is never journaled.
        match eval_facet_request(
            FacetEvalRequest::ValidateAndCheckCas {
                object: obj.clone(),
                expected_rv: None,
                current_rv: None,
            },
            0,
        ) {
            FacetEvalResponse::Ok => {}
            FacetEvalResponse::Error { error, .. } => return Err(error),
            FacetEvalResponse::Filtered { .. } | FacetEvalResponse::Stats { .. } => {
                return Err(ApiError::Invalid {
                    reason: "facet guest returned a non-validation response to a write".to_owned(),
                });
            }
        }
        let row = row_of(&obj)?;
        let slot = self.ensure_slot(facet)?;
        slot.rows.insert(obj.key(), obj);
        self.ops.push(FacetOp::Put { ns, row });
        Ok(())
    }

    fn facet_delete(
        &mut self,
        facet: &FacetId,
        key: &ResourceKey,
    ) -> Result<Option<KubeObject>, ApiError> {
        let existing = self.facet_get(facet, key)?;
        if existing.is_some() {
            let ns = facet_ns(facet)?.to_owned();
            if let Some(slot) = self.slots.get_mut(facet) {
                slot.rows.remove(key);
            }
            self.ops.push(FacetOp::Delete {
                ns,
                key: RowKey::of(key),
            });
        }
        Ok(existing)
    }

    fn facet_abort_count(&self, facet: &FacetId) -> u64 {
        self.slots.get(facet).map_or(0, |s| s.abort_count)
    }

    fn active_facets(&self) -> Vec<FacetId> {
        self.slots.keys().cloned().collect()
    }
}

// ---------------------------------------------------------------------------
// Commands
// ---------------------------------------------------------------------------

/// Durable snapshot of one Child Facet, read back by the shell when it (re)starts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FacetSnapshot {
    pub ns: String,
    pub alive: bool,
    pub abort_count: u64,
    /// Serialized `KubeObject`s from the facet's own SQLite.
    pub objects: Vec<String>,
}

/// Restored open Watch stream (hibernated WebSocket attachment).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestoredStream {
    pub stream: u64,
    pub spec: WatchStreamSpec,
}

/// Command from the Cluster DO shell.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum ParentCommand {
    /// (Re)builds the runtime from the durable stores.
    Init {
        now_ms: u64,
        /// Kubernetes static token file (`token,user,uid,"groups"`).
        tokens_csv: String,
        #[serde(default)]
        role_bindings: Vec<RoleBinding>,
        rv: u64,
        /// Serialized cluster-scoped `KubeObject`s.
        cluster_objects: Vec<String>,
        supervisor_state: Option<String>,
        facets: Vec<FacetSnapshot>,
        /// Outbox operations not yet delivered to their facets (newer than the facets).
        pending_facet_ops: Vec<FacetOp>,
        #[serde(default)]
        streams: Vec<RestoredStream>,
    },
    /// One Kubernetes API request.
    Http {
        now_ms: u64,
        method: String,
        path: String,
        query: Option<String>,
        /// Raw `Authorization` header bytes (base64), absent when the header is absent.
        authorization_b64: Option<String>,
        content_type: Option<String>,
        /// Raw request body (base64).
        body_b64: String,
        /// Id the shell assigns to the stream if this request starts a Watch.
        stream: u64,
    },
    /// Controllers: facet intent replay, Lease expiry -> NotReady, single-bind scheduler.
    Tick {
        now_ms: u64,
    },
    /// Deterministic fault injection: `abort()` one Child Facet.
    FacetAbort {
        now_ms: u64,
        ns: String,
    },
    /// Restart an aborted Child Facet from its preserved SQLite and replay intents.
    FacetRecover {
        now_ms: u64,
        ns: String,
    },
    /// Rebinds a Watch stream after the shell restarted the runtime.
    WatchRestore {
        stream: u64,
        spec: WatchStreamSpec,
    },
    WatchClose {
        stream: u64,
    },
    WatchBookmark {
        stream: u64,
    },
}

/// Outcome of a `Http` command.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum HttpOutcome {
    Json {
        status: u16,
        body: Value,
    },
    Text {
        status: u16,
        body: String,
    },
    Watch {
        stream: u64,
        initial: Vec<Value>,
        timeout_secs: Option<u64>,
        allow_bookmarks: bool,
        spec: WatchStreamSpec,
    },
    /// `405` with the `Allow` header value.
    NotAllowed {
        allow: String,
        body: Value,
    },
}

/// Response to the shell.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum ParentResponse {
    Ok {
        /// Boxed to keep the envelope small; serializes exactly like an inline object.
        effects: Box<Effects>,
        http: Option<Box<HttpOutcome>>,
        frame: Option<Value>,
    },
    Error {
        status_code: u16,
        message: String,
    },
}

type ParentControlPlane = ControlPlane<JournalStore, StreamWatchBus, HostClock, MirrorFacets>;

/// The Parent Supervisor runtime held by the Cluster DO's wasm instance.
#[derive(Debug)]
pub struct ParentRuntime {
    cp: ParentControlPlane,
    auth: StaticTokenAuthenticator,
    streams: BTreeMap<u64, WatchStream>,
    last_supervisor: Option<SupervisorState>,
}

fn invalid(reason: impl Into<String>) -> ApiError {
    ApiError::Invalid {
        reason: reason.into(),
    }
}

fn parse_object(json: &str) -> Result<KubeObject, ApiError> {
    serde_json::from_str(json).map_err(|e| invalid(format!("corrupt object json: {e}")))
}

fn b64(raw: &str) -> Result<Vec<u8>, ApiError> {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD
        .decode(raw)
        .map_err(|_| invalid("invalid base64 in parent command"))
}

impl ParentRuntime {
    /// Builds the runtime from the durable stores (cluster SQLite, facet snapshots and
    /// the undelivered outbox), then replays pending intents exactly like Adapter 2's
    /// `start_server`.
    #[allow(clippy::too_many_arguments)]
    fn init(
        now_ms: u64,
        tokens_csv: &str,
        role_bindings: Vec<RoleBinding>,
        rv: u64,
        cluster_objects: &[String],
        supervisor_state: Option<&str>,
        facets: Vec<FacetSnapshot>,
        pending_facet_ops: Vec<FacetOp>,
        streams: Vec<RestoredStream>,
    ) -> Result<(Self, Effects), ApiError> {
        let auth = StaticTokenAuthenticator::from_csv(tokens_csv)
            .map_err(|e| invalid(format!("invalid CORACLE_TOKENS: {e}")))?;
        let mut store = JournalStore {
            rv: ResourceVersion::new(rv),
            ..JournalStore::default()
        };
        for json in cluster_objects {
            let obj = parse_object(json)?;
            store.objects.insert(obj.key(), obj);
        }
        store.supervisor = supervisor_state
            .map(|s| {
                serde_json::from_str::<SupervisorState>(s)
                    .map_err(|e| invalid(format!("corrupt supervisor state: {e}")))
            })
            .transpose()?;
        let last_supervisor = store.supervisor.clone();

        let mut mirror = MirrorFacets::default();
        for snap in facets {
            let rows = snap
                .objects
                .iter()
                .map(|j| parse_object(j))
                .collect::<Result<Vec<_>, _>>()?;
            mirror.restore_slot(&snap.ns, snap.alive, snap.abort_count, rows);
        }
        // Undelivered outbox operations are newer than what the facets hold.
        for op in pending_facet_ops {
            let facet = FacetId::Namespace(op.namespace().to_owned());
            match op {
                FacetOp::Ensure { .. } => {
                    mirror.slots.entry(facet).or_insert_with(|| MirrorSlot {
                        alive: true,
                        ..MirrorSlot::default()
                    });
                }
                FacetOp::Put { row, .. } => {
                    let obj = parse_object(&row.json)?;
                    if let Some(slot) = mirror.slots.get_mut(&facet) {
                        slot.rows.insert(obj.key(), obj);
                    }
                }
                FacetOp::Delete { key, .. } => {
                    if let Some(slot) = mirror.slots.get_mut(&facet) {
                        slot.rows.retain(|k, _| RowKey::of(k) != key);
                    }
                }
                FacetOp::Abort { .. } => {
                    let slot = mirror.slots.entry(facet).or_default();
                    slot.alive = false;
                    slot.abort_count = slot.abort_count.saturating_add(1);
                }
                FacetOp::Recover { .. } => {
                    mirror.slots.entry(facet).or_default().alive = true;
                }
                FacetOp::Drop { .. } => {
                    mirror.slots.remove(&facet);
                }
            }
        }

        let mut bus = StreamWatchBus::default();
        // A restarted runtime has no Watch history: pre-restart cursors get 410 (P2).
        bus.history.set_floor(store.rv);
        let mut clock = HostClock::default();
        clock.observe(now_ms);

        let mut cp = ControlPlane::new(store, bus, clock, mirror, role_bindings);
        cp.restore_supervisor_state()?;
        let namespaces = cp.store().list(ResourceKind::Namespace, None)?;
        for ns in namespaces {
            let name = ns.meta().name.clone();
            if is_dns_label(&name) {
                // An aborted facet stays aborted (FacetUnavailable is expected here).
                let _ = cp.facets_mut().get(&FacetId::Namespace(name));
            }
        }
        // Replay persisted intents; facets that are still unavailable keep them queued.
        let _ = cp.reconcile_facets();

        let mut rt = Self {
            cp,
            auth,
            streams: BTreeMap::new(),
            last_supervisor,
        };
        for s in streams {
            if let Ok(stream) = WatchStream::from_spec(s.spec) {
                rt.streams.insert(s.stream, stream);
            }
        }
        let effects = rt.drain_effects();
        Ok((rt, effects))
    }

    fn observe_clock(&mut self, now_ms: u64) {
        self.cp.clock_mut().observe(now_ms);
    }

    /// Collects the journals of every port into one `Effects` and fans fresh events
    /// out to the open Watch streams.
    fn drain_effects(&mut self) -> Effects {
        let store = self.cp.store_mut();
        let mut effects = Effects {
            rv: store.rv_dirty.then(|| store.rv.value()),
            cluster_ops: core::mem::take(&mut store.ops),
            ..Effects::default()
        };
        store.rv_dirty = false;
        if store.supervisor_dirty {
            store.supervisor_dirty = false;
            if store.supervisor != self.last_supervisor {
                self.last_supervisor.clone_from(&store.supervisor);
                effects.supervisor_state = store
                    .supervisor
                    .as_ref()
                    .and_then(|s| serde_json::to_string(s).ok());
            }
        }
        effects.pending_intents = self.cp.pending_intents().len();
        effects.facet_ops = core::mem::take(&mut self.cp.facets_mut().ops);
        let fresh = core::mem::take(&mut self.cp.watch_bus_mut().fresh);
        if !fresh.is_empty() {
            for (id, stream) in &mut self.streams {
                let before = stream.cursor().value();
                let in_scope = fresh
                    .iter()
                    .any(|ev| ev.resource_version.value() > before && stream.covers(ev));
                let frames: Vec<Value> = fresh.iter().filter_map(|ev| stream.forward(ev)).collect();
                // Events a selector filters out still advance the cursor: report it, so a
                // hibernated WebSocket Watch resumes from where it really is.
                if !frames.is_empty() || stream.cursor().value() != before {
                    effects.frames.push(StreamFrames {
                        stream: *id,
                        frames,
                        close: false,
                        cursor: stream.cursor().value(),
                        in_scope,
                    });
                }
            }
        }
        effects
    }

    fn handle(&mut self, cmd: ParentCommand) -> Result<ParentResponse, ApiError> {
        let mut http = None;
        let mut frame = None;
        match cmd {
            ParentCommand::Init { .. } => {
                return Err(invalid("init is handled by the mailbox"));
            }
            ParentCommand::Http {
                now_ms,
                method,
                path,
                query,
                authorization_b64,
                content_type,
                body_b64,
                stream,
            } => {
                if self.streams.contains_key(&stream) {
                    // A reused id would silently take over a live (restored) Watch.
                    return Err(invalid("watch stream id is already in use"));
                }
                self.observe_clock(now_ms);
                let authorization = authorization_b64.as_deref().map(b64).transpose()?;
                let body = b64(&body_b64)?;
                let req = ApiRequest {
                    method: &method,
                    path: &path,
                    query: query.as_deref(),
                    authorization: authorization.as_deref(),
                    content_type: content_type.as_deref(),
                    body: &body,
                };
                http = Some(
                    match dispatch(&mut self.cp, &self.auth, ADAPTER_INFO, &req) {
                        ApiOutcome::Json { status, body } => HttpOutcome::Json { status, body },
                        ApiOutcome::Text { status, body } => HttpOutcome::Text {
                            status,
                            body: body.to_owned(),
                        },
                        ApiOutcome::NotAllowed { allow, body } => HttpOutcome::NotAllowed {
                            allow: allow.to_owned(),
                            body,
                        },
                        ApiOutcome::Watch(start) => {
                            let spec = start.stream.spec();
                            let allow_bookmarks = start.stream.allow_bookmarks();
                            self.streams.insert(stream, start.stream);
                            HttpOutcome::Watch {
                                stream,
                                initial: start.initial,
                                timeout_secs: start.timeout_secs,
                                allow_bookmarks,
                                spec,
                            }
                        }
                    },
                );
            }
            ParentCommand::Tick { now_ms } => {
                self.observe_clock(now_ms);
                // Same controller order as Adapter 2's background loop.
                let _ = self.cp.reconcile_facets();
                let _ = self.cp.reconcile_leases();
                let _ = self.cp.schedule_pending_pods();
            }
            ParentCommand::FacetAbort { now_ms, ns } => {
                self.observe_clock(now_ms);
                self.cp.facets_mut().abort(&FacetId::Namespace(ns))?;
            }
            ParentCommand::FacetRecover { now_ms, ns } => {
                self.observe_clock(now_ms);
                self.cp.facets_mut().recover(&FacetId::Namespace(ns))?;
                let _ = self.cp.reconcile_facets();
            }
            ParentCommand::WatchRestore { stream, spec } => {
                let s = WatchStream::from_spec(spec).map_err(|e: HttpError| invalid(e.message))?;
                self.streams.insert(stream, s);
            }
            ParentCommand::WatchClose { stream } => {
                self.streams.remove(&stream);
            }
            ParentCommand::WatchBookmark { stream } => {
                frame = self.streams.get(&stream).map(WatchStream::bookmark);
            }
        }
        let effects = self.drain_effects();
        Ok(ParentResponse::Ok {
            effects: Box::new(effects),
            http: http.map(Box::new),
            frame,
        })
    }
}

/// Runtime slot: `None` until the shell sends `init`.
#[derive(Debug, Default)]
pub struct ParentSlot {
    runtime: Option<ParentRuntime>,
}

impl ParentSlot {
    /// An empty slot (no runtime until `init`).
    #[must_use]
    pub const fn new() -> Self {
        Self { runtime: None }
    }

    /// Evaluates one JSON command (panic-free on any input: P6).
    pub fn eval_json(&mut self, input: &[u8]) -> ParentResponse {
        let cmd = match serde_json::from_slice::<ParentCommand>(input) {
            Ok(cmd) => cmd,
            Err(e) => {
                return ParentResponse::Error {
                    status_code: 400,
                    message: format!("invalid parent command json: {e}"),
                }
            }
        };
        let result = match cmd {
            ParentCommand::Init {
                now_ms,
                tokens_csv,
                role_bindings,
                rv,
                cluster_objects,
                supervisor_state,
                facets,
                pending_facet_ops,
                streams,
            } => ParentRuntime::init(
                now_ms,
                &tokens_csv,
                role_bindings,
                rv,
                &cluster_objects,
                supervisor_state.as_deref(),
                facets,
                pending_facet_ops,
                streams,
            )
            .map(|(rt, effects)| {
                self.runtime = Some(rt);
                ParentResponse::Ok {
                    effects: Box::new(effects),
                    http: None,
                    frame: None,
                }
            }),
            other => match self.runtime.as_mut() {
                Some(rt) => rt.handle(other),
                None => Err(invalid("parent runtime is not initialized")),
            },
        };
        result.unwrap_or_else(|e| ParentResponse::Error {
            status_code: e.status_code(),
            message: e.to_string(),
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;
    use base64::Engine as _;
    use serde_json::json;

    const TOKENS: &str = "admin-token-0123456789,admin,1,\"system:masters\"\n\
                          node-token-0123456789a,system:node:n1,2\n";

    fn init(slot: &mut ParentSlot) -> Effects {
        let cmd = json!({
            "op": "init", "now_ms": 1_000, "tokens_csv": TOKENS, "rv": 0,
            "cluster_objects": [], "supervisor_state": null, "facets": [],
            "pending_facet_ops": [],
        });
        match slot.eval_json(cmd.to_string().as_bytes()) {
            ParentResponse::Ok { effects, .. } => *effects,
            other => panic!("init failed: {other:?}"),
        }
    }

    fn http(
        slot: &mut ParentSlot,
        method: &str,
        path: &str,
        token: &str,
        body: &Value,
        stream: u64,
    ) -> (HttpOutcome, Effects) {
        let b64 = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);
        let (path, query) = path
            .split_once('?')
            .map_or((path, None), |(p, q)| (p, Some(q.to_owned())));
        let cmd = json!({
            "op": "http", "now_ms": 2_000, "method": method, "path": path, "query": query,
            "authorization_b64": b64(format!("Bearer {token}").as_bytes()),
            "content_type": "application/json",
            "body_b64": if body.is_null() { String::new() } else { b64(body.to_string().as_bytes()) },
            "stream": stream,
        });
        match slot.eval_json(cmd.to_string().as_bytes()) {
            ParentResponse::Ok { effects, http, .. } => (*http.unwrap(), *effects),
            other => panic!("http failed: {other:?}"),
        }
    }

    #[test]
    fn namespace_and_pod_writes_are_journaled_to_cluster_and_facet() {
        let mut slot = ParentSlot::new();
        init(&mut slot);
        let admin = "admin-token-0123456789";
        let (out, fx) = http(
            &mut slot,
            "POST",
            "/api/v1/namespaces",
            admin,
            &json!({"apiVersion":"v1","kind":"Namespace","metadata":{"name":"default"}}),
            0,
        );
        assert!(
            matches!(out, HttpOutcome::Json { status: 201, .. }),
            "{out:?}"
        );
        assert_eq!(fx.rv, Some(1));
        assert!(
            matches!(&fx.cluster_ops[..], [ClusterOp::Put { row }] if row.key.kind == "Namespace")
        );
        assert_eq!(
            fx.facet_ops,
            vec![FacetOp::Ensure {
                ns: "default".into()
            }]
        );

        // A Watch opened now receives the Pod's ADDED frame in the next command's effects.
        let (watch, _) = http(
            &mut slot,
            "GET",
            "/api/v1/namespaces/default/pods?watch=true",
            admin,
            &Value::Null,
            7,
        );
        assert!(
            matches!(watch, HttpOutcome::Watch { stream: 7, ref initial, .. } if initial.is_empty())
        );

        let (out, fx) = http(
            &mut slot,
            "POST",
            "/api/v1/namespaces/default/pods",
            admin,
            &json!({"apiVersion":"v1","kind":"Pod","metadata":{"name":"p1"},
                    "spec":{"containers":[{"name":"c","image":"busybox"}]}}),
            0,
        );
        assert!(
            matches!(out, HttpOutcome::Json { status: 201, .. }),
            "{out:?}"
        );
        assert!(fx.cluster_ops.is_empty(), "pods live in the Child Facet");
        assert!(
            matches!(&fx.facet_ops[..], [FacetOp::Put { ns, row }] if ns == "default" && row.key.name == "p1")
        );
        assert!(
            matches!(&fx.frames[..], [StreamFrames { stream: 7, frames, .. }] if frames.len() == 1 && frames[0]["type"] == "ADDED")
        );

        // Unknown token: 401, nothing journaled.
        let (out, fx) = http(
            &mut slot,
            "GET",
            "/api/v1/namespaces",
            "nope-0123456789abcdef",
            &Value::Null,
            0,
        );
        assert!(matches!(out, HttpOutcome::Json { status: 401, .. }));
        assert_eq!(
            fx,
            Effects {
                pending_intents: 0,
                ..Effects::default()
            }
        );
    }

    #[test]
    fn watch_ids_are_unique_and_filtered_events_still_advance_the_cursor() {
        let mut slot = ParentSlot::new();
        init(&mut slot);
        let admin = "admin-token-0123456789";
        http(
            &mut slot,
            "POST",
            "/api/v1/namespaces",
            admin,
            &json!({"apiVersion":"v1","kind":"Namespace","metadata":{"name":"default"}}),
            0,
        );
        let (watch, _) = http(
            &mut slot,
            "GET",
            "/api/v1/namespaces/default/configmaps?watch=true",
            admin,
            &Value::Null,
            3,
        );
        assert!(matches!(watch, HttpOutcome::Watch { stream: 3, .. }));

        // A Pod write is not a ConfigMap event, yet the Watch's cursor moves past it.
        let (_, fx) = http(
            &mut slot,
            "POST",
            "/api/v1/namespaces/default/pods",
            admin,
            &json!({"apiVersion":"v1","kind":"Pod","metadata":{"name":"p1"},
                    "spec":{"containers":[{"name":"c","image":"busybox"}]}}),
            0,
        );
        let rv = fx.rv.unwrap();
        assert!(
            matches!(&fx.frames[..], [StreamFrames { stream: 3, frames, cursor, close: false, in_scope: false }]
                if frames.is_empty() && *cursor == rv),
            "{:?}",
            fx.frames
        );

        // A request carrying a live Watch's id is refused instead of replacing it.
        let b64 = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);
        let cmd = json!({
            "op": "http", "now_ms": 2_000, "method": "GET",
            "path": "/api/v1/namespaces/default/pods", "query": "watch=true",
            "authorization_b64": b64(format!("Bearer {admin}").as_bytes()),
            "content_type": null, "body_b64": "", "stream": 3,
        });
        assert!(matches!(
            slot.eval_json(cmd.to_string().as_bytes()),
            ParentResponse::Error { message, .. } if message.contains("already in use")
        ));
    }

    #[test]
    fn restart_from_durable_state_and_abort_keep_facet_rows() {
        let mut slot = ParentSlot::new();
        init(&mut slot);
        let admin = "admin-token-0123456789";
        let (_, ns_fx) = http(
            &mut slot,
            "POST",
            "/api/v1/namespaces",
            admin,
            &json!({"apiVersion":"v1","kind":"Namespace","metadata":{"name":"apps"}}),
            0,
        );
        let (_, cm_fx) = http(
            &mut slot,
            "POST",
            "/api/v1/namespaces/apps/configmaps",
            admin,
            &json!({"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"c"},"data":{"k":"v"}}),
            0,
        );
        let ns_row = match &ns_fx.cluster_ops[0] {
            ClusterOp::Put { row } => row.json.clone(),
            ClusterOp::Delete { .. } => panic!(),
        };
        // Restart: the ConfigMap put is still in the outbox (never delivered).
        let cmd = json!({
            "op": "init", "now_ms": 3_000, "tokens_csv": TOKENS, "rv": cm_fx.rv.or(ns_fx.rv),
            "cluster_objects": [ns_row], "supervisor_state": null,
            "facets": [{"ns":"apps","alive":true,"abort_count":0,"objects":[]}],
            "pending_facet_ops": cm_fx.facet_ops,
        });
        let mut slot = ParentSlot::new();
        assert!(matches!(
            slot.eval_json(cmd.to_string().as_bytes()),
            ParentResponse::Ok { .. }
        ));
        let (out, _) = http(
            &mut slot,
            "GET",
            "/api/v1/namespaces/apps/configmaps/c",
            admin,
            &Value::Null,
            0,
        );
        assert!(
            matches!(out, HttpOutcome::Json { status: 200, .. }),
            "{out:?}"
        );

        // abort(): reads fail closed (503) until recover, which keeps the rows.
        let abort = json!({"op":"facet_abort","now_ms":3_000,"ns":"apps"});
        assert!(
            matches!(slot.eval_json(abort.to_string().as_bytes()), ParentResponse::Ok { ref effects, .. } if effects.facet_ops == vec![FacetOp::Abort { ns: "apps".into() }])
        );
        let (out, _) = http(
            &mut slot,
            "GET",
            "/api/v1/namespaces/apps/configmaps/c",
            admin,
            &Value::Null,
            0,
        );
        assert!(
            matches!(out, HttpOutcome::Json { status: 503, .. }),
            "{out:?}"
        );
        let recover = json!({"op":"facet_recover","now_ms":3_000,"ns":"apps"});
        assert!(matches!(
            slot.eval_json(recover.to_string().as_bytes()),
            ParentResponse::Ok { .. }
        ));
        let (out, _) = http(
            &mut slot,
            "GET",
            "/api/v1/namespaces/apps/configmaps/c",
            admin,
            &Value::Null,
            0,
        );
        assert!(
            matches!(out, HttpOutcome::Json { status: 200, .. }),
            "{out:?}"
        );
    }

    #[test]
    fn malformed_commands_are_errors_not_panics() {
        let mut slot = ParentSlot::new();
        for raw in [&b"not json"[..], b"{}", br#"{"op":"tick","now_ms":1}"#] {
            assert!(matches!(slot.eval_json(raw), ParentResponse::Error { .. }));
        }
    }
}
