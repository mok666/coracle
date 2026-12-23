use core::fmt;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

use crate::error::ApiError;

/// Strictly monotonic cluster-wide resourceVersion (Invariant P1).
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub struct ResourceVersion(pub u64);

impl ResourceVersion {
    pub const ZERO: Self = Self(0);

    #[must_use]
    pub const fn new(value: u64) -> Self {
        Self(value)
    }

    #[must_use]
    pub const fn value(self) -> u64 {
        self.0
    }

    /// Checked strict increment preventing silent integer overflow (Invariants P1 & P6).
    pub fn checked_next(self) -> Result<Self, ApiError> {
        self.0
            .checked_add(1)
            .map(Self)
            .ok_or_else(|| ApiError::Overflow {
                context: "resourceVersion overflow".to_owned(),
            })
    }
}

/// Minimal Kubernetes Phase 1 MVP resource kinds (Plan 0001).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ResourceKind {
    Namespace,
    Node,
    Lease,
    Pod,
    Event,
    ConfigMap,
    Secret,
    Service,
    ServiceAccount,
    /// `storage.k8s.io/v1` CSINode: one per Node, written by that Node's kubelet at
    /// startup (the kubelet exits if it cannot initialize it).
    CsiNode,
}

impl ResourceKind {
    /// Returns `true` for resources owned by the Parent Cluster Supervisor.
    #[must_use]
    pub const fn is_cluster_scoped(self) -> bool {
        matches!(
            self,
            Self::Namespace | Self::Node | Self::Lease | Self::CsiNode
        )
    }
}

/// Isolation boundary identifier shared symmetrically by Cloudflare `ctx.facets`
/// and Standalone `wasmtime` Child Facets.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum FacetId {
    /// Parent Supervisor cluster-scoped SQLite (`Nodes`, `Leases`, `Namespaces`, global RV).
    Cluster,
    /// Isolated namespace-scoped Child Facet (`Pods`, `ConfigMaps`, `Secrets`, `Services`, `ServiceAccounts`, `Events`).
    Namespace(String),
}

/// Canonical unique key for any Kubernetes object in Coracle.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ResourceKey {
    pub kind: ResourceKind,
    pub namespace: Option<String>,
    pub name: String,
}

impl ResourceKey {
    #[must_use]
    pub fn cluster(kind: ResourceKind, name: impl Into<String>) -> Self {
        Self {
            kind,
            namespace: None,
            name: name.into(),
        }
    }

    #[must_use]
    pub fn namespaced(
        kind: ResourceKind,
        namespace: impl Into<String>,
        name: impl Into<String>,
    ) -> Self {
        Self {
            kind,
            namespace: Some(namespace.into()),
            name: name.into(),
        }
    }

    /// Maps this resource key to its owning Supervisor (`Cluster`) or Child Facet (`Namespace`).
    #[must_use]
    pub fn facet_id(&self) -> FacetId {
        if self.kind.is_cluster_scoped() {
            FacetId::Cluster
        } else {
            FacetId::Namespace(
                self.namespace
                    .clone()
                    .unwrap_or_else(|| "default".to_owned()),
            )
        }
    }
}

/// Standard Kubernetes ObjectMeta fields required for Phase 1 MVP.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObjectMeta {
    pub name: String,
    pub namespace: Option<String>,
    pub uid: String,
    pub resource_version: ResourceVersion,
    pub labels: BTreeMap<String, String>,
    pub deletion_timestamp: Option<u64>,
    pub finalizers: Vec<String>,
}

impl ObjectMeta {
    #[must_use]
    pub fn new(name: impl Into<String>, namespace: Option<String>) -> Self {
        Self {
            name: name.into(),
            namespace,
            uid: String::new(),
            resource_version: ResourceVersion::ZERO,
            labels: BTreeMap::new(),
            deletion_timestamp: None,
            finalizers: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeCondition {
    pub condition_type: String,
    pub status: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Node {
    pub meta: ObjectMeta,
    pub ready: bool,
    pub conditions: Vec<NodeCondition>,
    /// The wire-format `status` (JSON) last reported by the kubelet, *without* the
    /// core-owned `conditions`: `capacity`, `allocatable`, `addresses`, `nodeInfo`, ...
    /// The kubelet admits Pods against the `allocatable` it reads back from the API
    /// server, so dropping it would make every Pod fail admission (`OutOfpods`).
    #[serde(default)]
    pub wire_status_json: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Lease {
    pub meta: ObjectMeta,
    pub holder_identity: String,
    pub renew_time_ms: u64,
    pub lease_duration_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Namespace {
    pub meta: ObjectMeta,
    pub phase: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum PodPhase {
    Pending,
    Running,
    Succeeded,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct PodSpec {
    pub node_name: Option<String>,
    pub service_account_name: String,
    pub referenced_secrets: Vec<String>,
    pub referenced_config_maps: Vec<String>,
    pub containers: Vec<String>,
    /// The complete wire-format `spec` (JSON) as last written by the client: container
    /// images, commands, ports, probes, resources, volumes, etc. Adapters re-encode from
    /// it so the Pod round-trips losslessly to a real kubelet. The typed fields above stay
    /// authoritative for the core (scheduling, `NodeRestriction`); `nodeName` in
    /// particular is always taken from `node_name`, never from this document.
    #[serde(default)]
    pub wire_spec_json: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pod {
    pub meta: ObjectMeta,
    pub spec: PodSpec,
    pub phase: PodPhase,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigMap {
    pub meta: ObjectMeta,
    pub data: BTreeMap<String, String>,
}

/// Redacted container for Kubernetes Secret payloads (Invariant P6).
///
/// Both `Debug` and `Display` strictly suppress raw secret values to guarantee
/// zero accidental leakage in logs, errors, traces, or Watch bookmarks.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretData {
    entries: BTreeMap<String, Vec<u8>>,
}

impl SecretData {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, key: impl Into<String>, value: Vec<u8>) {
        self.entries.insert(key.into(), value);
    }

    #[must_use]
    pub fn get(&self, key: &str) -> Option<&[u8]> {
        self.entries.get(key).map(Vec::as_slice)
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn keys(&self) -> impl Iterator<Item = &str> {
        self.entries.keys().map(String::as_str)
    }
}

impl fmt::Debug for SecretData {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SecretData(<redacted: {} keys>)", self.entries.len())
    }
}

impl fmt::Display for SecretData {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "<redacted: {} keys>", self.entries.len())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Secret {
    pub meta: ObjectMeta,
    pub data: SecretData,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Service {
    pub meta: ObjectMeta,
    pub cluster_ip: String,
    pub ports: Vec<u16>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceAccount {
    pub meta: ObjectMeta,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Event {
    pub meta: ObjectMeta,
    pub involved_kind: ResourceKind,
    pub involved_name: String,
    pub reason: String,
    pub message: String,
}

/// `storage.k8s.io/v1` CSINode. The spec (`drivers`) is kept verbatim as JSON so it
/// round-trips losslessly; the control plane only needs its identity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CsiNode {
    pub meta: ObjectMeta,
    #[serde(default)]
    pub spec_json: String,
    /// `metadata.annotations`: the kubelet records its CSI migration state there
    /// (`storage.alpha.kubernetes.io/migrated-plugins`) and compares it on every start.
    #[serde(default)]
    pub annotations: BTreeMap<String, String>,
}

/// Unified typed envelope for Kubernetes MVP objects stored across Parent Supervisor & Child Facets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum KubeObject {
    Namespace(Namespace),
    Node(Node),
    Lease(Lease),
    Pod(Pod),
    ConfigMap(ConfigMap),
    Secret(Secret),
    Service(Service),
    ServiceAccount(ServiceAccount),
    Event(Event),
    CsiNode(CsiNode),
}

impl KubeObject {
    #[must_use]
    pub const fn kind(&self) -> ResourceKind {
        match self {
            Self::Namespace(_) => ResourceKind::Namespace,
            Self::Node(_) => ResourceKind::Node,
            Self::Lease(_) => ResourceKind::Lease,
            Self::Pod(_) => ResourceKind::Pod,
            Self::ConfigMap(_) => ResourceKind::ConfigMap,
            Self::Secret(_) => ResourceKind::Secret,
            Self::Service(_) => ResourceKind::Service,
            Self::ServiceAccount(_) => ResourceKind::ServiceAccount,
            Self::Event(_) => ResourceKind::Event,
            Self::CsiNode(_) => ResourceKind::CsiNode,
        }
    }

    #[must_use]
    pub const fn meta(&self) -> &ObjectMeta {
        match self {
            Self::Namespace(v) => &v.meta,
            Self::Node(v) => &v.meta,
            Self::Lease(v) => &v.meta,
            Self::Pod(v) => &v.meta,
            Self::ConfigMap(v) => &v.meta,
            Self::Secret(v) => &v.meta,
            Self::Service(v) => &v.meta,
            Self::ServiceAccount(v) => &v.meta,
            Self::Event(v) => &v.meta,
            Self::CsiNode(v) => &v.meta,
        }
    }

    #[must_use]
    pub fn meta_mut(&mut self) -> &mut ObjectMeta {
        match self {
            Self::Namespace(v) => &mut v.meta,
            Self::Node(v) => &mut v.meta,
            Self::Lease(v) => &mut v.meta,
            Self::Pod(v) => &mut v.meta,
            Self::ConfigMap(v) => &mut v.meta,
            Self::Secret(v) => &mut v.meta,
            Self::Service(v) => &mut v.meta,
            Self::ServiceAccount(v) => &mut v.meta,
            Self::Event(v) => &mut v.meta,
            Self::CsiNode(v) => &mut v.meta,
        }
    }

    #[must_use]
    pub fn key(&self) -> ResourceKey {
        let m = self.meta();
        ResourceKey {
            kind: self.kind(),
            namespace: m.namespace.clone(),
            name: m.name.clone(),
        }
    }
}

/// Minimal Kubernetes API discovery payload returned to `kubelet` and `kubectl`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveryDocument {
    pub server_version: String,
    pub api_versions: Vec<String>,
    pub groups: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum WatchEventKind {
    Added,
    Modified,
    Deleted,
    Bookmark,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WatchEvent {
    pub kind: WatchEventKind,
    pub resource_version: ResourceVersion,
    pub resource_kind: ResourceKind,
    pub namespace: Option<String>,
    /// Always `None` for `WatchEventKind::Bookmark` (Invariant P6: zero Secret leakage).
    pub object: Option<KubeObject>,
    /// Object state immediately before this event (`None` for `Added` / `Bookmark`).
    ///
    /// Selector-filtered Watch streams compare both states so that leaving the
    /// selected set is delivered as `Deleted` and entering it as `Added` (P2).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prev_object: Option<KubeObject>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WatchOptions {
    pub kind: ResourceKind,
    pub namespace: Option<String>,
    pub from_rv: ResourceVersion,
    pub field_selector: Option<String>,
    pub label_selector: Option<String>,
    pub allow_bookmarks: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WatchBatch {
    pub events: Vec<WatchEvent>,
    pub latest_rv: ResourceVersion,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObjectList {
    pub items: Vec<KubeObject>,
    pub resource_version: ResourceVersion,
}
