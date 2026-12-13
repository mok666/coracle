use coracle_ports::RoleBinding;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::time::Duration;

use crate::auth::StaticTokenAuthenticator;
use crate::clock::ClockMode;
use crate::tls::TlsMaterial;
use crate::watch_bus::{
    DEFAULT_WATCH_BROADCAST_CAPACITY, DEFAULT_WATCH_HISTORY_BYTE_LIMIT, DEFAULT_WATCH_HISTORY_LIMIT,
};

/// Default maximum request body (Kubernetes API server uses 3 MiB).
pub const DEFAULT_MAX_REQUEST_BODY_BYTES: usize = 3 * 1024 * 1024;

/// Runtime configuration for Adapter 2 (Standalone Isolated Runtime).
#[derive(Debug, Clone)]
pub struct StandaloneConfig {
    /// Directory containing `cluster.sqlite` and `facets/ns-<name>.sqlite`.
    pub data_dir: PathBuf,
    /// Path to compiled `coracle_wasm.wasm` (`wasm32-unknown-unknown`) binary.
    pub wasm_module_path: PathBuf,
    /// Per-invocation CPU fuel budget enforced on every `wasmtime::Store`.
    pub facet_fuel_limit: u64,
    /// Local TCP bind address for the Kubernetes HTTP/Watch API server.
    pub bind_addr: SocketAddr,
    /// Optional RBAC RoleBindings enforced alongside `NodeRestriction`.
    pub role_bindings: Vec<RoleBinding>,
    /// Bearer-token authenticator (no built-in credentials; empty denies everyone).
    pub authenticator: StaticTokenAuthenticator,
    /// Wall clock in production; deterministic manual clock only for tests.
    pub clock: ClockMode,
    /// Period of the background controllers (scheduler, lease and facet reconcilers).
    /// `None` disables them (deterministic tests drive the core directly).
    pub controller_interval: Option<Duration>,
    /// Number of Watch events retained for resume before compaction (`410 Gone`).
    pub watch_history_limit: usize,
    /// Upper bound on the estimated bytes retained in the Watch history (older events are
    /// compacted; resumers below the horizon get `410 Gone`).
    pub watch_history_byte_limit: usize,
    /// Live Watch fan-out buffer per subscriber before `Lagged` recovery kicks in.
    pub watch_broadcast_capacity: usize,
    /// Maximum accepted request body size; larger bodies receive `413`.
    pub max_request_body_bytes: usize,
    /// TLS endpoint material. `None` serves plain HTTP, which is accepted **only on a
    /// loopback bind address** (bearer tokens never cross a network in cleartext).
    pub tls: Option<TlsMaterial>,
    /// When `tls` is `None`, `Some(extra_sans)` makes `start_server` mint (or reuse) a
    /// private CA and server certificate under `<data-dir>/tls/` — *after* it has taken
    /// the data-directory lock. The certificate covers `localhost`, the loopback
    /// addresses, the bind IP and every extra SAN.
    pub self_signed_tls: Option<Vec<String>>,
}

impl StandaloneConfig {
    /// Production defaults: wall clock, background controllers every second.
    #[must_use]
    pub fn new(data_dir: PathBuf, authenticator: StaticTokenAuthenticator) -> Self {
        Self {
            data_dir,
            wasm_module_path: Self::default_wasm_path(),
            facet_fuel_limit: 50_000_000,
            bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 6443),
            role_bindings: Vec::new(),
            authenticator,
            clock: ClockMode::System,
            controller_interval: Some(Duration::from_secs(1)),
            watch_history_limit: DEFAULT_WATCH_HISTORY_LIMIT,
            watch_history_byte_limit: DEFAULT_WATCH_HISTORY_BYTE_LIMIT,
            watch_broadcast_capacity: DEFAULT_WATCH_BROADCAST_CAPACITY,
            max_request_body_bytes: DEFAULT_MAX_REQUEST_BODY_BYTES,
            tls: None,
            self_signed_tls: None,
        }
    }

    /// Locates the workspace's release `coracle_wasm.wasm` binary by default.
    #[must_use]
    pub fn default_wasm_path() -> PathBuf {
        let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        manifest_dir
            .join("..")
            .join("..")
            .join("target")
            .join("wasm32-unknown-unknown")
            .join("release")
            .join("coracle_wasm.wasm")
    }
}
