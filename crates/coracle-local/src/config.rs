use coracle_ports::RoleBinding;
use std::net::SocketAddr;
use std::path::PathBuf;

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
    /// Initial deterministic clock timestamp in epoch milliseconds.
    pub initial_time_ms: u64,
}

impl StandaloneConfig {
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
