#![forbid(unsafe_code)]
//! Adapter 2 (Standalone Isolated Runtime) for Coracle.
//!
//! Runs a native Rust Parent Supervisor (`tokio` + `axum` + `cluster.sqlite`)
//! alongside `wasmtime`-sandboxed Child Facets executing the exact same
//! `coracle-wasm` (`wasm32-unknown-unknown`) binary with independent per-facet
//! SQLite files (`facets/<name>.sqlite`).

/// Shared I/O-free REST boundary (also compiled into the Adapter 1 `wasm32` binary).
pub use coracle_api::{auth, patch, wire};

pub mod clock;
pub mod config;
pub mod data_dir_lock;
pub mod kubeconfig;
pub mod server;
pub mod sqlite_store;
pub mod tls;
pub mod wasm_facet;
pub mod watch_bus;

pub use auth::StaticTokenAuthenticator;
pub use clock::{ClockMode, RuntimeClock};
pub use config::StandaloneConfig;
pub use data_dir_lock::DataDirLock;
pub use kubeconfig::{generate_kubeconfig, read_token_source};
pub use server::{start_server, RunningServer, StandaloneRuntime};
pub use sqlite_store::SqliteClusterStore;
pub use tls::TlsMaterial;
pub use wasm_facet::WasmtimeFacetSupervisor;
pub use watch_bus::BroadcastWatchBus;
