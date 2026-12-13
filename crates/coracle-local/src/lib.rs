#![forbid(unsafe_code)]
//! Adapter 2 (Standalone Isolated Runtime) for Coracle.
//!
//! Runs a native Rust Parent Supervisor (`tokio` + `axum` + `cluster.sqlite`)
//! alongside `wasmtime`-sandboxed Child Facets executing the exact same
//! `coracle-wasm` (`wasm32-unknown-unknown`) binary with independent per-facet
//! SQLite files (`facets/<name>.sqlite`).

pub mod config;
pub mod kubeconfig;
pub mod server;
pub mod sqlite_store;
pub mod wasm_facet;
pub mod watch_bus;

pub use config::StandaloneConfig;
pub use kubeconfig::generate_kubeconfig;
pub use server::{start_server, RunningServer, StandaloneRuntime};
pub use sqlite_store::SqliteClusterStore;
pub use wasm_facet::WasmtimeFacetSupervisor;
pub use watch_bus::BroadcastWatchBus;
