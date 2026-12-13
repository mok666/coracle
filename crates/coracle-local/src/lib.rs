#![forbid(unsafe_code)]
//! Adapter 2 (Standalone Isolated Runtime) for Coracle.
//!
//! Runs a native Rust Parent Supervisor (`tokio` + `axum` + `cluster.sqlite`)
//! alongside `wasmtime`-sandboxed Child Facets executing the exact same
//! `coracle-wasm` (`wasm32-unknown-unknown`) binary with independent per-facet
//! SQLite files (`facets/<name>.sqlite`).
