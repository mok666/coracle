#![forbid(unsafe_code)]
//! I/O-free Kubernetes REST boundary shared by both Coracle adapters.
//!
//! Adapter 1 (Cloudflare Workers + Durable Objects + `ctx.facets`, inside the
//! `coracle-wasm` `wasm32` binary) and Adapter 2 (Standalone `coracle-local`, natively)
//! route, authenticate, decode, patch and encode every Kubernetes request through this
//! crate, so both adapters answer the same request with the same status code and body
//! (Plan 0001 Scenario 6, Invariant P7).
//!
//! The crate performs no I/O: no clock, no sockets, no filesystem. Transport (HTTP
//! servers, chunked Watch streaming, TLS) stays in the adapters.

pub mod auth;
pub mod http;
pub mod patch;
pub mod watch_history;
pub mod wire;

pub use auth::{identity_for, AuthConfigError, StaticToken, StaticTokenAuthenticator};
pub use http::{dispatch, ApiOutcome, ApiRequest, WatchStart, WatchStream};
pub use watch_history::BoundedWatchHistory;
