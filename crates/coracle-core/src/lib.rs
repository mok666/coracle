#![forbid(unsafe_code)]
//! Pure Rust functional core for Coracle (zero I/O, dual-compiled for native and wasm32-unknown-unknown).

pub mod authz;
pub mod control_plane;
pub mod lease;
pub mod memory;
pub mod meta;
pub mod selector;

#[cfg(kani)]
mod kani_proofs;

pub use authz::Authorizer;
pub use control_plane::ControlPlane;
pub use lease::{compute_lease_expiry, is_lease_valid};
pub use memory::{
    AdapterProfile, InMemoryStateStore, InMemoryWatchBus, ManualClock, SimulatedFacetSupervisor,
};
pub use meta::{check_cas, validate_meta};
pub use selector::{FieldRequirement, FieldSelector, LabelRequirement, LabelSelector};
