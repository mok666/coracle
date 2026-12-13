#![forbid(unsafe_code)]
//! Hexagonal port traits and zero-I/O Kubernetes domain models for Coracle.
//!
//! This crate has zero OS, network, clock, or cloud SDK dependencies and compiles
//! cleanly to both native targets and `wasm32-unknown-unknown` (Invariant P7).

pub mod auth;
pub mod error;
pub mod ports;
pub mod types;

pub use auth::{AuthzRequest, CallerIdentity, RbacRule, RoleBinding, Verb};
pub use error::ApiError;
pub use ports::{
    AuthnPort, ClockPort, FacetIntent, FacetSupervisorPort, StateStorePort, SupervisorState,
    WatchBusPort,
};
pub use types::{
    ConfigMap, CsiNode, DiscoveryDocument, Event, FacetId, KubeObject, Lease, Namespace, Node,
    NodeCondition, ObjectList, ObjectMeta, Pod, PodPhase, PodSpec, ResourceKey, ResourceKind,
    ResourceVersion, Secret, SecretData, Service, ServiceAccount, WatchBatch, WatchEvent,
    WatchEventKind, WatchOptions,
};
