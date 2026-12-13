#![forbid(unsafe_code)]
//! Vendor-neutral `wasm32` guest artifact executing `coracle-core` identically across
//! Adapter 1 (Cloudflare Workers / `workerd` `ctx.facets`) and
//! Adapter 2 (Standalone Isolated Runtime / `wasmtime` Child Facets).
//!
//! Zero cloud SDK dependencies, zero OS I/O, `#![forbid(unsafe_code)]`.

use coracle_core::{
    AdapterProfile, ControlPlane, InMemoryStateStore, InMemoryWatchBus, ManualClock,
    SimulatedFacetSupervisor,
};
use coracle_ports::{
    ApiError, CallerIdentity, DiscoveryDocument, KubeObject, ObjectList, ResourceKey, ResourceKind,
    ResourceVersion, WatchBatch, WatchOptions,
};
use serde::{Deserialize, Serialize};

/// Stable ABI version exposed to both `workerd` and `wasmtime` hosts.
pub const CORACLE_WASM_ABI_VERSION: u32 = 1;

/// Returns the guest ABI version without unsafe code.
#[must_use]
pub const fn abi_version() -> u32 {
    CORACLE_WASM_ABI_VERSION
}

/// JSON command envelope processed identically by Cloudflare `workerd` and Standalone `wasmtime`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum GuestCommand {
    Discovery {
        caller: CallerIdentity,
    },
    Create {
        caller: CallerIdentity,
        object: KubeObject,
    },
    Get {
        caller: CallerIdentity,
        key: ResourceKey,
    },
    List {
        caller: CallerIdentity,
        kind: ResourceKind,
        namespace: Option<String>,
        field_selector: Option<String>,
        label_selector: Option<String>,
    },
    UpdateCas {
        caller: CallerIdentity,
        object: KubeObject,
        expected_rv: ResourceVersion,
    },
    DeletePod {
        caller: CallerIdentity,
        namespace: String,
        name: String,
    },
    Watch {
        caller: CallerIdentity,
        options: WatchOptions,
    },
}

/// JSON response envelope returned by the `wasm32` guest to the host adapter.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum GuestResponse {
    Discovery { document: DiscoveryDocument },
    Object { object: KubeObject },
    List { list: ObjectList },
    Deleted { rv: ResourceVersion },
    Watch { batch: WatchBatch },
    Error { status_code: u16, error: ApiError },
}

/// Host-agnostic Wasm guest runtime wrapping `coracle-core`.
#[derive(Debug)]
pub struct WasmGuestRuntime {
    cp: ControlPlane<InMemoryStateStore, InMemoryWatchBus, ManualClock, SimulatedFacetSupervisor>,
}

impl WasmGuestRuntime {
    #[must_use]
    pub fn new(profile: AdapterProfile, initial_time_ms: u64) -> Self {
        Self {
            cp: ControlPlane::new(
                InMemoryStateStore::new(),
                InMemoryWatchBus::new(),
                ManualClock::new(initial_time_ms),
                SimulatedFacetSupervisor::new(profile),
                Vec::new(),
            ),
        }
    }

    /// Dispatches a strongly-typed guest command through `coracle-core`.
    #[must_use]
    pub fn handle(&mut self, cmd: GuestCommand) -> GuestResponse {
        match cmd {
            GuestCommand::Discovery { caller } => match self.cp.discovery(&caller) {
                Ok(document) => GuestResponse::Discovery { document },
                Err(error) => GuestResponse::Error {
                    status_code: error.status_code(),
                    error,
                },
            },
            GuestCommand::Create { caller, object } => match self.cp.create(&caller, object) {
                Ok(object) => GuestResponse::Object { object },
                Err(error) => GuestResponse::Error {
                    status_code: error.status_code(),
                    error,
                },
            },
            GuestCommand::Get { caller, key } => match self.cp.get(&caller, &key) {
                Ok(object) => GuestResponse::Object { object },
                Err(error) => GuestResponse::Error {
                    status_code: error.status_code(),
                    error,
                },
            },
            GuestCommand::List {
                caller,
                kind,
                namespace,
                field_selector,
                label_selector,
            } => match self.cp.list(
                &caller,
                kind,
                namespace.as_deref(),
                field_selector.as_deref(),
                label_selector.as_deref(),
            ) {
                Ok(list) => GuestResponse::List { list },
                Err(error) => GuestResponse::Error {
                    status_code: error.status_code(),
                    error,
                },
            },
            GuestCommand::UpdateCas {
                caller,
                object,
                expected_rv,
            } => match self.cp.update_cas(&caller, object, expected_rv) {
                Ok(object) => GuestResponse::Object { object },
                Err(error) => GuestResponse::Error {
                    status_code: error.status_code(),
                    error,
                },
            },
            GuestCommand::DeletePod {
                caller,
                namespace,
                name,
            } => match self.cp.delete_pod(&caller, &namespace, &name) {
                Ok(rv) => GuestResponse::Deleted { rv },
                Err(error) => GuestResponse::Error {
                    status_code: error.status_code(),
                    error,
                },
            },
            GuestCommand::Watch { caller, options } => match self.cp.watch(&caller, &options) {
                Ok(batch) => GuestResponse::Watch { batch },
                Err(error) => GuestResponse::Error {
                    status_code: error.status_code(),
                    error,
                },
            },
        }
    }

    /// Panic-free JSON boundary entry point for `workerd` and `wasmtime` hosts.
    #[must_use]
    pub fn handle_json(&mut self, input: &str) -> String {
        let resp = match serde_json::from_str::<GuestCommand>(input) {
            Ok(cmd) => self.handle(cmd),
            Err(err) => {
                let api_err = ApiError::Invalid {
                    reason: format!("invalid guest command json: {err}"),
                };
                GuestResponse::Error {
                    status_code: api_err.status_code(),
                    error: api_err,
                }
            }
        };
        serde_json::to_string(&resp).unwrap_or_else(|_| {
            r#"{"status":"error","status_code":500,"error":{"Invalid":{"reason":"serialization failed"}}}"#
                .to_owned()
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wasm_guest_discovery_and_fail_closed_anonymous() {
        let mut guest = WasmGuestRuntime::new(AdapterProfile::StandaloneWasmtime, 100);
        let resp = guest.handle(GuestCommand::Discovery {
            caller: CallerIdentity::Anonymous,
        });
        assert!(matches!(
            resp,
            GuestResponse::Error {
                status_code: 403,
                ..
            }
        ));

        let ok = guest.handle(GuestCommand::Discovery {
            caller: CallerIdentity::Node("edge-1".to_owned()),
        });
        assert!(matches!(ok, GuestResponse::Discovery { .. }));
    }
}
