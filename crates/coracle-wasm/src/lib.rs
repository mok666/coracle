//! Vendor-neutral `wasm32` guest artifact executing `coracle-core` identically across
//! Adapter 1 (Cloudflare Workers / `workerd` `ctx.facets`) and
//! Adapter 2 (Standalone Isolated Runtime / `wasmtime` Child Facets).
//!
//! Zero cloud SDK dependencies, zero WASI imports, zero OS I/O, and zero `unsafe {}`
//! blocks. `unsafe_code` is denied crate-wide; only the individual `#[no_mangle]` Wasm
//! export symbols carry an item-level `#[allow(unsafe_code)]`.

use coracle_core::{
    check_cas, validate_meta, AdapterProfile, Authorizer, ControlPlane, FieldSelector,
    InMemoryStateStore, InMemoryWatchBus, LabelSelector, ManualClock, SimulatedFacetSupervisor,
};
use coracle_ports::{
    ApiError, AuthzRequest, CallerIdentity, DiscoveryDocument, KubeObject, ObjectList, Pod,
    ResourceKey, ResourceKind, ResourceVersion, RoleBinding, WatchBatch, WatchOptions,
};
use serde::{Deserialize, Serialize};
use std::sync::Mutex;

pub mod parent;

/// Stable ABI version exposed to both `workerd` and `wasmtime` hosts.
pub const CORACLE_WASM_ABI_VERSION: u32 = 1;

/// Returns the guest ABI version.
#[must_use]
pub const fn abi_version() -> u32 {
    CORACLE_WASM_ABI_VERSION
}

/// Request envelope evaluated inside an isolated `wasm32` Child Facet sandbox
/// (shared identically between Cloudflare `ctx.facets` and Standalone `wasmtime`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum FacetEvalRequest {
    /// Validates `ObjectMeta` and optional CAS `expected_rv == current_rv` inside the Wasm sandbox.
    ValidateAndCheckCas {
        object: KubeObject,
        expected_rv: Option<ResourceVersion>,
        current_rv: Option<ResourceVersion>,
    },
    /// Filters a list of objects using `coracle-core` panic-free FieldSelector and LabelSelector.
    FilterObjects {
        objects: Vec<KubeObject>,
        field_selector: Option<String>,
        label_selector: Option<String>,
    },
    /// Evaluates fail-closed `NodeRestriction`/RBAC authorization inside the Wasm sandbox.
    Authorize {
        request: AuthzRequest,
        pods_on_node: Vec<Pod>,
        bindings: Vec<RoleBinding>,
    },
    /// Returns volatile per-instance evaluation counter (proves linear memory reset on `abort()`).
    Stats,
}

/// Response envelope returned from the isolated `wasm32` Child Facet sandbox.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum FacetEvalResponse {
    Ok,
    Filtered { objects: Vec<KubeObject> },
    Stats { abi_version: u32, eval_count: u64 },
    Error { status_code: u16, error: ApiError },
}

/// Evaluates a `FacetEvalRequest` using pure `coracle-core` semantics.
#[must_use]
pub fn eval_facet_request(req: FacetEvalRequest, eval_count: u64) -> FacetEvalResponse {
    match req {
        FacetEvalRequest::ValidateAndCheckCas {
            object,
            expected_rv,
            current_rv,
        } => {
            if let Err(error) = validate_meta(object.kind(), object.meta()) {
                return FacetEvalResponse::Error {
                    status_code: error.status_code(),
                    error,
                };
            }
            match (expected_rv, current_rv) {
                (None, None) => {}
                (Some(exp), Some(cur)) => {
                    if let Err(error) = check_cas(exp, cur) {
                        return FacetEvalResponse::Error {
                            status_code: error.status_code(),
                            error,
                        };
                    }
                }
                // A CAS request with only one side can never be checked: reject it
                // instead of reporting a comparison that never happened as success.
                (Some(_), None) | (None, Some(_)) => {
                    let error = ApiError::Invalid {
                        reason: "CAS requires both expected_rv and current_rv".to_owned(),
                    };
                    return FacetEvalResponse::Error {
                        status_code: error.status_code(),
                        error,
                    };
                }
            }
            FacetEvalResponse::Ok
        }
        FacetEvalRequest::FilterObjects {
            objects,
            field_selector,
            label_selector,
        } => {
            let field_sel = match field_selector.as_deref() {
                Some(raw) => match FieldSelector::parse(raw) {
                    Ok(fs) => Some(fs),
                    Err(error) => {
                        return FacetEvalResponse::Error {
                            status_code: error.status_code(),
                            error,
                        };
                    }
                },
                None => None,
            };
            let label_sel = match label_selector.as_deref() {
                Some(raw) => match LabelSelector::parse(raw) {
                    Ok(ls) => Some(ls),
                    Err(error) => {
                        return FacetEvalResponse::Error {
                            status_code: error.status_code(),
                            error,
                        };
                    }
                },
                None => None,
            };
            let filtered = objects
                .into_iter()
                .filter(|obj| {
                    field_sel.as_ref().is_none_or(|fs| fs.matches(obj))
                        && label_sel.as_ref().is_none_or(|ls| ls.matches(obj))
                })
                .collect();
            FacetEvalResponse::Filtered { objects: filtered }
        }
        FacetEvalRequest::Authorize {
            request,
            pods_on_node,
            bindings,
        } => {
            let authz = Authorizer::new(bindings);
            match authz.authorize(&request, &pods_on_node) {
                Ok(()) => FacetEvalResponse::Ok,
                Err(error) => FacetEvalResponse::Error {
                    status_code: error.status_code(),
                    error,
                },
            }
        }
        FacetEvalRequest::Stats => FacetEvalResponse::Stats {
            abi_version: CORACLE_WASM_ABI_VERSION,
            eval_count,
        },
    }
}

struct GuestMailbox {
    input: Vec<u8>,
    output: Vec<u8>,
    eval_count: u64,
}

impl GuestMailbox {
    const fn new() -> Self {
        Self {
            input: Vec::new(),
            output: Vec::new(),
            eval_count: 0,
        }
    }
}

static GUEST_MAILBOX: Mutex<GuestMailbox> = Mutex::new(GuestMailbox::new());

/// Wasm export: returns ABI version.
#[allow(unsafe_code)] // `#[no_mangle]` Wasm export symbol only.
#[no_mangle]
pub extern "C" fn coracle_abi_version() -> u32 {
    CORACLE_WASM_ABI_VERSION
}

/// Wasm export: clears request and response staging buffers before a new call.
#[allow(unsafe_code)] // `#[no_mangle]` Wasm export symbol only.
#[no_mangle]
pub extern "C" fn coracle_facet_reset() {
    if let Ok(mut guard) = GUEST_MAILBOX.lock() {
        guard.input.clear();
        guard.output.clear();
    }
}

/// Wasm export: appends up to 8 little-endian bytes into the guest request buffer.
/// Zero raw pointer dereferences — 100% memory-safe inside isolated Wasm linear memory.
#[allow(unsafe_code)] // `#[no_mangle]` Wasm export symbol only.
#[no_mangle]
pub extern "C" fn coracle_facet_push_chunk(chunk: u64, byte_len: u32) {
    let take = (byte_len as usize).min(8);
    let bytes = chunk.to_le_bytes();
    if let Ok(mut guard) = GUEST_MAILBOX.lock() {
        guard.input.extend_from_slice(&bytes[..take]);
    }
}

/// Wasm export: evaluates the staged JSON `FacetEvalRequest` through `coracle-core`,
/// stages the JSON `FacetEvalResponse`, and returns its byte length.
#[allow(unsafe_code)] // `#[no_mangle]` Wasm export symbol only.
#[no_mangle]
pub extern "C" fn coracle_facet_eval() -> u32 {
    let Ok(mut guard) = GUEST_MAILBOX.lock() else {
        return 0;
    };
    guard.eval_count = guard.eval_count.saturating_add(1);
    let count = guard.eval_count;

    let resp = match serde_json::from_slice::<FacetEvalRequest>(&guard.input) {
        Ok(req) => eval_facet_request(req, count),
        Err(err) => {
            let api_err = ApiError::Invalid {
                reason: format!("invalid facet eval json: {err}"),
            };
            FacetEvalResponse::Error {
                status_code: api_err.status_code(),
                error: api_err,
            }
        }
    };

    guard.output = serde_json::to_vec(&resp).unwrap_or_else(|_| {
        br#"{"status":"error","status_code":500,"error":{"Invalid":{"reason":"serialization failed"}}}"#
            .to_vec()
    });
    u32::try_from(guard.output.len()).unwrap_or(0)
}

/// Wasm export: reads up to 8 little-endian bytes from the staged response buffer at `offset`.
#[allow(unsafe_code)] // `#[no_mangle]` Wasm export symbol only.
#[no_mangle]
pub extern "C" fn coracle_facet_read_chunk(offset: u32) -> u64 {
    let Ok(guard) = GUEST_MAILBOX.lock() else {
        return 0;
    };
    let start = offset as usize;
    if start >= guard.output.len() {
        return 0;
    }
    let mut buf = [0u8; 8];
    let slice = &guard.output[start..];
    let take = slice.len().min(8);
    buf[..take].copy_from_slice(&slice[..take]);
    u64::from_le_bytes(buf)
}

static PARENT_SLOT: Mutex<parent::ParentSlot> = Mutex::new(parent::ParentSlot::new());

/// Wasm export (Adapter 1 Cluster DO): evaluates the staged JSON
/// `parent::ParentCommand` in the Parent Supervisor runtime, stages the JSON
/// `parent::ParentResponse`, and returns its byte length. Uses the same chunked mailbox
/// as `coracle_facet_eval` (zero raw pointer dereferences).
#[allow(unsafe_code)] // `#[no_mangle]` Wasm export symbol only.
#[no_mangle]
pub extern "C" fn coracle_parent_eval() -> u32 {
    let Ok(mut mailbox) = GUEST_MAILBOX.lock() else {
        return 0;
    };
    let Ok(mut slot) = PARENT_SLOT.lock() else {
        return 0;
    };
    let resp = slot.eval_json(&mailbox.input);
    mailbox.output = serde_json::to_vec(&resp).unwrap_or_else(|_| {
        br#"{"status":"error","status_code":500,"message":"serialization failed"}"#.to_vec()
    });
    u32::try_from(mailbox.output.len()).unwrap_or(0)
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
    Discovery {
        document: DiscoveryDocument,
    },
    /// Boxed to keep the envelope small; serializes exactly like an inline object.
    Object {
        object: Box<KubeObject>,
    },
    List {
        list: ObjectList,
    },
    Deleted {
        rv: ResourceVersion,
    },
    Watch {
        batch: WatchBatch,
    },
    Error {
        status_code: u16,
        error: ApiError,
    },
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
                Ok(object) => GuestResponse::Object {
                    object: Box::new(object),
                },
                Err(error) => GuestResponse::Error {
                    status_code: error.status_code(),
                    error,
                },
            },
            GuestCommand::Get { caller, key } => match self.cp.get(&caller, &key) {
                Ok(object) => GuestResponse::Object {
                    object: Box::new(object),
                },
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
                Ok(object) => GuestResponse::Object {
                    object: Box::new(object),
                },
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
    fn partial_cas_inputs_are_rejected_not_silently_ok() {
        let cm = KubeObject::ConfigMap(coracle_ports::ConfigMap {
            meta: coracle_ports::ObjectMeta::new("c", Some("default".to_owned())),
            data: std::collections::BTreeMap::new(),
        });
        let rv = ResourceVersion::new;
        let eval = |expected_rv, current_rv| {
            eval_facet_request(
                FacetEvalRequest::ValidateAndCheckCas {
                    object: cm.clone(),
                    expected_rv,
                    current_rv,
                },
                1,
            )
        };
        assert_eq!(eval(None, None), FacetEvalResponse::Ok);
        assert_eq!(eval(Some(rv(3)), Some(rv(3))), FacetEvalResponse::Ok);
        assert!(matches!(
            eval(Some(rv(3)), Some(rv(4))),
            FacetEvalResponse::Error {
                status_code: 409,
                ..
            }
        ));
        for (e, c) in [(Some(rv(3)), None), (None, Some(rv(3)))] {
            assert!(matches!(
                eval(e, c),
                FacetEvalResponse::Error {
                    status_code: 422,
                    ..
                }
            ));
        }
    }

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

    #[test]
    fn wasm_facet_mailbox_roundtrip_stats() {
        coracle_facet_reset();
        let req = br#"{"op":"stats"}"#;
        for chunk in req.chunks(8) {
            let mut arr = [0u8; 8];
            arr[..chunk.len()].copy_from_slice(chunk);
            let len_u32 = u32::try_from(chunk.len()).unwrap_or(0);
            coracle_facet_push_chunk(u64::from_le_bytes(arr), len_u32);
        }
        let out_len = coracle_facet_eval() as usize;
        assert!(out_len > 0);
        let mut out = Vec::with_capacity(out_len);
        let mut offset = 0usize;
        while offset < out_len {
            let off_u32 = u32::try_from(offset).unwrap_or(0);
            let bytes = coracle_facet_read_chunk(off_u32).to_le_bytes();
            let take = (out_len - offset).min(8);
            out.extend_from_slice(&bytes[..take]);
            offset += take;
        }
        let parsed: Result<FacetEvalResponse, _> = serde_json::from_slice(&out);
        assert!(matches!(
            parsed,
            Ok(FacetEvalResponse::Stats {
                abi_version: CORACLE_WASM_ABI_VERSION,
                eval_count
            }) if eval_count >= 1
        ));
    }
}
