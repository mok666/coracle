use coracle_ports::{
    ApiError, FacetId, FacetSupervisorPort, KubeObject, ResourceKey, ResourceKind,
};
use coracle_wasm::{FacetEvalRequest, FacetEvalResponse, CORACLE_WASM_ABI_VERSION};
use core::fmt;
use rusqlite::{params, Connection, OptionalExtension};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::data_dir_lock::DataDirLock;
use wasmtime::{Config, Engine, Instance, Linker, Module, Store, TypedFunc};

/// Fuel granted to the startup ABI probe (independent of the per-request limit).
const ABI_PROBE_FUEL: u64 = 50_000_000;

struct WasmFacetInstance {
    store: Store<()>,
    abi_fn: TypedFunc<(), u32>,
    reset_fn: TypedFunc<(), ()>,
    push_fn: TypedFunc<(u64, u32), ()>,
    eval_fn: TypedFunc<(), u32>,
    read_fn: TypedFunc<u32, u64>,
}

impl fmt::Debug for WasmFacetInstance {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WasmFacetInstance").finish_non_exhaustive()
    }
}

impl WasmFacetInstance {
    fn instantiate(engine: &Engine, module: &Module, fuel_limit: u64) -> Result<Self, ApiError> {
        let mut store = Store::new(engine, ());
        store.set_fuel(fuel_limit).map_err(|e| ApiError::Invalid {
            reason: format!("failed to set wasmtime fuel: {e}"),
        })?;

        // Zero host imports — mathematically enforces zero OS I/O inside Child Facets.
        let linker = Linker::new(engine);
        let instance: Instance =
            linker
                .instantiate(&mut store, module)
                .map_err(|e| ApiError::Invalid {
                    reason: format!("failed to instantiate coracle_wasm.wasm: {e}"),
                })?;

        let abi_fn = instance
            .get_typed_func::<(), u32>(&mut store, "coracle_abi_version")
            .map_err(|e| ApiError::Invalid {
                reason: format!("missing coracle_abi_version export: {e}"),
            })?;
        let reset_fn = instance
            .get_typed_func::<(), ()>(&mut store, "coracle_facet_reset")
            .map_err(|e| ApiError::Invalid {
                reason: format!("missing coracle_facet_reset export: {e}"),
            })?;
        let push_fn = instance
            .get_typed_func::<(u64, u32), ()>(&mut store, "coracle_facet_push_chunk")
            .map_err(|e| ApiError::Invalid {
                reason: format!("missing coracle_facet_push_chunk export: {e}"),
            })?;
        let eval_fn = instance
            .get_typed_func::<(), u32>(&mut store, "coracle_facet_eval")
            .map_err(|e| ApiError::Invalid {
                reason: format!("missing coracle_facet_eval export: {e}"),
            })?;
        let read_fn = instance
            .get_typed_func::<u32, u64>(&mut store, "coracle_facet_read_chunk")
            .map_err(|e| ApiError::Invalid {
                reason: format!("missing coracle_facet_read_chunk export: {e}"),
            })?;

        Ok(Self {
            store,
            abi_fn,
            reset_fn,
            push_fn,
            eval_fn,
            read_fn,
        })
    }

    fn abi_version(&mut self) -> Result<u32, ApiError> {
        self.abi_fn
            .call(&mut self.store, ())
            .map_err(|e| ApiError::Invalid {
                reason: format!("wasmtime coracle_abi_version trapped: {e}"),
            })
    }

    fn eval(
        &mut self,
        req: &FacetEvalRequest,
        fuel_limit: u64,
    ) -> Result<FacetEvalResponse, ApiError> {
        self.store
            .set_fuel(fuel_limit)
            .map_err(|e| ApiError::Invalid {
                reason: format!("failed to refill wasmtime fuel: {e}"),
            })?;

        let payload = serde_json::to_vec(req).map_err(|e| ApiError::Invalid {
            reason: format!("failed to encode FacetEvalRequest: {e}"),
        })?;

        self.reset_fn
            .call(&mut self.store, ())
            .map_err(|e| ApiError::Invalid {
                reason: format!("wasmtime coracle_facet_reset trapped: {e}"),
            })?;

        for chunk in payload.chunks(8) {
            let mut arr = [0u8; 8];
            arr[..chunk.len()].copy_from_slice(chunk);
            let len_u32 = u32::try_from(chunk.len()).map_err(|_| ApiError::Overflow {
                context: "chunk len overflow".to_owned(),
            })?;
            self.push_fn
                .call(&mut self.store, (u64::from_le_bytes(arr), len_u32))
                .map_err(|e| ApiError::Invalid {
                    reason: format!("wasmtime push_chunk trapped: {e}"),
                })?;
        }

        let out_len = self
            .eval_fn
            .call(&mut self.store, ())
            .map_err(|e| ApiError::Invalid {
                reason: format!("wasmtime coracle_facet_eval trapped (fuel or trap): {e}"),
            })? as usize;

        let mut out = Vec::with_capacity(out_len);
        let mut offset = 0usize;
        while offset < out_len {
            let off_u32 = u32::try_from(offset).map_err(|_| ApiError::Overflow {
                context: "response offset overflow".to_owned(),
            })?;
            let word =
                self.read_fn
                    .call(&mut self.store, off_u32)
                    .map_err(|e| ApiError::Invalid {
                        reason: format!("wasmtime read_chunk trapped: {e}"),
                    })?;
            let bytes = word.to_le_bytes();
            let take = (out_len - offset).min(8);
            out.extend_from_slice(&bytes[..take]);
            offset = offset.saturating_add(take);
        }

        serde_json::from_slice(&out).map_err(|e| ApiError::Invalid {
            reason: format!("invalid FacetEvalResponse from wasmtime guest: {e}"),
        })
    }
}

#[derive(Debug)]
struct FacetSlot {
    alive: bool,
    abort_count: u64,
    /// Guest traps (fuel exhaustion, `unreachable`, ...) after which the poisoned
    /// Store/Instance was discarded and replaced.
    trap_count: u64,
    sqlite_path: PathBuf,
    conn: Connection,
    wasm: Option<WasmFacetInstance>,
}

/// Symmetric `FacetSupervisorPort` implementation for Adapter 2 (Standalone Isolated Runtime).
///
/// Each Child Facet (`ns/default`, `ns/kube-system`, etc.) runs the exact same
/// `coracle_wasm.wasm` binary inside an isolated `wasmtime::Store`/`Instance`
/// (isolated linear memory, CPU fuel cap, zero host/WASI imports) backed by its own
/// independent SQLite file (`facets/ns-<name>.sqlite`).
pub struct WasmtimeFacetSupervisor {
    facets_dir: PathBuf,
    engine: Engine,
    module: Module,
    module_import_count: usize,
    fuel_limit: u64,
    slots: BTreeMap<FacetId, FacetSlot>,
    /// Declared after `slots`, so the directory is unlocked only after every facet's
    /// SQLite file is closed.
    data_dir_lock: Option<Arc<DataDirLock>>,
}

impl fmt::Debug for WasmtimeFacetSupervisor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WasmtimeFacetSupervisor")
            .field("facets_dir", &self.facets_dir)
            .field("module_import_count", &self.module_import_count)
            .field("fuel_limit", &self.fuel_limit)
            .field("active_facets", &self.slots.len())
            .finish()
    }
}

impl WasmtimeFacetSupervisor {
    /// Loads `coracle_wasm.wasm`, verifies zero WASI/host imports, and prepares `facets_dir`.
    pub fn new(
        facets_dir: &Path,
        wasm_module_path: &Path,
        fuel_limit: u64,
    ) -> Result<Self, ApiError> {
        std::fs::create_dir_all(facets_dir).map_err(|e| ApiError::Invalid {
            reason: format!("failed to create facets dir: {e}"),
        })?;

        let mut cfg = Config::new();
        cfg.consume_fuel(true);
        let engine = Engine::new(&cfg).map_err(|e| ApiError::Invalid {
            reason: format!("failed to initialize wasmtime engine: {e}"),
        })?;

        let module = Module::from_file(&engine, wasm_module_path).map_err(|e| ApiError::Invalid {
            reason: format!(
                "failed to load wasm module '{}': {e} (build with `cargo build --target wasm32-unknown-unknown -p coracle-wasm --release`)",
                wasm_module_path.display()
            ),
        })?;

        let module_import_count = module.imports().len();
        if module_import_count != 0 {
            return Err(ApiError::Invalid {
                reason: format!(
                    "coracle_wasm.wasm must have 0 host/WASI imports for zero-IO isolation, found {module_import_count}"
                ),
            });
        }
        // Validate the guest ABI *before* the server reports ready: a throw-away instance
        // (no SQLite) must expose every export with the exact signature, report the ABI
        // version this host speaks, and answer a real request.
        // The probe checks the ABI, not the per-request budget, so it gets enough fuel
        // even when the configured per-request limit is deliberately tiny.
        let probe_fuel = fuel_limit.max(ABI_PROBE_FUEL);
        let mut probe = WasmFacetInstance::instantiate(&engine, &module, probe_fuel)?;
        let abi = probe.abi_version()?;
        if abi != CORACLE_WASM_ABI_VERSION {
            return Err(ApiError::Invalid {
                reason: format!(
                    "coracle_wasm.wasm ABI version {abi} is not supported (host speaks {CORACLE_WASM_ABI_VERSION})"
                ),
            });
        }
        match probe.eval(&FacetEvalRequest::Stats, probe_fuel)? {
            FacetEvalResponse::Stats { abi_version, .. }
                if abi_version == CORACLE_WASM_ABI_VERSION => {}
            _ => {
                return Err(ApiError::Invalid {
                    reason: "coracle_wasm.wasm answered the ABI probe incorrectly".to_owned(),
                });
            }
        }
        drop(probe);

        let mut sup = Self {
            facets_dir: facets_dir.to_path_buf(),
            engine,
            module,
            module_import_count,
            fuel_limit,
            slots: BTreeMap::new(),
            data_dir_lock: None,
        };
        sup.restore_persisted_facets()?;
        Ok(sup)
    }

    /// Makes this supervisor co-own the data directory lock (see `DataDirLock`).
    pub fn hold_data_dir_lock(&mut self, lock: Arc<DataDirLock>) {
        self.data_dir_lock = Some(lock);
    }

    /// Scans `facets_dir` and re-registers every persisted `ns-<name>.sqlite` Child Facet
    /// so that a restarted Parent Supervisor serves existing objects (GET/LIST) and
    /// detects duplicate creates before accepting any request.
    fn restore_persisted_facets(&mut self) -> Result<(), ApiError> {
        let entries = std::fs::read_dir(&self.facets_dir).map_err(|e| ApiError::Invalid {
            reason: format!("failed to scan facets dir: {e}"),
        })?;
        let mut found = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|e| ApiError::Invalid {
                reason: format!("failed to read facets dir entry: {e}"),
            })?;
            let file_name = entry.file_name();
            let Some(name) = file_name.to_str() else {
                continue;
            };
            let Some(ns) = name
                .strip_prefix("ns-")
                .and_then(|rest| rest.strip_suffix(".sqlite"))
            else {
                continue;
            };
            if is_valid_namespace(ns) {
                found.push(FacetId::Namespace(ns.to_owned()));
            }
        }
        found.sort();
        for facet in found {
            self.ensure_slot(&facet)?;
        }
        Ok(())
    }

    /// Returns the independent SQLite file path for a Child Facet (`facets/ns-<name>.sqlite`).
    ///
    /// Fails closed for anything other than an RFC 1123 DNS-label namespace, so that a
    /// crafted namespace (`../cluster`, `a/b`, NUL, ...) can never escape `facets_dir`.
    pub fn facet_sqlite_path(&self, facet: &FacetId) -> Result<PathBuf, ApiError> {
        match facet {
            FacetId::Cluster => Err(ApiError::Invalid {
                reason: "the cluster store is not a Child Facet".to_owned(),
            }),
            FacetId::Namespace(ns) if is_valid_namespace(ns) => {
                Ok(self.facets_dir.join(format!("ns-{ns}.sqlite")))
            }
            FacetId::Namespace(_) => Err(ApiError::Invalid {
                reason: "invalid namespace for Child Facet (must be an RFC 1123 DNS label)"
                    .to_owned(),
            }),
        }
    }

    /// Returns whether a Child Facet slot is currently loaded in this process.
    #[must_use]
    pub fn is_loaded(&self, facet: &FacetId) -> bool {
        self.slots.contains_key(facet)
    }

    /// Returns the number of host/WASI imports declared by the loaded `coracle_wasm.wasm` (must be 0).
    #[must_use]
    pub const fn module_import_count(&self) -> usize {
        self.module_import_count
    }

    /// Queries volatile per-instance `eval_count` inside the facet's isolated `wasmtime::Store`.
    pub fn facet_eval_count(&mut self, facet: &FacetId) -> Result<u64, ApiError> {
        self.ensure_slot(facet)?;
        match self.eval_guest(facet, &FacetEvalRequest::Stats)? {
            FacetEvalResponse::Stats { eval_count, .. } => Ok(eval_count),
            FacetEvalResponse::Error { error, .. } => Err(error),
            _ => Err(ApiError::Invalid {
                reason: "unexpected response for Stats".to_owned(),
            }),
        }
    }

    /// Returns how many guest traps this Child Facet has recovered from.
    #[must_use]
    pub fn facet_trap_count(&self, facet: &FacetId) -> u64 {
        self.slots.get(facet).map_or(0, |s| s.trap_count)
    }

    /// Runs one request inside the facet's Wasm sandbox.
    ///
    /// A guest that traps (fuel exhaustion, `unreachable`, out-of-bounds, ...) may have
    /// been interrupted while holding guest-internal state such as the `GUEST_MAILBOX`
    /// mutex, whose guard is never dropped on a trap. Such an instance is never reused:
    /// it is discarded and replaced by a fresh `Store`/`Instance` of the same module,
    /// while the facet's independent SQLite store (the durable state) is kept intact.
    fn eval_guest(
        &mut self,
        facet: &FacetId,
        req: &FacetEvalRequest,
    ) -> Result<FacetEvalResponse, ApiError> {
        let fuel = self.fuel_limit;
        self.eval_guest_with_fuel(facet, req, fuel)
    }

    fn eval_guest_with_fuel(
        &mut self,
        facet: &FacetId,
        req: &FacetEvalRequest,
        fuel: u64,
    ) -> Result<FacetEvalResponse, ApiError> {
        let fresh_fuel = self.fuel_limit;
        let slot = self
            .slots
            .get_mut(facet)
            .ok_or_else(|| ApiError::FacetUnavailable {
                facet: facet.clone(),
            })?;
        if !slot.alive {
            return Err(ApiError::FacetUnavailable {
                facet: facet.clone(),
            });
        }
        if slot.wasm.is_none() {
            // Alive but without an instance: a previous re-instantiation after a trap
            // failed. Retry it now (an explicit `abort()` is `alive = false` instead).
            slot.wasm = Some(WasmFacetInstance::instantiate(
                &self.engine,
                &self.module,
                fresh_fuel,
            )?);
        }
        let wasm = slot
            .wasm
            .as_mut()
            .ok_or_else(|| ApiError::FacetUnavailable {
                facet: facet.clone(),
            })?;
        match wasm.eval(req, fuel) {
            Ok(resp) => Ok(resp),
            Err(err) => {
                slot.trap_count = slot.trap_count.saturating_add(1);
                // Drop the poisoned instance first, then install a fresh one. If that
                // fails the slot stays "pending regeneration" and the next call retries.
                slot.wasm = None;
                if let Ok(fresh) =
                    WasmFacetInstance::instantiate(&self.engine, &self.module, fresh_fuel)
                {
                    slot.wasm = Some(fresh);
                }
                Err(err)
            }
        }
    }

    /// Deterministic fault injection: runs a real validation request inside the facet's
    /// guest with only `fuel` units, so it traps (fuel exhaustion) at an arbitrary point —
    /// including inside `coracle_facet_eval` while the guest mailbox lock is held. The
    /// facet must keep serving afterwards (the trapped instance is replaced).
    pub fn inject_fuel_exhaustion(&mut self, facet: &FacetId, fuel: u64) -> Result<(), ApiError> {
        self.ensure_slot(facet)?;
        let ns = match facet {
            FacetId::Namespace(ns) => ns.clone(),
            FacetId::Cluster => "default".to_owned(),
        };
        let probe = KubeObject::ConfigMap(coracle_ports::ConfigMap {
            meta: coracle_ports::ObjectMeta::new("fault-probe", Some(ns)),
            data: (0..64).map(|i| (format!("k{i}"), "v".repeat(64))).collect(),
        });
        self.eval_guest_with_fuel(
            facet,
            &FacetEvalRequest::ValidateAndCheckCas {
                object: probe,
                expected_rv: None,
                current_rv: None,
            },
            fuel,
        )
        .map(|_| ())
    }

    fn ensure_slot(&mut self, facet: &FacetId) -> Result<(), ApiError> {
        if self.slots.contains_key(facet) {
            return Ok(());
        }
        let sqlite_path = self.facet_sqlite_path(facet)?;
        let conn = open_facet_sqlite(&sqlite_path)?;
        let wasm = WasmFacetInstance::instantiate(&self.engine, &self.module, self.fuel_limit)?;
        self.slots.insert(
            facet.clone(),
            FacetSlot {
                alive: true,
                abort_count: 0,
                trap_count: 0,
                sqlite_path,
                conn,
                wasm: Some(wasm),
            },
        );
        Ok(())
    }
}

/// RFC 1123 DNS label check used for facet file names (path-traversal guard).
fn is_valid_namespace(ns: &str) -> bool {
    let b = ns.as_bytes();
    let alnum = |c: u8| c.is_ascii_lowercase() || c.is_ascii_digit();
    !b.is_empty()
        && b.len() <= 63
        && b.first().copied().is_some_and(alnum)
        && b.last().copied().is_some_and(alnum)
        && b.iter().all(|&c| alnum(c) || c == b'-')
}

fn remove_file_if_exists(path: &Path) -> Result<(), ApiError> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(ApiError::Invalid {
            reason: format!("failed to delete facet sqlite '{}': {e}", path.display()),
        }),
    }
}

fn open_facet_sqlite(path: &Path) -> Result<Connection, ApiError> {
    let conn = Connection::open(path).map_err(|e| ApiError::Invalid {
        reason: format!("failed to open facet sqlite '{}': {e}", path.display()),
    })?;
    conn.execute_batch(
        "PRAGMA journal_mode = WAL;
         PRAGMA synchronous = FULL;
         CREATE TABLE IF NOT EXISTS objects (
             kind TEXT NOT NULL,
             namespace TEXT NOT NULL,
             name TEXT NOT NULL,
             json TEXT NOT NULL,
             PRIMARY KEY (kind, namespace, name)
         );",
    )
    .map_err(|e| ApiError::Invalid {
        reason: format!("failed to initialize facet sqlite schema: {e}"),
    })?;
    Ok(conn)
}

fn kind_str(kind: ResourceKind) -> &'static str {
    match kind {
        ResourceKind::Namespace => "Namespace",
        ResourceKind::Node => "Node",
        ResourceKind::Lease => "Lease",
        ResourceKind::Pod => "Pod",
        ResourceKind::Event => "Event",
        ResourceKind::ConfigMap => "ConfigMap",
        ResourceKind::Secret => "Secret",
        ResourceKind::Service => "Service",
        ResourceKind::ServiceAccount => "ServiceAccount",
        ResourceKind::CsiNode => "CSINode",
    }
}

impl FacetSupervisorPort for WasmtimeFacetSupervisor {
    fn get(&mut self, facet: &FacetId) -> Result<(), ApiError> {
        self.ensure_slot(facet)?;
        let Some(slot) = self.slots.get(facet) else {
            return Err(ApiError::FacetUnavailable {
                facet: facet.clone(),
            });
        };
        if !slot.alive {
            return Err(ApiError::FacetUnavailable {
                facet: facet.clone(),
            });
        }
        Ok(())
    }

    fn abort(&mut self, facet: &FacetId) -> Result<(), ApiError> {
        self.ensure_slot(facet)?;
        if let Some(slot) = self.slots.get_mut(facet) {
            // Destroy volatile Wasmtime Store/Instance linear memory while preserving SQLite!
            slot.wasm = None;
            slot.alive = false;
            slot.abort_count = slot.abort_count.saturating_add(1);
        }
        Ok(())
    }

    fn recover(&mut self, facet: &FacetId) -> Result<(), ApiError> {
        self.ensure_slot(facet)?;
        let fresh_wasm =
            WasmFacetInstance::instantiate(&self.engine, &self.module, self.fuel_limit)?;
        if let Some(slot) = self.slots.get_mut(facet) {
            slot.wasm = Some(fresh_wasm);
            slot.alive = true;
        }
        Ok(())
    }

    fn delete(&mut self, facet: &FacetId) -> Result<(), ApiError> {
        // Resolve (and validate) the durable path regardless of whether a slot is loaded:
        // an unloaded facet's SQLite must be removed too, or its data would resurrect.
        let sqlite_path = match self.slots.remove(facet) {
            Some(slot) => {
                let path = slot.sqlite_path.clone();
                // Close the connection before unlinking (required on Windows).
                drop(slot);
                path
            }
            None => self.facet_sqlite_path(facet)?,
        };
        let mut wal = sqlite_path.clone().into_os_string();
        wal.push("-wal");
        let mut shm = sqlite_path.clone().into_os_string();
        shm.push("-shm");
        remove_file_if_exists(&sqlite_path)?;
        remove_file_if_exists(Path::new(&wal))?;
        remove_file_if_exists(Path::new(&shm))?;
        Ok(())
    }

    fn is_alive(&self, facet: &FacetId) -> bool {
        self.slots.get(facet).is_none_or(|s| s.alive)
    }

    fn facet_get(
        &self,
        facet: &FacetId,
        key: &ResourceKey,
    ) -> Result<Option<KubeObject>, ApiError> {
        let Some(slot) = self.slots.get(facet) else {
            return Ok(None);
        };
        if !slot.alive {
            return Err(ApiError::FacetUnavailable {
                facet: facet.clone(),
            });
        }
        let ns = key.namespace.as_deref().unwrap_or("");
        let row: Option<String> = slot
            .conn
            .query_row(
                "SELECT json FROM objects WHERE kind = ?1 AND namespace = ?2 AND name = ?3",
                params![kind_str(key.kind), ns, &key.name],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| ApiError::Invalid {
                reason: format!("facet sqlite get failed: {e}"),
            })?;
        match row {
            Some(json) => {
                let obj = serde_json::from_str(&json).map_err(|e| ApiError::Invalid {
                    reason: format!("corrupt facet object json: {e}"),
                })?;
                Ok(Some(obj))
            }
            None => Ok(None),
        }
    }

    fn facet_list(&self, facet: &FacetId, kind: ResourceKind) -> Result<Vec<KubeObject>, ApiError> {
        let Some(slot) = self.slots.get(facet) else {
            return Ok(Vec::new());
        };
        if !slot.alive {
            return Err(ApiError::FacetUnavailable {
                facet: facet.clone(),
            });
        }
        let mut stmt = slot
            .conn
            .prepare("SELECT json FROM objects WHERE kind = ?1 ORDER BY name")
            .map_err(|e| ApiError::Invalid {
                reason: format!("facet sqlite list prepare failed: {e}"),
            })?;
        let rows = stmt
            .query_map(params![kind_str(kind)], |r| r.get::<_, String>(0))
            .map_err(|e| ApiError::Invalid {
                reason: format!("facet sqlite list query failed: {e}"),
            })?;
        let mut out = Vec::new();
        for row in rows {
            let json = row.map_err(|e| ApiError::Invalid {
                reason: format!("facet sqlite row error: {e}"),
            })?;
            let obj = serde_json::from_str(&json).map_err(|e| ApiError::Invalid {
                reason: format!("corrupt facet json: {e}"),
            })?;
            out.push(obj);
        }
        Ok(out)
    }

    fn facet_put(&mut self, facet: &FacetId, obj: KubeObject) -> Result<(), ApiError> {
        self.ensure_slot(facet)?;

        // Execute domain validation inside the isolated Wasmtime sandbox before writing SQLite!
        let eval_resp = self.eval_guest(
            facet,
            &FacetEvalRequest::ValidateAndCheckCas {
                object: obj.clone(),
                expected_rv: None,
                current_rv: None,
            },
        )?;
        match eval_resp {
            FacetEvalResponse::Ok => {}
            FacetEvalResponse::Error { error, .. } => return Err(error),
            // Anything else is a guest protocol violation: never treat it as a
            // successful validation (nothing is written).
            FacetEvalResponse::Filtered { .. } | FacetEvalResponse::Stats { .. } => {
                return Err(ApiError::Invalid {
                    reason: "facet guest returned a non-validation response to a write".to_owned(),
                });
            }
        }
        let slot = self
            .slots
            .get_mut(facet)
            .ok_or_else(|| ApiError::FacetUnavailable {
                facet: facet.clone(),
            })?;

        let key = obj.key();
        let ns = key.namespace.as_deref().unwrap_or("");
        let json = serde_json::to_string(&obj).map_err(|e| ApiError::Invalid {
            reason: format!("failed to serialize facet object: {e}"),
        })?;
        slot.conn
            .execute(
                "INSERT INTO objects (kind, namespace, name, json) VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(kind, namespace, name) DO UPDATE SET json = excluded.json",
                params![kind_str(key.kind), ns, &key.name, json],
            )
            .map_err(|e| ApiError::Invalid {
                reason: format!("facet sqlite put failed: {e}"),
            })?;
        Ok(())
    }

    fn facet_delete(
        &mut self,
        facet: &FacetId,
        key: &ResourceKey,
    ) -> Result<Option<KubeObject>, ApiError> {
        let existing = self.facet_get(facet, key)?;
        if existing.is_some() {
            if let Some(slot) = self.slots.get_mut(facet) {
                if !slot.alive {
                    return Err(ApiError::FacetUnavailable {
                        facet: facet.clone(),
                    });
                }
                let ns = key.namespace.as_deref().unwrap_or("");
                slot.conn
                    .execute(
                        "DELETE FROM objects WHERE kind = ?1 AND namespace = ?2 AND name = ?3",
                        params![kind_str(key.kind), ns, &key.name],
                    )
                    .map_err(|e| ApiError::Invalid {
                        reason: format!("facet sqlite delete failed: {e}"),
                    })?;
            }
        }
        Ok(existing)
    }

    fn facet_abort_count(&self, facet: &FacetId) -> u64 {
        self.slots.get(facet).map_or(0, |s| s.abort_count)
    }

    fn active_facets(&self) -> Vec<FacetId> {
        self.slots.keys().cloned().collect()
    }
}
