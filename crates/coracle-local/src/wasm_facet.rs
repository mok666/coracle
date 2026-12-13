use coracle_ports::{
    ApiError, FacetId, FacetSupervisorPort, KubeObject, ResourceKey, ResourceKind,
};
use coracle_wasm::{FacetEvalRequest, FacetEvalResponse};
use core::fmt;
use rusqlite::{params, Connection, OptionalExtension};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use wasmtime::{Config, Engine, Instance, Linker, Module, Store, TypedFunc};

struct WasmFacetInstance {
    store: Store<()>,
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
            reset_fn,
            push_fn,
            eval_fn,
            read_fn,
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

        Ok(Self {
            facets_dir: facets_dir.to_path_buf(),
            engine,
            module,
            module_import_count,
            fuel_limit,
            slots: BTreeMap::new(),
        })
    }

    /// Returns the independent SQLite file path for a Child Facet (`facets/ns-<name>.sqlite`).
    #[must_use]
    pub fn facet_sqlite_path(&self, facet: &FacetId) -> PathBuf {
        match facet {
            FacetId::Cluster => self.facets_dir.join("cluster.sqlite"),
            FacetId::Namespace(ns) => self.facets_dir.join(format!("ns-{ns}.sqlite")),
        }
    }

    /// Returns the number of host/WASI imports declared by the loaded `coracle_wasm.wasm` (must be 0).
    #[must_use]
    pub const fn module_import_count(&self) -> usize {
        self.module_import_count
    }

    /// Queries volatile per-instance `eval_count` inside the facet's isolated `wasmtime::Store`.
    pub fn facet_eval_count(&mut self, facet: &FacetId) -> Result<u64, ApiError> {
        self.ensure_slot(facet)?;
        let fuel = self.fuel_limit;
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
        let wasm = slot
            .wasm
            .as_mut()
            .ok_or_else(|| ApiError::FacetUnavailable {
                facet: facet.clone(),
            })?;
        match wasm.eval(&FacetEvalRequest::Stats, fuel)? {
            FacetEvalResponse::Stats { eval_count, .. } => Ok(eval_count),
            FacetEvalResponse::Error { error, .. } => Err(error),
            _ => Err(ApiError::Invalid {
                reason: "unexpected response for Stats".to_owned(),
            }),
        }
    }

    fn ensure_slot(&mut self, facet: &FacetId) -> Result<(), ApiError> {
        if self.slots.contains_key(facet) {
            return Ok(());
        }
        let sqlite_path = self.facet_sqlite_path(facet);
        let conn = open_facet_sqlite(&sqlite_path)?;
        let wasm = WasmFacetInstance::instantiate(&self.engine, &self.module, self.fuel_limit)?;
        self.slots.insert(
            facet.clone(),
            FacetSlot {
                alive: true,
                abort_count: 0,
                sqlite_path,
                conn,
                wasm: Some(wasm),
            },
        );
        Ok(())
    }
}

fn open_facet_sqlite(path: &Path) -> Result<Connection, ApiError> {
    let conn = Connection::open(path).map_err(|e| ApiError::Invalid {
        reason: format!("failed to open facet sqlite '{}': {e}", path.display()),
    })?;
    conn.execute_batch(
        "PRAGMA journal_mode = WAL;
         PRAGMA synchronous = NORMAL;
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
        if let Some(slot) = self.slots.remove(facet) {
            let sqlite_path = slot.sqlite_path.clone();
            drop(slot);
            let _ = std::fs::remove_file(&sqlite_path);
            let _ = std::fs::remove_file(format!("{}-wal", sqlite_path.display()));
            let _ = std::fs::remove_file(format!("{}-shm", sqlite_path.display()));
        }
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
        let fuel = self.fuel_limit;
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

        // Execute domain validation inside the isolated Wasmtime sandbox before writing SQLite!
        let wasm = slot
            .wasm
            .as_mut()
            .ok_or_else(|| ApiError::FacetUnavailable {
                facet: facet.clone(),
            })?;
        let eval_resp = wasm.eval(
            &FacetEvalRequest::ValidateAndCheckCas {
                object: obj.clone(),
                expected_rv: None,
                current_rv: None,
            },
            fuel,
        )?;
        if let FacetEvalResponse::Error { error, .. } = eval_resp {
            return Err(error);
        }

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
