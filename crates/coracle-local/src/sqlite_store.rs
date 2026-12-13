use coracle_ports::{
    ApiError, KubeObject, ResourceKey, ResourceKind, ResourceVersion, StateStorePort,
    SupervisorState,
};
use rusqlite::{params, Connection, OptionalExtension};
use std::path::Path;
use std::sync::Arc;

use crate::data_dir_lock::DataDirLock;

/// Parent Supervisor cluster-scoped SQLite store (`cluster.sqlite` in WAL mode).
///
/// Persists the cluster-wide strictly monotonic `resourceVersion` sequence (P1)
/// alongside cluster-scoped objects (`Nodes`, `Leases`, `Namespaces`).
#[derive(Debug)]
pub struct SqliteClusterStore {
    conn: Connection,
    cached_rv: ResourceVersion,
    /// Declared after `conn`, so the directory is unlocked only after SQLite is closed.
    data_dir_lock: Option<Arc<DataDirLock>>,
}

impl SqliteClusterStore {
    /// Opens or initializes `cluster.sqlite` in WAL mode.
    pub fn open(db_path: &Path) -> Result<Self, ApiError> {
        if let Some(parent) = db_path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| ApiError::Invalid {
                reason: format!("failed to create cluster db directory: {e}"),
            })?;
        }
        let conn = Connection::open(db_path).map_err(|e| ApiError::Invalid {
            reason: format!("failed to open cluster.sqlite: {e}"),
        })?;
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = FULL;
             CREATE TABLE IF NOT EXISTS meta_kv (
                 key TEXT PRIMARY KEY,
                 value INTEGER NOT NULL
             );
             INSERT OR IGNORE INTO meta_kv (key, value) VALUES ('rv', 0);
             CREATE TABLE IF NOT EXISTS objects (
                 kind TEXT NOT NULL,
                 namespace TEXT NOT NULL,
                 name TEXT NOT NULL,
                 json TEXT NOT NULL,
                 PRIMARY KEY (kind, namespace, name)
             );
             CREATE TABLE IF NOT EXISTS supervisor_state (
                 id INTEGER PRIMARY KEY CHECK (id = 1),
                 json TEXT NOT NULL
             );",
        )
        .map_err(|e| ApiError::Invalid {
            reason: format!("failed to initialize cluster.sqlite schema: {e}"),
        })?;

        let raw_rv: i64 = conn
            .query_row("SELECT value FROM meta_kv WHERE key = 'rv'", [], |row| {
                row.get(0)
            })
            .map_err(|e| ApiError::Invalid {
                reason: format!("failed to read cluster rv: {e}"),
            })?;
        let rv_u64 = u64::try_from(raw_rv).map_err(|_| ApiError::Overflow {
            context: "negative resourceVersion in cluster.sqlite".to_owned(),
        })?;

        Ok(Self {
            conn,
            cached_rv: ResourceVersion::new(rv_u64),
            data_dir_lock: None,
        })
    }

    /// Makes this store co-own the data directory lock: the directory stays locked for
    /// as long as this SQLite handle is alive, however many control-plane clones exist.
    pub fn hold_data_dir_lock(&mut self, lock: Arc<DataDirLock>) {
        self.data_dir_lock = Some(lock);
    }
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

impl StateStorePort for SqliteClusterStore {
    fn current_rv(&self) -> ResourceVersion {
        self.cached_rv
    }

    fn allocate_rv(&mut self) -> Result<ResourceVersion, ApiError> {
        let next = self.cached_rv.checked_next()?;
        let as_i64 = i64::try_from(next.value()).map_err(|_| ApiError::Overflow {
            context: "resourceVersion exceeds SQLite INTEGER range".to_owned(),
        })?;
        self.conn
            .execute(
                "UPDATE meta_kv SET value = ?1 WHERE key = 'rv'",
                params![as_i64],
            )
            .map_err(|e| ApiError::Invalid {
                reason: format!("failed to persist allocated rv: {e}"),
            })?;
        self.cached_rv = next;
        Ok(next)
    }

    fn get(&self, key: &ResourceKey) -> Result<Option<KubeObject>, ApiError> {
        let ns = key.namespace.as_deref().unwrap_or("");
        let row: Option<String> = self
            .conn
            .query_row(
                "SELECT json FROM objects WHERE kind = ?1 AND namespace = ?2 AND name = ?3",
                params![kind_str(key.kind), ns, &key.name],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| ApiError::Invalid {
                reason: format!("sqlite get failed: {e}"),
            })?;

        match row {
            Some(json) => {
                let obj = serde_json::from_str(&json).map_err(|e| ApiError::Invalid {
                    reason: format!("corrupt object json in cluster.sqlite: {e}"),
                })?;
                Ok(Some(obj))
            }
            None => Ok(None),
        }
    }

    fn list(
        &self,
        kind: ResourceKind,
        namespace: Option<&str>,
    ) -> Result<Vec<KubeObject>, ApiError> {
        let mut results = Vec::new();
        if let Some(ns) = namespace {
            let mut stmt = self
                .conn
                .prepare(
                    "SELECT json FROM objects WHERE kind = ?1 AND namespace = ?2 ORDER BY name",
                )
                .map_err(|e| ApiError::Invalid {
                    reason: format!("sqlite list prepare failed: {e}"),
                })?;
            let rows = stmt
                .query_map(params![kind_str(kind), ns], |r| r.get::<_, String>(0))
                .map_err(|e| ApiError::Invalid {
                    reason: format!("sqlite list query failed: {e}"),
                })?;
            for row in rows {
                let json = row.map_err(|e| ApiError::Invalid {
                    reason: format!("sqlite list row failed: {e}"),
                })?;
                let obj = serde_json::from_str(&json).map_err(|e| ApiError::Invalid {
                    reason: format!("corrupt object json: {e}"),
                })?;
                results.push(obj);
            }
        } else {
            let mut stmt = self
                .conn
                .prepare("SELECT json FROM objects WHERE kind = ?1 ORDER BY namespace, name")
                .map_err(|e| ApiError::Invalid {
                    reason: format!("sqlite list prepare failed: {e}"),
                })?;
            let rows = stmt
                .query_map(params![kind_str(kind)], |r| r.get::<_, String>(0))
                .map_err(|e| ApiError::Invalid {
                    reason: format!("sqlite list query failed: {e}"),
                })?;
            for row in rows {
                let json = row.map_err(|e| ApiError::Invalid {
                    reason: format!("sqlite list row failed: {e}"),
                })?;
                let obj = serde_json::from_str(&json).map_err(|e| ApiError::Invalid {
                    reason: format!("corrupt object json: {e}"),
                })?;
                results.push(obj);
            }
        }
        Ok(results)
    }

    fn put(&mut self, obj: KubeObject) -> Result<(), ApiError> {
        let key = obj.key();
        let ns = key.namespace.as_deref().unwrap_or("");
        let json = serde_json::to_string(&obj).map_err(|e| ApiError::Invalid {
            reason: format!("failed to serialize object: {e}"),
        })?;
        self.conn
            .execute(
                "INSERT INTO objects (kind, namespace, name, json) VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(kind, namespace, name) DO UPDATE SET json = excluded.json",
                params![kind_str(key.kind), ns, &key.name, json],
            )
            .map_err(|e| ApiError::Invalid {
                reason: format!("sqlite put failed: {e}"),
            })?;
        Ok(())
    }

    fn save_supervisor_state(&mut self, state: &SupervisorState) -> Result<(), ApiError> {
        let json = serde_json::to_string(state).map_err(|e| ApiError::Invalid {
            reason: format!("failed to serialize supervisor state: {e}"),
        })?;
        self.conn
            .execute(
                "INSERT INTO supervisor_state (id, json) VALUES (1, ?1)
                 ON CONFLICT(id) DO UPDATE SET json = excluded.json",
                params![json],
            )
            .map_err(|e| ApiError::Invalid {
                reason: format!("failed to persist supervisor state: {e}"),
            })?;
        Ok(())
    }

    fn load_supervisor_state(&self) -> Result<Option<SupervisorState>, ApiError> {
        let row: Option<String> = self
            .conn
            .query_row("SELECT json FROM supervisor_state WHERE id = 1", [], |r| {
                r.get(0)
            })
            .optional()
            .map_err(|e| ApiError::Invalid {
                reason: format!("failed to read supervisor state: {e}"),
            })?;
        row.map(|json| {
            serde_json::from_str(&json).map_err(|e| ApiError::Invalid {
                reason: format!("corrupt supervisor state in cluster.sqlite: {e}"),
            })
        })
        .transpose()
    }

    fn delete(&mut self, key: &ResourceKey) -> Result<Option<KubeObject>, ApiError> {
        let existing = self.get(key)?;
        if existing.is_some() {
            let ns = key.namespace.as_deref().unwrap_or("");
            self.conn
                .execute(
                    "DELETE FROM objects WHERE kind = ?1 AND namespace = ?2 AND name = ?3",
                    params![kind_str(key.kind), ns, &key.name],
                )
                .map_err(|e| ApiError::Invalid {
                    reason: format!("sqlite delete failed: {e}"),
                })?;
        }
        Ok(existing)
    }
}
