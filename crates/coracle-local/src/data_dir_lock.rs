//! Exclusive ownership of a Standalone data directory.
//!
//! Two Supervisors on one data directory would allocate the same resourceVersions from
//! separate caches and overwrite each other's reconciliation snapshots, so a second
//! process is refused *before* it opens (let alone replays) any state.
//!
//! The lock is held by the owners of the files it protects: `SqliteClusterStore` and
//! `WasmtimeFacetSupervisor` each keep an `Arc<DataDirLock>`, so the directory stays
//! locked for exactly as long as any SQLite handle into it is alive, even when a caller
//! keeps a clone of the control plane past `RunningServer::shutdown`.

use coracle_ports::ApiError;
use std::path::Path;

/// OS-level exclusive lock on `<data-dir>/.coracle.lock`.
#[derive(Debug)]
pub struct DataDirLock {
    _file: std::fs::File,
}

impl DataDirLock {
    /// Creates `data_dir` if needed and takes the exclusive lock, failing fast (without
    /// waiting) when another process or runtime already owns the directory.
    pub fn acquire(data_dir: &Path) -> Result<Self, ApiError> {
        std::fs::create_dir_all(data_dir)
            .map_err(|e| invalid("cannot create the data directory", e))?;
        let path = data_dir.join(".coracle.lock");
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)
            .map_err(|e| invalid("cannot open the data directory lock", e))?;
        match file.try_lock() {
            Ok(()) => Ok(Self { _file: file }),
            Err(std::fs::TryLockError::WouldBlock) => Err(ApiError::Invalid {
                reason: format!(
                    "data directory {} is already in use by another coracle-local process",
                    data_dir.display()
                ),
            }),
            Err(std::fs::TryLockError::Error(e)) => {
                Err(invalid("cannot lock the data directory", e))
            }
        }
    }
}

fn invalid(context: &str, e: impl core::fmt::Display) -> ApiError {
    ApiError::Invalid {
        reason: format!("{context}: {e}"),
    }
}
