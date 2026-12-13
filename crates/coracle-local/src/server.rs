use coracle_core::{ControlPlane, ManualClock};
use coracle_ports::ApiError;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use tokio::sync::oneshot;

use crate::config::StandaloneConfig;
use crate::sqlite_store::SqliteClusterStore;
use crate::wasm_facet::WasmtimeFacetSupervisor;
use crate::watch_bus::BroadcastWatchBus;

pub type StandaloneControlPlane =
    ControlPlane<SqliteClusterStore, BroadcastWatchBus, ManualClock, WasmtimeFacetSupervisor>;

#[derive(Debug, Clone)]
pub struct StandaloneRuntime {
    pub cp: Arc<Mutex<StandaloneControlPlane>>,
}

#[derive(Debug)]
pub struct RunningServer {
    local_addr: SocketAddr,
    runtime: StandaloneRuntime,
    shutdown_tx: Option<oneshot::Sender<()>>,
}

impl RunningServer {
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    #[must_use]
    pub fn base_url(&self) -> String {
        format!("http://{}", self.local_addr)
    }

    #[must_use]
    pub const fn runtime(&self) -> &StandaloneRuntime {
        &self.runtime
    }

    pub fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
    }
}

pub async fn start_server(_config: StandaloneConfig) -> Result<RunningServer, ApiError> {
    Err(ApiError::Invalid {
        reason: "not yet implemented".to_owned(),
    })
}
