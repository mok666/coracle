use coracle_ports::{ApiError, ResourceVersion, WatchBusPort, WatchEvent};
use tokio::sync::broadcast;

#[derive(Debug)]
pub struct BroadcastWatchBus {
    tx: broadcast::Sender<WatchEvent>,
}

impl BroadcastWatchBus {
    #[must_use]
    pub fn new() -> Self {
        let (tx, _) = broadcast::channel(256);
        Self { tx }
    }

    #[must_use]
    pub fn subscribe(&self) -> broadcast::Receiver<WatchEvent> {
        self.tx.subscribe()
    }
}

impl Default for BroadcastWatchBus {
    fn default() -> Self {
        Self::new()
    }
}

impl WatchBusPort for BroadcastWatchBus {
    fn publish(&mut self, _event: WatchEvent) -> Result<(), ApiError> {
        Err(ApiError::Invalid {
            reason: "not yet implemented".to_owned(),
        })
    }

    fn compact_through(&mut self, _rv: ResourceVersion) -> Result<(), ApiError> {
        Err(ApiError::Invalid {
            reason: "not yet implemented".to_owned(),
        })
    }

    fn compacted_rv(&self) -> ResourceVersion {
        ResourceVersion::ZERO
    }

    fn events_since(&self, _from_rv: ResourceVersion) -> Result<Vec<WatchEvent>, ApiError> {
        Err(ApiError::Invalid {
            reason: "not yet implemented".to_owned(),
        })
    }
}
