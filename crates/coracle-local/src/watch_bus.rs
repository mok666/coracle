use coracle_ports::{ApiError, ResourceVersion, WatchBusPort, WatchEvent};
use tokio::sync::broadcast;

/// Causal Watch event log with compaction horizon (`410 Gone`) and live
/// `tokio::sync::broadcast` fan-out for Chunked HTTP Watch streams (Invariant P2).
#[derive(Debug)]
pub struct BroadcastWatchBus {
    events: Vec<WatchEvent>,
    compacted_rv: ResourceVersion,
    tx: broadcast::Sender<WatchEvent>,
}

impl BroadcastWatchBus {
    #[must_use]
    pub fn new() -> Self {
        let (tx, _) = broadcast::channel(512);
        Self {
            events: Vec::new(),
            compacted_rv: ResourceVersion::ZERO,
            tx,
        }
    }

    /// Subscribes to live Watch events published after this point.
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
    fn publish(&mut self, event: WatchEvent) -> Result<(), ApiError> {
        self.events.push(event.clone());
        let _ = self.tx.send(event);
        Ok(())
    }

    fn compact_through(&mut self, rv: ResourceVersion) -> Result<(), ApiError> {
        if rv > self.compacted_rv {
            self.compacted_rv = rv;
        }
        self.events
            .retain(|e| e.resource_version > self.compacted_rv);
        Ok(())
    }

    fn compacted_rv(&self) -> ResourceVersion {
        self.compacted_rv
    }

    fn events_since(&self, from_rv: ResourceVersion) -> Result<Vec<WatchEvent>, ApiError> {
        if from_rv < self.compacted_rv {
            return Err(ApiError::Gone {
                compacted_rv: self.compacted_rv,
                requested_rv: from_rv,
            });
        }
        Ok(self
            .events
            .iter()
            .filter(|e| e.resource_version > from_rv)
            .cloned()
            .collect())
    }
}
