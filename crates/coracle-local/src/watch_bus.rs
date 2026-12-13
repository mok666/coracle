//! Adapter 2 Watch bus: the shared bounded history (`coracle_api::BoundedWatchHistory`)
//! plus live `tokio::sync::broadcast` fan-out for chunked HTTP Watch streams (P2).

use coracle_api::BoundedWatchHistory;
use coracle_ports::{ApiError, ResourceVersion, WatchBusPort, WatchEvent};
use tokio::sync::broadcast;

pub use coracle_api::watch_history::{
    DEFAULT_WATCH_HISTORY_BYTE_LIMIT, DEFAULT_WATCH_HISTORY_LIMIT,
};

/// Default live fan-out buffer per subscriber before `Lagged` is reported.
pub const DEFAULT_WATCH_BROADCAST_CAPACITY: usize = 1024;

/// Causal Watch event log with a bounded retention window and compaction horizon
/// (`410 Gone`), plus live `tokio::sync::broadcast` fan-out for chunked HTTP Watch
/// streams (Invariant P2). Retention semantics live in [`BoundedWatchHistory`], which
/// Adapter 1 shares unchanged.
#[derive(Debug)]
pub struct BroadcastWatchBus {
    history: BoundedWatchHistory,
    tx: broadcast::Sender<WatchEvent>,
}

impl BroadcastWatchBus {
    #[must_use]
    pub fn new() -> Self {
        Self::with_limits(
            DEFAULT_WATCH_HISTORY_LIMIT,
            DEFAULT_WATCH_BROADCAST_CAPACITY,
        )
    }

    /// Creates a bus retaining at most `history_limit` events with the given live buffer.
    #[must_use]
    pub fn with_limits(history_limit: usize, broadcast_capacity: usize) -> Self {
        Self::with_byte_limit(
            history_limit,
            DEFAULT_WATCH_HISTORY_BYTE_LIMIT,
            broadcast_capacity,
        )
    }

    /// Creates a bus bounded by both event count and retained bytes.
    #[must_use]
    pub fn with_byte_limit(
        history_limit: usize,
        history_byte_limit: usize,
        broadcast_capacity: usize,
    ) -> Self {
        let (tx, _) = broadcast::channel(broadcast_capacity.max(1));
        Self {
            history: BoundedWatchHistory::new(history_limit, history_byte_limit),
            tx,
        }
    }

    /// Estimated bytes currently retained for resume.
    #[must_use]
    pub const fn retained_bytes(&self) -> usize {
        self.history.retained_bytes()
    }

    /// Raises the compaction horizon (e.g. to the persisted RV at startup).
    pub fn set_floor(&mut self, rv: ResourceVersion) {
        self.history.set_floor(rv);
    }

    /// Subscribes to live Watch events published after this point.
    #[must_use]
    pub fn subscribe(&self) -> broadcast::Receiver<WatchEvent> {
        self.tx.subscribe()
    }

    /// Number of live subscribers (one per running Watch stream).
    #[must_use]
    pub fn subscriber_count(&self) -> usize {
        self.tx.receiver_count()
    }

    /// Number of events currently retained for resume.
    #[must_use]
    pub fn retained_len(&self) -> usize {
        self.history.retained_len()
    }
}

impl Default for BroadcastWatchBus {
    fn default() -> Self {
        Self::new()
    }
}

impl WatchBusPort for BroadcastWatchBus {
    fn publish(&mut self, event: WatchEvent) -> Result<(), ApiError> {
        self.history.push(event.clone());
        let _ = self.tx.send(event);
        Ok(())
    }

    fn compact_through(&mut self, rv: ResourceVersion) -> Result<(), ApiError> {
        self.set_floor(rv);
        Ok(())
    }

    fn compacted_rv(&self) -> ResourceVersion {
        self.history.compacted_rv()
    }

    fn events_since(&self, from_rv: ResourceVersion) -> Result<Vec<WatchEvent>, ApiError> {
        self.history.events_since(from_rv)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use coracle_ports::{ResourceKind, WatchEventKind};

    fn ev(rv: u64) -> WatchEvent {
        WatchEvent {
            kind: WatchEventKind::Added,
            resource_version: ResourceVersion::new(rv),
            resource_kind: ResourceKind::ConfigMap,
            namespace: None,
            object: None,
            prev_object: None,
        }
    }

    #[test]
    fn retention_window_bounds_history_and_advances_horizon() {
        let mut bus = BroadcastWatchBus::with_limits(3, 8);
        for rv in 1..=10 {
            bus.publish(ev(rv)).unwrap();
        }
        assert_eq!(bus.retained_len(), 3);
        assert_eq!(bus.compacted_rv(), ResourceVersion::new(7));
        assert!(matches!(
            bus.events_since(ResourceVersion::new(6)),
            Err(ApiError::Gone { .. })
        ));
        let tail = bus.events_since(ResourceVersion::new(7)).unwrap();
        assert_eq!(
            tail.iter()
                .map(|e| e.resource_version.value())
                .collect::<Vec<_>>(),
            vec![8, 9, 10]
        );
    }

    #[test]
    fn byte_limit_compacts_large_history_without_subscribers() {
        use coracle_ports::{ConfigMap, KubeObject, ObjectMeta};
        let big = |rv: u64| {
            let mut e = ev(rv);
            let mut data = std::collections::BTreeMap::new();
            data.insert("k".to_owned(), "x".repeat(10_000));
            e.object = Some(KubeObject::ConfigMap(ConfigMap {
                meta: ObjectMeta::new("c", Some("ns".to_owned())),
                data,
            }));
            e
        };
        // Count limit alone would retain all 50 events (~500 KB); the byte limit keeps
        // only what fits in ~35 KB and advances the 410 horizon accordingly.
        let mut bus = BroadcastWatchBus::with_byte_limit(10_000, 35_000, 8);
        for rv in 1..=50 {
            bus.publish(big(rv)).unwrap();
        }
        assert!(bus.retained_bytes() <= 35_000);
        assert!(bus.retained_len() >= 1 && bus.retained_len() <= 3);
        let horizon = bus.compacted_rv();
        assert_eq!(horizon.value(), 50 - bus.retained_len() as u64);
        assert!(matches!(
            bus.events_since(ResourceVersion::new(horizon.value() - 1)),
            Err(ApiError::Gone { .. })
        ));
        assert_eq!(bus.events_since(horizon).unwrap().len(), bus.retained_len());
    }

    #[test]
    fn restart_floor_rejects_pre_restart_cursors() {
        let mut bus = BroadcastWatchBus::new();
        bus.set_floor(ResourceVersion::new(42));
        assert!(bus.events_since(ResourceVersion::new(41)).is_err());
        assert!(bus
            .events_since(ResourceVersion::new(42))
            .unwrap()
            .is_empty());
    }
}
