use coracle_ports::{ApiError, ResourceVersion, WatchBusPort, WatchEvent};
use std::collections::VecDeque;
use tokio::sync::broadcast;

/// Default number of committed events retained for Watch resume.
pub const DEFAULT_WATCH_HISTORY_LIMIT: usize = 10_000;
/// Default live fan-out buffer per subscriber before `Lagged` is reported.
pub const DEFAULT_WATCH_BROADCAST_CAPACITY: usize = 1024;

/// Causal Watch event log with a bounded retention window and compaction horizon
/// (`410 Gone`), plus live `tokio::sync::broadcast` fan-out for chunked HTTP Watch
/// streams (Invariant P2).
///
/// - History is bounded: once more than `history_limit` events are retained, the oldest
///   are compacted and `compacted_rv` advances, so memory and resume scans stay bounded.
/// - After a process restart the history is empty; `set_floor` raises the horizon to the
///   persisted global RV so that pre-restart cursors receive `410 Gone` instead of a
///   silently incomplete stream.
#[derive(Debug)]
pub struct BroadcastWatchBus {
    events: VecDeque<WatchEvent>,
    compacted_rv: ResourceVersion,
    history_limit: usize,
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
        let (tx, _) = broadcast::channel(broadcast_capacity.max(1));
        Self {
            events: VecDeque::new(),
            compacted_rv: ResourceVersion::ZERO,
            history_limit: history_limit.max(1),
            tx,
        }
    }

    /// Raises the compaction horizon (e.g. to the persisted RV at startup).
    pub fn set_floor(&mut self, rv: ResourceVersion) {
        if rv > self.compacted_rv {
            self.compacted_rv = rv;
        }
        let floor = self.compacted_rv;
        self.events.retain(|e| e.resource_version > floor);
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
        self.events.len()
    }
}

impl Default for BroadcastWatchBus {
    fn default() -> Self {
        Self::new()
    }
}

impl WatchBusPort for BroadcastWatchBus {
    fn publish(&mut self, event: WatchEvent) -> Result<(), ApiError> {
        self.events.push_back(event.clone());
        while self.events.len() > self.history_limit {
            if let Some(dropped) = self.events.pop_front() {
                if dropped.resource_version > self.compacted_rv {
                    self.compacted_rv = dropped.resource_version;
                }
            }
        }
        let _ = self.tx.send(event);
        Ok(())
    }

    fn compact_through(&mut self, rv: ResourceVersion) -> Result<(), ApiError> {
        self.set_floor(rv);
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
