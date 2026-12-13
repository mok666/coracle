//! Bounded causal Watch history shared by both adapters (Invariant P2).
//!
//! - History is bounded by event count (`history_limit`) **and** retained bytes
//!   (`history_byte_limit`): once either is exceeded the oldest events are compacted and
//!   `compacted_rv` advances (resumers below it get `410 Gone` and re-LIST), so memory
//!   stays bounded even for large objects with no subscriber at all.
//! - After a restart the history is empty; `set_floor` raises the horizon to the
//!   persisted global RV so that pre-restart cursors receive `410 Gone` instead of a
//!   silently incomplete stream.
//!
//! Live fan-out (a `tokio` broadcast channel in Adapter 2, the Durable Object's open
//! streams in Adapter 1) is layered on top by each adapter.

use coracle_ports::{ApiError, KubeObject, ResourceVersion, WatchEvent};
use std::collections::VecDeque;

/// Default number of committed events retained for Watch resume.
pub const DEFAULT_WATCH_HISTORY_LIMIT: usize = 10_000;
/// Default upper bound on the (estimated) bytes retained in the Watch history.
pub const DEFAULT_WATCH_HISTORY_BYTE_LIMIT: usize = 64 * 1024 * 1024;

/// Approximate retained size of one event: its serialized object and previous object.
fn event_bytes(ev: &WatchEvent) -> usize {
    let size = |o: &Option<KubeObject>| {
        o.as_ref()
            .and_then(|o| serde_json::to_vec(o).ok())
            .map_or(0, |v| v.len())
    };
    size(&ev.object)
        .saturating_add(size(&ev.prev_object))
        .saturating_add(64)
}

/// Causal Watch event log with a bounded retention window and compaction horizon.
#[derive(Debug, Clone)]
pub struct BoundedWatchHistory {
    /// Retained events with their estimated size.
    events: VecDeque<(WatchEvent, usize)>,
    retained_bytes: usize,
    compacted_rv: ResourceVersion,
    history_limit: usize,
    history_byte_limit: usize,
}

impl Default for BoundedWatchHistory {
    fn default() -> Self {
        Self::new(
            DEFAULT_WATCH_HISTORY_LIMIT,
            DEFAULT_WATCH_HISTORY_BYTE_LIMIT,
        )
    }
}

impl BoundedWatchHistory {
    /// Creates a history bounded by both event count and retained bytes.
    #[must_use]
    pub fn new(history_limit: usize, history_byte_limit: usize) -> Self {
        Self {
            events: VecDeque::new(),
            retained_bytes: 0,
            compacted_rv: ResourceVersion::ZERO,
            history_limit: history_limit.max(1),
            history_byte_limit: history_byte_limit.max(1),
        }
    }

    /// Estimated bytes currently retained for resume.
    #[must_use]
    pub const fn retained_bytes(&self) -> usize {
        self.retained_bytes
    }

    /// Number of events currently retained for resume.
    #[must_use]
    pub fn retained_len(&self) -> usize {
        self.events.len()
    }

    /// Current compaction horizon: resumes strictly below it are `410 Gone`.
    #[must_use]
    pub const fn compacted_rv(&self) -> ResourceVersion {
        self.compacted_rv
    }

    fn compact_oldest(&mut self) {
        if let Some((dropped, bytes)) = self.events.pop_front() {
            self.retained_bytes = self.retained_bytes.saturating_sub(bytes);
            if dropped.resource_version > self.compacted_rv {
                self.compacted_rv = dropped.resource_version;
            }
        }
    }

    /// Raises the compaction horizon (e.g. to the persisted RV at startup).
    pub fn set_floor(&mut self, rv: ResourceVersion) {
        if rv > self.compacted_rv {
            self.compacted_rv = rv;
        }
        let floor = self.compacted_rv;
        self.events.retain(|(e, _)| e.resource_version > floor);
        self.retained_bytes = self.events.iter().map(|(_, b)| *b).sum();
    }

    /// Appends one committed event, compacting the oldest ones past either bound.
    pub fn push(&mut self, event: WatchEvent) {
        let bytes = event_bytes(&event);
        self.events.push_back((event, bytes));
        self.retained_bytes = self.retained_bytes.saturating_add(bytes);
        while self.events.len() > self.history_limit
            || (self.retained_bytes > self.history_byte_limit && self.events.len() > 1)
        {
            self.compact_oldest();
        }
    }

    /// Returns all retained events strictly newer than `from_rv`, or `410 Gone` when
    /// `from_rv` lies below the compaction horizon.
    pub fn events_since(&self, from_rv: ResourceVersion) -> Result<Vec<WatchEvent>, ApiError> {
        if from_rv < self.compacted_rv {
            return Err(ApiError::Gone {
                compacted_rv: self.compacted_rv,
                requested_rv: from_rv,
            });
        }
        Ok(self
            .events
            .iter()
            .filter(|(e, _)| e.resource_version > from_rv)
            .map(|(e, _)| e.clone())
            .collect())
    }
}
