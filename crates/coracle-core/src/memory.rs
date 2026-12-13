use coracle_ports::{
    ApiError, ClockPort, FacetId, FacetSupervisorPort, KubeObject, ResourceKey, ResourceKind,
    ResourceVersion, StateStorePort, WatchBusPort, WatchEvent,
};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdapterProfile {
    CloudflareDoFacets,
    StandaloneWasmtime,
}

#[derive(Debug, Clone, Default)]
pub struct ManualClock {
    now_ms: u64,
}

impl ManualClock {
    #[must_use]
    pub const fn new(now_ms: u64) -> Self {
        Self { now_ms }
    }

    pub fn advance(&mut self, delta_ms: u64) -> Result<u64, ApiError> {
        self.now_ms = self
            .now_ms
            .checked_add(delta_ms)
            .ok_or_else(|| ApiError::Overflow {
                context: "clock advance overflow".to_owned(),
            })?;
        Ok(self.now_ms)
    }
}

impl ClockPort for ManualClock {
    fn now_millis(&self) -> u64 {
        self.now_ms
    }
}

#[derive(Debug, Clone, Default)]
pub struct InMemoryStateStore {
    rv: ResourceVersion,
    objects: BTreeMap<ResourceKey, KubeObject>,
}

impl InMemoryStateStore {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

impl StateStorePort for InMemoryStateStore {
    fn current_rv(&self) -> ResourceVersion {
        self.rv
    }

    fn allocate_rv(&mut self) -> Result<ResourceVersion, ApiError> {
        let next = self.rv.checked_next()?;
        self.rv = next;
        Ok(next)
    }

    fn get(&self, key: &ResourceKey) -> Result<Option<KubeObject>, ApiError> {
        Ok(self.objects.get(key).cloned())
    }

    fn list(
        &self,
        kind: ResourceKind,
        namespace: Option<&str>,
    ) -> Result<Vec<KubeObject>, ApiError> {
        Ok(self
            .objects
            .iter()
            .filter(|(k, _)| {
                k.kind == kind && (namespace.is_none() || k.namespace.as_deref() == namespace)
            })
            .map(|(_, v)| v.clone())
            .collect())
    }

    fn put(&mut self, obj: KubeObject) -> Result<(), ApiError> {
        self.objects.insert(obj.key(), obj);
        Ok(())
    }

    fn delete(&mut self, key: &ResourceKey) -> Result<Option<KubeObject>, ApiError> {
        Ok(self.objects.remove(key))
    }
}

#[derive(Debug, Clone, Default)]
pub struct InMemoryWatchBus {
    events: Vec<WatchEvent>,
    compacted_rv: ResourceVersion,
}

impl InMemoryWatchBus {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

impl WatchBusPort for InMemoryWatchBus {
    fn publish(&mut self, event: WatchEvent) -> Result<(), ApiError> {
        self.events.push(event);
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

#[derive(Debug, Clone)]
struct FacetSlot {
    alive: bool,
    abort_count: u64,
    sqlite_rows: BTreeMap<ResourceKey, KubeObject>,
}

impl Default for FacetSlot {
    fn default() -> Self {
        Self {
            alive: true,
            abort_count: 0,
            sqlite_rows: BTreeMap::new(),
        }
    }
}

/// Deterministic in-memory model of symmetric isolated Child Facets (preserving durable
/// per-facet SQLite storage across `abort()` restarts).
#[derive(Debug, Clone)]
pub struct SimulatedFacetSupervisor {
    profile: AdapterProfile,
    facets: BTreeMap<FacetId, FacetSlot>,
}

impl SimulatedFacetSupervisor {
    #[must_use]
    pub fn new(profile: AdapterProfile) -> Self {
        Self {
            profile,
            facets: BTreeMap::new(),
        }
    }

    #[must_use]
    pub const fn profile(&self) -> AdapterProfile {
        self.profile
    }
}

impl FacetSupervisorPort for SimulatedFacetSupervisor {
    fn get(&mut self, facet: &FacetId) -> Result<(), ApiError> {
        let slot = self.facets.entry(facet.clone()).or_default();
        if !slot.alive {
            return Err(ApiError::FacetUnavailable {
                facet: facet.clone(),
            });
        }
        Ok(())
    }

    fn abort(&mut self, facet: &FacetId) -> Result<(), ApiError> {
        let slot = self.facets.entry(facet.clone()).or_default();
        slot.alive = false;
        slot.abort_count = slot.abort_count.saturating_add(1);
        Ok(())
    }

    fn recover(&mut self, facet: &FacetId) -> Result<(), ApiError> {
        let slot = self.facets.entry(facet.clone()).or_default();
        slot.alive = true;
        Ok(())
    }

    fn delete(&mut self, facet: &FacetId) -> Result<(), ApiError> {
        self.facets.remove(facet);
        Ok(())
    }

    fn is_alive(&self, facet: &FacetId) -> bool {
        self.facets.get(facet).is_none_or(|s| s.alive)
    }

    fn facet_get(
        &self,
        facet: &FacetId,
        key: &ResourceKey,
    ) -> Result<Option<KubeObject>, ApiError> {
        let Some(slot) = self.facets.get(facet) else {
            return Ok(None);
        };
        if !slot.alive {
            return Err(ApiError::FacetUnavailable {
                facet: facet.clone(),
            });
        }
        Ok(slot.sqlite_rows.get(key).cloned())
    }

    fn facet_list(&self, facet: &FacetId, kind: ResourceKind) -> Result<Vec<KubeObject>, ApiError> {
        let Some(slot) = self.facets.get(facet) else {
            return Ok(Vec::new());
        };
        if !slot.alive {
            return Err(ApiError::FacetUnavailable {
                facet: facet.clone(),
            });
        }
        Ok(slot
            .sqlite_rows
            .iter()
            .filter(|(k, _)| k.kind == kind)
            .map(|(_, v)| v.clone())
            .collect())
    }

    fn facet_put(&mut self, facet: &FacetId, obj: KubeObject) -> Result<(), ApiError> {
        let slot = self.facets.entry(facet.clone()).or_default();
        if !slot.alive {
            return Err(ApiError::FacetUnavailable {
                facet: facet.clone(),
            });
        }
        slot.sqlite_rows.insert(obj.key(), obj);
        Ok(())
    }

    fn facet_delete(
        &mut self,
        facet: &FacetId,
        key: &ResourceKey,
    ) -> Result<Option<KubeObject>, ApiError> {
        let Some(slot) = self.facets.get_mut(facet) else {
            return Ok(None);
        };
        if !slot.alive {
            return Err(ApiError::FacetUnavailable {
                facet: facet.clone(),
            });
        }
        Ok(slot.sqlite_rows.remove(key))
    }

    fn facet_abort_count(&self, facet: &FacetId) -> u64 {
        self.facets.get(facet).map_or(0, |s| s.abort_count)
    }

    fn active_facets(&self) -> Vec<FacetId> {
        self.facets.keys().cloned().collect()
    }
}
