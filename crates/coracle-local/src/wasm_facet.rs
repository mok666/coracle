use coracle_ports::{
    ApiError, FacetId, FacetSupervisorPort, KubeObject, ResourceKey, ResourceKind,
};
use std::path::{Path, PathBuf};

#[derive(Debug)]
pub struct WasmtimeFacetSupervisor {
    facets_dir: PathBuf,
}

impl WasmtimeFacetSupervisor {
    pub fn new(
        _facets_dir: &Path,
        _wasm_module_path: &Path,
        _fuel_limit: u64,
    ) -> Result<Self, ApiError> {
        Err(ApiError::Invalid {
            reason: "not yet implemented".to_owned(),
        })
    }

    #[must_use]
    pub fn facet_sqlite_path(&self, facet: &FacetId) -> PathBuf {
        match facet {
            FacetId::Cluster => self.facets_dir.join("cluster.sqlite"),
            FacetId::Namespace(ns) => self.facets_dir.join(format!("ns-{ns}.sqlite")),
        }
    }

    pub fn facet_eval_count(&mut self, _facet: &FacetId) -> Result<u64, ApiError> {
        Err(ApiError::Invalid {
            reason: "not yet implemented".to_owned(),
        })
    }

    #[must_use]
    pub const fn module_import_count(&self) -> usize {
        0
    }
}

impl FacetSupervisorPort for WasmtimeFacetSupervisor {
    fn get(&mut self, _facet: &FacetId) -> Result<(), ApiError> {
        Err(ApiError::Invalid {
            reason: "not yet implemented".to_owned(),
        })
    }

    fn abort(&mut self, _facet: &FacetId) -> Result<(), ApiError> {
        Err(ApiError::Invalid {
            reason: "not yet implemented".to_owned(),
        })
    }

    fn recover(&mut self, _facet: &FacetId) -> Result<(), ApiError> {
        Err(ApiError::Invalid {
            reason: "not yet implemented".to_owned(),
        })
    }

    fn delete(&mut self, _facet: &FacetId) -> Result<(), ApiError> {
        Err(ApiError::Invalid {
            reason: "not yet implemented".to_owned(),
        })
    }

    fn is_alive(&self, _facet: &FacetId) -> bool {
        false
    }

    fn facet_get(
        &self,
        _facet: &FacetId,
        _key: &ResourceKey,
    ) -> Result<Option<KubeObject>, ApiError> {
        Err(ApiError::Invalid {
            reason: "not yet implemented".to_owned(),
        })
    }

    fn facet_list(
        &self,
        _facet: &FacetId,
        _kind: ResourceKind,
    ) -> Result<Vec<KubeObject>, ApiError> {
        Err(ApiError::Invalid {
            reason: "not yet implemented".to_owned(),
        })
    }

    fn facet_put(&mut self, _facet: &FacetId, _obj: KubeObject) -> Result<(), ApiError> {
        Err(ApiError::Invalid {
            reason: "not yet implemented".to_owned(),
        })
    }

    fn facet_delete(
        &mut self,
        _facet: &FacetId,
        _key: &ResourceKey,
    ) -> Result<Option<KubeObject>, ApiError> {
        Err(ApiError::Invalid {
            reason: "not yet implemented".to_owned(),
        })
    }

    fn facet_abort_count(&self, _facet: &FacetId) -> u64 {
        0
    }

    fn active_facets(&self) -> Vec<FacetId> {
        Vec::new()
    }
}
