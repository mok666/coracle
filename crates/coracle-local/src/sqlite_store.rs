use coracle_ports::{
    ApiError, KubeObject, ResourceKey, ResourceKind, ResourceVersion, StateStorePort,
};
use std::path::Path;

#[derive(Debug)]
pub struct SqliteClusterStore;

impl SqliteClusterStore {
    pub fn open(_db_path: &Path) -> Result<Self, ApiError> {
        Err(ApiError::Invalid {
            reason: "not yet implemented".to_owned(),
        })
    }
}

impl StateStorePort for SqliteClusterStore {
    fn current_rv(&self) -> ResourceVersion {
        ResourceVersion::ZERO
    }

    fn allocate_rv(&mut self) -> Result<ResourceVersion, ApiError> {
        Err(ApiError::Invalid {
            reason: "not yet implemented".to_owned(),
        })
    }

    fn get(&self, _key: &ResourceKey) -> Result<Option<KubeObject>, ApiError> {
        Err(ApiError::Invalid {
            reason: "not yet implemented".to_owned(),
        })
    }

    fn list(
        &self,
        _kind: ResourceKind,
        _namespace: Option<&str>,
    ) -> Result<Vec<KubeObject>, ApiError> {
        Err(ApiError::Invalid {
            reason: "not yet implemented".to_owned(),
        })
    }

    fn put(&mut self, _obj: KubeObject) -> Result<(), ApiError> {
        Err(ApiError::Invalid {
            reason: "not yet implemented".to_owned(),
        })
    }

    fn delete(&mut self, _key: &ResourceKey) -> Result<Option<KubeObject>, ApiError> {
        Err(ApiError::Invalid {
            reason: "not yet implemented".to_owned(),
        })
    }
}
