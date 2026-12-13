use coracle_ports::{ApiError, AuthzRequest, Pod, RoleBinding};

#[derive(Debug, Clone, Default)]
pub struct Authorizer {
    bindings: Vec<RoleBinding>,
}

impl Authorizer {
    #[must_use]
    pub fn new(bindings: Vec<RoleBinding>) -> Self {
        Self { bindings }
    }

    #[must_use]
    pub fn bindings(&self) -> &[RoleBinding] {
        &self.bindings
    }

    pub fn authorize(&self, _req: &AuthzRequest, _pods_on_node: &[Pod]) -> Result<(), ApiError> {
        Err(ApiError::Forbidden {
            reason: "not yet implemented".to_owned(),
        })
    }
}
