use coracle_ports::{ApiError, KubeObject};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldRequirement {
    pub field: String,
    pub value: String,
    pub negated: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FieldSelector {
    pub requirements: Vec<FieldRequirement>,
}

impl FieldSelector {
    pub fn parse(_input: &str) -> Result<Self, ApiError> {
        Err(ApiError::Invalid {
            reason: "not yet implemented".to_owned(),
        })
    }

    #[must_use]
    pub fn matches(&self, _obj: &KubeObject) -> bool {
        false
    }

    #[must_use]
    pub fn spec_node_name(&self) -> Option<&str> {
        None
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LabelRequirement {
    pub key: String,
    pub value: String,
    pub negated: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LabelSelector {
    pub requirements: Vec<LabelRequirement>,
}

impl LabelSelector {
    pub fn parse(_input: &str) -> Result<Self, ApiError> {
        Err(ApiError::Invalid {
            reason: "not yet implemented".to_owned(),
        })
    }

    #[must_use]
    pub fn matches(&self, _obj: &KubeObject) -> bool {
        false
    }
}
