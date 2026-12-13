use serde::{Deserialize, Serialize};

use crate::types::ResourceKind;

/// Authenticated caller identity supplied by `AuthnPort`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum CallerIdentity {
    /// Unauthenticated caller — always denied fail-closed (403).
    Anonymous,
    /// Full cluster administrator identity.
    ClusterAdmin,
    /// Authenticated worker `kubelet` node identity (`system:node:<name>`).
    Node(String),
    /// Namespaced Kubernetes ServiceAccount identity.
    ServiceAccount { namespace: String, name: String },
    /// Standard authenticated user with group memberships.
    User {
        username: String,
        groups: Vec<String>,
    },
}

/// Kubernetes API authorization verb.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Verb {
    Get,
    List,
    Watch,
    Create,
    Update,
    Patch,
    Delete,
}

/// Authorization query evaluated by the fail-closed `NodeRestriction`/RBAC engine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthzRequest {
    pub caller: CallerIdentity,
    pub verb: Verb,
    pub resource: ResourceKind,
    pub namespace: Option<String>,
    pub name: Option<String>,
    pub subresource: Option<String>,
    pub field_selector: Option<String>,
    pub is_discovery: bool,
}

/// Explicit RBAC allow rule (default is always deny / fail-closed).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RbacRule {
    pub verbs: Vec<Verb>,
    pub resources: Vec<ResourceKind>,
    /// `None` applies cluster-wide; `Some(list)` restricts to listed namespaces.
    pub namespaces: Option<Vec<String>>,
}

/// Binds a caller identity to a list of explicit RBAC allow rules.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoleBinding {
    pub subject: CallerIdentity,
    pub rules: Vec<RbacRule>,
}
