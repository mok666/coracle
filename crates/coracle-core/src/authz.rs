use coracle_ports::{ApiError, AuthzRequest, CallerIdentity, Pod, ResourceKind, RoleBinding, Verb};

use crate::selector::FieldSelector;

/// Fail-closed `NodeRestriction` and RBAC authorization engine (Invariant P5).
///
/// Every request is denied with HTTP 403 Forbidden unless explicitly permitted.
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

    /// Evaluates an authorization request strictly fail-closed.
    ///
    /// `pods_on_node` must contain only Pods currently bound to the requesting `Node`.
    pub fn authorize(&self, req: &AuthzRequest, pods_on_node: &[Pod]) -> Result<(), ApiError> {
        match &req.caller {
            CallerIdentity::Anonymous => Err(ApiError::Forbidden {
                reason: "anonymous requests are denied fail-closed".to_owned(),
            }),
            CallerIdentity::ClusterAdmin => Ok(()),
            CallerIdentity::Node(node_name) => authorize_node(node_name, req, pods_on_node),
            CallerIdentity::User { .. } | CallerIdentity::ServiceAccount { .. } => {
                self.authorize_rbac(req)
            }
        }
    }

    fn authorize_rbac(&self, req: &AuthzRequest) -> Result<(), ApiError> {
        for binding in &self.bindings {
            if binding.subject != req.caller {
                continue;
            }
            if req.is_discovery {
                return Ok(());
            }
            for rule in &binding.rules {
                let verb_ok = rule.verbs.contains(&req.verb);
                let resource_ok = rule.resources.contains(&req.resource);
                let ns_ok = match (&rule.namespaces, &req.namespace) {
                    (None, _) => true,
                    (Some(allowed), Some(req_ns)) => allowed.iter().any(|ns| ns == req_ns),
                    (Some(_), None) => false,
                };
                if verb_ok && resource_ok && ns_ok {
                    return Ok(());
                }
            }
        }
        Err(ApiError::Forbidden {
            reason: "RBAC denied (fail-closed)".to_owned(),
        })
    }
}

fn authorize_node(
    node_name: &str,
    req: &AuthzRequest,
    pods_on_node: &[Pod],
) -> Result<(), ApiError> {
    if node_name.is_empty() {
        return Err(ApiError::Forbidden {
            reason: "empty node identity denied".to_owned(),
        });
    }
    if req.is_discovery {
        return Ok(());
    }

    match req.resource {
        ResourceKind::Node => {
            let allowed_verb = matches!(
                req.verb,
                Verb::Get | Verb::Create | Verb::Update | Verb::Patch
            );
            if allowed_verb && req.name.as_deref() == Some(node_name) {
                return Ok(());
            }
            // The kubelet's Node informer lists/watches with
            // `fieldSelector=metadata.name=<self>`: the conjunction can only ever match
            // its own Node, so it is allowed exactly like a GET of that Node.
            if matches!(req.verb, Verb::List | Verb::Watch) && req.name.is_none() {
                if let Some(raw_sel) = req.field_selector.as_deref() {
                    if let Ok(parsed) = FieldSelector::parse(raw_sel) {
                        if parsed.metadata_name() == Some(node_name) {
                            return Ok(());
                        }
                    }
                }
            }
            Err(ApiError::Forbidden {
                reason: "NodeRestriction: node may only access its own Node".to_owned(),
            })
        }
        ResourceKind::Lease => {
            let allowed_verb = matches!(
                req.verb,
                Verb::Get | Verb::Create | Verb::Update | Verb::Patch
            );
            let ns_ok = matches!(req.namespace.as_deref(), None | Some("kube-node-lease"));
            if allowed_verb && ns_ok && req.name.as_deref() == Some(node_name) {
                return Ok(());
            }
            Err(ApiError::Forbidden {
                reason: "NodeRestriction: node may only access its own Lease".to_owned(),
            })
        }
        ResourceKind::Pod => match req.verb {
            Verb::List | Verb::Watch => {
                let Some(raw_sel) = req.field_selector.as_deref() else {
                    return Err(ApiError::Forbidden {
                        reason:
                            "NodeRestriction: Pod list/watch requires fieldSelector=spec.nodeName"
                                .to_owned(),
                    });
                };
                let parsed = FieldSelector::parse(raw_sel).map_err(|_| ApiError::Forbidden {
                    reason: "NodeRestriction: invalid fieldSelector denied fail-closed".to_owned(),
                })?;
                if parsed.spec_node_name() == Some(node_name) {
                    Ok(())
                } else {
                    Err(ApiError::Forbidden {
                        reason: "NodeRestriction: node cannot watch pods on another node"
                            .to_owned(),
                    })
                }
            }
            Verb::Get | Verb::Update | Verb::Patch => {
                let Some(pod_name) = req.name.as_deref() else {
                    return Err(ApiError::Forbidden {
                        reason: "NodeRestriction: pod name required".to_owned(),
                    });
                };
                let owned = pods_on_node.iter().any(|p| {
                    p.meta.name == pod_name
                        && p.meta.namespace == req.namespace
                        && p.spec.node_name.as_deref() == Some(node_name)
                });
                if owned {
                    Ok(())
                } else {
                    Err(ApiError::Forbidden {
                        reason: "NodeRestriction: pod is not bound to this node".to_owned(),
                    })
                }
            }
            Verb::Create | Verb::Delete => Err(ApiError::Forbidden {
                reason: "NodeRestriction: nodes cannot create or delete Pods directly".to_owned(),
            }),
        },
        ResourceKind::Secret => {
            if req.verb != Verb::Get {
                return Err(ApiError::Forbidden {
                    reason: "NodeRestriction: nodes may only GET referenced Secrets".to_owned(),
                });
            }
            let Some(secret_name) = req.name.as_deref() else {
                return Err(ApiError::Forbidden {
                    reason: "NodeRestriction: secret name required".to_owned(),
                });
            };
            let referenced = pods_on_node.iter().any(|p| {
                p.spec.node_name.as_deref() == Some(node_name)
                    && p.meta.namespace == req.namespace
                    && p.spec.referenced_secrets.iter().any(|s| s == secret_name)
            });
            if referenced {
                Ok(())
            } else {
                Err(ApiError::Forbidden {
                    reason: "NodeRestriction: secret is not referenced by any Pod on this node"
                        .to_owned(),
                })
            }
        }
        ResourceKind::ConfigMap => {
            if req.verb != Verb::Get {
                return Err(ApiError::Forbidden {
                    reason: "NodeRestriction: nodes may only GET referenced ConfigMaps".to_owned(),
                });
            }
            let Some(cm_name) = req.name.as_deref() else {
                return Err(ApiError::Forbidden {
                    reason: "NodeRestriction: ConfigMap name required".to_owned(),
                });
            };
            let referenced = pods_on_node.iter().any(|p| {
                p.spec.node_name.as_deref() == Some(node_name)
                    && p.meta.namespace == req.namespace
                    && p.spec.referenced_config_maps.iter().any(|c| c == cm_name)
            });
            if referenced {
                Ok(())
            } else {
                Err(ApiError::Forbidden {
                    reason: "NodeRestriction: ConfigMap is not referenced by any Pod on this node"
                        .to_owned(),
                })
            }
        }
        ResourceKind::Service => {
            if matches!(req.verb, Verb::Get | Verb::List | Verb::Watch) {
                Ok(())
            } else {
                Err(ApiError::Forbidden {
                    reason: "NodeRestriction: nodes have read-only access to Services".to_owned(),
                })
            }
        }
        ResourceKind::Event => {
            if matches!(req.verb, Verb::Create | Verb::Patch | Verb::List) {
                Ok(())
            } else {
                Err(ApiError::Forbidden {
                    reason: "NodeRestriction: nodes may only create/patch/list Events".to_owned(),
                })
            }
        }
        ResourceKind::CsiNode => {
            // Like Kubernetes' NodeRestriction: a kubelet manages only the CSINode that
            // carries its own Node's name.
            let allowed_verb = matches!(
                req.verb,
                Verb::Get | Verb::Create | Verb::Update | Verb::Patch
            );
            if allowed_verb && req.name.as_deref() == Some(node_name) {
                Ok(())
            } else {
                Err(ApiError::Forbidden {
                    reason: "NodeRestriction: node may only access its own CSINode".to_owned(),
                })
            }
        }
        ResourceKind::Namespace | ResourceKind::ServiceAccount => Err(ApiError::Forbidden {
            reason: "NodeRestriction: resource access denied".to_owned(),
        }),
    }
}
