use coracle_ports::{ApiError, KubeObject, PodPhase};

/// Single field selector predicate (`field=val`, `field==val`, or `field!=val`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldRequirement {
    pub field: String,
    pub value: String,
    pub negated: bool,
}

/// Parsed Kubernetes `fieldSelector` (panic-free on arbitrary input — Invariant P6).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FieldSelector {
    pub requirements: Vec<FieldRequirement>,
}

impl FieldSelector {
    /// Parses a comma-separated Kubernetes field selector string without panicking.
    pub fn parse(input: &str) -> Result<Self, ApiError> {
        let trimmed = input.trim_ascii();
        if trimmed.is_empty() {
            return Ok(Self::default());
        }

        let mut requirements = Vec::new();
        for clause in trimmed.split(',') {
            let clause = clause.trim_ascii();
            if clause.is_empty() {
                return Err(ApiError::Invalid {
                    reason: "empty clause in fieldSelector".to_owned(),
                });
            }
            let req = parse_pair(clause, "fieldSelector")?;
            requirements.push(FieldRequirement {
                field: req.0,
                value: req.1,
                negated: req.2,
            });
        }
        Ok(Self { requirements })
    }

    /// Evaluates all field predicates against a Kubernetes object.
    #[must_use]
    pub fn matches(&self, obj: &KubeObject) -> bool {
        self.requirements.iter().all(|req| {
            let actual = extract_field(obj, &req.field);
            let matched = actual.as_deref() == Some(req.value.as_str());
            if req.negated {
                !matched
            } else {
                matched
            }
        })
    }

    /// Extracts a positive `spec.nodeName=<node>` constraint if present.
    #[must_use]
    pub fn spec_node_name(&self) -> Option<&str> {
        self.requirements
            .iter()
            .find(|r| !r.negated && r.field == "spec.nodeName")
            .map(|r| r.value.as_str())
    }
}

/// Single label selector predicate (`key=val`, `key==val`, or `key!=val`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LabelRequirement {
    pub key: String,
    pub value: String,
    pub negated: bool,
}

/// Parsed Kubernetes `labelSelector` (panic-free on arbitrary input — Invariant P6).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LabelSelector {
    pub requirements: Vec<LabelRequirement>,
}

impl LabelSelector {
    /// Parses a comma-separated Kubernetes label selector string without panicking.
    pub fn parse(input: &str) -> Result<Self, ApiError> {
        let trimmed = input.trim_ascii();
        if trimmed.is_empty() {
            return Ok(Self::default());
        }

        let mut requirements = Vec::new();
        for clause in trimmed.split(',') {
            let clause = clause.trim_ascii();
            if clause.is_empty() {
                return Err(ApiError::Invalid {
                    reason: "empty clause in labelSelector".to_owned(),
                });
            }
            let req = parse_pair(clause, "labelSelector")?;
            requirements.push(LabelRequirement {
                key: req.0,
                value: req.1,
                negated: req.2,
            });
        }
        Ok(Self { requirements })
    }

    /// Evaluates all label predicates against `object.metadata.labels`.
    #[must_use]
    pub fn matches(&self, obj: &KubeObject) -> bool {
        let labels = &obj.meta().labels;
        self.requirements.iter().all(|req| {
            let matched = labels.get(&req.key).map(String::as_str) == Some(req.value.as_str());
            if req.negated {
                !matched
            } else {
                matched
            }
        })
    }
}

fn parse_pair(clause: &str, kind: &str) -> Result<(String, String, bool), ApiError> {
    if let Some((lhs, rhs)) = clause.split_once("!=") {
        let k = lhs.trim_ascii();
        let v = rhs.trim_ascii();
        if k.is_empty() {
            return Err(ApiError::Invalid {
                reason: format!("empty key in {kind}"),
            });
        }
        return Ok((k.to_owned(), v.to_owned(), true));
    }
    if let Some((lhs, rhs)) = clause.split_once("==") {
        let k = lhs.trim_ascii();
        let v = rhs.trim_ascii();
        if k.is_empty() {
            return Err(ApiError::Invalid {
                reason: format!("empty key in {kind}"),
            });
        }
        return Ok((k.to_owned(), v.to_owned(), false));
    }
    if let Some((lhs, rhs)) = clause.split_once('=') {
        let k = lhs.trim_ascii();
        let v = rhs.trim_ascii();
        if k.is_empty() {
            return Err(ApiError::Invalid {
                reason: format!("empty key in {kind}"),
            });
        }
        return Ok((k.to_owned(), v.to_owned(), false));
    }
    Err(ApiError::Invalid {
        reason: format!("missing operator in {kind}"),
    })
}

fn extract_field(obj: &KubeObject, field: &str) -> Option<String> {
    match field {
        "metadata.name" => Some(obj.meta().name.clone()),
        "metadata.namespace" => obj.meta().namespace.clone(),
        "spec.nodeName" => match obj {
            KubeObject::Pod(pod) => pod.spec.node_name.clone(),
            _ => None,
        },
        "status.phase" => match obj {
            KubeObject::Pod(pod) => Some(
                match pod.phase {
                    PodPhase::Pending => "Pending",
                    PodPhase::Running => "Running",
                    PodPhase::Succeeded => "Succeeded",
                    PodPhase::Failed => "Failed",
                }
                .to_owned(),
            ),
            KubeObject::Namespace(ns) => Some(ns.phase.clone()),
            _ => None,
        },
        _ => None,
    }
}
