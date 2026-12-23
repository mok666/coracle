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
        let requirements =
            parse_selector_clauses(input, |field, value, negated| FieldRequirement {
                field: field.to_owned(),
                value: value.to_owned(),
                negated,
            })?;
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

    /// Extracts a positive `metadata.name=<name>` constraint if present. The selector is a
    /// conjunction, so every object it matches carries exactly this name.
    #[must_use]
    pub fn metadata_name(&self) -> Option<&str> {
        self.requirements
            .iter()
            .find(|r| !r.negated && r.field == "metadata.name")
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
        let requirements = parse_selector_clauses(input, |key, value, negated| LabelRequirement {
            key: key.to_owned(),
            value: value.to_owned(),
            negated,
        })?;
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

/// Panic-free ASCII byte-index selector clause visitor.
///
/// Splits `input` on `,`, validates every clause with [`parse_pair_borrowed`] and hands each
/// `(key, value, negated)` triple to `visit` as borrowed slices. It never allocates on the
/// happy path, so bounded model checking (Kani/CBMC) can cover arbitrary multi-clause and
/// multi-byte UTF-8 inputs (Invariant P6). The public parsers only add `to_owned` + `push`
/// on top of this function.
///
/// Uses direct ASCII byte scanning (safe UTF-8 boundaries since `,`, `!`, `=` are single-byte
/// ASCII and never occur inside a multi-byte UTF-8 sequence).
pub fn visit_selector_clauses<'a>(
    input: &'a str,
    mut visit: impl FnMut(&'a str, &'a str, bool),
) -> Result<(), ApiError> {
    let trimmed = input.trim_ascii();
    if trimmed.is_empty() {
        return Ok(());
    }

    let bytes = trimmed.as_bytes();
    let mut start = 0usize;
    loop {
        let end = clause_end(bytes, start);
        let Some(clause) = trimmed.get(start..end) else {
            return Err(ApiError::Invalid {
                reason: "invalid selector slice".to_owned(),
            });
        };
        let clause = clause.trim_ascii();
        if clause.is_empty() {
            return Err(ApiError::Invalid {
                reason: "empty clause in selector".to_owned(),
            });
        }
        let (k, v, negated) = parse_pair_borrowed(clause)?;
        visit(k, v, negated);
        if end >= bytes.len() {
            return Ok(());
        }
        start = end.saturating_add(1);
    }
}

/// End of the clause that starts at `start`: the index of the next `,`, or the length of
/// the input. Kept apart from the slicing so that Kani can prove the split over fully
/// symbolic bytes (Invariant P6).
pub(crate) fn clause_end(bytes: &[u8], start: usize) -> usize {
    let mut end = start;
    while end < bytes.len() && bytes[end] != b',' {
        end = end.saturating_add(1);
    }
    end
}

fn parse_selector_clauses<T>(
    input: &str,
    mut make: impl FnMut(&str, &str, bool) -> T,
) -> Result<Vec<T>, ApiError> {
    let mut results = Vec::new();
    visit_selector_clauses(input, |k, v, negated| results.push(make(k, v, negated)))?;
    Ok(results)
}

/// Parses a single `key=val`, `key==val`, or `key!=val` selector clause without heap allocation.
///
/// Panic-free on arbitrary input (verified symbolically by Kani under Invariant P6).
pub fn parse_pair_borrowed(clause: &str) -> Result<(&str, &str, bool), ApiError> {
    let bytes = clause.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'!' && bytes.get(i.saturating_add(1)) == Some(&b'=') {
            let Some(lhs) = clause.get(..i) else {
                return Err(ApiError::Invalid {
                    reason: "invalid selector key".to_owned(),
                });
            };
            let Some(rhs) = clause.get(i.saturating_add(2)..) else {
                return Err(ApiError::Invalid {
                    reason: "invalid selector value".to_owned(),
                });
            };
            let k = lhs.trim_ascii();
            let v = rhs.trim_ascii();
            if k.is_empty() {
                return Err(ApiError::Invalid {
                    reason: "empty key in selector".to_owned(),
                });
            }
            return Ok((k, v, true));
        }
        if bytes[i] == b'=' {
            let val_start = if bytes.get(i.saturating_add(1)) == Some(&b'=') {
                i.saturating_add(2)
            } else {
                i.saturating_add(1)
            };
            let Some(lhs) = clause.get(..i) else {
                return Err(ApiError::Invalid {
                    reason: "invalid selector key".to_owned(),
                });
            };
            let Some(rhs) = clause.get(val_start..) else {
                return Err(ApiError::Invalid {
                    reason: "invalid selector value".to_owned(),
                });
            };
            let k = lhs.trim_ascii();
            let v = rhs.trim_ascii();
            if k.is_empty() {
                return Err(ApiError::Invalid {
                    reason: "empty key in selector".to_owned(),
                });
            }
            return Ok((k, v, false));
        }
        i = i.saturating_add(1);
    }

    Err(ApiError::Invalid {
        reason: "missing operator in selector".to_owned(),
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
