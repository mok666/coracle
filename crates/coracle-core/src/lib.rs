#![forbid(unsafe_code)]
//! Pure Rust functional core for Coracle (zero I/O, dual-compiled for native and wasm32-unknown-unknown).

pub mod authz;
pub mod control_plane;
pub mod defaults;
pub mod lease;
pub mod memory;
pub mod meta;
pub mod selector;
pub mod watch;

#[cfg(kani)]
mod kani_proofs;

pub use authz::Authorizer;
pub use control_plane::{ControlPlane, DeleteOutcome, DeletePreconditions};
pub use defaults::{
    default_pod_spec, default_volume, DEFAULT_TOKEN_EXPIRATION_SECONDS, DEFAULT_VOLUME_MODE,
};
pub use lease::{compute_lease_expiry, is_lease_valid};
pub use memory::{
    AdapterProfile, InMemoryStateStore, InMemoryWatchBus, ManualClock, SimulatedFacetSupervisor,
};
pub use meta::{check_cas, is_dns_label, is_dns_subdomain, validate_meta};
pub use selector::{FieldRequirement, FieldSelector, LabelRequirement, LabelSelector};
pub use watch::project_watch_event;

#[cfg(test)]
mod tests {
    use super::*;
    use coracle_ports::{
        AuthzRequest, CallerIdentity, ObjectMeta, Pod, PodPhase, PodSpec, ResourceKind,
        ResourceVersion, SecretData, Verb,
    };

    #[test]
    fn unit_p1_p6_rv_overflow_and_cas_guards() {
        assert_eq!(
            ResourceVersion::new(41).checked_next(),
            Ok(ResourceVersion::new(42))
        );
        let overflow = ResourceVersion::new(u64::MAX).checked_next();
        assert!(matches!(overflow, Err(e) if e.status_code() == 500));

        assert!(check_cas(ResourceVersion::new(5), ResourceVersion::new(5)).is_ok());
        assert!(matches!(
            check_cas(ResourceVersion::new(4), ResourceVersion::new(5)),
            Err(e) if e.status_code() == 409
        ));
    }

    #[test]
    fn unit_p6_lease_expiry_overflow_guard() {
        assert_eq!(compute_lease_expiry(100, 50), Ok(150));
        let overflow = compute_lease_expiry(u64::MAX, 1);
        assert!(matches!(overflow, Err(e) if e.status_code() == 500));
    }

    #[test]
    fn unit_p5_anonymous_denied_all_verbs_and_resources() {
        let authz = Authorizer::new(Vec::new());
        let verbs = [
            Verb::Get,
            Verb::List,
            Verb::Watch,
            Verb::Create,
            Verb::Update,
            Verb::Patch,
            Verb::Delete,
        ];
        let resources = [
            ResourceKind::Namespace,
            ResourceKind::Node,
            ResourceKind::Lease,
            ResourceKind::Pod,
            ResourceKind::Event,
            ResourceKind::ConfigMap,
            ResourceKind::Secret,
            ResourceKind::Service,
            ResourceKind::ServiceAccount,
        ];
        for verb in verbs {
            for resource in resources {
                for is_discovery in [false, true] {
                    let req = AuthzRequest {
                        caller: CallerIdentity::Anonymous,
                        verb,
                        resource,
                        namespace: Some("default".to_owned()),
                        name: Some("target".to_owned()),
                        subresource: None,
                        field_selector: None,
                        is_discovery,
                    };
                    assert!(matches!(
                        authz.authorize(&req, &[]),
                        Err(e) if e.status_code() == 403
                    ));
                }
            }
        }
    }

    #[test]
    fn unit_p5_p6_unreferenced_secret_and_redaction() {
        let authz = Authorizer::new(Vec::new());
        let pod = Pod {
            meta: ObjectMeta::new("web-1", Some("default".to_owned())),
            spec: PodSpec {
                node_name: Some("node-a".to_owned()),
                service_account_name: "default".to_owned(),
                referenced_secrets: vec!["other-secret".to_owned()],
                referenced_config_maps: Vec::new(),
                containers: vec!["nginx".to_owned()],
                wire_spec_json: String::new(),
            },
            phase: PodPhase::Running,
        };
        let req = AuthzRequest {
            caller: CallerIdentity::Node("node-a".to_owned()),
            verb: Verb::Get,
            resource: ResourceKind::Secret,
            namespace: Some("default".to_owned()),
            name: Some("db-password".to_owned()),
            subresource: None,
            field_selector: None,
            is_discovery: false,
        };
        assert!(matches!(
            authz.authorize(&req, &[pod]),
            Err(e) if e.status_code() == 403
        ));

        let mut secret = SecretData::new();
        secret.insert("token", b"TOP_SECRET_KEY_999".to_vec());
        let dbg = format!("{secret:?}");
        let disp = format!("{secret}");
        assert!(!dbg.contains("TOP_SECRET_KEY_999"));
        assert!(!disp.contains("TOP_SECRET_KEY_999"));
    }

    #[test]
    fn unit_p6_meta_and_selector_validation() {
        assert!(validate_meta(ResourceKind::Node, &ObjectMeta::new("UPPER", None)).is_err());
        assert!(validate_meta(
            ResourceKind::Node,
            &ObjectMeta::new("node-1", Some("default".to_owned()))
        )
        .is_err());
        assert!(validate_meta(ResourceKind::Pod, &ObjectMeta::new("pod-1", None)).is_err());
        assert!(validate_meta(
            ResourceKind::Pod,
            &ObjectMeta::new("pod-1", Some("default".to_owned()))
        )
        .is_ok());

        assert!(FieldSelector::parse("=bad").is_err());
        assert!(FieldSelector::parse("no_operator").is_err());
        assert!(LabelSelector::parse("a=b,c!=d").is_ok());
    }

    /// The whole visitor on every ASCII separator (Kani proves the split itself, on bytes).
    #[test]
    fn unit_p6_only_a_comma_splits_selector_clauses() {
        for sep in 0u8..128 {
            let input = format!("a={}b=", char::from(sep));
            let mut keys = Vec::new();
            let result = selector::visit_selector_clauses(&input, |k, _, negated| {
                keys.push((k.to_owned(), negated));
            });
            assert!(result.is_ok(), "{input:?}");
            let want: &[&str] = if sep == b',' { &["a", "b"] } else { &["a"] };
            assert_eq!(
                keys,
                want.iter()
                    .map(|k| ((*k).to_owned(), false))
                    .collect::<Vec<_>>(),
                "{input:?}"
            );
        }
    }
}
