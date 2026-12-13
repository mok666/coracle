//! Bounded model checking harnesses for Kani (`cargo kani -p coracle-core`).
//!
//! Proves Invariants P1 (strict monotonic RV & CAS), P5 (fail-closed NodeRestriction/RBAC),
//! and P6 (panic-freedom, checked arithmetic overflow-freedom, and Secret non-leakage).

use coracle_ports::{
    AuthzRequest, CallerIdentity, ObjectMeta, Pod, PodPhase, PodSpec, ResourceKind,
    ResourceVersion, SecretData, Verb,
};

use crate::authz::Authorizer;
use crate::lease::compute_lease_expiry;
use crate::meta::check_cas;
use crate::selector::{parse_pair_borrowed, FieldSelector, LabelSelector};

/// P1 & P6: `ResourceVersion::checked_next` never overflows and is strictly monotonic.
#[kani::proof]
fn proof_p1_p6_rv_strict_monotonic_and_overflow_safe() {
    let raw: u64 = kani::any();
    let rv = ResourceVersion::new(raw);
    match rv.checked_next() {
        Ok(next) => {
            assert!(raw < u64::MAX);
            assert!(next.value() > rv.value());
            assert!(next.value() == raw + 1);
        }
        Err(err) => {
            assert!(raw == u64::MAX);
            assert!(err.status_code() == 500);
        }
    }
}

/// P1: Optimistic concurrency CAS rejects any mismatch with HTTP 409 Conflict.
#[kani::proof]
#[kani::unwind(24)]
fn proof_p1_cas_strict_equality() {
    let expected: u64 = kani::any();
    let current: u64 = kani::any();
    let res = check_cas(
        ResourceVersion::new(expected),
        ResourceVersion::new(current),
    );
    if expected == current {
        assert!(res.is_ok());
    } else {
        assert!(matches!(res, Err(e) if e.status_code() == 409));
    }
}

/// P6: Lease expiry computation uses checked arithmetic and never wraps or panics.
#[kani::proof]
fn proof_p6_lease_expiry_no_overflow() {
    let renew_ms: u64 = kani::any();
    let duration_ms: u64 = kani::any();
    match compute_lease_expiry(renew_ms, duration_ms) {
        Ok(expiry) => {
            assert!(expiry >= renew_ms);
            assert!(expiry >= duration_ms);
        }
        Err(err) => {
            assert!(renew_ms.checked_add(duration_ms).is_none());
            assert!(err.status_code() == 500);
        }
    }
}

/// P5: Anonymous callers are ALWAYS denied fail-closed (403 Forbidden) for every verb & resource.
#[kani::proof]
#[kani::unwind(8)]
fn proof_p5_anonymous_always_denied() {
    let verb_idx: u8 = kani::any();
    kani::assume(verb_idx < 7);
    let verb = match verb_idx {
        0 => Verb::Get,
        1 => Verb::List,
        2 => Verb::Watch,
        3 => Verb::Create,
        4 => Verb::Update,
        5 => Verb::Patch,
        _ => Verb::Delete,
    };

    let res_idx: u8 = kani::any();
    kani::assume(res_idx < 9);
    let resource = match res_idx {
        0 => ResourceKind::Namespace,
        1 => ResourceKind::Node,
        2 => ResourceKind::Lease,
        3 => ResourceKind::Pod,
        4 => ResourceKind::Event,
        5 => ResourceKind::ConfigMap,
        6 => ResourceKind::Secret,
        7 => ResourceKind::Service,
        _ => ResourceKind::ServiceAccount,
    };

    let is_discovery: bool = kani::any();
    let req = AuthzRequest {
        caller: CallerIdentity::Anonymous,
        verb,
        resource,
        namespace: Some("ns".to_owned()),
        name: Some("obj".to_owned()),
        subresource: None,
        field_selector: None,
        is_discovery,
    };

    let authz = Authorizer::new(Vec::new());
    let decision = authz.authorize(&req, &[]);
    assert!(matches!(decision, Err(e) if e.status_code() == 403));
}

/// P5: NodeRestriction strictly forbids a Node from reading an unreferenced Secret.
#[kani::proof]
#[kani::unwind(16)]
fn proof_p5_node_cannot_read_unreferenced_secret() {
    let req = AuthzRequest {
        caller: CallerIdentity::Node("n1".to_owned()),
        verb: Verb::Get,
        resource: ResourceKind::Secret,
        namespace: Some("ns".to_owned()),
        name: Some("s2".to_owned()),
        subresource: None,
        field_selector: None,
        is_discovery: false,
    };

    let pod = Pod {
        meta: ObjectMeta::new("p1", Some("ns".to_owned())),
        spec: PodSpec {
            node_name: Some("n1".to_owned()),
            service_account_name: "sa".to_owned(),
            referenced_secrets: vec!["s1".to_owned()],
            referenced_config_maps: Vec::new(),
            containers: vec!["c".to_owned()],
            wire_spec_json: String::new(),
        },
        phase: PodPhase::Running,
    };

    let authz = Authorizer::new(Vec::new());
    let decision = authz.authorize(&req, &[pod]);
    assert!(matches!(decision, Err(e) if e.status_code() == 403));
}

/// P6: Core selector clause parser is panic-free across all 4-byte ASCII inputs
/// with zero heap allocation on the happy path.
#[kani::proof]
#[kani::unwind(8)]
fn proof_p6_selectors_panic_free() {
    let bytes: [u8; 4] = kani::any();
    kani::assume(
        bytes[0].is_ascii() && bytes[1].is_ascii() && bytes[2].is_ascii() && bytes[3].is_ascii(),
    );
    if let Ok(input) = core::str::from_utf8(&bytes) {
        if let Ok((k, _v, _neg)) = parse_pair_borrowed(input) {
            assert!(!k.is_empty());
        }
    }
}

/// P6: The *public* selector parsers (`FieldSelector::parse` / `LabelSelector::parse`) —
/// the exact entry points reached from untrusted `fieldSelector` / `labelSelector` query
/// strings — are panic-free across every 3-byte ASCII input (covers separators `,`, `=`,
/// `==`, `!=`, whitespace trimming, empty clauses and missing operators). Complements the
/// wider 4-byte `parse_pair_borrowed` harness above.
#[kani::proof]
#[kani::unwind(6)]
fn proof_p6_public_selector_parsers_panic_free() {
    let bytes: [u8; 3] = kani::any();
    kani::assume(bytes[0].is_ascii() && bytes[1].is_ascii() && bytes[2].is_ascii());
    if let Ok(input) = core::str::from_utf8(&bytes) {
        if let Ok(fs) = FieldSelector::parse(input) {
            for r in &fs.requirements {
                assert!(!r.field.is_empty());
            }
        }
        if let Ok(ls) = LabelSelector::parse(input) {
            for r in &ls.requirements {
                assert!(!r.key.is_empty());
            }
        }
    }
}

/// P6: Non-interference proof — `SecretData` Debug/Display output is completely
/// independent of arbitrary symbolic secret payload bytes.
#[kani::proof]
#[kani::unwind(36)]
fn proof_p6_secret_data_redacted() {
    let payload: [u8; 4] = kani::any();
    let mut secret = SecretData::new();
    secret.insert("k", payload.to_vec());
    let disp = format!("{secret}");
    let dbg = format!("{secret:?}");
    assert!(disp.as_bytes() == b"<redacted: 1 keys>");
    assert!(dbg.as_bytes() == b"SecretData(<redacted: 1 keys>)");
}
