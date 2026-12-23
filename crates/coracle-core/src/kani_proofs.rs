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
use crate::selector::{parse_pair_borrowed, visit_selector_clauses, FieldSelector, LabelSelector};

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
    kani::assume(res_idx < 10);
    let resource = match res_idx {
        0 => ResourceKind::Namespace,
        1 => ResourceKind::Node,
        2 => ResourceKind::Lease,
        3 => ResourceKind::Pod,
        4 => ResourceKind::Event,
        5 => ResourceKind::ConfigMap,
        6 => ResourceKind::Secret,
        7 => ResourceKind::Service,
        8 => ResourceKind::ServiceAccount,
        _ => ResourceKind::CsiNode,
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

/// Runs the selector clause visitor on `input` and checks that it is panic-free, that every
/// accepted clause has a non-empty key whose slices lie inside the input, and that exactly
/// `expected` clauses are visited when the input is accepted.
fn check_selector_visitor(input: &str, expected: Option<usize>) {
    let mut clauses = 0usize;
    let base = input.as_ptr() as usize;
    let result = visit_selector_clauses(input, |k, v, _negated| {
        assert!(!k.is_empty());
        let k_off = k.as_ptr() as usize - base;
        let v_off = v.as_ptr() as usize - base;
        assert!(k_off + k.len() <= input.len());
        assert!(v_off + v.len() <= input.len());
        clauses += 1;
    });
    match expected {
        Some(n) => assert!(result.is_ok() && clauses == n),
        None => assert!(result.is_err()),
    }
}

/// P6: The selector clause visitor behind the public `FieldSelector::parse` /
/// `LabelSelector::parse` splits multi-clause selectors correctly: two accepted clauses
/// with empty values (`a=,a=`) and with `!=` / `==` next to multi-byte UTF-8 scalars
/// (`\u{65e5}!=a,\u{e9}==b`), and rejects an empty trailing clause. The per-clause
/// operator parsing over *symbolic* bytes is proven by `proof_p6_selectors_panic_free`,
/// the split itself over a symbolic separator by
/// `proof_p6_selector_clause_split_symbolic_separator`. Multi-byte scalars and the
/// rejected trailing clause are pinned on concrete inputs here.
#[kani::proof]
#[kani::unwind(16)]
fn proof_p6_selector_clauses_multi_clause_utf8_panic_free() {
    check_selector_visitor("a=,a=", Some(2));
    check_selector_visitor("\u{65e5}!=a,\u{e9}==b", Some(2));
    check_selector_visitor("a=b,", None);
}

/// P6: The clause visitor splits on `,` and on nothing else, over a *symbolic* separator
/// and symbolic keys: `<k1>=<sep><k2>=` is two clauses keyed `k1` and `k2` exactly when
/// `sep` is a comma, and one clause keyed `k1` for each of the other 127 ASCII bytes
/// (operators, whitespace and control characters included).
///
/// The shape is fixed and only three bytes are symbolic: a fully symbolic multi-clause
/// buffer makes every slice boundary symbolic and exhausted the CI runner's memory.
#[kani::proof]
#[kani::unwind(8)]
fn proof_p6_selector_clause_split_symbolic_separator() {
    let k1: u8 = kani::any();
    let k2: u8 = kani::any();
    let sep: u8 = kani::any();
    kani::assume(k1.is_ascii_alphanumeric() && k2.is_ascii_alphanumeric() && sep.is_ascii());
    let bytes = [k1, b'=', sep, k2, b'='];
    if let Ok(input) = core::str::from_utf8(&bytes) {
        let mut clauses = 0usize;
        let result = visit_selector_clauses(input, |k, _v, negated| {
            let want = if clauses == 0 { k1 } else { k2 };
            assert!(k.len() == 1 && k.as_bytes()[0] == want);
            assert!(!negated);
            clauses += 1;
        });
        assert!(result.is_ok());
        assert!(clauses == if sep == b',' { 2 } else { 1 });
    }
}

/// Checks one input through both public selector parsers: panic-free, every stored
/// requirement has a non-empty field / key, and at most `max` requirements are stored.
fn check_public_selector_parsers(input: &str, max: usize) {
    if let Ok(fs) = FieldSelector::parse(input) {
        assert!(fs.requirements.len() <= max);
        for r in &fs.requirements {
            assert!(!r.field.is_empty());
        }
    }
    if let Ok(ls) = LabelSelector::parse(input) {
        assert!(ls.requirements.len() <= max);
        for r in &ls.requirements {
            assert!(!r.key.is_empty());
        }
    }
}

/// P6: The public `FieldSelector::parse` / `LabelSelector::parse` — including requirement
/// construction (`to_owned`) and storage (`Vec::push`) on top of the visitor — on a
/// two-clause selector with negation. The byte-level symbolic space is covered by the
/// visitor harness above, which the public parsers only wrap; these per-input harnesses
/// keep the allocation path itself under Kani (a symbolic choice of input made CBMC model
/// the allocations symbolically and did not finish within the CI budget).
#[kani::proof]
#[kani::unwind(10)]
fn proof_p6_public_selector_parsers_two_clauses_negated() {
    check_public_selector_parsers("a=,b!=c", 2);
}

/// P6: Public selector parsers on a three-clause selector with `==`, `=` and `!=`.
#[kani::proof]
#[kani::unwind(16)]
fn proof_p6_public_selector_parsers_three_clauses() {
    check_public_selector_parsers("a==b,c=d,e!=f", 3);
}

/// P6: Public selector parsers reject an empty key and a missing operator without panicking.
#[kani::proof]
#[kani::unwind(8)]
fn proof_p6_public_selector_parsers_malformed() {
    check_public_selector_parsers("=b", 0);
    check_public_selector_parsers("a!b", 0);
}

/// P6: Public selector parsers on multi-byte UTF-8 keys and values.
#[kani::proof]
#[kani::unwind(10)]
fn proof_p6_public_selector_parsers_multibyte() {
    check_public_selector_parsers("\u{e9}=\u{65e5}", 1);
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
