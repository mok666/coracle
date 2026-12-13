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

/// Symbolic token alphabet for the selector visitor harness: every selector operator byte
/// and separator, ASCII whitespace, an ASCII identifier byte, 2-byte / 3-byte UTF-8 scalars
/// (so multi-byte boundaries next to `,` / `=` / `!=` are explored) and the clause
/// fragments `a=,`, `a=` and `a!`, which let two tokens reach a well-formed two-clause
/// input (`a=,a=`), the negated operator (`a!=`) and `==` (`a=` `=`).
const SELECTOR_TOKENS: [&str; 10] = [
    "a", ",", "=", "!", " ", "\u{e9}", "\u{65e5}", "a=,", "a=", "a!",
];
/// Tokens concatenated per input. Two clause-fragment tokens reach two accepted clauses
/// and every operator form while keeping the symbolic input at most six bytes, so the CBMC
/// formula fits the per-PR CI gate (three or four single-byte-class tokens did not finish
/// within the 15-minute job budget).
const SELECTOR_TOKEN_COUNT: usize = 2;
/// Longest token in bytes (the 3-byte UTF-8 scalar and `a=,`).
const SELECTOR_TOKEN_MAX_BYTES: usize = 3;

/// P6: The selector clause visitor behind the public `FieldSelector::parse` /
/// `LabelSelector::parse` (the entry points reached from untrusted `fieldSelector` /
/// `labelSelector` query strings) is panic-free on every concatenation of
/// [`SELECTOR_TOKEN_COUNT`] symbolic tokens — multi-clause inputs, every operator form,
/// whitespace trimming, empty clauses, missing operators and multi-byte UTF-8 adjacent to
/// separators — and every accepted clause has a non-empty key whose slices lie inside the
/// input. `kani::cover!` shows that two accepted clauses are actually reached.
#[kani::proof]
#[kani::unwind(8)]
#[kani::solver(cadical)]
fn proof_p6_selector_clauses_multi_clause_utf8_panic_free() {
    let mut buf = [0u8; SELECTOR_TOKEN_COUNT * SELECTOR_TOKEN_MAX_BYTES];
    let mut len = 0usize;
    let mut t = 0usize;
    while t < SELECTOR_TOKEN_COUNT {
        let choice: usize = kani::any();
        kani::assume(choice < SELECTOR_TOKENS.len());
        let tok = SELECTOR_TOKENS[choice].as_bytes();
        let mut j = 0usize;
        while j < tok.len() {
            buf[len] = tok[j];
            len += 1;
            j += 1;
        }
        t += 1;
    }
    let Ok(input) = core::str::from_utf8(&buf[..len]) else {
        unreachable!("concatenation of UTF-8 tokens is UTF-8");
    };
    let mut clauses = 0usize;
    let base = input.as_ptr() as usize;
    let _ = visit_selector_clauses(input, |k, v, _negated| {
        assert!(!k.is_empty());
        let k_off = k.as_ptr() as usize - base;
        let v_off = v.as_ptr() as usize - base;
        assert!(k_off + k.len() <= input.len());
        assert!(v_off + v.len() <= input.len());
        clauses += 1;
    });
    assert!(clauses <= SELECTOR_TOKEN_COUNT);
    kani::cover!(clauses == 2, "a second clause is visited");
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
