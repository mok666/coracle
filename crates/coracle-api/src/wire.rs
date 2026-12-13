//! Kubernetes wire-format boundary shared by both adapters.
//!
//! The functional core stores the typed, externally tagged `KubeObject` envelope.
//! Kubernetes clients (`kubelet`, `kubectl`, `client-go`) speak the standard REST
//! representation (`apiVersion`, `kind`, `metadata`, `spec`, `status`, `<Kind>List`,
//! `{"type": "ADDED", "object": ...}` watch frames, `Status` errors). This module is
//! the only place where the two representations meet, and it converts strictly in
//! both directions: unknown kinds, mismatched `apiVersion`, malformed metadata or
//! non-string `resourceVersion` values are rejected as `400 Bad Request` before any
//! state is touched.

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use coracle_ports::{
    ApiError, ConfigMap, CsiNode, Event, KubeObject, Lease, Namespace, Node, NodeCondition,
    ObjectMeta, Pod, PodPhase, PodSpec, ResourceKind, ResourceVersion, Secret, SecretData, Service,
    ServiceAccount, WatchEvent, WatchEventKind,
};
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;

/// HTTP-level error rendered as a standard Kubernetes `Status` object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpError {
    pub code: u16,
    pub reason: &'static str,
    pub message: String,
}

impl HttpError {
    #[must_use]
    pub fn bad_request(message: impl Into<String>) -> Self {
        Self {
            code: 400,
            reason: "BadRequest",
            message: message.into(),
        }
    }

    #[must_use]
    pub fn unauthorized() -> Self {
        Self {
            code: 401,
            reason: "Unauthorized",
            message: "Unauthorized".to_owned(),
        }
    }

    #[must_use]
    pub fn not_found(message: impl Into<String>) -> Self {
        Self {
            code: 404,
            reason: "NotFound",
            message: message.into(),
        }
    }

    #[must_use]
    pub fn method_not_allowed(message: impl Into<String>) -> Self {
        Self {
            code: 405,
            reason: "MethodNotAllowed",
            message: message.into(),
        }
    }

    #[must_use]
    pub fn payload_too_large(message: impl Into<String>) -> Self {
        Self {
            code: 413,
            reason: "RequestEntityTooLarge",
            message: message.into(),
        }
    }

    #[must_use]
    pub fn unsupported_media_type(message: impl Into<String>) -> Self {
        Self {
            code: 415,
            reason: "UnsupportedMediaType",
            message: message.into(),
        }
    }

    #[must_use]
    pub fn invalid(message: impl Into<String>) -> Self {
        Self {
            code: 422,
            reason: "Invalid",
            message: message.into(),
        }
    }

    #[must_use]
    pub fn internal(message: impl Into<String>) -> Self {
        Self {
            code: 500,
            reason: "InternalError",
            message: message.into(),
        }
    }

    /// Renders this error as a standard `meta/v1` `Status` object.
    #[must_use]
    pub fn to_status(&self) -> Value {
        json!({
            "kind": "Status",
            "apiVersion": "v1",
            "metadata": {},
            "status": "Failure",
            "message": self.message,
            "reason": self.reason,
            "code": self.code,
        })
    }
}

impl From<ApiError> for HttpError {
    fn from(err: ApiError) -> Self {
        let reason = match &err {
            ApiError::Conflict { .. } => "Conflict",
            ApiError::AlreadyExists { .. } => "AlreadyExists",
            ApiError::Gone { .. } => "Expired",
            ApiError::Forbidden { .. } => "Forbidden",
            ApiError::NotFound { .. } => "NotFound",
            ApiError::Invalid { .. } => "Invalid",
            ApiError::Overflow { .. } => "InternalError",
            ApiError::FacetUnavailable { .. } => "ServiceUnavailable",
            ApiError::TooLargeResourceVersion { .. } => "Timeout",
        };
        Self {
            code: err.status_code(),
            reason,
            message: err.to_string(),
        }
    }
}

/// Static description of a served Kubernetes resource type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResourceDef {
    pub kind: ResourceKind,
    pub kind_name: &'static str,
    pub plural: &'static str,
    pub api_version: &'static str,
    /// Namespaced from the Kubernetes API's point of view.
    pub namespaced: bool,
    pub verbs: &'static [&'static str],
}

const RW: &[&str] = &["create", "get", "list", "watch", "update", "patch"];
const RWD: &[&str] = &[
    "create", "delete", "get", "list", "watch", "update", "patch",
];

/// Every resource served by Adapter 2.
pub const RESOURCES: &[ResourceDef] = &[
    ResourceDef {
        kind: ResourceKind::Namespace,
        kind_name: "Namespace",
        plural: "namespaces",
        api_version: "v1",
        namespaced: false,
        verbs: RWD,
    },
    ResourceDef {
        kind: ResourceKind::Node,
        kind_name: "Node",
        plural: "nodes",
        api_version: "v1",
        namespaced: false,
        verbs: RW,
    },
    ResourceDef {
        kind: ResourceKind::Pod,
        kind_name: "Pod",
        plural: "pods",
        api_version: "v1",
        namespaced: true,
        verbs: RWD,
    },
    ResourceDef {
        kind: ResourceKind::ConfigMap,
        kind_name: "ConfigMap",
        plural: "configmaps",
        api_version: "v1",
        namespaced: true,
        verbs: RWD,
    },
    ResourceDef {
        kind: ResourceKind::Secret,
        kind_name: "Secret",
        plural: "secrets",
        api_version: "v1",
        namespaced: true,
        verbs: RWD,
    },
    ResourceDef {
        kind: ResourceKind::Service,
        kind_name: "Service",
        plural: "services",
        api_version: "v1",
        namespaced: true,
        verbs: RWD,
    },
    ResourceDef {
        kind: ResourceKind::ServiceAccount,
        kind_name: "ServiceAccount",
        plural: "serviceaccounts",
        api_version: "v1",
        namespaced: true,
        verbs: RWD,
    },
    ResourceDef {
        kind: ResourceKind::Event,
        kind_name: "Event",
        plural: "events",
        api_version: "v1",
        namespaced: true,
        verbs: RWD,
    },
    ResourceDef {
        kind: ResourceKind::Lease,
        kind_name: "Lease",
        plural: "leases",
        api_version: "coordination.k8s.io/v1",
        namespaced: true,
        verbs: RWD,
    },
    ResourceDef {
        kind: ResourceKind::CsiNode,
        kind_name: "CSINode",
        plural: "csinodes",
        api_version: "storage.k8s.io/v1",
        namespaced: false,
        verbs: RW,
    },
];

/// Looks up the static definition of a resource kind.
#[must_use]
pub fn resource_def(kind: ResourceKind) -> &'static ResourceDef {
    // RESOURCES covers every ResourceKind variant; the fallback is unreachable but panic-free.
    RESOURCES
        .iter()
        .find(|d| d.kind == kind)
        .unwrap_or(&RESOURCES[0])
}

fn kind_from_name(name: &str) -> Option<ResourceKind> {
    RESOURCES
        .iter()
        .find(|d| d.kind_name == name)
        .map(|d| d.kind)
}

const MAX_DNS_SUBDOMAIN: usize = 253;
const MAX_DNS_LABEL: usize = 63;

/// RFC 1123 DNS label (`[a-z0-9]([-a-z0-9]*[a-z0-9])?`, max 63): Namespace names.
#[must_use]
pub fn is_dns_label(s: &str) -> bool {
    let b = s.as_bytes();
    if b.is_empty() || b.len() > MAX_DNS_LABEL {
        return false;
    }
    let alnum = |c: u8| c.is_ascii_lowercase() || c.is_ascii_digit();
    b.first().copied().is_some_and(alnum)
        && b.last().copied().is_some_and(alnum)
        && b.iter().all(|&c| alnum(c) || c == b'-')
}

/// RFC 1123 DNS subdomain (dot-separated labels, max 253): object names.
#[must_use]
pub fn is_dns_subdomain(s: &str) -> bool {
    if s.is_empty() || s.len() > MAX_DNS_SUBDOMAIN {
        return false;
    }
    s.split('.').all(|label| {
        let b = label.as_bytes();
        let alnum = |c: u8| c.is_ascii_lowercase() || c.is_ascii_digit();
        !b.is_empty()
            && b.first().copied().is_some_and(alnum)
            && b.last().copied().is_some_and(alnum)
            && b.iter().all(|&c| alnum(c) || c == b'-')
    })
}

/// Validates a namespace taken from a URL path (blocks `..`, `/`, NUL, etc.).
pub fn validate_path_namespace(ns: &str) -> Result<(), HttpError> {
    if is_dns_label(ns) {
        Ok(())
    } else {
        Err(HttpError::bad_request(
            "invalid namespace in request path (must be an RFC 1123 DNS label)",
        ))
    }
}

/// Validates an object name taken from a URL path.
pub fn validate_path_name(name: &str) -> Result<(), HttpError> {
    if is_dns_subdomain(name) {
        Ok(())
    } else {
        Err(HttpError::bad_request(
            "invalid name in request path (must be an RFC 1123 DNS subdomain)",
        ))
    }
}

/// Parses a Kubernetes `resourceVersion` string (empty means "unset").
pub fn parse_rv(raw: &str) -> Result<Option<ResourceVersion>, HttpError> {
    if raw.is_empty() {
        return Ok(None);
    }
    raw.parse::<u64>()
        .map(|v| Some(ResourceVersion::new(v)))
        .map_err(|_| HttpError::bad_request("resourceVersion must be a decimal string"))
}

// ---------------------------------------------------------------------------
// Time formatting (RFC 3339, UTC) without OS or external date crates.
// ---------------------------------------------------------------------------

fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    (
        y,
        u32::try_from(m).unwrap_or(1),
        u32::try_from(d).unwrap_or(1),
    )
}

fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let m = i64::from(m);
    let d = i64::from(d);
    let mp = if m > 2 { m - 3 } else { m + 9 };
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn split_ms(ms: u64) -> (i64, u64, u64, u64, u64) {
    let secs = ms / 1000;
    let days = i64::try_from(secs / 86_400).unwrap_or(0);
    let rem = secs % 86_400;
    (days, rem / 3600, (rem % 3600) / 60, rem % 60, ms % 1000)
}

/// Formats epoch milliseconds as `meta/v1.Time` (`2006-01-02T15:04:05Z`).
#[must_use]
pub fn format_time(ms: u64) -> String {
    let (days, h, mi, s, _) = split_ms(ms);
    let (y, mo, d) = civil_from_days(days);
    format!("{y:04}-{mo:02}-{d:02}T{h:02}:{mi:02}:{s:02}Z")
}

/// Formats epoch milliseconds as `meta/v1.MicroTime` (`2006-01-02T15:04:05.000000Z`).
#[must_use]
pub fn format_micro_time(ms: u64) -> String {
    let (days, h, mi, s, frac) = split_ms(ms);
    let (y, mo, d) = civil_from_days(days);
    format!(
        "{y:04}-{mo:02}-{d:02}T{h:02}:{mi:02}:{s:02}.{:06}Z",
        frac.saturating_mul(1000)
    )
}

/// Days in `month` of `year` (proleptic Gregorian, leap years included).
const fn days_in_month(year: u32, month: u32) -> u32 {
    match month {
        2 if (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400) => {
            29
        }
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// Parses an RFC 3339 UTC timestamp (`...Z`, optional fraction) into epoch milliseconds.
pub fn parse_time(raw: &str) -> Result<u64, HttpError> {
    let err = || HttpError::bad_request("invalid RFC 3339 timestamp");
    let b = raw.as_bytes();
    if b.len() < 20 || b.last() != Some(&b'Z') {
        return Err(err());
    }
    let num = |r: core::ops::Range<usize>| -> Result<u32, HttpError> {
        raw.get(r)
            .filter(|s| s.bytes().all(|c| c.is_ascii_digit()))
            .and_then(|s| s.parse::<u32>().ok())
            .ok_or_else(err)
    };
    let sep_ok = b.get(4) == Some(&b'-')
        && b.get(7) == Some(&b'-')
        && matches!(b.get(10), Some(b'T' | b't'))
        && b.get(13) == Some(&b':')
        && b.get(16) == Some(&b':');
    if !sep_ok {
        return Err(err());
    }
    let (y, mo, d, h, mi, s) = (
        num(0..4)?,
        num(5..7)?,
        num(8..10)?,
        num(11..13)?,
        num(14..16)?,
        num(17..19)?,
    );
    if !(1..=12).contains(&mo) || d < 1 || d > days_in_month(y, mo) || h > 23 || mi > 59 || s > 60 {
        return Err(err());
    }
    let mut millis = 0u64;
    if b.len() > 20 {
        if b.get(19) != Some(&b'.') {
            return Err(err());
        }
        let frac = raw.get(20..b.len() - 1).ok_or_else(err)?;
        if frac.is_empty() || !frac.bytes().all(|c| c.is_ascii_digit()) {
            return Err(err());
        }
        let padded: String = frac.chars().chain("000".chars()).take(3).collect();
        millis = padded.parse::<u64>().map_err(|_| err())?;
    }
    let days = days_from_civil(i64::from(y), mo, d);
    let secs = days
        .checked_mul(86_400)
        .and_then(|v| v.checked_add(i64::from(h) * 3600 + i64::from(mi) * 60 + i64::from(s)))
        .ok_or_else(err)?;
    let secs = u64::try_from(secs).map_err(|_| err())?;
    secs.checked_mul(1000)
        .and_then(|v| v.checked_add(millis))
        .ok_or_else(err)
}

// ---------------------------------------------------------------------------
// Internal -> wire
// ---------------------------------------------------------------------------

fn encode_meta(meta: &ObjectMeta) -> Value {
    let mut m = Map::new();
    m.insert("name".into(), json!(meta.name));
    if let Some(ns) = &meta.namespace {
        m.insert("namespace".into(), json!(ns));
    }
    if !meta.uid.is_empty() {
        m.insert("uid".into(), json!(meta.uid));
    }
    m.insert(
        "resourceVersion".into(),
        json!(meta.resource_version.value().to_string()),
    );
    if !meta.labels.is_empty() {
        m.insert("labels".into(), json!(meta.labels));
    }
    if !meta.finalizers.is_empty() {
        m.insert("finalizers".into(), json!(meta.finalizers));
    }
    if let Some(ts) = meta.deletion_timestamp {
        m.insert("deletionTimestamp".into(), json!(format_time(ts)));
    }
    Value::Object(m)
}

fn phase_str(p: PodPhase) -> &'static str {
    match p {
        PodPhase::Pending => "Pending",
        PodPhase::Running => "Running",
        PodPhase::Succeeded => "Succeeded",
        PodPhase::Failed => "Failed",
    }
}

/// Converts an internal object into its standard Kubernetes JSON representation.
#[must_use]
pub fn encode_object(obj: &KubeObject) -> Value {
    let def = resource_def(obj.kind());
    let mut out = Map::new();
    out.insert("apiVersion".into(), json!(def.api_version));
    out.insert("kind".into(), json!(def.kind_name));
    out.insert("metadata".into(), encode_meta(obj.meta()));
    match obj {
        KubeObject::Namespace(ns) => {
            out.insert("spec".into(), json!({}));
            out.insert("status".into(), json!({ "phase": ns.phase }));
        }
        KubeObject::Node(node) => {
            // Start from the kubelet's full status, then overlay the core-owned conditions.
            let mut status = serde_json::from_str::<Value>(&node.wire_status_json)
                .ok()
                .and_then(|v| match v {
                    Value::Object(m) => Some(m),
                    _ => None,
                })
                .unwrap_or_default();
            let conditions: Vec<Value> = node
                .conditions
                .iter()
                .map(|c| json!({ "type": c.condition_type, "status": c.status }))
                .collect();
            status.insert("conditions".into(), Value::Array(conditions));
            out.insert("spec".into(), json!({}));
            out.insert("status".into(), Value::Object(status));
        }
        KubeObject::Lease(lease) => {
            let secs = lease.lease_duration_ms / 1000;
            out.insert(
                "spec".into(),
                json!({
                    "holderIdentity": lease.holder_identity,
                    "leaseDurationSeconds": secs,
                    "renewTime": format_micro_time(lease.renew_time_ms),
                }),
            );
        }
        KubeObject::Pod(pod) => {
            // Start from the client's full spec (images, commands, ports, probes, ...) so
            // the Pod round-trips losslessly, then overlay the core-authoritative fields.
            let mut spec = serde_json::from_str::<Value>(&pod.spec.wire_spec_json)
                .ok()
                .and_then(|v| match v {
                    Value::Object(m) => Some(m),
                    _ => None,
                })
                .unwrap_or_default();
            match &pod.spec.node_name {
                Some(n) => {
                    spec.insert("nodeName".into(), json!(n));
                }
                None => {
                    spec.remove("nodeName");
                }
            }
            spec.insert(
                "serviceAccountName".into(),
                json!(pod.spec.service_account_name),
            );
            if pod.spec.wire_spec_json.is_empty() && !spec.contains_key("containers") {
                // Legacy objects stored before `wire_spec_json` existed. A stored wire
                // spec is never augmented: adding fields it does not contain would make a
                // finalizer-only PATCH look like a spec change (422).
                let containers: Vec<Value> = pod
                    .spec
                    .containers
                    .iter()
                    .map(|c| json!({ "name": c }))
                    .collect();
                spec.insert("containers".into(), Value::Array(containers));
            }
            let mut volumes: Vec<Value> = pod
                .spec
                .referenced_secrets
                .iter()
                .map(|s| json!({ "name": format!("secret-{s}"), "secret": { "secretName": s } }))
                .collect();
            volumes.extend(
                pod.spec.referenced_config_maps.iter().map(
                    |c| json!({ "name": format!("configmap-{c}"), "configMap": { "name": c } }),
                ),
            );
            if !volumes.is_empty() && pod.spec.wire_spec_json.is_empty() {
                // Legacy objects stored before `wire_spec_json` existed.
                spec.insert("volumes".into(), Value::Array(volumes));
            }
            out.insert("spec".into(), Value::Object(spec));
            out.insert("status".into(), json!({ "phase": phase_str(pod.phase) }));
        }
        KubeObject::ConfigMap(cm) => {
            out.insert("data".into(), json!(cm.data));
        }
        KubeObject::Secret(sec) => {
            let mut data = Map::new();
            for k in sec.data.keys() {
                if let Some(v) = sec.data.get(k) {
                    data.insert(k.to_owned(), json!(B64.encode(v)));
                }
            }
            out.insert("type".into(), json!("Opaque"));
            out.insert("data".into(), Value::Object(data));
        }
        KubeObject::Service(svc) => {
            let ports: Vec<Value> = svc.ports.iter().map(|p| json!({ "port": p })).collect();
            out.insert(
                "spec".into(),
                json!({ "clusterIP": svc.cluster_ip, "ports": ports }),
            );
        }
        KubeObject::ServiceAccount(_) => {}
        KubeObject::Event(ev) => {
            out.insert(
                "involvedObject".into(),
                json!({
                    "kind": resource_def(ev.involved_kind).kind_name,
                    "name": ev.involved_name,
                }),
            );
            out.insert("reason".into(), json!(ev.reason));
            out.insert("message".into(), json!(ev.message));
        }
        KubeObject::CsiNode(csi) => {
            let spec = serde_json::from_str::<Value>(&csi.spec_json)
                .ok()
                .filter(Value::is_object)
                .unwrap_or_else(|| json!({ "drivers": [] }));
            out.insert("spec".into(), spec);
        }
    }
    Value::Object(out)
}

/// Encodes a standard `<Kind>List` with `metadata.resourceVersion` as a string.
#[must_use]
pub fn encode_list(def: &ResourceDef, items: &[KubeObject], rv: ResourceVersion) -> Value {
    json!({
        "apiVersion": def.api_version,
        "kind": format!("{}List", def.kind_name),
        "metadata": { "resourceVersion": rv.value().to_string() },
        "items": items.iter().map(encode_object).collect::<Vec<_>>(),
    })
}

/// Encodes one Watch frame (`{"type": "...", "object": ...}`) as NDJSON-ready JSON.
#[must_use]
pub fn encode_watch_event(ev: &WatchEvent) -> Value {
    let ty = match ev.kind {
        WatchEventKind::Added => "ADDED",
        WatchEventKind::Modified => "MODIFIED",
        WatchEventKind::Deleted => "DELETED",
        WatchEventKind::Bookmark => "BOOKMARK",
    };
    let object = match (&ev.kind, &ev.object) {
        (WatchEventKind::Bookmark, _) | (_, None) => {
            // Invariant P6: a Bookmark carries only kind + resourceVersion, never payload.
            let def = resource_def(ev.resource_kind);
            json!({
                "apiVersion": def.api_version,
                "kind": def.kind_name,
                "metadata": { "resourceVersion": ev.resource_version.value().to_string() },
            })
        }
        (_, Some(obj)) => encode_object(obj),
    };
    json!({ "type": ty, "object": object })
}

/// Encodes a terminal Watch `ERROR` frame carrying a `Status`.
#[must_use]
pub fn encode_watch_error(err: &HttpError) -> Value {
    json!({ "type": "ERROR", "object": err.to_status() })
}

// ---------------------------------------------------------------------------
// Wire -> internal
// ---------------------------------------------------------------------------

fn as_obj<'a>(v: &'a Value, what: &str) -> Result<&'a Map<String, Value>, HttpError> {
    v.as_object()
        .ok_or_else(|| HttpError::bad_request(format!("{what} must be a JSON object")))
}

fn opt_obj<'a>(
    m: &'a Map<String, Value>,
    key: &str,
) -> Result<Option<&'a Map<String, Value>>, HttpError> {
    match m.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => as_obj(v, key).map(Some),
    }
}

fn opt_str<'a>(m: &'a Map<String, Value>, key: &str) -> Result<Option<&'a str>, HttpError> {
    match m.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.as_str())),
        Some(_) => Err(HttpError::bad_request(format!("{key} must be a string"))),
    }
}

fn opt_array<'a>(m: &'a Map<String, Value>, key: &str) -> Result<&'a [Value], HttpError> {
    match m.get(key) {
        None | Some(Value::Null) => Ok(&[]),
        Some(Value::Array(a)) => Ok(a.as_slice()),
        Some(_) => Err(HttpError::bad_request(format!("{key} must be an array"))),
    }
}

fn string_map(m: &Map<String, Value>, key: &str) -> Result<BTreeMap<String, String>, HttpError> {
    let mut out = BTreeMap::new();
    if let Some(obj) = opt_obj(m, key)? {
        for (k, v) in obj {
            let s = v
                .as_str()
                .ok_or_else(|| HttpError::bad_request(format!("{key}.{k} must be a string")))?;
            out.insert(k.clone(), s.to_owned());
        }
    }
    Ok(out)
}

fn decode_meta(m: &Map<String, Value>) -> Result<ObjectMeta, HttpError> {
    let meta =
        opt_obj(m, "metadata")?.ok_or_else(|| HttpError::bad_request("metadata is required"))?;
    let name = opt_str(meta, "name")?
        .ok_or_else(|| HttpError::bad_request("metadata.name is required"))?;
    let mut out = ObjectMeta::new(name, opt_str(meta, "namespace")?.map(str::to_owned));
    out.uid = opt_str(meta, "uid")?.unwrap_or_default().to_owned();
    if let Some(rv) = opt_str(meta, "resourceVersion")? {
        out.resource_version = parse_rv(rv)?.unwrap_or_default();
    } else if meta.get("resourceVersion").is_some_and(|v| !v.is_null()) {
        return Err(HttpError::bad_request(
            "metadata.resourceVersion must be a string",
        ));
    }
    out.labels = string_map(meta, "labels")?;
    // De-duplicate in first-seen order with a set (O(n), not O(n^2) rescans).
    let mut seen = std::collections::HashSet::new();
    for f in opt_array(meta, "finalizers")? {
        let s = f
            .as_str()
            .ok_or_else(|| HttpError::bad_request("metadata.finalizers must be strings"))?;
        if seen.insert(s) {
            out.finalizers.push(s.to_owned());
        }
    }
    if let Some(ts) = opt_str(meta, "deletionTimestamp")? {
        out.deletion_timestamp = Some(parse_time(ts)?);
    }
    Ok(out)
}

fn decode_pod_phase(raw: Option<&str>) -> Result<PodPhase, HttpError> {
    match raw {
        None | Some("Pending") => Ok(PodPhase::Pending),
        Some("Running") => Ok(PodPhase::Running),
        Some("Succeeded") => Ok(PodPhase::Succeeded),
        Some("Failed") => Ok(PodPhase::Failed),
        Some(_) => Err(HttpError::bad_request("unsupported status.phase")),
    }
}

/// Secret / ConfigMap names referenced by a Pod spec, de-duplicated in first-seen order
/// with sets (O(n) for any number of references).
#[derive(Default)]
struct PodRefs {
    secrets: Vec<String>,
    config_maps: Vec<String>,
    seen_secrets: std::collections::HashSet<String>,
    seen_config_maps: std::collections::HashSet<String>,
}

impl PodRefs {
    fn secret(&mut self, name: &str) {
        if self.seen_secrets.insert(name.to_owned()) {
            self.secrets.push(name.to_owned());
        }
    }

    fn config_map(&mut self, name: &str) {
        if self.seen_config_maps.insert(name.to_owned()) {
            self.config_maps.push(name.to_owned());
        }
    }

    /// `env[].valueFrom.{secretKeyRef,configMapKeyRef}` and `envFrom[]` of one container.
    fn container(&mut self, c: &Map<String, Value>) -> Result<(), HttpError> {
        for env in opt_array(c, "env")? {
            let env = as_obj(env, "env[]")?;
            if let Some(vf) = opt_obj(env, "valueFrom")? {
                if let Some(r) = opt_obj(vf, "secretKeyRef")? {
                    if let Some(n) = opt_str(r, "name")? {
                        self.secret(n);
                    }
                }
                if let Some(r) = opt_obj(vf, "configMapKeyRef")? {
                    if let Some(n) = opt_str(r, "name")? {
                        self.config_map(n);
                    }
                }
            }
        }
        for ef in opt_array(c, "envFrom")? {
            let ef = as_obj(ef, "envFrom[]")?;
            if let Some(r) = opt_obj(ef, "secretRef")? {
                if let Some(n) = opt_str(r, "name")? {
                    self.secret(n);
                }
            }
            if let Some(r) = opt_obj(ef, "configMapRef")? {
                if let Some(n) = opt_str(r, "name")? {
                    self.config_map(n);
                }
            }
        }
        Ok(())
    }

    /// `volumes[].{secret,configMap}` and `volumes[].projected.sources[].{secret,configMap}`.
    fn volume(&mut self, vol: &Map<String, Value>) -> Result<(), HttpError> {
        if let Some(s) = opt_obj(vol, "secret")? {
            if let Some(n) = opt_str(s, "secretName")? {
                self.secret(n);
            }
        }
        if let Some(c) = opt_obj(vol, "configMap")? {
            if let Some(n) = opt_str(c, "name")? {
                self.config_map(n);
            }
        }
        if let Some(p) = opt_obj(vol, "projected")? {
            for src in opt_array(p, "sources")? {
                let src = as_obj(src, "projected.sources[]")?;
                if let Some(s) = opt_obj(src, "secret")? {
                    if let Some(n) = opt_str(s, "name")? {
                        self.secret(n);
                    }
                }
                if let Some(c) = opt_obj(src, "configMap")? {
                    if let Some(n) = opt_str(c, "name")? {
                        self.config_map(n);
                    }
                }
            }
        }
        Ok(())
    }
}

/// The wire spec of `pod` as a freshly decoded request would carry it.
///
/// Objects stored before `wire_spec_json` existed have it empty; their encoded form is
/// synthesized from the typed fields (see `encode_object`). Comparing a client's update
/// against this canonical form keeps a finalizer-only PATCH of such a Pod from looking
/// like a spec change.
#[must_use]
pub fn canonical_wire_spec_json(pod: &Pod) -> String {
    // Every stored form goes through the same decoder as a request, so a spec stored by
    // an older build (legacy empty form, or a non-empty spec without the defaults a
    // current decode adds) compares by meaning against a re-encoded client update.
    let encoded = encode_object(&KubeObject::Pod(pod.clone()));
    let spec = encoded.get("spec").and_then(Value::as_object);
    decode_pod_spec(spec).map_or_else(|_| pod.spec.wire_spec_json.clone(), |s| s.wire_spec_json)
}

/// Sets `key` unless it already holds a value. An explicit `null` counts as unset, as
/// in Go's JSON decoding into a pointer field that kube-apiserver then defaults.
fn default_field(m: &mut Map<String, Value>, key: &str, v: Value) {
    match m.get(key) {
        None | Some(Value::Null) => {
            m.insert(key.to_owned(), v);
        }
        Some(_) => {}
    }
}

/// `0644`, the default file mode of ConfigMap, Secret, projected and downward-API volumes.
const DEFAULT_VOLUME_MODE: u32 = 0o644;

/// kube-apiserver's volume defaulting: kubelet v1.34 refuses to set up a ConfigMap,
/// Secret, projected or downward-API volume whose `defaultMode` is `nil`.
fn default_volume(v: &mut Map<String, Value>) {
    for source in ["configMap", "secret", "projected", "downwardAPI"] {
        if let Some(Value::Object(src)) = v.get_mut(source) {
            default_field(src, "defaultMode", json!(DEFAULT_VOLUME_MODE));
        }
    }
    if let Some(Value::Object(projected)) = v.get_mut("projected") {
        if let Some(Value::Array(sources)) = projected.get_mut("sources") {
            for s in sources.iter_mut().filter_map(Value::as_object_mut) {
                if let Some(Value::Object(tok)) = s.get_mut("serviceAccountToken") {
                    default_field(tok, "expirationSeconds", json!(3600));
                }
            }
        }
    }
}

/// kube-apiserver's Pod defaulting (`pkg/apis/core/v1/defaults.go`) for the fields a
/// kubelet relies on being set. A real kubelet never sees an undefaulted Pod: a `nil`
/// `securityContext`, for example, makes it build the sandbox and the containers with
/// different user-namespace settings, and an empty `dnsPolicy` is rejected. Defaulting
/// is idempotent, so a re-encoded spec still compares equal to the stored one.
fn default_pod_spec(spec: &mut Map<String, Value>) {
    let mut set = |k: &str, v: Value| default_field(spec, k, v);
    set("dnsPolicy", json!("ClusterFirst"));
    set("restartPolicy", json!("Always"));
    set("terminationGracePeriodSeconds", json!(30));
    set("schedulerName", json!("default-scheduler"));
    set("securityContext", json!({}));
    set("enableServiceLinks", json!(true));
    for list in ["initContainers", "containers"] {
        let Some(Value::Array(containers)) = spec.get_mut(list) else {
            continue;
        };
        for c in containers.iter_mut().filter_map(Value::as_object_mut) {
            let pull = c
                .get("image")
                .and_then(Value::as_str)
                .map_or("IfNotPresent", default_image_pull_policy);
            default_field(c, "imagePullPolicy", json!(pull));
            default_field(c, "terminationMessagePath", json!("/dev/termination-log"));
            default_field(c, "terminationMessagePolicy", json!("File"));
            default_field(c, "resources", json!({}));
        }
    }
    if let Some(Value::Array(volumes)) = spec.get_mut("volumes") {
        for v in volumes.iter_mut().filter_map(Value::as_object_mut) {
            default_volume(v);
        }
    }
}

/// `Always` for an untagged or `:latest` image, `IfNotPresent` otherwise (digests too).
fn default_image_pull_policy(image: &str) -> &'static str {
    let last = image.rsplit('/').next().unwrap_or(image);
    if last.contains('@') {
        return "IfNotPresent";
    }
    match last.split_once(':') {
        Some((_, tag)) if tag != "latest" => "IfNotPresent",
        _ => "Always",
    }
}

fn decode_pod_spec(spec: Option<&Map<String, Value>>) -> Result<PodSpec, HttpError> {
    let mut out = PodSpec {
        service_account_name: "default".to_owned(),
        ..PodSpec::default()
    };
    let Some(spec) = spec else {
        // An omitted or `null` spec is stored (and defaulted) exactly like `spec: {}`.
        // The empty *string* is reserved for objects stored before `wire_spec_json`
        // existed (see `canonical_wire_spec_json`).
        let mut empty = Map::new();
        default_pod_spec(&mut empty);
        out.wire_spec_json = serde_json::to_string(&empty)
            .map_err(|_| HttpError::bad_request("spec is not serializable"))?;
        return Ok(out);
    };
    // Fields the core owns (nodeName is set only by the scheduler's bind) are kept out
    // of the opaque document so a re-encoded spec compares equal to the stored one.
    let mut opaque = spec.clone();
    opaque.remove("nodeName");
    opaque.remove("serviceAccountName");
    default_pod_spec(&mut opaque);
    out.wire_spec_json = serde_json::to_string(&opaque)
        .map_err(|_| HttpError::bad_request("spec is not serializable"))?;
    out.node_name = opt_str(spec, "nodeName")?
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    if let Some(sa) = opt_str(spec, "serviceAccountName")?.filter(|s| !s.is_empty()) {
        sa.clone_into(&mut out.service_account_name);
    }
    // NodeRestriction references are derived from *every* delivered field that makes the
    // kubelet fetch a Secret / ConfigMap, so the node can start what it is sent.
    let mut refs = PodRefs::default();
    for c in opt_array(spec, "containers")? {
        let c = as_obj(c, "spec.containers[]")?;
        let name = opt_str(c, "name")?
            .ok_or_else(|| HttpError::bad_request("spec.containers[].name is required"))?;
        out.containers.push(name.to_owned());
        refs.container(c)?;
    }
    for field in ["initContainers", "ephemeralContainers"] {
        for c in opt_array(spec, field)? {
            let c = as_obj(c, "spec.initContainers[]/ephemeralContainers[]")?;
            refs.container(c)?;
        }
    }
    for vol in opt_array(spec, "volumes")? {
        refs.volume(as_obj(vol, "spec.volumes[]")?)?;
    }
    for ips in opt_array(spec, "imagePullSecrets")? {
        let ips = as_obj(ips, "imagePullSecrets[]")?;
        if let Some(n) = opt_str(ips, "name")? {
            refs.secret(n);
        }
    }
    out.referenced_secrets = refs.secrets;
    out.referenced_config_maps = refs.config_maps;
    Ok(out)
}

/// Converts a standard Kubernetes JSON object into the internal typed representation.
///
/// `expected` is the kind addressed by the URL; a body declaring any other `kind` or
/// `apiVersion` is rejected with `400 Bad Request` (path/body confusion defense).
pub fn decode_object(expected: ResourceKind, v: &Value) -> Result<KubeObject, HttpError> {
    let def = resource_def(expected);
    let m = as_obj(v, "request body")?;
    if let Some(kind) = opt_str(m, "kind")? {
        if kind != def.kind_name {
            return Err(HttpError::bad_request(format!(
                "body kind '{kind}' does not match request path kind '{}'",
                def.kind_name
            )));
        }
    }
    if let Some(api) = opt_str(m, "apiVersion")? {
        if api != def.api_version {
            return Err(HttpError::bad_request(format!(
                "body apiVersion '{api}' does not match '{}'",
                def.api_version
            )));
        }
    }
    let meta = decode_meta(m)?;
    let obj = match expected {
        ResourceKind::Namespace => {
            let phase = opt_obj(m, "status")?
                .map(|s| opt_str(s, "phase"))
                .transpose()?
                .flatten()
                .unwrap_or("Active")
                .to_owned();
            KubeObject::Namespace(Namespace { meta, phase })
        }
        ResourceKind::Node => {
            let mut conditions = Vec::new();
            let mut wire_status_json = String::new();
            if let Some(status) = opt_obj(m, "status")? {
                let mut opaque = status.clone();
                opaque.remove("conditions");
                if !opaque.is_empty() {
                    wire_status_json = serde_json::to_string(&opaque)
                        .map_err(|_| HttpError::bad_request("status is not serializable"))?;
                }
                for c in opt_array(status, "conditions")? {
                    let c = as_obj(c, "status.conditions[]")?;
                    let ty = opt_str(c, "type")?.ok_or_else(|| {
                        HttpError::bad_request("status.conditions[].type is required")
                    })?;
                    let st = opt_str(c, "status")?.unwrap_or("Unknown");
                    conditions.push(NodeCondition {
                        condition_type: ty.to_owned(),
                        status: st.to_owned(),
                    });
                }
            }
            let ready = conditions
                .iter()
                .any(|c| c.condition_type == "Ready" && c.status == "True");
            KubeObject::Node(Node {
                meta,
                ready,
                conditions,
                wire_status_json,
            })
        }
        ResourceKind::Lease => {
            let spec = opt_obj(m, "spec")?;
            let holder = spec
                .map(|s| opt_str(s, "holderIdentity"))
                .transpose()?
                .flatten()
                .unwrap_or_default()
                .to_owned();
            let secs = match spec.and_then(|s| s.get("leaseDurationSeconds")) {
                None | Some(Value::Null) => 0,
                Some(v) => v.as_u64().ok_or_else(|| {
                    HttpError::bad_request(
                        "spec.leaseDurationSeconds must be a non-negative integer",
                    )
                })?,
            };
            let lease_duration_ms = secs
                .checked_mul(1000)
                .ok_or_else(|| HttpError::bad_request("spec.leaseDurationSeconds overflows"))?;
            let renew_time_ms = match spec.map(|s| opt_str(s, "renewTime")).transpose()?.flatten() {
                Some(t) => parse_time(t)?,
                None => 0,
            };
            KubeObject::Lease(Lease {
                meta,
                holder_identity: holder,
                renew_time_ms,
                lease_duration_ms,
            })
        }
        ResourceKind::Pod => {
            let spec = decode_pod_spec(opt_obj(m, "spec")?)?;
            let phase = decode_pod_phase(
                opt_obj(m, "status")?
                    .map(|s| opt_str(s, "phase"))
                    .transpose()?
                    .flatten(),
            )?;
            KubeObject::Pod(Pod { meta, spec, phase })
        }
        ResourceKind::ConfigMap => KubeObject::ConfigMap(ConfigMap {
            meta,
            data: string_map(m, "data")?,
        }),
        ResourceKind::Secret => {
            let mut data = SecretData::new();
            if let Some(obj) = opt_obj(m, "data")? {
                for (k, v) in obj {
                    let s = v.as_str().ok_or_else(|| {
                        HttpError::bad_request("Secret data values must be base64 strings")
                    })?;
                    let bytes = B64.decode(s).map_err(|_| {
                        HttpError::bad_request("Secret data value is not valid base64")
                    })?;
                    data.insert(k.clone(), bytes);
                }
            }
            for (k, v) in string_map(m, "stringData")? {
                data.insert(k, v.into_bytes());
            }
            KubeObject::Secret(Secret { meta, data })
        }
        ResourceKind::Service => {
            let spec = opt_obj(m, "spec")?;
            let cluster_ip = spec
                .map(|s| opt_str(s, "clusterIP"))
                .transpose()?
                .flatten()
                .unwrap_or_default()
                .to_owned();
            let mut ports = Vec::new();
            if let Some(spec) = spec {
                for p in opt_array(spec, "ports")? {
                    let p = as_obj(p, "spec.ports[]")?;
                    let port = p
                        .get("port")
                        .and_then(Value::as_u64)
                        .and_then(|v| u16::try_from(v).ok())
                        .ok_or_else(|| {
                            HttpError::bad_request("spec.ports[].port must be 0..=65535")
                        })?;
                    ports.push(port);
                }
            }
            KubeObject::Service(Service {
                meta,
                cluster_ip,
                ports,
            })
        }
        ResourceKind::ServiceAccount => KubeObject::ServiceAccount(ServiceAccount { meta }),
        ResourceKind::CsiNode => {
            let spec = match m.get("spec") {
                None | Some(Value::Null) => json!({ "drivers": [] }),
                Some(v @ Value::Object(spec)) => {
                    match spec.get("drivers") {
                        None | Some(Value::Null | Value::Array(_)) => {}
                        Some(_) => {
                            return Err(HttpError::bad_request("spec.drivers must be a list"));
                        }
                    }
                    v.clone()
                }
                Some(_) => return Err(HttpError::bad_request("spec must be an object")),
            };
            KubeObject::CsiNode(CsiNode {
                meta,
                spec_json: spec.to_string(),
            })
        }
        ResourceKind::Event => {
            let involved = opt_obj(m, "involvedObject")?;
            let involved_kind = involved
                .map(|o| opt_str(o, "kind"))
                .transpose()?
                .flatten()
                .map(|k| {
                    kind_from_name(k)
                        .ok_or_else(|| HttpError::bad_request("unsupported involvedObject.kind"))
                })
                .transpose()?
                .unwrap_or(ResourceKind::Pod);
            let involved_name = involved
                .map(|o| opt_str(o, "name"))
                .transpose()?
                .flatten()
                .unwrap_or_default()
                .to_owned();
            KubeObject::Event(Event {
                meta,
                involved_kind,
                involved_name,
                reason: opt_str(m, "reason")?.unwrap_or_default().to_owned(),
                message: opt_str(m, "message")?.unwrap_or_default().to_owned(),
            })
        }
    };
    Ok(obj)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn time_round_trip() {
        for ms in [0u64, 1_000, 1_765_584_000_123, 951_782_400_000] {
            let t = format_micro_time(ms);
            assert_eq!(parse_time(&t).unwrap(), ms, "{t}");
            let s = format_time(ms);
            assert_eq!(parse_time(&s).unwrap(), ms / 1000 * 1000, "{s}");
        }
        assert_eq!(format_time(0), "1970-01-01T00:00:00Z");
        assert!(parse_time("garbage").is_err());
        assert!(parse_time("2026-13-01T00:00:00Z").is_err());
    }

    #[test]
    fn calendar_days_are_validated_per_month() {
        for bad in [
            "2026-02-29T00:00:00Z",
            "2100-02-29T00:00:00Z",
            "2026-04-31T00:00:00Z",
            "2026-06-31T00:00:00Z",
            "2026-01-00T00:00:00Z",
        ] {
            assert!(parse_time(bad).is_err(), "{bad}");
        }
        for ok in [
            "2024-02-29T00:00:00Z",
            "2000-02-29T00:00:00Z",
            "2026-01-31T23:59:59Z",
        ] {
            assert!(parse_time(ok).is_ok(), "{ok}");
        }
    }

    #[test]
    fn pod_refs_cover_init_ephemeral_and_projected_sources() {
        let pod = json!({
            "apiVersion": "v1", "kind": "Pod",
            "metadata": {"name": "p", "namespace": "default"},
            "spec": {
                "containers": [{"name": "app"}],
                "initContainers": [{"name": "init",
                    "env": [{"name": "A", "valueFrom": {"secretKeyRef": {"name": "init-sec", "key": "k"}}}],
                    "envFrom": [{"configMapRef": {"name": "init-cm"}}]}],
                "ephemeralContainers": [{"name": "dbg", "envFrom": [{"secretRef": {"name": "dbg-sec"}}]}],
                "volumes": [{"name": "proj", "projected": {"sources": [
                    {"secret": {"name": "proj-sec"}},
                    {"configMap": {"name": "proj-cm"}},
                    {"serviceAccountToken": {"path": "t"}}
                ]}}]
            }
        });
        let KubeObject::Pod(p) = decode_object(ResourceKind::Pod, &pod).unwrap() else {
            unreachable!()
        };
        assert_eq!(
            p.spec.referenced_secrets,
            ["init-sec", "dbg-sec", "proj-sec"]
        );
        assert_eq!(p.spec.referenced_config_maps, ["init-cm", "proj-cm"]);
        assert_eq!(p.spec.containers, ["app"]);
    }

    #[test]
    fn many_distinct_finalizers_and_refs_decode_in_first_seen_order() {
        let finalizers: Vec<String> = (0..20_000).map(|i| format!("f/{i}")).collect();
        let mut with_dups = finalizers.clone();
        with_dups.extend(finalizers.iter().take(100).cloned());
        let cm = json!({
            "apiVersion": "v1", "kind": "ConfigMap",
            "metadata": {"name": "c", "namespace": "default", "finalizers": with_dups},
        });
        let started = std::time::Instant::now();
        let obj = decode_object(ResourceKind::ConfigMap, &cm).unwrap();
        assert_eq!(obj.meta().finalizers, finalizers);
        // Linear: far below what 20k x 20k comparisons would take in a debug build.
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
    }

    #[test]
    fn empty_spec_pod_is_not_augmented_on_re_encode() {
        let pod = json!({
            "apiVersion": "v1", "kind": "Pod",
            "metadata": {"name": "p", "namespace": "default"},
            "spec": {}
        });
        let decoded = decode_object(ResourceKind::Pod, &pod).unwrap();
        let encoded = encode_object(&decoded);
        assert!(encoded["spec"].get("containers").is_none());
        assert_eq!(decode_object(ResourceKind::Pod, &encoded).unwrap(), decoded);
    }

    #[test]
    fn names_reject_traversal() {
        for bad in ["..", "../cluster", "a/b", "a\0b", "", "A", "-a", "a-"] {
            assert!(validate_path_namespace(bad).is_err(), "{bad:?}");
            assert!(validate_path_name(bad).is_err(), "{bad:?}");
        }
        assert!(validate_path_name("a.b-c").is_ok());
        assert!(validate_path_namespace("a.b").is_err());
    }

    #[test]
    fn every_kind_round_trips_through_wire_format() {
        let mut secret = SecretData::new();
        secret.insert("k", vec![0, 1, 2, 255]);
        let mut meta = ObjectMeta::new("x", Some("ns".to_owned()));
        meta.resource_version = ResourceVersion::new(7);
        meta.uid = "uid-7".to_owned();
        meta.labels.insert("app".to_owned(), "web".to_owned());
        meta.finalizers.push("f".to_owned());
        meta.deletion_timestamp = Some(5_000);
        let objs = vec![
            KubeObject::Pod(Pod {
                meta: meta.clone(),
                spec: PodSpec {
                    node_name: Some("n1".to_owned()),
                    service_account_name: "sa".to_owned(),
                    referenced_secrets: vec!["s1".to_owned()],
                    referenced_config_maps: vec!["c1".to_owned()],
                    containers: vec!["main".to_owned()],
                    wire_spec_json: String::new(),
                },
                phase: PodPhase::Running,
            }),
            KubeObject::Secret(Secret {
                meta: meta.clone(),
                data: secret,
            }),
            KubeObject::Lease(Lease {
                meta: meta.clone(),
                holder_identity: "n1".to_owned(),
                renew_time_ms: 1_765_584_000_123,
                lease_duration_ms: 40_000,
            }),
            KubeObject::Service(Service {
                meta: meta.clone(),
                cluster_ip: "10.0.0.1".to_owned(),
                ports: vec![80, 443],
            }),
            KubeObject::Event(Event {
                meta,
                involved_kind: ResourceKind::Pod,
                involved_name: "x".to_owned(),
                reason: "r".to_owned(),
                message: "m".to_owned(),
            }),
        ];
        for obj in objs {
            let wire = encode_object(&obj);
            assert!(wire["metadata"]["resourceVersion"].is_string());
            let mut back = decode_object(obj.kind(), &wire).unwrap();
            if let (KubeObject::Pod(b), KubeObject::Pod(o)) = (&mut back, &obj) {
                // A legacy Pod (no stored wire spec) gains one on its first decode; the
                // typed model is otherwise identical and later round-trips are exact.
                assert!(!b.spec.wire_spec_json.is_empty());
                let again = decode_object(
                    ResourceKind::Pod,
                    &encode_object(&KubeObject::Pod(b.clone())),
                )
                .unwrap();
                assert_eq!(again, KubeObject::Pod(b.clone()));
                b.spec.wire_spec_json.clone_from(&o.spec.wire_spec_json);
            }
            assert_eq!(back, obj);
        }
    }

    #[test]
    fn pod_spec_round_trips_losslessly() {
        let body = json!({
            "apiVersion": "v1", "kind": "Pod",
            "metadata": {"name": "web", "namespace": "ns"},
            "spec": {
                "nodeName": "n1",
                "containers": [{
                    "name": "app", "image": "nginx:1.27", "command": ["nginx", "-g", "daemon off;"],
                    "ports": [{"containerPort": 80, "protocol": "TCP"}],
                    "env": [{"name": "K", "valueFrom": {"secretKeyRef": {"name": "s1", "key": "k"}}}],
                    "resources": {"limits": {"cpu": "100m"}},
                    "readinessProbe": {"httpGet": {"path": "/", "port": 80}}
                }],
                "restartPolicy": "Always",
                "volumes": [{"name": "cfg", "configMap": {"name": "c1"}}]
            }
        });
        let pod = decode_object(ResourceKind::Pod, &body).unwrap();
        let p = match &pod {
            KubeObject::Pod(p) => p.clone(),
            other => unreachable!("not a pod: {other:?}"),
        };
        assert_eq!(p.spec.containers, vec!["app".to_owned()]);
        assert_eq!(p.spec.referenced_secrets, vec!["s1".to_owned()]);
        assert_eq!(p.spec.referenced_config_maps, vec!["c1".to_owned()]);
        let wire = encode_object(&pod);
        // Every field the client sent survives; kube-apiserver defaults fill the rest.
        for (k, v) in body["spec"]["containers"][0].as_object().unwrap() {
            assert_eq!(&wire["spec"]["containers"][0][k], v, "{k}");
        }
        assert_eq!(
            wire["spec"]["containers"][0]["imagePullPolicy"],
            "IfNotPresent"
        );
        assert_eq!(
            wire["spec"]["volumes"],
            json!([{"name": "cfg", "configMap": {"name": "c1", "defaultMode": 420}}])
        );
        assert_eq!(wire["spec"]["restartPolicy"], json!("Always"));
        assert_eq!(wire["spec"]["containers"][0]["image"], json!("nginx:1.27"));
        // nodeName is core-authoritative: the bind overrides it, unbinding removes it.
        let mut rebound = p.clone();
        rebound.spec.node_name = Some("n2".to_owned());
        assert_eq!(
            encode_object(&KubeObject::Pod(rebound.clone()))["spec"]["nodeName"],
            json!("n2")
        );
        rebound.spec.node_name = None;
        assert!(encode_object(&KubeObject::Pod(rebound))["spec"]
            .get("nodeName")
            .is_none());
        // Re-encoding and decoding is a fixed point (no spurious spec changes on PATCH).
        assert_eq!(decode_object(ResourceKind::Pod, &wire).unwrap(), pod);
    }

    #[test]
    fn decode_rejects_kind_and_api_version_confusion() {
        let body = json!({"apiVersion": "v1", "kind": "Secret", "metadata": {"name": "a"}});
        assert_eq!(
            decode_object(ResourceKind::ConfigMap, &body)
                .unwrap_err()
                .code,
            400
        );
        let body = json!({"apiVersion": "v1", "kind": "Lease", "metadata": {"name": "a"}});
        assert_eq!(
            decode_object(ResourceKind::Lease, &body).unwrap_err().code,
            400
        );
        let body = json!({"kind": "ConfigMap", "metadata": {"name": "a", "resourceVersion": 5}});
        assert_eq!(
            decode_object(ResourceKind::ConfigMap, &body)
                .unwrap_err()
                .code,
            400
        );
        let body = json!({"kind": "ConfigMap", "metadata": {"name": "a", "resourceVersion": "x"}});
        assert_eq!(
            decode_object(ResourceKind::ConfigMap, &body)
                .unwrap_err()
                .code,
            400
        );
    }

    #[test]
    fn pod_specs_get_kube_apiserver_defaults_idempotently() {
        let pod = json!({
            "apiVersion": "v1", "kind": "Pod",
            "metadata": {"name": "p", "namespace": "default"},
            "spec": {"containers": [
                {"name": "a", "image": "registry.k8s.io/pause:3.10"},
                {"name": "b", "image": "busybox"},
                {"name": "c", "image": "example.com:5000/app:latest", "imagePullPolicy": "Never"},
                {"name": "d", "image": "example.com/app@sha256:abc"}
            ]}
        });
        let KubeObject::Pod(p) = decode_object(ResourceKind::Pod, &pod).unwrap() else {
            unreachable!()
        };
        let spec: Value = serde_json::from_str(&p.spec.wire_spec_json).unwrap();
        assert_eq!(spec["dnsPolicy"], "ClusterFirst");
        assert_eq!(spec["restartPolicy"], "Always");
        assert_eq!(spec["securityContext"], json!({}));
        assert_eq!(spec["terminationGracePeriodSeconds"], 30);
        let pulls: Vec<&str> = spec["containers"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| c["imagePullPolicy"].as_str().unwrap())
            .collect();
        assert_eq!(pulls, ["IfNotPresent", "Always", "Never", "IfNotPresent"]);
        assert_eq!(
            spec["containers"][0]["terminationMessagePath"],
            "/dev/termination-log"
        );
        // Re-encoding and decoding again changes nothing.
        let again = decode_object(
            ResourceKind::Pod,
            &encode_object(&KubeObject::Pod(p.clone())),
        )
        .unwrap();
        let KubeObject::Pod(again) = again else {
            unreachable!()
        };
        assert_eq!(again.spec.wire_spec_json, p.spec.wire_spec_json);
        // An omitted spec gets the same pod-level defaults.
        let bare = json!({"apiVersion": "v1", "kind": "Pod",
                          "metadata": {"name": "q", "namespace": "default"}});
        let KubeObject::Pod(q) = decode_object(ResourceKind::Pod, &bare).unwrap() else {
            unreachable!()
        };
        let spec: Value = serde_json::from_str(&q.spec.wire_spec_json).unwrap();
        assert_eq!(spec["securityContext"], json!({}));
    }

    #[test]
    fn volume_modes_and_explicit_nulls_get_kube_apiserver_defaults() {
        let pod = json!({
            "apiVersion": "v1", "kind": "Pod",
            "metadata": {"name": "p", "namespace": "default"},
            "spec": {
                "enableServiceLinks": null,
                "securityContext": null,
                "containers": [{"name": "a", "image": "busybox:1.36", "imagePullPolicy": null}],
                "volumes": [
                    {"name": "cm", "configMap": {"name": "c"}},
                    {"name": "sec", "secret": {"secretName": "s", "defaultMode": 256}},
                    {"name": "proj", "projected": {"sources": [
                        {"serviceAccountToken": {"path": "token"}}
                    ]}},
                    {"name": "dapi", "downwardAPI": {"defaultMode": null}},
                    {"name": "tmp", "emptyDir": {}}
                ]
            }
        });
        let KubeObject::Pod(p) = decode_object(ResourceKind::Pod, &pod).unwrap() else {
            unreachable!()
        };
        let spec: Value = serde_json::from_str(&p.spec.wire_spec_json).unwrap();
        assert_eq!(spec["enableServiceLinks"], true);
        assert_eq!(spec["securityContext"], json!({}));
        assert_eq!(spec["containers"][0]["imagePullPolicy"], "IfNotPresent");
        let vols = &spec["volumes"];
        assert_eq!(vols[0]["configMap"]["defaultMode"], 420);
        assert_eq!(vols[1]["secret"]["defaultMode"], 256, "explicit mode kept");
        assert_eq!(vols[2]["projected"]["defaultMode"], 420);
        assert_eq!(
            vols[2]["projected"]["sources"][0]["serviceAccountToken"]["expirationSeconds"],
            3600
        );
        assert_eq!(vols[3]["downwardAPI"]["defaultMode"], 420);
        assert!(vols[4]["emptyDir"].get("defaultMode").is_none());
    }

    #[test]
    fn a_spec_stored_without_defaults_compares_by_meaning() {
        let body = json!({
            "apiVersion": "v1", "kind": "Pod",
            "metadata": {"name": "p", "namespace": "default"},
            "spec": {"containers": [{"name": "a", "image": "busybox:1.36"}]}
        });
        let KubeObject::Pod(current) = decode_object(ResourceKind::Pod, &body).unwrap() else {
            unreachable!()
        };
        // As an older build stored it: the client's spec verbatim, no defaults.
        let mut old = current.clone();
        old.spec.wire_spec_json =
            r#"{"containers":[{"image":"busybox:1.36","name":"a"}]}"#.to_owned();
        assert_eq!(
            canonical_wire_spec_json(&old),
            canonical_wire_spec_json(&current)
        );
    }
}
