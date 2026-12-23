//! Framework-free Kubernetes REST dispatcher shared by both adapters.
//!
//! Every request crosses the same boundaries, in the same order, in Adapter 1
//! (Cloudflare Durable Objects, through the `coracle-wasm` binary) and Adapter 2
//! (Standalone `coracle-local`, natively):
//!
//! 1. **dry-run refusal** — a mutating request carrying `?dryRun=...` is `400` before
//!    routing, so it can never perform the real write.
//! 2. **Routing** — the request path is matched against the served resources (`404` for
//!    unknown paths, `405` for a known path with an unsupported method).
//! 3. **Authentication** — explicit bearer tokens only (`401` for unknown/tampered).
//! 4. **Wire format** — standard Kubernetes JSON is strictly converted to the typed core
//!    model (`400` for kind/apiVersion/namespace/name confusion or malformed input).
//! 5. **Functional core** — `coracle-core` performs authorization (`403`), validation,
//!    CAS (`409`), Watch causality (`410`) and Parent <-> Child Facet reconciliation.
//!
//! Watch requests return a [`WatchStart`]: the initial frames plus a [`WatchStream`]
//! that projects every later bus event. Streaming the frames (chunked HTTP) is the
//! adapter's job.

use coracle_core::{
    check_cas, project_watch_event, ControlPlane, DeleteOutcome, DeletePreconditions,
    FieldSelector, LabelSelector,
};
use coracle_ports::{
    ApiError, CallerIdentity, ClockPort, FacetSupervisorPort, KubeObject, Pod, ResourceKey,
    ResourceKind, ResourceVersion, StateStorePort, Verb, WatchBusPort, WatchEvent, WatchEventKind,
    WatchOptions,
};
use serde_json::{json, Value};
use std::collections::HashMap;

use crate::auth::StaticTokenAuthenticator;
use crate::patch::{apply_patch, PatchKind};
use crate::wire::{
    canonical_wire_spec_json, decode_object, encode_list, encode_object, encode_watch_error,
    encode_watch_event, parse_rv, validate_path_name, validate_path_namespace, HttpError,
    ResourceDef, RESOURCES,
};

/// Upper bound for `timeoutSeconds` (7 days).
pub const MAX_WATCH_TIMEOUT_SECS: u64 = 7 * 24 * 60 * 60;

/// Verifies a presented bearer token (the adapters' `AuthnPort` boundary).
pub trait TokenVerifier {
    /// Returns the identity bound to `token`, or `None` for an unknown token.
    fn verify_token(&self, token: &str) -> Option<CallerIdentity>;
}

impl TokenVerifier for StaticTokenAuthenticator {
    fn verify_token(&self, token: &str) -> Option<CallerIdentity> {
        self.verify(token)
    }
}

/// One HTTP request as seen by the shared dispatcher.
#[derive(Debug, Clone, Copy)]
pub struct ApiRequest<'a> {
    /// Upper-case HTTP method (`GET`, `POST`, ...).
    pub method: &'a str,
    /// Raw (still percent-encoded) request path, without the query string.
    pub path: &'a str,
    /// Raw query string without the leading `?`.
    pub query: Option<&'a str>,
    /// Raw `Authorization` header bytes; `None` when the header is absent.
    pub authorization: Option<&'a [u8]>,
    /// `Content-Type` header, when present and readable as text.
    pub content_type: Option<&'a str>,
    /// Request body.
    pub body: &'a [u8],
}

/// Result of dispatching one request.
#[derive(Debug)]
pub enum ApiOutcome {
    /// A complete JSON response.
    Json { status: u16, body: Value },
    /// A complete `text/plain` response (health probes).
    Text { status: u16, body: &'static str },
    /// A Watch stream: the adapter sends `initial`, then streams `stream`'s projections.
    Watch(Box<WatchStart>),
    /// `405 Method Not Allowed`: the adapter sends `body` with an `Allow: {allow}` header.
    NotAllowed { allow: &'static str, body: Value },
}

impl ApiOutcome {
    /// HTTP status code of a non-streaming outcome (`200` for a Watch).
    #[must_use]
    pub const fn status(&self) -> u16 {
        match self {
            Self::Json { status, .. } | Self::Text { status, .. } => *status,
            Self::Watch(_) => 200,
            Self::NotAllowed { .. } => 405,
        }
    }

    fn from_result(r: Result<(u16, Value), HttpError>) -> Self {
        match r {
            Ok((status, body)) => Self::Json { status, body },
            Err(e) => Self::error(&e),
        }
    }

    /// Renders an error as a Kubernetes `Status` object.
    #[must_use]
    pub fn error(e: &HttpError) -> Self {
        Self::Json {
            status: e.code,
            body: e.to_status(),
        }
    }
}

/// Adapter-specific constants reported through Discovery.
#[derive(Debug, Clone, Copy)]
pub struct AdapterInfo {
    /// `platform` field of `/version` (e.g. `coracle/standalone`, `coracle/cloudflare`).
    pub platform: &'static str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Discovery {
    Version,
    Api,
    ApiV1,
    Apis,
    CoordinationGroup,
    CoordinationV1,
    StorageGroup,
    StorageV1,
}

#[derive(Debug)]
enum Route {
    Health,
    Discovery(Discovery),
    /// `{prefix}/namespaces/{ns}/{plural}` or cluster-scoped `{prefix}/{plural}`.
    Collection {
        def: &'static ResourceDef,
        ns: Option<String>,
    },
    /// All-namespace LIST / Watch of a namespaced resource (`/api/v1/pods`).
    AllNamespaces {
        def: &'static ResourceDef,
    },
    Item {
        def: &'static ResourceDef,
        ns: Option<String>,
        name: String,
        sub: Option<&'static str>,
    },
}

fn api_prefix_segments(def: &ResourceDef) -> Vec<&'static str> {
    if def.api_version == "v1" {
        vec!["api", "v1"]
    } else {
        let mut v = vec!["apis"];
        v.extend(def.api_version.split('/'));
        v
    }
}

/// Percent-decodes one path segment (a route parameter). Invalid UTF-8 is `400`.
fn decode_segment(raw: &str) -> Result<String, HttpError> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while let Some(&b) = bytes.get(i) {
        if b == b'%' {
            let hex = |c: u8| match c {
                b'0'..=b'9' => Some(c - b'0'),
                b'a'..=b'f' => Some(c - b'a' + 10),
                b'A'..=b'F' => Some(c - b'A' + 10),
                _ => None,
            };
            let hi = bytes.get(i.saturating_add(1)).copied().and_then(hex);
            let lo = bytes.get(i.saturating_add(2)).copied().and_then(hex);
            if let (Some(hi), Some(lo)) = (hi, lo) {
                out.push(hi.saturating_mul(16).saturating_add(lo));
                i = i.saturating_add(3);
                continue;
            }
        }
        out.push(b);
        i = i.saturating_add(1);
    }
    String::from_utf8(out).map_err(|_| HttpError::bad_request("invalid UTF-8 in the request path"))
}

/// Matches a raw path against the served routes.
fn match_route(path: &str) -> Result<Option<Route>, HttpError> {
    let Some(rest) = path.strip_prefix('/') else {
        return Ok(None);
    };
    let segs: Vec<&str> = rest.split('/').collect();
    let route = match segs.as_slice() {
        ["healthz" | "livez" | "readyz"] => Some(Route::Health),
        ["version"] => Some(Route::Discovery(Discovery::Version)),
        ["api"] => Some(Route::Discovery(Discovery::Api)),
        ["api", "v1"] => Some(Route::Discovery(Discovery::ApiV1)),
        ["apis"] => Some(Route::Discovery(Discovery::Apis)),
        ["apis", "coordination.k8s.io"] => Some(Route::Discovery(Discovery::CoordinationGroup)),
        ["apis", "coordination.k8s.io", "v1"] => Some(Route::Discovery(Discovery::CoordinationV1)),
        ["apis", "storage.k8s.io"] => Some(Route::Discovery(Discovery::StorageGroup)),
        ["apis", "storage.k8s.io", "v1"] => Some(Route::Discovery(Discovery::StorageV1)),
        _ => None,
    };
    if route.is_some() {
        return Ok(route);
    }
    for def in RESOURCES {
        let prefix = api_prefix_segments(def);
        let Some(tail) = segs.strip_prefix(prefix.as_slice()) else {
            continue;
        };
        let route = if def.namespaced {
            match tail {
                [plural] if *plural == def.plural => Some(Route::AllNamespaces { def }),
                ["namespaces", ns, plural] if *plural == def.plural => Some(Route::Collection {
                    def,
                    ns: Some(decode_segment(ns)?),
                }),
                ["namespaces", ns, plural, name] if *plural == def.plural => Some(Route::Item {
                    def,
                    ns: Some(decode_segment(ns)?),
                    name: decode_segment(name)?,
                    sub: None,
                }),
                ["namespaces", ns, plural, name, "status"]
                    if *plural == def.plural && def.kind == ResourceKind::Pod =>
                {
                    Some(Route::Item {
                        def,
                        ns: Some(decode_segment(ns)?),
                        name: decode_segment(name)?,
                        sub: Some("status"),
                    })
                }
                _ => None,
            }
        } else {
            match tail {
                [plural] if *plural == def.plural => Some(Route::Collection { def, ns: None }),
                [plural, name] if *plural == def.plural => Some(Route::Item {
                    def,
                    ns: None,
                    name: decode_segment(name)?,
                    sub: None,
                }),
                [plural, name, "status"]
                    if *plural == def.plural && def.kind == ResourceKind::Node =>
                {
                    Some(Route::Item {
                        def,
                        ns: None,
                        name: decode_segment(name)?,
                        sub: Some("status"),
                    })
                }
                _ => None,
            }
        };
        if route.is_some() {
            return Ok(route);
        }
    }
    Ok(None)
}

/// Decodes a query string exactly once (`application/x-www-form-urlencoded`).
fn query_pairs(raw: Option<&str>) -> Vec<(String, String)> {
    raw.map(|q| {
        form_urlencoded::parse(q.as_bytes())
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect()
    })
    .unwrap_or_default()
}

/// Dispatches one Kubernetes API request through the functional core.
///
/// The caller holds exclusive access to `cp` for the whole call, so a request is one
/// linearizable step (Invariant P1).
pub fn dispatch<S, W, C, F>(
    cp: &mut ControlPlane<S, W, C, F>,
    auth: &dyn TokenVerifier,
    info: AdapterInfo,
    req: &ApiRequest<'_>,
) -> ApiOutcome
where
    S: StateStorePort,
    W: WatchBusPort,
    C: ClockPort,
    F: FacetSupervisorPort,
{
    let method = if req.method == "HEAD" {
        "GET"
    } else {
        req.method
    };
    let pairs = query_pairs(req.query);
    // Server-side dry-run (`?dryRun=All`) is not implemented: refuse it on every mutating
    // request rather than performing the real write. Checked before routing.
    let mutating = !matches!(method, "GET" | "OPTIONS");
    if mutating && pairs.iter().any(|(k, v)| k == "dryRun" && !v.is_empty()) {
        return ApiOutcome::error(&HttpError::bad_request("dryRun is not supported"));
    }
    let route = match match_route(req.path) {
        Ok(Some(route)) => route,
        Ok(None) => {
            return ApiOutcome::error(&HttpError::not_found(
                "the server could not find the requested resource",
            ))
        }
        Err(e) => return ApiOutcome::error(&e),
    };
    // Later keys win, like a `HashMap` query extractor.
    let q: HashMap<String, String> = pairs.into_iter().collect();
    // RFC 9110 §15.5.6: a 405 names the methods the resource does support.
    let not_allowed = |allow: &'static str| ApiOutcome::NotAllowed {
        allow,
        body: HttpError::method_not_allowed(format!(
            "the server does not allow method {} on this resource",
            req.method
        ))
        .to_status(),
    };
    match route {
        Route::Health => match method {
            "GET" => ApiOutcome::Text {
                status: 200,
                body: "ok",
            },
            _ => not_allowed("GET, HEAD"),
        },
        Route::Discovery(d) => match method {
            "GET" => ApiOutcome::from_result(handle_discovery(cp, auth, info, req, d)),
            _ => not_allowed("GET, HEAD"),
        },
        Route::AllNamespaces { def } => match method {
            "GET" => handle_list_or_watch(cp, auth, req, def, None, &q),
            _ => not_allowed("GET, HEAD"),
        },
        Route::Collection { def, ns } => match method {
            "GET" => handle_list_or_watch(cp, auth, req, def, ns, &q),
            "POST" => ApiOutcome::from_result(handle_create(cp, auth, req, def, ns)),
            _ => not_allowed("GET, HEAD, POST"),
        },
        Route::Item { def, ns, name, sub } => {
            let deletable = sub.is_none() && def.verbs.contains(&"delete");
            match method {
                "GET" => ApiOutcome::from_result(handle_get(cp, auth, req, def, ns, name)),
                "PUT" => ApiOutcome::from_result(handle_put(cp, auth, req, def, ns, name, sub)),
                "PATCH" => ApiOutcome::from_result(handle_patch(cp, auth, req, def, ns, name, sub)),
                "DELETE" if deletable => {
                    ApiOutcome::from_result(handle_delete(cp, auth, req, def, ns, name))
                }
                _ if deletable => not_allowed("GET, HEAD, PUT, PATCH, DELETE"),
                _ => not_allowed("GET, HEAD, PUT, PATCH"),
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Shared helpers
// ---------------------------------------------------------------------------

/// Resolves the bearer token to an identity. No header -> `Anonymous` (core denies 403);
/// a malformed, unknown, empty or tampered token -> `401 Unauthorized`.
fn authenticate(
    auth: &dyn TokenVerifier,
    req: &ApiRequest<'_>,
) -> Result<CallerIdentity, HttpError> {
    let Some(raw) = req.authorization else {
        return Ok(CallerIdentity::Anonymous);
    };
    // Exactly what an HTTP header can carry as text: visible ASCII, space and tab.
    if !raw.iter().all(|&b| b == b'\t' || (0x20..0x7f).contains(&b)) {
        return Err(HttpError::unauthorized());
    }
    let raw = core::str::from_utf8(raw).map_err(|_| HttpError::unauthorized())?;
    let (scheme, token) = raw.split_once(' ').ok_or_else(HttpError::unauthorized)?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return Err(HttpError::unauthorized());
    }
    auth.verify_token(token.trim())
        .ok_or_else(HttpError::unauthorized)
}

fn parse_body(body: &[u8]) -> Result<Value, HttpError> {
    serde_json::from_slice(body)
        .map_err(|_| HttpError::bad_request("request body is not valid JSON"))
}

fn key_for(d: &ResourceDef, ns: Option<&str>, name: &str) -> ResourceKey {
    match ns {
        Some(ns) if d.namespaced => ResourceKey::namespaced(d.kind, ns, name),
        _ => ResourceKey::cluster(d.kind, name),
    }
}

fn validate_scope(ns: Option<&str>, name: Option<&str>) -> Result<(), HttpError> {
    if let Some(ns) = ns {
        validate_path_namespace(ns)?;
    }
    if let Some(name) = name {
        validate_path_name(name)?;
    }
    Ok(())
}

/// Strictly binds the body's identity to the URL (kind is checked in `decode_object`).
fn bind_identity(
    d: &ResourceDef,
    path_ns: Option<&str>,
    path_name: Option<&str>,
    obj: &mut KubeObject,
) -> Result<(), HttpError> {
    let meta = obj.meta_mut();
    if d.namespaced {
        match (&meta.namespace, path_ns) {
            (None, Some(ns)) => meta.namespace = Some(ns.to_owned()),
            (Some(body_ns), Some(ns)) if body_ns != ns => {
                return Err(HttpError::bad_request(
                    "metadata.namespace does not match the namespace in the request path",
                ));
            }
            (_, None) => {
                return Err(HttpError::bad_request(
                    "namespace is required for this resource",
                ));
            }
            _ => {}
        }
    } else if meta.namespace.is_some() {
        return Err(HttpError::bad_request(format!(
            "{} is cluster-scoped and must not set metadata.namespace",
            d.kind_name
        )));
    }
    if let Some(name) = path_name {
        if meta.name != name {
            return Err(HttpError::bad_request(
                "metadata.name does not match the name in the request path",
            ));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Discovery
// ---------------------------------------------------------------------------

fn resource_list(group_version: &str) -> Value {
    let mut resources = Vec::new();
    for d in RESOURCES.iter().filter(|d| d.api_version == group_version) {
        resources.push(json!({
            "name": d.plural, "singularName": d.kind_name.to_ascii_lowercase(),
            "namespaced": d.namespaced, "kind": d.kind_name, "verbs": d.verbs,
        }));
        if matches!(d.kind, ResourceKind::Pod | ResourceKind::Node) {
            resources.push(json!({
                "name": format!("{}/status", d.plural), "singularName": "",
                "namespaced": d.namespaced, "kind": d.kind_name, "verbs": ["get", "patch", "update"],
            }));
        }
    }
    json!({
        "kind": "APIResourceList",
        "apiVersion": "v1",
        "groupVersion": group_version,
        "resources": resources,
    })
}

fn api_group(name: &str) -> Value {
    let gv = json!({ "groupVersion": format!("{name}/v1"), "version": "v1" });
    json!({
        "kind": "APIGroup",
        "apiVersion": "v1",
        "name": name,
        "versions": [gv.clone()],
        "preferredVersion": gv,
    })
}

fn handle_discovery<S, W, C, F>(
    cp: &ControlPlane<S, W, C, F>,
    auth: &dyn TokenVerifier,
    info: AdapterInfo,
    req: &ApiRequest<'_>,
    d: Discovery,
) -> Result<(u16, Value), HttpError>
where
    S: StateStorePort,
    W: WatchBusPort,
    C: ClockPort,
    F: FacetSupervisorPort,
{
    let caller = authenticate(auth, req)?;
    let server_version = cp.discovery(&caller)?.server_version;
    let body = match d {
        Discovery::Version => json!({
            "major": "1", "minor": "31", "gitVersion": server_version, "platform": info.platform,
        }),
        Discovery::Api => json!({
            "kind": "APIVersions",
            "versions": ["v1"],
            "serverAddressByClientCIDRs": [],
        }),
        Discovery::ApiV1 => resource_list("v1"),
        Discovery::Apis => json!({
            "kind": "APIGroupList",
            "apiVersion": "v1",
            "groups": [api_group("coordination.k8s.io"), api_group("storage.k8s.io")],
        }),
        Discovery::CoordinationGroup => api_group("coordination.k8s.io"),
        Discovery::CoordinationV1 => resource_list("coordination.k8s.io/v1"),
        // `storage.k8s.io` serves only CSINode: a kubelet exits if it cannot initialize
        // its CSINode at startup.
        Discovery::StorageGroup => api_group("storage.k8s.io"),
        Discovery::StorageV1 => resource_list("storage.k8s.io/v1"),
    };
    Ok((200, body))
}

// ---------------------------------------------------------------------------
// CRUD handlers
// ---------------------------------------------------------------------------

fn handle_get<S, W, C, F>(
    cp: &ControlPlane<S, W, C, F>,
    auth: &dyn TokenVerifier,
    req: &ApiRequest<'_>,
    d: &'static ResourceDef,
    ns: Option<String>,
    name: String,
) -> Result<(u16, Value), HttpError>
where
    S: StateStorePort,
    W: WatchBusPort,
    C: ClockPort,
    F: FacetSupervisorPort,
{
    let caller = authenticate(auth, req)?;
    validate_scope(ns.as_deref(), Some(&name))?;
    let obj = cp.get(&caller, &key_for(d, ns.as_deref(), &name))?;
    Ok((200, encode_object(&obj)))
}

fn handle_create<S, W, C, F>(
    cp: &mut ControlPlane<S, W, C, F>,
    auth: &dyn TokenVerifier,
    req: &ApiRequest<'_>,
    d: &'static ResourceDef,
    ns: Option<String>,
) -> Result<(u16, Value), HttpError>
where
    S: StateStorePort,
    W: WatchBusPort,
    C: ClockPort,
    F: FacetSupervisorPort,
{
    let caller = authenticate(auth, req)?;
    validate_scope(ns.as_deref(), None)?;
    let mut obj = decode_object(d.kind, &parse_body(req.body)?)?;
    bind_identity(d, ns.as_deref(), None, &mut obj)?;
    // Server-managed metadata is never taken from the client.
    let now = cp.clock().now_millis();
    {
        let meta = obj.meta_mut();
        meta.resource_version = ResourceVersion::ZERO;
        meta.uid.clear();
        meta.deletion_timestamp = None;
    }
    match &mut obj {
        // Lease freshness is stamped by the server clock (a node cannot pre-date renewals).
        KubeObject::Lease(l) => l.renew_time_ms = now,
        KubeObject::Pod(p) => p.phase = coracle_ports::PodPhase::Pending,
        _ => {}
    }
    let created = cp.create(&caller, obj)?;
    Ok((201, encode_object(&created)))
}

fn handle_put<S, W, C, F>(
    cp: &mut ControlPlane<S, W, C, F>,
    auth: &dyn TokenVerifier,
    req: &ApiRequest<'_>,
    d: &'static ResourceDef,
    ns: Option<String>,
    name: String,
    sub: Option<&'static str>,
) -> Result<(u16, Value), HttpError>
where
    S: StateStorePort,
    W: WatchBusPort,
    C: ClockPort,
    F: FacetSupervisorPort,
{
    let caller = authenticate(auth, req)?;
    validate_scope(ns.as_deref(), Some(&name))?;
    let mut obj = decode_object(d.kind, &parse_body(req.body)?)?;
    bind_identity(d, ns.as_deref(), Some(&name), &mut obj)?;
    // PUT is authorized as `update` alone; the CAS base is read internally.
    let current = cp.read_for_write(
        &caller,
        Verb::Update,
        &key_for(d, ns.as_deref(), &name),
        sub,
    )?;
    let updated = commit_update(cp, &caller, Verb::Update, d, sub, current, obj)?;
    Ok((200, encode_object(&updated)))
}

fn handle_patch<S, W, C, F>(
    cp: &mut ControlPlane<S, W, C, F>,
    auth: &dyn TokenVerifier,
    req: &ApiRequest<'_>,
    d: &'static ResourceDef,
    ns: Option<String>,
    name: String,
    sub: Option<&'static str>,
) -> Result<(u16, Value), HttpError>
where
    S: StateStorePort,
    W: WatchBusPort,
    C: ClockPort,
    F: FacetSupervisorPort,
{
    let caller = authenticate(auth, req)?;
    validate_scope(ns.as_deref(), Some(&name))?;
    let kind = PatchKind::from_content_type(req.content_type)?;
    let patch = parse_body(req.body)?;
    // PATCH is authorized as `patch` alone (no extra get/update): the patch base is read
    // internally and the result is committed under CAS against that same base.
    let current =
        cp.read_for_write(&caller, Verb::Patch, &key_for(d, ns.as_deref(), &name), sub)?;
    let patched = apply_patch(kind, &encode_object(&current), &patch)?;
    let mut obj = decode_object(d.kind, &patched)?;
    bind_identity(d, ns.as_deref(), Some(&name), &mut obj)?;
    let updated = commit_update(cp, &caller, Verb::Patch, d, sub, current, obj)?;
    Ok((200, encode_object(&updated)))
}

/// Commits a PUT/PATCH result through the core's CAS paths.
///
/// `metadata.resourceVersion` in the (patched) body is the CAS precondition; when it is
/// absent the update is unconditional against the current RV, read under the same lock.
fn commit_update<S, W, C, F>(
    cp: &mut ControlPlane<S, W, C, F>,
    caller: &CallerIdentity,
    verb: Verb,
    d: &ResourceDef,
    sub: Option<&str>,
    current: KubeObject,
    mut new: KubeObject,
) -> Result<KubeObject, HttpError>
where
    S: StateStorePort,
    W: WatchBusPort,
    C: ClockPort,
    F: FacetSupervisorPort,
{
    let current_rv = current.meta().resource_version;
    let expected = match new.meta().resource_version {
        ResourceVersion::ZERO => current_rv,
        rv => rv,
    };
    {
        let meta = new.meta_mut();
        current.meta().uid.clone_into(&mut meta.uid);
        meta.deletion_timestamp = current.meta().deletion_timestamp;
    }
    let ns = current.meta().namespace.clone().unwrap_or_default();
    let name = current.meta().name.clone();

    match (current, new, sub) {
        (KubeObject::Pod(_), KubeObject::Pod(p), Some("status")) => Ok(KubeObject::Pod(
            cp.update_pod_status_as(caller, verb, &ns, &name, p.phase, expected)?,
        )),
        (KubeObject::Pod(cur), KubeObject::Pod(p), None) => {
            update_pod(cp, caller, verb, &ns, &name, cur, p, expected)
        }
        (KubeObject::Node(cur), KubeObject::Node(n), Some("status")) => {
            let mut merged = cur;
            merged.ready = n.ready;
            merged.conditions = n.conditions;
            merged.wire_status_json = n.wire_status_json;
            merged.meta.resource_version = expected;
            Ok(cp.update_cas_as(
                caller,
                verb,
                Some("status"),
                KubeObject::Node(merged),
                expected,
            )?)
        }
        (KubeObject::Node(cur), KubeObject::Node(mut n), None) => {
            // The main resource never mutates status (Kubernetes subresource semantics).
            n.ready = cur.ready;
            n.conditions = cur.conditions;
            n.wire_status_json = cur.wire_status_json;
            Ok(cp.update_cas_as(caller, verb, None, KubeObject::Node(n), expected)?)
        }
        (KubeObject::Lease(_), KubeObject::Lease(l), None) if ns == "kube-node-lease" => {
            // Node heartbeat: the request's metadata/spec are kept, renewTime comes from
            // the server clock and the Node is marked Ready (core `update_node_lease`).
            check_cas(expected, current_rv)?;
            Ok(KubeObject::Lease(
                cp.update_node_lease(caller, verb, l, expected)?,
            ))
        }
        (KubeObject::Lease(_), KubeObject::Lease(mut l), None) => {
            l.renew_time_ms = cp.clock().now_millis();
            Ok(cp.update_cas_as(caller, verb, None, KubeObject::Lease(l), expected)?)
        }
        (_, other, None) => Ok(cp.update_cas_as(caller, verb, None, other, expected)?),
        (_, _, Some(_)) => Err(HttpError::not_found(format!(
            "subresource is not supported for {}",
            d.plural
        ))),
    }
}

#[allow(clippy::too_many_arguments)]
fn update_pod<S, W, C, F>(
    cp: &mut ControlPlane<S, W, C, F>,
    caller: &CallerIdentity,
    verb: Verb,
    ns: &str,
    name: &str,
    cur: Pod,
    mut new: Pod,
    expected: ResourceVersion,
) -> Result<KubeObject, HttpError>
where
    S: StateStorePort,
    W: WatchBusPort,
    C: ClockPort,
    F: FacetSupervisorPort,
{
    // The resourceVersion precondition is evaluated first, as in kube-apiserver.
    check_cas(expected, cur.meta.resource_version)?;
    if new.spec.node_name != cur.spec.node_name {
        return Err(HttpError::invalid(
            "spec.nodeName is immutable (Pods are bound by the scheduler)",
        ));
    }
    // Set difference in O(n + m): finalizer lists are client-controlled and unbounded
    // in length, so a quadratic `Vec::contains` scan would be a CPU amplification vector.
    let new_set: std::collections::HashSet<&str> =
        new.meta.finalizers.iter().map(String::as_str).collect();
    let cur_set: std::collections::HashSet<&str> =
        cur.meta.finalizers.iter().map(String::as_str).collect();
    let removed: Vec<String> = cur
        .meta
        .finalizers
        .iter()
        .filter(|f| !new_set.contains(f.as_str()))
        .cloned()
        .collect();
    let added = new
        .meta
        .finalizers
        .iter()
        .any(|f| !cur_set.contains(f.as_str()));
    let mut normalized = new.clone();
    normalized.meta.finalizers.clone_from(&cur.meta.finalizers);
    normalized.meta.resource_version = cur.meta.resource_version;
    normalized.phase = cur.phase;
    // Compare the wire spec by meaning: a Pod stored in the legacy form (empty
    // `wire_spec_json`) equals the spec its own encoding round-trips to.
    let mut cur_cmp = cur.clone();
    cur_cmp.spec.wire_spec_json = canonical_wire_spec_json(&cur);
    normalized.spec.wire_spec_json = canonical_wire_spec_json(&normalized);
    let other_changes = normalized != cur_cmp;

    if !removed.is_empty() && !added && !other_changes {
        // Finalizer removal: one atomic core CAS write for every removed Finalizer; the
        // last removal on a terminating Pod enqueues the durable FinalizeDelete (P3).
        return Ok(KubeObject::Pod(cp.remove_pod_finalizers_as(
            caller, verb, ns, name, &removed, expected,
        )?));
    }
    if !other_changes && !added {
        // No-op update still honours the CAS precondition.
        check_cas(expected, cur.meta.resource_version)?;
        return Ok(KubeObject::Pod(cur));
    }
    if matches!(caller, CallerIdentity::Node(_)) {
        // NodeRestriction: a kubelet may update Pod status or drop finalizers, never
        // the Pod spec/metadata (that would let it reference foreign Secrets).
        return Err(ApiError::Forbidden {
            reason: "NodeRestriction: nodes may only update pod status or remove finalizers"
                .to_owned(),
        }
        .into());
    }
    if cur.meta.deletion_timestamp.is_some() {
        return Err(HttpError::invalid(
            "pod is terminating: only finalizer removal is permitted",
        ));
    }
    new.phase = cur.phase;
    Ok(cp.update_cas_as(caller, verb, None, KubeObject::Pod(new), expected)?)
}

/// Kubernetes DELETE for every deletable resource (core `delete_object`: `delete`
/// authorization, Finalizer-aware termination, Watch `DELETED`, cascading Namespace GC).
fn handle_delete<S, W, C, F>(
    cp: &mut ControlPlane<S, W, C, F>,
    auth: &dyn TokenVerifier,
    req: &ApiRequest<'_>,
    d: &'static ResourceDef,
    ns: Option<String>,
    name: String,
) -> Result<(u16, Value), HttpError>
where
    S: StateStorePort,
    W: WatchBusPort,
    C: ClockPort,
    F: FacetSupervisorPort,
{
    let caller = authenticate(auth, req)?;
    validate_scope(ns.as_deref(), Some(&name))?;
    let preconditions = parse_delete_options(req.body)?;
    let key = key_for(d, ns.as_deref(), &name);
    Ok(
        match cp.delete_object_with(&caller, &key, &preconditions)? {
            DeleteOutcome::Deleted(Some(obj)) | DeleteOutcome::Terminating(obj) => {
                (200, encode_object(&obj))
            }
            DeleteOutcome::Deleted(None) => (
                200,
                json!({
                    "kind": "Status", "apiVersion": "v1", "metadata": {},
                    "status": "Success", "code": 200,
                    "details": { "name": name, "kind": d.plural },
                }),
            ),
            DeleteOutcome::Accepted(rv) => (
                202,
                json!({
                    "kind": "Status", "apiVersion": "v1", "metadata": {},
                    "status": "Success", "code": 202,
                    "message": "deletion intent persisted; the Child Facet is restarting",
                    "details": { "name": name, "kind": d.plural, "resourceVersion": rv.value().to_string() },
                }),
            ),
        },
    )
}

/// Parses an optional `meta/v1` `DeleteOptions` body into the core's preconditions.
///
/// An empty body is an unconditional delete. `preconditions.uid` and
/// `preconditions.resourceVersion` are enforced by the core under the same lock as the
/// delete itself (`409 Conflict` on mismatch). Malformed bodies are `400`.
pub fn parse_delete_options(body: &[u8]) -> Result<DeletePreconditions, HttpError> {
    if body.iter().all(u8::is_ascii_whitespace) {
        return Ok(DeletePreconditions::default());
    }
    let v = parse_body(body)?;
    let Value::Object(opts) = &v else {
        return Err(HttpError::bad_request(
            "DeleteOptions must be a JSON object",
        ));
    };
    if let Some(kind) = opts.get("kind") {
        if kind != "DeleteOptions" {
            return Err(HttpError::bad_request(
                "request body must be a DeleteOptions",
            ));
        }
    }
    // dry-run is not implemented: refuse it before anything is deleted instead of
    // silently performing the real deletion.
    match opts.get("dryRun") {
        None | Some(Value::Null) => {}
        Some(Value::Array(v)) if v.is_empty() => {}
        Some(Value::Array(_)) => {
            return Err(HttpError::bad_request("dryRun is not supported"));
        }
        Some(_) => return Err(HttpError::bad_request("dryRun must be a list")),
    }
    let mut out = DeletePreconditions::default();
    match opts.get("preconditions") {
        None | Some(Value::Null) => {}
        Some(Value::Object(pre)) => {
            match pre.get("uid") {
                None | Some(Value::Null) => {}
                // An explicit empty uid is a malformed precondition, not "no uid".
                Some(Value::String(uid)) if uid.is_empty() => {
                    return Err(HttpError::bad_request(
                        "preconditions.uid must not be empty",
                    ))
                }
                Some(Value::String(uid)) => out.uid = Some(uid.clone()),
                Some(_) => {
                    return Err(HttpError::bad_request("preconditions.uid must be a string"))
                }
            }
            match pre.get("resourceVersion") {
                None | Some(Value::Null) => {}
                // An explicit empty resourceVersion must not become an unconditional delete.
                Some(Value::String(rv)) if rv.is_empty() => {
                    return Err(HttpError::bad_request(
                        "preconditions.resourceVersion must not be empty",
                    ))
                }
                Some(Value::String(rv)) => out.resource_version = parse_rv(rv)?,
                Some(_) => {
                    return Err(HttpError::bad_request(
                        "preconditions.resourceVersion must be a string",
                    ))
                }
            }
        }
        Some(_) => {
            return Err(HttpError::bad_request("preconditions must be an object"));
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// LIST and Watch
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct WatchParams {
    rv: Option<ResourceVersion>,
    field_selector: Option<String>,
    label_selector: Option<String>,
    allow_bookmarks: bool,
    timeout_secs: Option<u64>,
}

fn flag(q: &HashMap<String, String>, k: &str) -> bool {
    q.get(k).is_some_and(|v| v == "true" || v == "1")
}

fn non_empty(q: &HashMap<String, String>, k: &str) -> Option<String> {
    q.get(k).filter(|v| !v.is_empty()).cloned()
}

fn handle_list_or_watch<S, W, C, F>(
    cp: &mut ControlPlane<S, W, C, F>,
    auth: &dyn TokenVerifier,
    req: &ApiRequest<'_>,
    d: &'static ResourceDef,
    ns: Option<String>,
    q: &HashMap<String, String>,
) -> ApiOutcome
where
    S: StateStorePort,
    W: WatchBusPort,
    C: ClockPort,
    F: FacetSupervisorPort,
{
    let result = (|| -> Result<ApiOutcome, HttpError> {
        let caller = authenticate(auth, req)?;
        validate_scope(ns.as_deref(), None)?;
        let params = WatchParams {
            rv: parse_rv(q.get("resourceVersion").map_or("", String::as_str))?,
            field_selector: non_empty(q, "fieldSelector"),
            label_selector: non_empty(q, "labelSelector"),
            allow_bookmarks: flag(q, "allowWatchBookmarks"),
            timeout_secs: match q.get("timeoutSeconds") {
                None => None,
                Some(s) => {
                    let secs = s.parse::<u64>().map_err(|_| {
                        HttpError::bad_request("timeoutSeconds must be a non-negative integer")
                    })?;
                    if secs > MAX_WATCH_TIMEOUT_SECS {
                        return Err(HttpError::bad_request(format!(
                            "timeoutSeconds must not exceed {MAX_WATCH_TIMEOUT_SECS}"
                        )));
                    }
                    Some(secs)
                }
            },
        };
        if flag(q, "watch") {
            return start_watch(cp, caller, d, ns, params).map(|w| ApiOutcome::Watch(Box::new(w)));
        }
        let rv_match = non_empty(q, "resourceVersionMatch");
        // Authorize (inside `list`) before any answer that reveals the current RV.
        let list = cp.list(
            &caller,
            d.kind,
            ns.as_deref(),
            params.field_selector.as_deref(),
            params.label_selector.as_deref(),
        )?;
        check_list_rv(params.rv, rv_match.as_deref(), cp.store().current_rv())?;
        Ok(ApiOutcome::Json {
            status: 200,
            body: encode_list(d, &list.items, list.resource_version),
        })
    })();
    result.unwrap_or_else(|e| ApiOutcome::error(&e))
}

/// LIST `resourceVersion` / `resourceVersionMatch` semantics for a store that serves
/// only its latest state:
/// - unset or `0`: latest state (any freshness).
/// - `NotOlderThan` (or no match with a non-zero RV): latest state, provided the store
///   has reached the requested RV — otherwise `504` (`ResourceVersionTooLarge`) instead
///   of a snapshot older than the client already observed.
/// - `Exact`: only the current RV can be served exactly; older is `410`, newer `504`.
/// - any other match mode, or a match mode without `resourceVersion`: `400`.
fn check_list_rv(
    rv: Option<ResourceVersion>,
    rv_match: Option<&str>,
    current: ResourceVersion,
) -> Result<(), HttpError> {
    let requested = rv.unwrap_or(ResourceVersion::ZERO);
    let too_large = || -> HttpError {
        ApiError::TooLargeResourceVersion {
            requested_rv: requested,
            current_rv: current,
        }
        .into()
    };
    match rv_match {
        None | Some("NotOlderThan") => {
            if rv_match.is_some() && rv.is_none() {
                return Err(HttpError::bad_request(
                    "resourceVersionMatch requires resourceVersion",
                ));
            }
            if requested > current {
                return Err(too_large());
            }
            Ok(())
        }
        Some("Exact") => {
            if rv.is_none() || requested == ResourceVersion::ZERO {
                return Err(HttpError::bad_request(
                    "resourceVersionMatch=Exact requires a non-zero resourceVersion",
                ));
            }
            if requested > current {
                return Err(too_large());
            }
            if requested < current {
                return Err(ApiError::Gone {
                    compacted_rv: current,
                    requested_rv: requested,
                }
                .into());
            }
            Ok(())
        }
        Some(other) => Err(HttpError::bad_request(format!(
            "unsupported resourceVersionMatch {other:?} (supported: NotOlderThan, Exact)"
        ))),
    }
}

/// A Watch accepted by the core: frames to send first, then a live projection.
#[derive(Debug)]
pub struct WatchStart {
    /// Initial frames (synthetic `ADDED` snapshot or the resumed history).
    pub initial: Vec<Value>,
    /// Live projection state for later bus events.
    pub stream: WatchStream,
    /// Requested `timeoutSeconds` (validated against [`MAX_WATCH_TIMEOUT_SECS`]).
    pub timeout_secs: Option<u64>,
}

/// Per-stream Watch projection: filters raw bus events by kind, namespace and selectors,
/// projects them (`MODIFIED` into or out of the selector becomes `ADDED`/`DELETED`) and
/// never forwards an event twice or out of order (Invariant P2).
#[derive(Debug, Clone)]
pub struct WatchStream {
    caller: CallerIdentity,
    def: &'static ResourceDef,
    namespace: Option<String>,
    field_selector: Option<String>,
    label_selector: Option<String>,
    field_sel: Option<FieldSelector>,
    label_sel: Option<LabelSelector>,
    allow_bookmarks: bool,
    /// Highest RV this stream has fully processed.
    cursor: ResourceVersion,
}

/// Serializable form of a [`WatchStream`], kept by an adapter whose process may be
/// evicted while the stream's connection survives (Adapter 1 WebSocket Hibernation).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct WatchStreamSpec {
    pub caller: CallerIdentity,
    pub kind: ResourceKind,
    pub namespace: Option<String>,
    pub field_selector: Option<String>,
    pub label_selector: Option<String>,
    pub allow_bookmarks: bool,
    pub cursor: ResourceVersion,
}

impl WatchStream {
    /// The stream's serializable state.
    #[must_use]
    pub fn spec(&self) -> WatchStreamSpec {
        WatchStreamSpec {
            caller: self.caller.clone(),
            kind: self.def.kind,
            namespace: self.namespace.clone(),
            field_selector: self.field_selector.clone(),
            label_selector: self.label_selector.clone(),
            allow_bookmarks: self.allow_bookmarks,
            cursor: self.cursor,
        }
    }

    /// Rebuilds a stream from its serialized state (selectors are parsed again).
    pub fn from_spec(spec: WatchStreamSpec) -> Result<Self, HttpError> {
        let field_sel = spec
            .field_selector
            .as_deref()
            .map(FieldSelector::parse)
            .transpose()?;
        let label_sel = spec
            .label_selector
            .as_deref()
            .map(LabelSelector::parse)
            .transpose()?;
        Ok(Self {
            caller: spec.caller,
            def: crate::wire::resource_def(spec.kind),
            namespace: spec.namespace,
            field_selector: spec.field_selector,
            label_selector: spec.label_selector,
            field_sel,
            label_sel,
            allow_bookmarks: spec.allow_bookmarks,
            cursor: spec.cursor,
        })
    }

    /// Whether the client asked for periodic `BOOKMARK` frames.
    #[must_use]
    pub const fn allow_bookmarks(&self) -> bool {
        self.allow_bookmarks
    }

    /// Highest RV this stream has fully processed.
    #[must_use]
    pub const fn cursor(&self) -> ResourceVersion {
        self.cursor
    }

    fn matches(&self, obj: &KubeObject) -> bool {
        self.field_sel.as_ref().is_none_or(|fs| fs.matches(obj))
            && self.label_sel.as_ref().is_none_or(|ls| ls.matches(obj))
    }

    /// Whether the event belongs to the kind and namespace this stream watches, i.e. to
    /// what its caller was authorized to watch, before any selector.
    #[must_use]
    pub fn covers(&self, ev: &WatchEvent) -> bool {
        ev.resource_kind == self.def.kind
            && (self.namespace.is_none() || ev.namespace == self.namespace)
    }

    /// Projects one raw bus event into the frame this stream must send, if any.
    pub fn forward(&mut self, ev: &WatchEvent) -> Option<Value> {
        if ev.resource_version <= self.cursor {
            return None;
        }
        self.cursor = ev.resource_version;
        if !self.covers(ev) {
            return None;
        }
        project_watch_event(ev, |o| self.matches(o)).map(|out| encode_watch_event(&out))
    }

    /// A `BOOKMARK` frame at the stream's cursor (metadata only, never object data: P6).
    #[must_use]
    pub fn bookmark(&self) -> Value {
        encode_watch_event(&WatchEvent {
            kind: WatchEventKind::Bookmark,
            resource_version: self.cursor,
            resource_kind: self.def.kind,
            namespace: self.namespace.clone(),
            object: None,
            prev_object: None,
        })
    }

    /// Replays the durable history after the stream fell behind the live fan-out.
    ///
    /// Returns the frames to send, or the `ERROR` frame that terminates the stream
    /// (`410 Gone` once the cursor has been compacted away).
    pub fn replay<S, W, C, F>(&mut self, cp: &ControlPlane<S, W, C, F>) -> Result<Vec<Value>, Value>
    where
        S: StateStorePort,
        W: WatchBusPort,
        C: ClockPort,
        F: FacetSupervisorPort,
    {
        let opts = WatchOptions {
            kind: self.def.kind,
            namespace: self.namespace.clone(),
            from_rv: self.cursor,
            field_selector: self.field_selector.clone(),
            label_selector: self.label_selector.clone(),
            allow_bookmarks: false,
        };
        match cp.watch(&self.caller, &opts) {
            Ok(batch) => {
                let mut frames = Vec::new();
                for ev in batch.events {
                    if ev.resource_version <= self.cursor {
                        continue;
                    }
                    self.cursor = ev.resource_version;
                    frames.push(encode_watch_event(&ev));
                }
                // Everything up to the snapshot's RV has now been delivered.
                if batch.latest_rv > self.cursor {
                    self.cursor = batch.latest_rv;
                }
                Ok(frames)
            }
            Err(e) => Err(encode_watch_error(&HttpError::from(e))),
        }
    }
}

fn start_watch<S, W, C, F>(
    cp: &ControlPlane<S, W, C, F>,
    caller: CallerIdentity,
    d: &'static ResourceDef,
    ns: Option<String>,
    params: WatchParams,
) -> Result<WatchStart, HttpError>
where
    S: StateStorePort,
    W: WatchBusPort,
    C: ClockPort,
    F: FacetSupervisorPort,
{
    let field_sel = params
        .field_selector
        .as_deref()
        .map(FieldSelector::parse)
        .transpose()?;
    let label_sel = params
        .label_selector
        .as_deref()
        .map(LabelSelector::parse)
        .transpose()?;

    let current = cp.store().current_rv();
    let from_rv = match params.rv {
        Some(rv) if rv != ResourceVersion::ZERO => rv,
        _ => current.max(cp.watch_bus().compacted_rv()),
    };
    let opts = WatchOptions {
        kind: d.kind,
        namespace: ns.clone(),
        from_rv,
        field_selector: params.field_selector.clone(),
        label_selector: params.label_selector.clone(),
        allow_bookmarks: params.allow_bookmarks,
    };
    let (initial, latest_rv) = if matches!(params.rv, None | Some(ResourceVersion::ZERO)) {
        // "Start at most recent": synthesize ADDED for the current state. The snapshot
        // is part of the Watch, so it is authorized as `watch` only (no extra `list`).
        let snapshot = cp.watch_snapshot(&caller, &opts)?;
        let initial = snapshot
            .items
            .into_iter()
            .map(|obj| {
                encode_watch_event(&WatchEvent {
                    kind: WatchEventKind::Added,
                    resource_version: obj.meta().resource_version,
                    resource_kind: d.kind,
                    namespace: obj.meta().namespace.clone(),
                    object: Some(obj),
                    prev_object: None,
                })
            })
            .collect();
        (initial, snapshot.resource_version)
    } else {
        // Authorizes Watch, validates selectors and enforces the 410 horizon.
        let batch = cp.watch(&caller, &opts)?;
        (
            batch.events.iter().map(encode_watch_event).collect(),
            batch.latest_rv,
        )
    };

    Ok(WatchStart {
        initial,
        stream: WatchStream {
            caller,
            def: d,
            namespace: ns,
            field_selector: params.field_selector,
            label_selector: params.label_selector,
            field_sel,
            label_sel,
            allow_bookmarks: params.allow_bookmarks,
            cursor: latest_rv.max(from_rv),
        },
        timeout_secs: params.timeout_secs,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn routes_match_the_served_resource_table() {
        let item = |p: &str| match match_route(p).unwrap() {
            Some(Route::Item { def, ns, name, sub }) => Some((def.plural, ns, name, sub)),
            _ => None,
        };
        assert_eq!(
            item("/api/v1/namespaces/default/pods/p1/status"),
            Some(("pods", Some("default".into()), "p1".into(), Some("status")))
        );
        assert_eq!(
            item("/api/v1/nodes/n1/status"),
            Some(("nodes", None, "n1".into(), Some("status")))
        );
        assert_eq!(item("/api/v1/namespaces/default/configmaps/c/status"), None);
        assert_eq!(
            item("/apis/coordination.k8s.io/v1/namespaces/kube-node-lease/leases/n1"),
            Some(("leases", Some("kube-node-lease".into()), "n1".into(), None))
        );
        assert_eq!(
            item("/api/v1/namespaces/default"),
            Some(("namespaces", None, "default".into(), None))
        );
        assert_eq!(
            item("/api/v1/namespaces/a%2Fb/pods/x"),
            Some(("pods", Some("a/b".into()), "x".into(), None))
        );
        for unknown in [
            "/api/v1/",
            "//api/v1",
            "/api/v1/widgets",
            "api/v1",
            "/apis/x/v1",
        ] {
            assert!(match_route(unknown).unwrap().is_none(), "{unknown}");
        }
        assert!(matches!(
            match_route("/api/v1/pods").unwrap(),
            Some(Route::AllNamespaces { .. })
        ));
        assert!(match_route("/api/v1/namespaces/%ff/pods").is_err());
    }
}
