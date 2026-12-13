use axum::body::Body;
use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, patch, put};
use axum::{Json, Router};
use bytes::Bytes;
use coracle_core::{ControlPlane, FieldSelector, LabelSelector, ManualClock};
use coracle_ports::{
    ApiError, CallerIdentity, KubeObject, PodPhase, ResourceKey, ResourceKind, ResourceVersion,
    WatchEvent, WatchEventKind, WatchOptions,
};
use serde::Deserialize;
use serde_json::json;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio_stream::wrappers::BroadcastStream;
use tokio_stream::StreamExt;

use crate::config::StandaloneConfig;
use crate::sqlite_store::SqliteClusterStore;
use crate::wasm_facet::WasmtimeFacetSupervisor;
use crate::watch_bus::BroadcastWatchBus;

/// Concrete `ControlPlane` wired to Adapter 2's SQLite Parent Supervisor + Wasmtime Child Facets.
pub type StandaloneControlPlane =
    ControlPlane<SqliteClusterStore, BroadcastWatchBus, ManualClock, WasmtimeFacetSupervisor>;

/// Shared runtime handle exposing deterministic clock and facet fault injection for E2E.
#[derive(Debug, Clone)]
pub struct StandaloneRuntime {
    pub cp: Arc<Mutex<StandaloneControlPlane>>,
}

/// Handle to a running `coracle-local` TCP server instance.
#[derive(Debug)]
pub struct RunningServer {
    local_addr: SocketAddr,
    runtime: StandaloneRuntime,
    shutdown_tx: Option<oneshot::Sender<()>>,
}

impl RunningServer {
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    #[must_use]
    pub fn base_url(&self) -> String {
        format!("http://{}", self.local_addr)
    }

    #[must_use]
    pub const fn runtime(&self) -> &StandaloneRuntime {
        &self.runtime
    }

    pub fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
    }
}

/// Starts the Standalone Isolated Runtime (`axum` HTTP/Watch server + `cluster.sqlite` + `wasmtime` facets).
pub async fn start_server(config: StandaloneConfig) -> Result<RunningServer, ApiError> {
    let cluster_db = config.data_dir.join("cluster.sqlite");
    let facets_dir = config.data_dir.join("facets");

    let store = SqliteClusterStore::open(&cluster_db)?;
    let watch_bus = BroadcastWatchBus::new();
    let clock = ManualClock::new(config.initial_time_ms);
    let facets = WasmtimeFacetSupervisor::new(
        &facets_dir,
        &config.wasm_module_path,
        config.facet_fuel_limit,
    )?;

    let cp = ControlPlane::new(store, watch_bus, clock, facets, config.role_bindings);
    let runtime = StandaloneRuntime {
        cp: Arc::new(Mutex::new(cp)),
    };

    let router = build_router(runtime.clone());
    let listener = TcpListener::bind(config.bind_addr)
        .await
        .map_err(|e| ApiError::Invalid {
            reason: format!("failed to bind {}: {e}", config.bind_addr),
        })?;
    let local_addr = listener.local_addr().map_err(|e| ApiError::Invalid {
        reason: format!("failed to read local_addr: {e}"),
    })?;

    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    tokio::spawn(async move {
        let server = axum::serve(listener, router).with_graceful_shutdown(async {
            let _ = shutdown_rx.await;
        });
        let _ = server.await;
    });

    Ok(RunningServer {
        local_addr,
        runtime,
        shutdown_tx: Some(shutdown_tx),
    })
}

fn build_router(state: StandaloneRuntime) -> Router {
    Router::new()
        // Health probes
        .route("/healthz", get(health_ok))
        .route("/livez", get(health_ok))
        .route("/readyz", get(health_ok))
        // Kubernetes Discovery endpoints
        .route("/version", get(discovery_version))
        .route("/api", get(discovery_api))
        .route("/api/v1", get(discovery_api_v1))
        .route("/apis", get(discovery_apis))
        .route(
            "/apis/coordination.k8s.io/v1",
            get(discovery_coordination_v1),
        )
        // Cluster-scoped resources (Parent Supervisor SQLite)
        .route(
            "/api/v1/namespaces",
            get(list_namespaces).post(create_object),
        )
        .route("/api/v1/namespaces/{name}", get(get_namespace))
        .route("/api/v1/nodes", get(list_nodes).post(create_object))
        .route("/api/v1/nodes/{name}", get(get_node).put(update_object_cas))
        .route(
            "/api/v1/nodes/{name}/status",
            put(update_object_cas).patch(update_object_cas),
        )
        .route(
            "/apis/coordination.k8s.io/v1/namespaces/kube-node-lease/leases",
            get(list_leases),
        )
        .route(
            "/apis/coordination.k8s.io/v1/namespaces/kube-node-lease/leases/{name}",
            get(get_lease)
                .put(renew_lease_handler)
                .patch(renew_lease_handler),
        )
        // Namespace-scoped resources (Isolated Wasmtime Child Facets + independent SQLite)
        .route(
            "/api/v1/namespaces/{ns}/pods",
            get(list_or_watch_pods).post(create_object),
        )
        .route(
            "/api/v1/namespaces/{ns}/pods/{name}",
            get(get_pod)
                .put(update_object_cas)
                .delete(delete_pod_handler),
        )
        .route(
            "/api/v1/namespaces/{ns}/pods/{name}/status",
            put(patch_pod_status).patch(patch_pod_status),
        )
        .route(
            "/api/v1/namespaces/{ns}/pods/{name}/finalizers",
            patch(patch_pod_finalizers),
        )
        .route(
            "/api/v1/namespaces/{ns}/configmaps",
            get(list_configmaps).post(create_object),
        )
        .route(
            "/api/v1/namespaces/{ns}/configmaps/{name}",
            get(get_configmap).put(update_object_cas),
        )
        .route(
            "/api/v1/namespaces/{ns}/secrets",
            get(list_secrets).post(create_object),
        )
        .route(
            "/api/v1/namespaces/{ns}/secrets/{name}",
            get(get_secret).put(update_object_cas),
        )
        .route(
            "/api/v1/namespaces/{ns}/services",
            get(list_services).post(create_object),
        )
        .route("/api/v1/namespaces/{ns}/services/{name}", get(get_service))
        .route(
            "/api/v1/namespaces/{ns}/serviceaccounts",
            get(list_serviceaccounts).post(create_object),
        )
        .route(
            "/api/v1/namespaces/{ns}/serviceaccounts/{name}",
            get(get_serviceaccount),
        )
        .route(
            "/api/v1/namespaces/{ns}/events",
            get(list_events).post(create_object),
        )
        .with_state(state)
}

fn caller_from_headers(headers: &HeaderMap) -> CallerIdentity {
    let Some(raw) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    else {
        return CallerIdentity::Anonymous;
    };
    let Some(token) = raw.strip_prefix("Bearer ").map(str::trim) else {
        return CallerIdentity::Anonymous;
    };
    if token == "admin" {
        return CallerIdentity::ClusterAdmin;
    }
    if let Some(node_name) = token.strip_prefix("node:") {
        if !node_name.is_empty() {
            return CallerIdentity::Node(node_name.to_owned());
        }
    }
    if let Some(user_name) = token.strip_prefix("user:") {
        if !user_name.is_empty() {
            return CallerIdentity::User {
                username: user_name.to_owned(),
                groups: Vec::new(),
            };
        }
    }
    CallerIdentity::Anonymous
}

fn api_error_response(err: ApiError) -> Response {
    let code = StatusCode::from_u16(err.status_code()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let body = json!({
        "kind": "Status",
        "apiVersion": "v1",
        "status": "Failure",
        "status_code": err.status_code(),
        "message": err.to_string(),
    });
    (code, Json(body)).into_response()
}

fn lock_cp(
    state: &StandaloneRuntime,
) -> Result<std::sync::MutexGuard<'_, StandaloneControlPlane>, ApiError> {
    state.cp.lock().map_err(|_| ApiError::Invalid {
        reason: "control plane mutex poisoned".to_owned(),
    })
}

async fn health_ok() -> &'static str {
    "ok"
}

async fn discovery_version(State(state): State<StandaloneRuntime>, headers: HeaderMap) -> Response {
    let caller = caller_from_headers(&headers);
    let cp = match lock_cp(&state) {
        Ok(g) => g,
        Err(e) => return api_error_response(e),
    };
    match cp.discovery(&caller) {
        Ok(doc) => (
            StatusCode::OK,
            Json(json!({
                "major": "1",
                "minor": "31",
                "gitVersion": doc.server_version,
            })),
        )
            .into_response(),
        Err(e) => api_error_response(e),
    }
}

async fn discovery_api(State(state): State<StandaloneRuntime>, headers: HeaderMap) -> Response {
    let caller = caller_from_headers(&headers);
    let cp = match lock_cp(&state) {
        Ok(g) => g,
        Err(e) => return api_error_response(e),
    };
    match cp.discovery(&caller) {
        Ok(doc) => (
            StatusCode::OK,
            Json(json!({
                "kind": "APIVersions",
                "versions": doc.api_versions,
            })),
        )
            .into_response(),
        Err(e) => api_error_response(e),
    }
}

async fn discovery_api_v1(State(state): State<StandaloneRuntime>, headers: HeaderMap) -> Response {
    let caller = caller_from_headers(&headers);
    let cp = match lock_cp(&state) {
        Ok(g) => g,
        Err(e) => return api_error_response(e),
    };
    match cp.discovery(&caller) {
        Ok(_) => (
            StatusCode::OK,
            Json(json!({
                "kind": "APIResourceList",
                "groupVersion": "v1",
                "resources": [
                    {"name": "nodes", "namespaced": false, "kind": "Node"},
                    {"name": "namespaces", "namespaced": false, "kind": "Namespace"},
                    {"name": "pods", "namespaced": true, "kind": "Pod"},
                    {"name": "configmaps", "namespaced": true, "kind": "ConfigMap"},
                    {"name": "secrets", "namespaced": true, "kind": "Secret"},
                    {"name": "services", "namespaced": true, "kind": "Service"},
                    {"name": "serviceaccounts", "namespaced": true, "kind": "ServiceAccount"},
                    {"name": "events", "namespaced": true, "kind": "Event"}
                ]
            })),
        )
            .into_response(),
        Err(e) => api_error_response(e),
    }
}

async fn discovery_apis(State(state): State<StandaloneRuntime>, headers: HeaderMap) -> Response {
    let caller = caller_from_headers(&headers);
    let cp = match lock_cp(&state) {
        Ok(g) => g,
        Err(e) => return api_error_response(e),
    };
    match cp.discovery(&caller) {
        Ok(doc) => (
            StatusCode::OK,
            Json(json!({
                "kind": "APIGroupList",
                "apiVersion": "v1",
                "groups": doc.groups,
            })),
        )
            .into_response(),
        Err(e) => api_error_response(e),
    }
}

async fn discovery_coordination_v1(
    State(state): State<StandaloneRuntime>,
    headers: HeaderMap,
) -> Response {
    let caller = caller_from_headers(&headers);
    let cp = match lock_cp(&state) {
        Ok(g) => g,
        Err(e) => return api_error_response(e),
    };
    match cp.discovery(&caller) {
        Ok(_) => (
            StatusCode::OK,
            Json(json!({
                "kind": "APIResourceList",
                "groupVersion": "coordination.k8s.io/v1",
                "resources": [
                    {"name": "leases", "namespaced": true, "kind": "Lease"}
                ]
            })),
        )
            .into_response(),
        Err(e) => api_error_response(e),
    }
}

#[derive(Debug, Deserialize)]
struct ListQuery {
    #[serde(default)]
    watch: Option<bool>,
    #[serde(rename = "resourceVersion")]
    resource_version: Option<u64>,
    #[serde(rename = "fieldSelector")]
    field_selector: Option<String>,
    #[serde(rename = "labelSelector")]
    label_selector: Option<String>,
    #[serde(rename = "allowWatchBookmarks")]
    allow_bookmarks: Option<bool>,
}

#[derive(Debug, Deserialize)]
struct UpdateCasBody {
    object: KubeObject,
    expected_rv: u64,
}

#[derive(Debug, Deserialize)]
struct LeaseRenewBody {
    lease_duration_ms: u64,
}

#[derive(Debug, Deserialize)]
struct PodStatusPatchBody {
    phase: PodPhase,
    expected_rv: u64,
}

#[derive(Debug, Deserialize)]
struct PodFinalizerPatchBody {
    remove: String,
    expected_rv: u64,
}

async fn create_object(
    State(state): State<StandaloneRuntime>,
    headers: HeaderMap,
    Json(obj): Json<KubeObject>,
) -> Response {
    let caller = caller_from_headers(&headers);
    let mut cp = match lock_cp(&state) {
        Ok(g) => g,
        Err(e) => return api_error_response(e),
    };
    match cp.create(&caller, obj) {
        Ok(created) => (StatusCode::CREATED, Json(created)).into_response(),
        Err(e) => api_error_response(e),
    }
}

async fn update_object_cas(
    State(state): State<StandaloneRuntime>,
    headers: HeaderMap,
    Json(body): Json<UpdateCasBody>,
) -> Response {
    let caller = caller_from_headers(&headers);
    let mut cp = match lock_cp(&state) {
        Ok(g) => g,
        Err(e) => return api_error_response(e),
    };
    match cp.update_cas(&caller, body.object, ResourceVersion::new(body.expected_rv)) {
        Ok(updated) => (StatusCode::OK, Json(updated)).into_response(),
        Err(e) => api_error_response(e),
    }
}

async fn list_namespaces(
    State(state): State<StandaloneRuntime>,
    headers: HeaderMap,
    Query(q): Query<ListQuery>,
) -> Response {
    list_helper(state, headers, ResourceKind::Namespace, None, q)
}

async fn get_namespace(
    State(state): State<StandaloneRuntime>,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> Response {
    get_helper(
        state,
        headers,
        ResourceKey::cluster(ResourceKind::Namespace, name),
    )
}

async fn list_nodes(
    State(state): State<StandaloneRuntime>,
    headers: HeaderMap,
    Query(q): Query<ListQuery>,
) -> Response {
    list_helper(state, headers, ResourceKind::Node, None, q)
}

async fn get_node(
    State(state): State<StandaloneRuntime>,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> Response {
    get_helper(
        state,
        headers,
        ResourceKey::cluster(ResourceKind::Node, name),
    )
}

async fn list_leases(
    State(state): State<StandaloneRuntime>,
    headers: HeaderMap,
    Query(q): Query<ListQuery>,
) -> Response {
    list_helper(
        state,
        headers,
        ResourceKind::Lease,
        Some("kube-node-lease"),
        q,
    )
}

async fn get_lease(
    State(state): State<StandaloneRuntime>,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> Response {
    get_helper(
        state,
        headers,
        ResourceKey::namespaced(ResourceKind::Lease, "kube-node-lease", name),
    )
}

async fn renew_lease_handler(
    State(state): State<StandaloneRuntime>,
    headers: HeaderMap,
    Path(name): Path<String>,
    Json(body): Json<LeaseRenewBody>,
) -> Response {
    let caller = caller_from_headers(&headers);
    let mut cp = match lock_cp(&state) {
        Ok(g) => g,
        Err(e) => return api_error_response(e),
    };
    match cp.renew_lease(&caller, &name, body.lease_duration_ms) {
        Ok(lease) => (StatusCode::OK, Json(lease)).into_response(),
        Err(e) => api_error_response(e),
    }
}

async fn list_or_watch_pods(
    State(state): State<StandaloneRuntime>,
    headers: HeaderMap,
    Path(ns): Path<String>,
    Query(q): Query<ListQuery>,
) -> Response {
    if q.watch == Some(true) {
        return watch_stream_helper(state, headers, ResourceKind::Pod, Some(ns), q);
    }
    list_helper(state, headers, ResourceKind::Pod, Some(&ns), q)
}

async fn get_pod(
    State(state): State<StandaloneRuntime>,
    headers: HeaderMap,
    Path((ns, name)): Path<(String, String)>,
) -> Response {
    get_helper(
        state,
        headers,
        ResourceKey::namespaced(ResourceKind::Pod, ns, name),
    )
}

async fn delete_pod_handler(
    State(state): State<StandaloneRuntime>,
    headers: HeaderMap,
    Path((ns, name)): Path<(String, String)>,
) -> Response {
    let caller = caller_from_headers(&headers);
    let mut cp = match lock_cp(&state) {
        Ok(g) => g,
        Err(e) => return api_error_response(e),
    };
    match cp.delete_pod(&caller, &ns, &name) {
        Ok(rv) => (
            StatusCode::OK,
            Json(json!({ "status": "Deleting", "resourceVersion": rv.value() })),
        )
            .into_response(),
        Err(e) => api_error_response(e),
    }
}

async fn patch_pod_status(
    State(state): State<StandaloneRuntime>,
    headers: HeaderMap,
    Path((ns, name)): Path<(String, String)>,
    Json(body): Json<PodStatusPatchBody>,
) -> Response {
    let caller = caller_from_headers(&headers);
    let mut cp = match lock_cp(&state) {
        Ok(g) => g,
        Err(e) => return api_error_response(e),
    };
    match cp.update_pod_status(
        &caller,
        &ns,
        &name,
        body.phase,
        ResourceVersion::new(body.expected_rv),
    ) {
        Ok(pod) => (StatusCode::OK, Json(pod)).into_response(),
        Err(e) => api_error_response(e),
    }
}

async fn patch_pod_finalizers(
    State(state): State<StandaloneRuntime>,
    headers: HeaderMap,
    Path((ns, name)): Path<(String, String)>,
    Json(body): Json<PodFinalizerPatchBody>,
) -> Response {
    let caller = caller_from_headers(&headers);
    let mut cp = match lock_cp(&state) {
        Ok(g) => g,
        Err(e) => return api_error_response(e),
    };
    match cp.remove_pod_finalizer(
        &caller,
        &ns,
        &name,
        &body.remove,
        ResourceVersion::new(body.expected_rv),
    ) {
        Ok(pod) => (StatusCode::OK, Json(pod)).into_response(),
        Err(e) => api_error_response(e),
    }
}

async fn list_configmaps(
    State(state): State<StandaloneRuntime>,
    headers: HeaderMap,
    Path(ns): Path<String>,
    Query(q): Query<ListQuery>,
) -> Response {
    list_helper(state, headers, ResourceKind::ConfigMap, Some(&ns), q)
}

async fn get_configmap(
    State(state): State<StandaloneRuntime>,
    headers: HeaderMap,
    Path((ns, name)): Path<(String, String)>,
) -> Response {
    get_helper(
        state,
        headers,
        ResourceKey::namespaced(ResourceKind::ConfigMap, ns, name),
    )
}

async fn list_secrets(
    State(state): State<StandaloneRuntime>,
    headers: HeaderMap,
    Path(ns): Path<String>,
    Query(q): Query<ListQuery>,
) -> Response {
    list_helper(state, headers, ResourceKind::Secret, Some(&ns), q)
}

async fn get_secret(
    State(state): State<StandaloneRuntime>,
    headers: HeaderMap,
    Path((ns, name)): Path<(String, String)>,
) -> Response {
    get_helper(
        state,
        headers,
        ResourceKey::namespaced(ResourceKind::Secret, ns, name),
    )
}

async fn list_services(
    State(state): State<StandaloneRuntime>,
    headers: HeaderMap,
    Path(ns): Path<String>,
    Query(q): Query<ListQuery>,
) -> Response {
    list_helper(state, headers, ResourceKind::Service, Some(&ns), q)
}

async fn get_service(
    State(state): State<StandaloneRuntime>,
    headers: HeaderMap,
    Path((ns, name)): Path<(String, String)>,
) -> Response {
    get_helper(
        state,
        headers,
        ResourceKey::namespaced(ResourceKind::Service, ns, name),
    )
}

async fn list_serviceaccounts(
    State(state): State<StandaloneRuntime>,
    headers: HeaderMap,
    Path(ns): Path<String>,
    Query(q): Query<ListQuery>,
) -> Response {
    list_helper(state, headers, ResourceKind::ServiceAccount, Some(&ns), q)
}

async fn get_serviceaccount(
    State(state): State<StandaloneRuntime>,
    headers: HeaderMap,
    Path((ns, name)): Path<(String, String)>,
) -> Response {
    get_helper(
        state,
        headers,
        ResourceKey::namespaced(ResourceKind::ServiceAccount, ns, name),
    )
}

async fn list_events(
    State(state): State<StandaloneRuntime>,
    headers: HeaderMap,
    Path(ns): Path<String>,
    Query(q): Query<ListQuery>,
) -> Response {
    list_helper(state, headers, ResourceKind::Event, Some(&ns), q)
}

fn get_helper(state: StandaloneRuntime, headers: HeaderMap, key: ResourceKey) -> Response {
    let caller = caller_from_headers(&headers);
    let cp = match lock_cp(&state) {
        Ok(g) => g,
        Err(e) => return api_error_response(e),
    };
    match cp.get(&caller, &key) {
        Ok(obj) => (StatusCode::OK, Json(obj)).into_response(),
        Err(e) => api_error_response(e),
    }
}

fn list_helper(
    state: StandaloneRuntime,
    headers: HeaderMap,
    kind: ResourceKind,
    namespace: Option<&str>,
    q: ListQuery,
) -> Response {
    let caller = caller_from_headers(&headers);
    let cp = match lock_cp(&state) {
        Ok(g) => g,
        Err(e) => return api_error_response(e),
    };
    match cp.list(
        &caller,
        kind,
        namespace,
        q.field_selector.as_deref(),
        q.label_selector.as_deref(),
    ) {
        Ok(list) => (StatusCode::OK, Json(list)).into_response(),
        Err(e) => api_error_response(e),
    }
}

fn watch_stream_helper(
    state: StandaloneRuntime,
    headers: HeaderMap,
    kind: ResourceKind,
    namespace: Option<String>,
    q: ListQuery,
) -> Response {
    let caller = caller_from_headers(&headers);
    let from_rv = ResourceVersion::new(q.resource_version.unwrap_or(0));

    let (initial_events, rx, latest_rv) = {
        let cp = match lock_cp(&state) {
            Ok(g) => g,
            Err(e) => return api_error_response(e),
        };
        let opts = WatchOptions {
            kind,
            namespace: namespace.clone(),
            from_rv,
            field_selector: q.field_selector.clone(),
            label_selector: q.label_selector.clone(),
            allow_bookmarks: q.allow_bookmarks.unwrap_or(false),
        };
        let batch = match cp.watch(&caller, &opts) {
            Ok(b) => b,
            Err(e) => return api_error_response(e),
        };
        let rx = cp.watch_bus().subscribe();
        (batch.events, rx, batch.latest_rv)
    };

    let field_sel = match q.field_selector.as_deref() {
        Some(raw) => match FieldSelector::parse(raw) {
            Ok(fs) => Some(fs),
            Err(e) => return api_error_response(e),
        },
        None => None,
    };
    let label_sel = match q.label_selector.as_deref() {
        Some(raw) => match LabelSelector::parse(raw) {
            Ok(ls) => Some(ls),
            Err(e) => return api_error_response(e),
        },
        None => None,
    };

    let mut last_sent_rv = initial_events
        .iter()
        .filter(|e| e.kind != WatchEventKind::Bookmark)
        .map(|e| e.resource_version)
        .max()
        .unwrap_or(latest_rv.max(from_rv));

    let initial_chunks: Vec<Result<Bytes, std::io::Error>> = initial_events
        .into_iter()
        .filter_map(|ev| encode_watch_line(&ev).map(Ok))
        .collect();

    let live_stream = BroadcastStream::new(rx).filter_map(move |msg| {
        let ev = msg.ok()?;
        if ev.resource_version <= last_sent_rv {
            return None;
        }
        if ev.resource_kind != kind {
            return None;
        }
        if namespace.is_some() && ev.namespace != namespace {
            return None;
        }
        if let Some(obj) = &ev.object {
            if field_sel.as_ref().is_some_and(|fs| !fs.matches(obj)) {
                return None;
            }
            if label_sel.as_ref().is_some_and(|ls| !ls.matches(obj)) {
                return None;
            }
        }
        last_sent_rv = ev.resource_version;
        encode_watch_line(&ev).map(Ok)
    });

    let combined = tokio_stream::iter(initial_chunks).chain(live_stream);
    let body = Body::from_stream(combined);

    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/json; charset=utf-8")
        .body(body)
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

fn encode_watch_line(ev: &WatchEvent) -> Option<Bytes> {
    let mut line = serde_json::to_string(ev).ok()?;
    line.push('\n');
    Some(Bytes::from(line))
}
