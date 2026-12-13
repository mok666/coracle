//! Kubernetes HTTP/Watch server for Adapter 2 (Standalone Isolated Runtime).
//!
//! Every request crosses three boundaries in order:
//! 1. **Authentication** — explicit bearer tokens only (`401` for unknown/tampered).
//! 2. **Wire format** — standard Kubernetes JSON is strictly converted to the typed core
//!    model (`400` for kind/apiVersion/namespace/name confusion or malformed input).
//! 3. **Functional core** — `coracle-core` performs authorization (`403`), validation,
//!    CAS (`409`), Watch causality (`410`) and Parent <-> Child Facet reconciliation.

use axum::body::{Body, Bytes};
use axum::extract::{DefaultBodyLimit, Path, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, MethodRouter};
use axum::Router;
use coracle_core::{
    check_cas, is_dns_label, project_watch_event, ControlPlane, DeleteOutcome, DeletePreconditions,
    FieldSelector, LabelSelector,
};
use coracle_ports::{
    ApiError, CallerIdentity, FacetId, FacetSupervisorPort, KubeObject, Pod, ResourceKey,
    ResourceKind, ResourceVersion, StateStorePort, Verb, WatchBusPort, WatchEvent, WatchEventKind,
    WatchOptions,
};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::{broadcast, mpsc, watch};
use tokio::task::JoinHandle;
use tokio_stream::wrappers::ReceiverStream;

use crate::auth::StaticTokenAuthenticator;
use crate::clock::RuntimeClock;
use crate::config::StandaloneConfig;
use crate::data_dir_lock::DataDirLock;
use crate::patch::{apply_patch, PatchKind};
use crate::sqlite_store::SqliteClusterStore;
use crate::wasm_facet::WasmtimeFacetSupervisor;
use crate::watch_bus::BroadcastWatchBus;
use crate::wire::{
    decode_object, encode_list, encode_object, encode_watch_error, encode_watch_event, parse_rv,
    resource_def, validate_path_name, validate_path_namespace, HttpError, ResourceDef, RESOURCES,
};

/// Concrete `ControlPlane` wired to Adapter 2's SQLite Parent Supervisor + Wasmtime Child Facets.
pub type StandaloneControlPlane =
    ControlPlane<SqliteClusterStore, BroadcastWatchBus, RuntimeClock, WasmtimeFacetSupervisor>;

/// Interval between Watch bookmarks when `allowWatchBookmarks=true`.
const BOOKMARK_INTERVAL: Duration = Duration::from_secs(30);
/// Upper bound for `timeoutSeconds` (7 days). Platform-independent, so the 400 does not
/// depend on how far a given OS can represent `Instant`; `checked_add` still guards the
/// final deadline computation.
const MAX_WATCH_TIMEOUT_SECS: u64 = 7 * 24 * 60 * 60;
/// Per-stream buffered frames between the Watch pump and the HTTP body.
const WATCH_FRAME_BUFFER: usize = 64;

/// Shared runtime handle (core + authenticator + shutdown signal).
#[derive(Debug, Clone)]
pub struct StandaloneRuntime {
    pub cp: Arc<Mutex<StandaloneControlPlane>>,
    auth: Arc<StaticTokenAuthenticator>,
    shutdown: watch::Receiver<bool>,
}

/// Handle to a running `coracle-local` TCP server instance.
#[derive(Debug)]
pub struct RunningServer {
    local_addr: SocketAddr,
    /// CA certificate (PEM) clients must trust; `None` for loopback plain HTTP.
    ca_pem: Option<String>,
    runtime: StandaloneRuntime,
    shutdown_tx: watch::Sender<bool>,
    tasks: Vec<JoinHandle<()>>,
}

impl RunningServer {
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// `https://ADDR` for the TLS endpoint, `http://ADDR` for loopback plain HTTP.
    #[must_use]
    pub fn base_url(&self) -> String {
        let scheme = if self.ca_pem.is_some() {
            "https"
        } else {
            "http"
        };
        format!("{scheme}://{}", self.local_addr)
    }

    /// CA certificate (PEM) that signs the TLS endpoint's certificate.
    #[must_use]
    pub fn ca_pem(&self) -> Option<&str> {
        self.ca_pem.as_deref()
    }

    #[must_use]
    pub const fn runtime(&self) -> &StandaloneRuntime {
        &self.runtime
    }

    /// Gracefully stops the HTTP server, every Watch stream and the background
    /// controllers, and waits until they have released the SQLite stores.
    pub async fn shutdown(self) {
        let Self {
            runtime,
            shutdown_tx,
            tasks,
            ..
        } = self;
        let _ = shutdown_tx.send(true);
        drop(runtime);
        for t in tasks {
            let _ = t.await;
        }
    }
}

fn startup_err(context: &str, e: impl core::fmt::Display) -> ApiError {
    ApiError::Invalid {
        reason: format!("{context}: {e}"),
    }
}

/// Starts the Standalone Isolated Runtime (`axum` HTTP/Watch server + `cluster.sqlite` + `wasmtime` facets).
///
/// Startup restores durable state *before* the listener accepts requests:
/// persisted Child Facets are re-registered, the Watch horizon is raised to the
/// persisted RV (pre-restart cursors get `410 Gone`), and pending Parent intents
/// (`MarkDeleting`, `FinalizeDelete`, `BindPod`) are reloaded and replayed.
pub async fn start_server(config: StandaloneConfig) -> Result<RunningServer, ApiError> {
    // Configuration errors are reported before any state is opened or any port bound.
    if config.controller_interval == Some(Duration::ZERO) {
        return Err(ApiError::Invalid {
            reason: "controller_interval must be positive (use None to disable controllers)"
                .to_owned(),
        });
    }
    if config.tls.is_none()
        && config.self_signed_tls.is_none()
        && !config.bind_addr.ip().is_loopback()
    {
        return Err(ApiError::Invalid {
            reason: format!(
                "refusing plain HTTP on non-loopback address {}: bearer tokens would cross \
                 the network in cleartext; configure TLS",
                config.bind_addr
            ),
        });
    }
    // Exclusive data-directory ownership is taken before anything under it is created,
    // opened or replayed: that includes the self-signed TLS material, so two processes
    // racing on a fresh directory can never mint (and serve) two different CAs.
    let data_dir_lock = Arc::new(DataDirLock::acquire(&config.data_dir)?);
    let tls_material = match (&config.tls, &config.self_signed_tls) {
        (Some(material), _) => Some(material.clone()),
        (None, Some(sans)) => Some(
            crate::tls::ensure_self_signed(&config.data_dir, config.bind_addr.ip(), sans)
                .map_err(|e| startup_err("cannot prepare the self-signed TLS material", e))?,
        ),
        (None, None) => None,
    };
    let tls_acceptor = match &tls_material {
        Some(material) => Some(tokio_rustls::TlsAcceptor::from(
            material
                .server_config()
                .map_err(|e| startup_err("invalid TLS configuration", e))?,
        )),
        None => None,
    };
    let ca_pem = tls_material.as_ref().map(|m| m.ca_pem.clone());

    let cluster_db = config.data_dir.join("cluster.sqlite");
    let facets_dir = config.data_dir.join("facets");

    let mut store = SqliteClusterStore::open(&cluster_db)?;
    store.hold_data_dir_lock(Arc::clone(&data_dir_lock));
    let mut watch_bus = BroadcastWatchBus::with_byte_limit(
        config.watch_history_limit,
        config.watch_history_byte_limit,
        config.watch_broadcast_capacity,
    );
    watch_bus.set_floor(store.current_rv());
    let mut facets = WasmtimeFacetSupervisor::new(
        &facets_dir,
        &config.wasm_module_path,
        config.facet_fuel_limit,
    )?;
    facets.hold_data_dir_lock(data_dir_lock);
    let clock = RuntimeClock::from_mode(config.clock);

    let mut cp = ControlPlane::new(store, watch_bus, clock, facets, config.role_bindings);
    cp.restore_supervisor_state()?;
    let namespaces = cp.store().list(ResourceKind::Namespace, None)?;
    for ns in namespaces {
        let name = ns.meta().name.clone();
        if !is_dns_label(&name) {
            // Defence in depth: such a Namespace can no longer be created (POST validates
            // DNS labels), but a store written by an older build must not make the whole
            // server unbootable. It is served from the Parent store without a Child Facet.
            eprintln!("coracle-local: skipping Child Facet for invalid Namespace name {name:?}");
            continue;
        }
        cp.facets_mut().get(&FacetId::Namespace(name))?;
    }
    // Replay persisted intents; facets that are still unavailable keep them queued.
    let _ = cp.reconcile_facets();

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let runtime = StandaloneRuntime {
        cp: Arc::new(Mutex::new(cp)),
        auth: Arc::new(config.authenticator),
        shutdown: shutdown_rx,
    };

    let router = build_router(runtime.clone(), config.max_request_body_bytes);
    let listener = TcpListener::bind(config.bind_addr)
        .await
        .map_err(|e| startup_err(&format!("failed to bind {}", config.bind_addr), e))?;
    let local_addr = listener
        .local_addr()
        .map_err(|e| startup_err("failed to read local_addr", e))?;

    let mut tasks = Vec::new();
    tasks.push(tokio::spawn(serve_connections(
        listener,
        router,
        tls_acceptor,
        runtime.shutdown.clone(),
    )));
    if let Some(interval) = config.controller_interval {
        tasks.push(tokio::spawn(controller_loop(runtime.clone(), interval)));
    }

    Ok(RunningServer {
        local_addr,
        ca_pem,
        runtime,
        shutdown_tx,
        tasks,
    })
}

/// How long graceful shutdown waits for in-flight connections before force-closing them.
const SHUTDOWN_GRACE: Duration = Duration::from_secs(3);

/// HTTP accept loop with *bounded* graceful shutdown.
///
/// On shutdown the listener stops accepting, every connection is asked to finish
/// gracefully (Watch pumps end their streams on the same signal), and after
/// [`SHUTDOWN_GRACE`] any connection that still cannot finish — typically a Watch client
/// that stopped reading, so its socket and frame buffers are full and the final writes
/// can never complete — is force-closed. Shutdown therefore always terminates and always
/// releases the runtime (and with it the SQLite stores).
async fn serve_connections(
    listener: TcpListener,
    router: Router,
    tls: Option<tokio_rustls::TlsAcceptor>,
    mut shutdown: watch::Receiver<bool>,
) {
    let (close_tx, close_rx) = watch::channel(false);
    let mut conns = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            () = wait_shutdown(&mut shutdown) => break,
            Some(_) = conns.join_next(), if !conns.is_empty() => {}
            accepted = listener.accept() => {
                let Ok((stream, _)) = accepted else {
                    continue;
                };
                let router = router.clone();
                let close = close_rx.clone();
                let tls = tls.clone();
                conns.spawn(async move {
                    match tls {
                        None => serve_one(stream, router, close).await,
                        Some(acceptor) => {
                            // A peer that never completes the handshake cannot pin a task.
                            let handshake =
                                tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, acceptor.accept(stream));
                            if let Ok(Ok(tls_stream)) = handshake.await {
                                serve_one(tls_stream, router, close).await;
                            }
                        }
                    }
                });
            }
        }
    }
    drop(listener);
    let _ = close_tx.send(true);
    let drained = tokio::time::timeout(SHUTDOWN_GRACE, async {
        while conns.join_next().await.is_some() {}
    })
    .await;
    if drained.is_err() {
        conns.abort_all();
        while conns.join_next().await.is_some() {}
    }
}

/// Upper bound for a TLS handshake on an accepted connection.
const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Serves HTTP/1.1 + HTTP/2 on one (plain or TLS) connection until it ends or `close`
/// asks for a graceful shutdown.
async fn serve_one<IO>(io: IO, router: Router, mut close: watch::Receiver<bool>)
where
    IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    use hyper_util::rt::{TokioExecutor, TokioIo};
    use hyper_util::server::conn::auto::Builder;
    use hyper_util::service::TowerToHyperService;

    let svc = TowerToHyperService::new(router);
    let builder = Builder::new(TokioExecutor::new());
    let conn = builder.serve_connection_with_upgrades(TokioIo::new(io), svc);
    tokio::pin!(conn);
    tokio::select! {
        _ = conn.as_mut() => {}
        () = wait_shutdown(&mut close) => {
            conn.as_mut().graceful_shutdown();
            let _ = conn.await;
        }
    }
}

/// Resolves once the runtime's shutdown flag is raised (or its sender is dropped).
async fn wait_shutdown(rx: &mut watch::Receiver<bool>) {
    let _ = rx.wait_for(|stop| *stop).await.map(|_| ());
}

/// Background controllers sharing the HTTP server's lifecycle: Lease expiry -> NotReady,
/// minimal single-bind Scheduler, and durable Parent -> Child Facet intent replay.
async fn controller_loop(rt: StandaloneRuntime, interval: Duration) {
    let mut shutdown = rt.shutdown.clone();
    let mut tick = tokio::time::interval(interval);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            () = wait_shutdown(&mut shutdown) => break,
            _ = tick.tick() => {
                if let Ok(mut cp) = rt.cp.lock() {
                    let _ = cp.reconcile_facets();
                    let _ = cp.reconcile_leases();
                    let _ = cp.schedule_pending_pods();
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Router
// ---------------------------------------------------------------------------

type Rt = State<StandaloneRuntime>;
type Q = Query<HashMap<String, String>>;

fn api_prefix(def: &ResourceDef) -> String {
    if def.api_version == "v1" {
        "/api/v1".to_owned()
    } else {
        format!("/apis/{}", def.api_version)
    }
}

fn item_routes(
    d: &'static ResourceDef,
    sub: Option<&'static str>,
    namespaced: bool,
) -> MethodRouter<StandaloneRuntime> {
    if namespaced {
        let mut r = get(
            move |State(rt): Rt, h: HeaderMap, Path((ns, name)): Path<(String, String)>| async move {
                respond(handle_get(&rt, &h, d, Some(ns), name))
            },
        )
        .put(
            move |State(rt): Rt,
                  h: HeaderMap,
                  Path((ns, name)): Path<(String, String)>,
                  body: Bytes| async move {
                respond(handle_put(&rt, &h, d, Some(ns), name, sub, &body))
            },
        )
        .patch(
            move |State(rt): Rt,
                  h: HeaderMap,
                  Path((ns, name)): Path<(String, String)>,
                  body: Bytes| async move {
                respond(handle_patch(&rt, &h, d, Some(ns), name, sub, &body))
            },
        );
        if sub.is_none() && d.verbs.contains(&"delete") {
            r = r.delete(
                move |State(rt): Rt,
                      h: HeaderMap,
                      Path((ns, name)): Path<(String, String)>,
                      body: Bytes| async move {
                    handle_delete(&rt, &h, d, Some(ns), name, &body)
                },
            );
        }
        r
    } else {
        let mut r = get(
            move |State(rt): Rt, h: HeaderMap, Path(name): Path<String>| async move {
                respond(handle_get(&rt, &h, d, None, name))
            },
        )
        .put(
            move |State(rt): Rt, h: HeaderMap, Path(name): Path<String>, body: Bytes| async move {
                respond(handle_put(&rt, &h, d, None, name, sub, &body))
            },
        )
        .patch(
            move |State(rt): Rt, h: HeaderMap, Path(name): Path<String>, body: Bytes| async move {
                respond(handle_patch(&rt, &h, d, None, name, sub, &body))
            },
        );
        if sub.is_none() && d.verbs.contains(&"delete") {
            r = r.delete(
                move |State(rt): Rt, h: HeaderMap, Path(name): Path<String>, body: Bytes| async move {
                    handle_delete(&rt, &h, d, None, name, &body)
                },
            );
        }
        r
    }
}

/// Server-side dry-run (`?dryRun=All`, e.g. `kubectl --dry-run=server`) is not
/// implemented: refuse it on every mutating request rather than performing the real write.
async fn reject_dry_run(req: axum::extract::Request, next: axum::middleware::Next) -> Response {
    let mutating = !matches!(
        *req.method(),
        axum::http::Method::GET | axum::http::Method::HEAD | axum::http::Method::OPTIONS
    );
    if mutating {
        // Decode the query exactly like the handlers' `Query` extractor does, so a
        // percent-encoded key (`?%64ryRun=All`) cannot slip past this check.
        let pairs = match Query::<Vec<(String, String)>>::try_from_uri(req.uri()) {
            Ok(Query(pairs)) => pairs,
            Err(_) => {
                return error_response(&HttpError::bad_request("malformed query string"));
            }
        };
        if pairs.iter().any(|(k, v)| k == "dryRun" && !v.is_empty()) {
            return error_response(&HttpError::bad_request("dryRun is not supported"));
        }
    }
    next.run(req).await
}

fn build_router(state: StandaloneRuntime, max_body: usize) -> Router {
    let mut router: Router<StandaloneRuntime> = Router::new()
        .route("/healthz", get(health_ok))
        .route("/livez", get(health_ok))
        .route("/readyz", get(health_ok))
        .route("/version", get(discovery_version))
        .route("/api", get(discovery_api))
        .route("/api/v1", get(discovery_api_v1))
        .route("/apis", get(discovery_apis))
        .route(
            "/apis/coordination.k8s.io",
            get(discovery_coordination_group),
        )
        .route(
            "/apis/coordination.k8s.io/v1",
            get(discovery_coordination_v1),
        )
        .route("/apis/storage.k8s.io", get(discovery_storage_group))
        .route("/apis/storage.k8s.io/v1", get(discovery_storage_v1));

    for d in RESOURCES {
        let prefix = api_prefix(d);
        if d.namespaced {
            let coll = format!("{prefix}/namespaces/{{ns}}/{}", d.plural);
            router = router.route(
                &coll,
                get(
                    move |State(rt): Rt, h: HeaderMap, Path(ns): Path<String>, Query(q): Q| async move {
                        handle_list_or_watch(&rt, &h, d, Some(ns), &q)
                    },
                )
                .post(
                    move |State(rt): Rt, h: HeaderMap, Path(ns): Path<String>, body: Bytes| async move {
                        respond(handle_create(&rt, &h, d, Some(ns), &body))
                    },
                ),
            );
            let item = format!("{coll}/{{name}}");
            router = router.route(&item, item_routes(d, None, true));
            if d.kind == ResourceKind::Pod {
                router = router.route(
                    &format!("{item}/status"),
                    item_routes(d, Some("status"), true),
                );
            }
            // All-namespace LIST / Watch (e.g. kubelet's `/api/v1/pods`, `/api/v1/services`).
            router = router.route(
                &format!("{prefix}/{}", d.plural),
                get(move |State(rt): Rt, h: HeaderMap, Query(q): Q| async move {
                    handle_list_or_watch(&rt, &h, d, None, &q)
                }),
            );
        } else {
            let coll = format!("{prefix}/{}", d.plural);
            router = router.route(
                &coll,
                get(move |State(rt): Rt, h: HeaderMap, Query(q): Q| async move {
                    handle_list_or_watch(&rt, &h, d, None, &q)
                })
                .post(
                    move |State(rt): Rt, h: HeaderMap, body: Bytes| async move {
                        respond(handle_create(&rt, &h, d, None, &body))
                    },
                ),
            );
            let item = format!("{coll}/{{name}}");
            router = router.route(&item, item_routes(d, None, false));
            if d.kind == ResourceKind::Node {
                router = router.route(
                    &format!("{item}/status"),
                    item_routes(d, Some("status"), false),
                );
            }
        }
    }

    router
        .fallback(|| async {
            error_response(&HttpError::not_found(
                "the server could not find the requested resource",
            ))
        })
        .layer(DefaultBodyLimit::max(max_body))
        .layer(axum::middleware::from_fn(reject_dry_run))
        .with_state(state)
}

// ---------------------------------------------------------------------------
// Response helpers
// ---------------------------------------------------------------------------

fn json_response(code: StatusCode, body: &Value) -> Response {
    let bytes = serde_json::to_vec(body).unwrap_or_default();
    Response::builder()
        .status(code)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(bytes))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

fn error_response(err: &HttpError) -> Response {
    let code = StatusCode::from_u16(err.code).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    json_response(code, &err.to_status())
}

fn respond(result: Result<(StatusCode, Value), HttpError>) -> Response {
    match result {
        Ok((code, body)) => json_response(code, &body),
        Err(e) => error_response(&e),
    }
}

fn lock_cp(rt: &StandaloneRuntime) -> Result<MutexGuard<'_, StandaloneControlPlane>, HttpError> {
    rt.cp
        .lock()
        .map_err(|_| HttpError::internal("control plane mutex poisoned"))
}

/// Resolves the bearer token to an identity. No header -> `Anonymous` (core denies 403);
/// a malformed, unknown, empty or tampered token -> `401 Unauthorized`.
fn authenticate(rt: &StandaloneRuntime, headers: &HeaderMap) -> Result<CallerIdentity, HttpError> {
    let Some(raw) = headers.get(header::AUTHORIZATION) else {
        return Ok(CallerIdentity::Anonymous);
    };
    let raw = raw.to_str().map_err(|_| HttpError::unauthorized())?;
    let (scheme, token) = raw.split_once(' ').ok_or_else(HttpError::unauthorized)?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return Err(HttpError::unauthorized());
    }
    rt.auth
        .verify(token.trim())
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

async fn health_ok() -> &'static str {
    "ok"
}

fn discovery_guard(rt: &StandaloneRuntime, headers: &HeaderMap) -> Result<String, HttpError> {
    let caller = authenticate(rt, headers)?;
    let cp = lock_cp(rt)?;
    Ok(cp.discovery(&caller)?.server_version)
}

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

fn coordination_group() -> Value {
    api_group("coordination.k8s.io")
}

/// `storage.k8s.io` serves only CSINode: a kubelet exits if it cannot initialize its
/// CSINode at startup.
fn storage_group() -> Value {
    api_group("storage.k8s.io")
}

async fn discovery_version(State(rt): Rt, h: HeaderMap) -> Response {
    respond(discovery_guard(&rt, &h).map(|v| {
        (
            StatusCode::OK,
            json!({ "major": "1", "minor": "31", "gitVersion": v, "platform": "coracle/standalone" }),
        )
    }))
}

async fn discovery_api(State(rt): Rt, h: HeaderMap) -> Response {
    respond(discovery_guard(&rt, &h).map(|_| {
        (
            StatusCode::OK,
            json!({
                "kind": "APIVersions",
                "versions": ["v1"],
                "serverAddressByClientCIDRs": [],
            }),
        )
    }))
}

async fn discovery_api_v1(State(rt): Rt, h: HeaderMap) -> Response {
    respond(discovery_guard(&rt, &h).map(|_| (StatusCode::OK, resource_list("v1"))))
}

async fn discovery_apis(State(rt): Rt, h: HeaderMap) -> Response {
    respond(discovery_guard(&rt, &h).map(|_| {
        (
            StatusCode::OK,
            json!({
                "kind": "APIGroupList",
                "apiVersion": "v1",
                "groups": [coordination_group(), storage_group()],
            }),
        )
    }))
}

async fn discovery_coordination_group(State(rt): Rt, h: HeaderMap) -> Response {
    respond(discovery_guard(&rt, &h).map(|_| (StatusCode::OK, coordination_group())))
}

async fn discovery_storage_group(State(rt): Rt, h: HeaderMap) -> Response {
    respond(discovery_guard(&rt, &h).map(|_| (StatusCode::OK, storage_group())))
}

async fn discovery_storage_v1(State(rt): Rt, h: HeaderMap) -> Response {
    respond(discovery_guard(&rt, &h).map(|_| (StatusCode::OK, resource_list("storage.k8s.io/v1"))))
}

async fn discovery_coordination_v1(State(rt): Rt, h: HeaderMap) -> Response {
    respond(
        discovery_guard(&rt, &h).map(|_| (StatusCode::OK, resource_list("coordination.k8s.io/v1"))),
    )
}

// ---------------------------------------------------------------------------
// CRUD handlers
// ---------------------------------------------------------------------------

fn handle_get(
    rt: &StandaloneRuntime,
    headers: &HeaderMap,
    d: &'static ResourceDef,
    ns: Option<String>,
    name: String,
) -> Result<(StatusCode, Value), HttpError> {
    let caller = authenticate(rt, headers)?;
    validate_scope(ns.as_deref(), Some(&name))?;
    let cp = lock_cp(rt)?;
    let obj = cp.get(&caller, &key_for(d, ns.as_deref(), &name))?;
    Ok((StatusCode::OK, encode_object(&obj)))
}

fn handle_create(
    rt: &StandaloneRuntime,
    headers: &HeaderMap,
    d: &'static ResourceDef,
    ns: Option<String>,
    body: &[u8],
) -> Result<(StatusCode, Value), HttpError> {
    let caller = authenticate(rt, headers)?;
    validate_scope(ns.as_deref(), None)?;
    let mut obj = decode_object(d.kind, &parse_body(body)?)?;
    bind_identity(d, ns.as_deref(), None, &mut obj)?;
    let mut cp = lock_cp(rt)?;
    // Server-managed metadata is never taken from the client.
    let now = coracle_ports::ClockPort::now_millis(cp.clock());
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
    Ok((StatusCode::CREATED, encode_object(&created)))
}

fn handle_put(
    rt: &StandaloneRuntime,
    headers: &HeaderMap,
    d: &'static ResourceDef,
    ns: Option<String>,
    name: String,
    sub: Option<&'static str>,
    body: &[u8],
) -> Result<(StatusCode, Value), HttpError> {
    let caller = authenticate(rt, headers)?;
    validate_scope(ns.as_deref(), Some(&name))?;
    let mut obj = decode_object(d.kind, &parse_body(body)?)?;
    bind_identity(d, ns.as_deref(), Some(&name), &mut obj)?;
    let mut cp = lock_cp(rt)?;
    // PUT is authorized as `update` alone; the CAS base is read internally.
    let current = cp.read_for_write(
        &caller,
        Verb::Update,
        &key_for(d, ns.as_deref(), &name),
        sub,
    )?;
    let updated = commit_update(&mut cp, &caller, Verb::Update, d, sub, current, obj)?;
    Ok((StatusCode::OK, encode_object(&updated)))
}

fn handle_patch(
    rt: &StandaloneRuntime,
    headers: &HeaderMap,
    d: &'static ResourceDef,
    ns: Option<String>,
    name: String,
    sub: Option<&'static str>,
    body: &[u8],
) -> Result<(StatusCode, Value), HttpError> {
    let caller = authenticate(rt, headers)?;
    validate_scope(ns.as_deref(), Some(&name))?;
    let kind = PatchKind::from_content_type(
        headers
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
    )?;
    let patch = parse_body(body)?;
    let mut cp = lock_cp(rt)?;
    // PATCH is authorized as `patch` alone (no extra get/update): the patch base is read
    // internally and the result is committed under CAS against that same base.
    let current =
        cp.read_for_write(&caller, Verb::Patch, &key_for(d, ns.as_deref(), &name), sub)?;
    let patched = apply_patch(kind, &encode_object(&current), &patch)?;
    let mut obj = decode_object(d.kind, &patched)?;
    bind_identity(d, ns.as_deref(), Some(&name), &mut obj)?;
    let updated = commit_update(&mut cp, &caller, Verb::Patch, d, sub, current, obj)?;
    Ok((StatusCode::OK, encode_object(&updated)))
}

/// Commits a PUT/PATCH result through the core's CAS paths.
///
/// `metadata.resourceVersion` in the (patched) body is the CAS precondition; when it is
/// absent the update is unconditional against the current RV, read under the same lock.
fn commit_update(
    cp: &mut StandaloneControlPlane,
    caller: &CallerIdentity,
    verb: Verb,
    d: &ResourceDef,
    sub: Option<&str>,
    current: KubeObject,
    mut new: KubeObject,
) -> Result<KubeObject, HttpError> {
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
            l.renew_time_ms = coracle_ports::ClockPort::now_millis(cp.clock());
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
fn update_pod(
    cp: &mut StandaloneControlPlane,
    caller: &CallerIdentity,
    verb: Verb,
    ns: &str,
    name: &str,
    cur: Pod,
    mut new: Pod,
    expected: ResourceVersion,
) -> Result<KubeObject, HttpError> {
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
    cur_cmp.spec.wire_spec_json = crate::wire::canonical_wire_spec_json(&cur);
    normalized.spec.wire_spec_json = crate::wire::canonical_wire_spec_json(&normalized);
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
fn handle_delete(
    rt: &StandaloneRuntime,
    headers: &HeaderMap,
    d: &'static ResourceDef,
    ns: Option<String>,
    name: String,
    body: &[u8],
) -> Response {
    let result = (|| -> Result<Response, HttpError> {
        let caller = authenticate(rt, headers)?;
        validate_scope(ns.as_deref(), Some(&name))?;
        let preconditions = parse_delete_options(body)?;
        let mut cp = lock_cp(rt)?;
        let key = key_for(d, ns.as_deref(), &name);
        Ok(
            match cp.delete_object_with(&caller, &key, &preconditions)? {
                DeleteOutcome::Deleted(Some(obj)) | DeleteOutcome::Terminating(obj) => {
                    json_response(StatusCode::OK, &encode_object(&obj))
                }
                DeleteOutcome::Deleted(None) => json_response(
                    StatusCode::OK,
                    &json!({
                        "kind": "Status", "apiVersion": "v1", "metadata": {},
                        "status": "Success", "code": 200,
                        "details": { "name": name, "kind": d.plural },
                    }),
                ),
                DeleteOutcome::Accepted(rv) => json_response(
                    StatusCode::ACCEPTED,
                    &json!({
                        "kind": "Status", "apiVersion": "v1", "metadata": {},
                        "status": "Success", "code": 202,
                        "message": "deletion intent persisted; the Child Facet is restarting",
                        "details": { "name": name, "kind": d.plural, "resourceVersion": rv.value().to_string() },
                    }),
                ),
            },
        )
    })();
    result.unwrap_or_else(|e| error_response(&e))
}

/// Parses an optional `meta/v1` `DeleteOptions` body into the core's preconditions.
///
/// An empty body is an unconditional delete. `preconditions.uid` and
/// `preconditions.resourceVersion` are enforced by the core under the same lock as the
/// delete itself (`409 Conflict` on mismatch). Malformed bodies are `400`.
fn parse_delete_options(body: &[u8]) -> Result<DeletePreconditions, HttpError> {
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
    /// Absolute end of the stream (`timeoutSeconds`), computed with checked arithmetic.
    deadline: Option<tokio::time::Instant>,
}

fn flag(q: &HashMap<String, String>, k: &str) -> bool {
    q.get(k).is_some_and(|v| v == "true" || v == "1")
}

fn non_empty(q: &HashMap<String, String>, k: &str) -> Option<String> {
    q.get(k).filter(|v| !v.is_empty()).cloned()
}

fn handle_list_or_watch(
    rt: &StandaloneRuntime,
    headers: &HeaderMap,
    d: &'static ResourceDef,
    ns: Option<String>,
    q: &HashMap<String, String>,
) -> Response {
    let result = (|| -> Result<Response, HttpError> {
        let caller = authenticate(rt, headers)?;
        validate_scope(ns.as_deref(), None)?;
        let params = WatchParams {
            rv: parse_rv(q.get("resourceVersion").map_or("", String::as_str))?,
            field_selector: non_empty(q, "fieldSelector"),
            label_selector: non_empty(q, "labelSelector"),
            allow_bookmarks: flag(q, "allowWatchBookmarks"),
            deadline: match q.get("timeoutSeconds") {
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
                    // An unrepresentable deadline is rejected up front instead of
                    // panicking inside the Watch pump after the 200 was sent.
                    Some(
                        tokio::time::Instant::now()
                            .checked_add(Duration::from_secs(secs))
                            .ok_or_else(|| {
                                HttpError::bad_request("timeoutSeconds is out of range")
                            })?,
                    )
                }
            },
        };
        if flag(q, "watch") {
            return start_watch(rt, caller, d, ns, params);
        }
        let rv_match = non_empty(q, "resourceVersionMatch");
        let cp = lock_cp(rt)?;
        check_list_rv(params.rv, rv_match.as_deref(), cp.store().current_rv())?;
        let list = cp.list(
            &caller,
            d.kind,
            ns.as_deref(),
            params.field_selector.as_deref(),
            params.label_selector.as_deref(),
        )?;
        Ok(json_response(
            StatusCode::OK,
            &encode_list(d, &list.items, list.resource_version),
        ))
    })();
    result.unwrap_or_else(|e| error_response(&e))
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

fn frame(v: &Value) -> Bytes {
    let mut line = serde_json::to_vec(v).unwrap_or_default();
    line.push(b'\n');
    Bytes::from(line)
}

fn start_watch(
    rt: &StandaloneRuntime,
    caller: CallerIdentity,
    d: &'static ResourceDef,
    ns: Option<String>,
    params: WatchParams,
) -> Result<Response, HttpError> {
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

    let (initial, rx, cursor) = {
        let cp = lock_cp(rt)?;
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
                .map(|obj| WatchEvent {
                    kind: WatchEventKind::Added,
                    resource_version: obj.meta().resource_version,
                    resource_kind: d.kind,
                    namespace: obj.meta().namespace.clone(),
                    object: Some(obj),
                    prev_object: None,
                })
                .collect();
            (initial, snapshot.resource_version)
        } else {
            // Authorizes Watch, validates selectors and enforces the 410 horizon.
            let batch = cp.watch(&caller, &opts)?;
            (batch.events, batch.latest_rv)
        };
        let rx = cp.watch_bus().subscribe();
        (initial, rx, latest_rv.max(from_rv))
    };

    let (tx, body_rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(WATCH_FRAME_BUFFER);
    let pump = WatchPump {
        rt: rt.clone(),
        caller,
        def: d,
        namespace: ns,
        params,
        field_sel,
        label_sel,
        cursor,
        tx,
    };
    tokio::spawn(pump.run(initial, rx));

    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from_stream(ReceiverStream::new(body_rx)))
        .map_err(|_| HttpError::internal("failed to build watch response"))
}

/// Per-stream Watch pump: forwards live events, recovers from broadcast `Lagged` by
/// replaying the durable history from the last delivered RV (or terminates with an
/// `ERROR 410` frame if that RV was compacted), and never skips an event silently (P2).
struct WatchPump {
    rt: StandaloneRuntime,
    caller: CallerIdentity,
    def: &'static ResourceDef,
    namespace: Option<String>,
    params: WatchParams,
    field_sel: Option<FieldSelector>,
    label_sel: Option<LabelSelector>,
    /// Highest RV this stream has fully processed.
    cursor: ResourceVersion,
    tx: mpsc::Sender<Result<Bytes, std::io::Error>>,
}

impl WatchPump {
    /// Sends one frame. Returns `false` once the client is gone *or* the server is
    /// shutting down: a client that stopped reading (full TCP + frame buffer) can never
    /// block graceful shutdown.
    ///
    /// The stream's absolute `timeoutSeconds` deadline also bounds a pending send, so a
    /// client that stops reading can never keep the stream (and its subscription) alive
    /// past its deadline — during the initial snapshot, lag replay, live delivery or
    /// bookmarks alike.
    async fn send(&self, v: &Value) -> bool {
        let mut shutdown = self.rt.shutdown.clone();
        let deadline = self.params.deadline;
        tokio::select! {
            r = self.tx.send(Ok(frame(v))) => r.is_ok(),
            () = wait_shutdown(&mut shutdown) => false,
            () = sleep_until_opt(deadline) => false,
        }
    }

    fn matches(&self, obj: &KubeObject) -> bool {
        self.field_sel.as_ref().is_none_or(|fs| fs.matches(obj))
            && self.label_sel.as_ref().is_none_or(|ls| ls.matches(obj))
    }

    /// Projects and forwards one raw bus event. Returns `false` once the client is gone.
    async fn forward_raw(&mut self, ev: &WatchEvent) -> bool {
        if ev.resource_version <= self.cursor {
            return true;
        }
        self.cursor = ev.resource_version;
        if ev.resource_kind != self.def.kind
            || (self.namespace.is_some() && ev.namespace != self.namespace)
        {
            return true;
        }
        match project_watch_event(ev, |o| self.matches(o)) {
            Some(out) => self.send(&encode_watch_event(&out)).await,
            None => true,
        }
    }

    async fn fail(&self, err: &HttpError) {
        let _ = self.send(&encode_watch_error(err)).await;
    }

    async fn replay_after_lag(&mut self) -> bool {
        let opts = WatchOptions {
            kind: self.def.kind,
            namespace: self.namespace.clone(),
            from_rv: self.cursor,
            field_selector: self.params.field_selector.clone(),
            label_selector: self.params.label_selector.clone(),
            allow_bookmarks: false,
        };
        let replay = match self.rt.cp.lock() {
            Ok(cp) => cp.watch(&self.caller, &opts).map_err(HttpError::from),
            Err(_) => Err(HttpError::internal("control plane mutex poisoned")),
        };
        match replay {
            Ok(batch) => {
                for ev in batch.events {
                    if ev.resource_version <= self.cursor {
                        continue;
                    }
                    self.cursor = ev.resource_version;
                    if !self.send(&encode_watch_event(&ev)).await {
                        return false;
                    }
                }
                // Everything up to the snapshot's RV has now been delivered.
                if batch.latest_rv > self.cursor {
                    self.cursor = batch.latest_rv;
                }
                true
            }
            Err(e) => {
                self.fail(&e).await;
                false
            }
        }
    }

    async fn run(mut self, initial: Vec<WatchEvent>, mut rx: broadcast::Receiver<WatchEvent>) {
        for ev in &initial {
            if !self.send(&encode_watch_event(ev)).await {
                return;
            }
        }
        let mut shutdown = self.rt.shutdown.clone();
        let deadline = self.params.deadline;
        let mut bookmarks = tokio::time::interval(BOOKMARK_INTERVAL);
        bookmarks.tick().await;
        loop {
            let recv = tokio::select! {
                () = wait_shutdown(&mut shutdown) => return,
                // The HTTP body receiver was dropped (client disconnected): release the
                // task, its broadcast subscription and the runtime handle immediately,
                // even when no matching event would ever reach `send`.
                () = self.tx.closed() => return,
                () = sleep_until_opt(deadline) => return,
                _ = bookmarks.tick(), if self.params.allow_bookmarks => {
                    let bm = WatchEvent {
                        kind: WatchEventKind::Bookmark,
                        resource_version: self.cursor,
                        resource_kind: self.def.kind,
                        namespace: self.namespace.clone(),
                        object: None,
                        prev_object: None,
                    };
                    if !self.send(&encode_watch_event(&bm)).await {
                        return;
                    }
                    continue;
                }
                r = rx.recv() => r,
            };
            let keep_going = match recv {
                Ok(ev) => self.forward_raw(&ev).await,
                Err(broadcast::error::RecvError::Lagged(_)) => self.replay_after_lag().await,
                Err(broadcast::error::RecvError::Closed) => false,
            };
            if !keep_going {
                return;
            }
        }
    }
}

/// Sleeps until `deadline`, or forever when there is none.
async fn sleep_until_opt(deadline: Option<tokio::time::Instant>) {
    match deadline {
        Some(d) => tokio::time::sleep_until(d).await,
        None => core::future::pending::<()>().await,
    }
}

/// Re-exported for tests: resolves the static definition of a kind.
#[must_use]
pub fn wire_def(kind: ResourceKind) -> &'static ResourceDef {
    resource_def(kind)
}
