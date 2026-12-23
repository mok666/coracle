//! Kubernetes HTTP/Watch server for Adapter 2 (Standalone Isolated Runtime).
//!
//! Routing, authentication, wire conversion and the functional core run in the shared
//! `coracle_api::dispatch` (identical in Adapter 1). This module only owns the transport:
//! TCP/TLS, the request body limit (`413`), chunked Watch streaming with `tokio`
//! broadcast fan-out, background controllers and graceful shutdown.

use axum::body::{Body, Bytes};
use axum::extract::{DefaultBodyLimit, State};
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::Router;
use coracle_api::http::AdapterInfo;
use coracle_api::{dispatch, ApiOutcome, ApiRequest, WatchStart, WatchStream};
use coracle_core::{is_dns_label, ControlPlane};
use coracle_ports::{
    ApiError, FacetId, FacetSupervisorPort, ResourceKind, StateStorePort, WatchEvent,
};
use serde_json::Value;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::{broadcast, mpsc, watch};
use tokio::task::JoinHandle;
use tokio_stream::wrappers::ReceiverStream;

use crate::auth::StaticTokenAuthenticator;
use crate::clock::RuntimeClock;
use crate::config::StandaloneConfig;
use crate::data_dir_lock::DataDirLock;
use crate::sqlite_store::SqliteClusterStore;
use crate::wasm_facet::WasmtimeFacetSupervisor;
use crate::watch_bus::BroadcastWatchBus;
use crate::wire::{encode_watch_error, resource_def, HttpError, ResourceDef};

/// Concrete `ControlPlane` wired to Adapter 2's SQLite Parent Supervisor + Wasmtime Child Facets.
pub type StandaloneControlPlane =
    ControlPlane<SqliteClusterStore, BroadcastWatchBus, RuntimeClock, WasmtimeFacetSupervisor>;

/// Interval between Watch bookmarks when `allowWatchBookmarks=true`.
const BOOKMARK_INTERVAL: Duration = Duration::from_secs(30);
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
// Router: every API request goes through the shared `coracle_api::dispatch`
// ---------------------------------------------------------------------------

/// `/version` platform reported by Adapter 2.
const ADAPTER_INFO: AdapterInfo = AdapterInfo {
    platform: "coracle/standalone",
};

fn build_router(state: StandaloneRuntime, max_body: usize) -> Router {
    Router::new()
        .fallback(api_handler)
        .layer(DefaultBodyLimit::max(max_body))
        .with_state(state)
}

/// Single entry point: routing, authentication, wire conversion and the functional
/// core all run in `coracle_api::dispatch`, exactly as in Adapter 1 (Scenario 6).
async fn api_handler(
    State(rt): State<StandaloneRuntime>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let authorization = headers
        .get(header::AUTHORIZATION)
        .map(HeaderValue::as_bytes);
    let content_type = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok());
    let req = ApiRequest {
        method: method.as_str(),
        path: uri.path(),
        query: uri.query(),
        authorization,
        content_type,
        body: &body,
    };
    let mut cp = match rt.cp.lock() {
        Ok(cp) => cp,
        Err(_) => return error_response(&HttpError::internal("control plane mutex poisoned")),
    };
    match dispatch(&mut cp, rt.auth.as_ref(), ADAPTER_INFO, &req) {
        ApiOutcome::Json { status, body } => json_response(status, &body),
        ApiOutcome::NotAllowed { allow, body } => {
            let mut resp = json_response(405, &body);
            resp.headers_mut()
                .insert(header::ALLOW, header::HeaderValue::from_static(allow));
            resp
        }
        ApiOutcome::Text { status, body } => Response::builder()
            .status(StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR))
            .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
            .body(Body::from(body))
            .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response()),
        ApiOutcome::Watch(start) => {
            // Subscribe under the same lock that computed the initial frames, so no
            // event committed in between can be missed (P2).
            let rx = cp.watch_bus().subscribe();
            drop(cp);
            start_watch(&rt, *start, rx)
        }
    }
}

// ---------------------------------------------------------------------------
// Response helpers
// ---------------------------------------------------------------------------

fn json_response(code: u16, body: &Value) -> Response {
    let bytes = serde_json::to_vec(body).unwrap_or_default();
    Response::builder()
        .status(StatusCode::from_u16(code).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(bytes))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

fn error_response(err: &HttpError) -> Response {
    json_response(err.code, &err.to_status())
}

// ---------------------------------------------------------------------------
// Watch streaming
// ---------------------------------------------------------------------------

fn frame(v: &Value) -> Bytes {
    let mut line = serde_json::to_vec(v).unwrap_or_default();
    line.push(b'\n');
    Bytes::from(line)
}

fn start_watch(
    rt: &StandaloneRuntime,
    start: WatchStart,
    rx: broadcast::Receiver<WatchEvent>,
) -> Response {
    let WatchStart {
        initial,
        stream,
        timeout_secs,
    } = start;
    // Absolute end of the stream (`timeoutSeconds`), computed with checked arithmetic:
    // an unrepresentable deadline is rejected up front instead of panicking inside the
    // Watch pump after the 200 was sent.
    let deadline = match timeout_secs {
        None => None,
        Some(secs) => match tokio::time::Instant::now().checked_add(Duration::from_secs(secs)) {
            Some(d) => Some(d),
            None => {
                return error_response(&HttpError::bad_request("timeoutSeconds is out of range"))
            }
        },
    };
    let (tx, body_rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(WATCH_FRAME_BUFFER);
    let pump = WatchPump {
        rt: rt.clone(),
        stream,
        deadline,
        tx,
    };
    tokio::spawn(pump.run(initial, rx));

    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from_stream(ReceiverStream::new(body_rx)))
        .unwrap_or_else(|_| error_response(&HttpError::internal("failed to build watch response")))
}

/// Per-stream Watch pump: forwards live events, recovers from broadcast `Lagged` by
/// replaying the durable history from the last delivered RV (or terminates with an
/// `ERROR 410` frame if that RV was compacted), and never skips an event silently (P2).
/// The projection itself is the shared `coracle_api::WatchStream`.
struct WatchPump {
    rt: StandaloneRuntime,
    stream: WatchStream,
    deadline: Option<tokio::time::Instant>,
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
    /// bookmarks alike. The deadline wins over a free buffer slot: once it has passed,
    /// nothing more is queued.
    async fn send(&self, v: &Value) -> bool {
        // The timer below may lag the clock by up to its resolution, so look at it first.
        if self
            .deadline
            .is_some_and(|d| d <= tokio::time::Instant::now())
        {
            return false;
        }
        let mut shutdown = self.rt.shutdown.clone();
        tokio::select! {
            biased;
            () = wait_shutdown(&mut shutdown) => false,
            () = sleep_until_opt(self.deadline) => false,
            r = self.tx.send(Ok(frame(v))) => r.is_ok(),
        }
    }

    /// Projects and forwards one raw bus event. Returns `false` once the client is gone.
    async fn forward_raw(&mut self, ev: &WatchEvent) -> bool {
        match self.stream.forward(ev) {
            Some(frame) => self.send(&frame).await,
            None => true,
        }
    }

    async fn replay_after_lag(&mut self) -> bool {
        let replay = match self.rt.cp.lock() {
            Ok(cp) => self.stream.replay(&cp),
            Err(_) => Err(encode_watch_error(&HttpError::internal(
                "control plane mutex poisoned",
            ))),
        };
        match replay {
            Ok(frames) => {
                for f in &frames {
                    if !self.send(f).await {
                        return false;
                    }
                }
                true
            }
            Err(error_frame) => {
                let _ = self.send(&error_frame).await;
                false
            }
        }
    }

    async fn run(mut self, initial: Vec<Value>, mut rx: broadcast::Receiver<WatchEvent>) {
        for f in &initial {
            if !self.send(f).await {
                return;
            }
        }
        let mut shutdown = self.rt.shutdown.clone();
        let deadline = self.deadline;
        let mut bookmarks = tokio::time::interval(BOOKMARK_INTERVAL);
        bookmarks.tick().await;
        loop {
            let recv = tokio::select! {
                // In order: a stream that has ended is never kept busy by newer events.
                biased;
                () = wait_shutdown(&mut shutdown) => return,
                // The HTTP body receiver was dropped (client disconnected): release the
                // task, its broadcast subscription and the runtime handle immediately,
                // even when no matching event would ever reach `send`.
                () = self.tx.closed() => return,
                () = sleep_until_opt(deadline) => return,
                _ = bookmarks.tick(), if self.stream.allow_bookmarks() => {
                    if !self.send(&self.stream.bookmark()).await {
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
