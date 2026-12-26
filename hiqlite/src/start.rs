use crate::app_state::AppState;
use crate::network::raft_server;
use crate::network::tcp_socket::{
    ConfiguredStreamAcceptor, configure_tcp_stream, create_listening_socket,
};
use crate::network::{api, management};
use crate::startup_debug;
use crate::{CacheVariants, Client, Error, NodeConfig, init, store};
use axum::Router;
use axum::routing::{get, post};
use axum::serve::ListenerExt;
use jiff::Timestamp;
use socket2::SockRef;
use std::fmt::Debug;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
#[cfg(unix)]
use std::os::fd::AsRawFd;
#[cfg(windows)]
use std::os::windows::io::AsRawSocket;
use std::pin::Pin;
use std::str::FromStr;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use tokio::sync::Mutex;
use tokio::task;
use tower_service::Service;
use tracing::{debug, error, info};

#[derive(Clone)]
struct DebugAcceptor<A> {
    inner: A,
}

#[derive(Clone)]
struct DebugService<S> {
    inner: S,
    ordinal: usize,
}

#[derive(Clone, Copy, Debug)]
struct DebugAddress(SocketAddr);

struct DebugListener {
    inner: tokio::net::TcpListener,
    transport: &'static str,
}

fn tokio_listener_identity(listener: &tokio::net::TcpListener) -> (String, String) {
    let fd = listener_fd(listener);
    let local_addr = listener
        .local_addr()
        .map_or_else(|_| "unavailable".to_string(), |addr| addr.to_string());
    (fd, local_addr)
}

#[cfg(unix)]
fn listener_fd<T: AsRawFd>(listener: &T) -> String {
    listener.as_raw_fd().to_string()
}

#[cfg(windows)]
fn listener_fd<T: AsRawSocket>(listener: &T) -> String {
    listener.as_raw_socket().to_string()
}

#[cfg(not(any(unix, windows)))]
fn listener_fd<T>(_listener: &T) -> String {
    "unsupported".to_string()
}

fn listener_detail(listener: &tokio::net::TcpListener) -> String {
    let (fd, local_addr) = tokio_listener_identity(listener);
    format!(
        "fd={fd} local_addr={local_addr} kernel_listen={} netns_inode={} socket_inode={} {}",
        listener_kernel_state(listener),
        network_namespace_inode(),
        socket_inode(&fd),
        proc_tcp_detail(&local_addr)
    )
}

fn accepted_stream_detail(stream: &tokio::net::TcpStream) -> String {
    let fd = listener_fd(stream);
    let local_addr = stream
        .local_addr()
        .map_or_else(|_| "unavailable".to_string(), |addr| addr.to_string());
    let peer_addr = stream
        .peer_addr()
        .map_or_else(|_| "unavailable".to_string(), |addr| addr.to_string());
    format!(
        "fd={fd} local_addr={local_addr} peer_addr={peer_addr} stream_kernel_listen={} netns_inode={} socket_inode={} {}",
        stream_kernel_state(stream),
        network_namespace_inode(),
        socket_inode(&fd),
        proc_tcp_detail(&local_addr)
    )
}

fn proc_tcp_detail(local_addr: &str) -> String {
    let Ok(SocketAddr::V4(addr)) = SocketAddr::from_str(local_addr) else {
        return "proc_tcp_rows=unavailable proc_tcp_listen=unavailable".to_string();
    };
    let octets = addr.ip().octets();
    let target = format!(
        "{:02X}{:02X}{:02X}{:02X}:{:04X}",
        octets[3],
        octets[2],
        octets[1],
        octets[0],
        addr.port()
    );
    let Ok(contents) = std::fs::read_to_string("/proc/self/net/tcp") else {
        return "proc_tcp_rows=unavailable proc_tcp_listen=unavailable".to_string();
    };

    let (rows, listen) = contents
        .lines()
        .skip(1)
        .filter_map(|line| {
            let fields: Vec<_> = line.split_whitespace().collect();
            (fields.len() > 3 && fields[1].eq_ignore_ascii_case(&target)).then_some(fields[3])
        })
        .fold((0usize, 0usize), |(rows, listen), state| {
            (rows + 1, listen + usize::from(state == "0A"))
        });

    format!("proc_tcp_rows={rows} proc_tcp_listen={listen}")
}

fn bracketed_inode(value: &str) -> String {
    value
        .rsplit_once('[')
        .and_then(|(_, value)| value.strip_suffix(']'))
        .filter(|value| !value.is_empty() && value.chars().all(|ch| ch.is_ascii_digit()))
        .map_or_else(|| "unavailable".to_string(), str::to_string)
}

fn network_namespace_inode() -> String {
    std::fs::read_link("/proc/self/ns/net").map_or_else(
        |_| "unavailable".to_string(),
        |path| bracketed_inode(&path.to_string_lossy()),
    )
}

fn socket_inode(fd: &str) -> String {
    std::fs::read_link(format!("/proc/self/fd/{fd}")).map_or_else(
        |_| "unavailable".to_string(),
        |path| bracketed_inode(&path.to_string_lossy()),
    )
}

#[cfg(all(
    unix,
    any(
        target_os = "aix",
        target_os = "android",
        target_os = "freebsd",
        target_os = "fuchsia",
        target_os = "linux",
        target_os = "cygwin",
    )
))]
fn listener_kernel_state(listener: &tokio::net::TcpListener) -> &'static str {
    match SockRef::from(listener).is_listener() {
        Ok(true) => "true",
        Ok(false) => "false",
        Err(_) => "unavailable",
    }
}

#[cfg(not(all(
    unix,
    any(
        target_os = "aix",
        target_os = "android",
        target_os = "freebsd",
        target_os = "fuchsia",
        target_os = "linux",
        target_os = "cygwin",
    )
)))]
fn listener_kernel_state(_listener: &tokio::net::TcpListener) -> &'static str {
    "unsupported"
}

#[cfg(all(
    unix,
    any(
        target_os = "aix",
        target_os = "android",
        target_os = "freebsd",
        target_os = "fuchsia",
        target_os = "linux",
        target_os = "cygwin",
    )
))]
fn stream_kernel_state(stream: &tokio::net::TcpStream) -> &'static str {
    match SockRef::from(stream).is_listener() {
        Ok(true) => "true",
        Ok(false) => "false",
        Err(_) => "unavailable",
    }
}

#[cfg(not(all(
    unix,
    any(
        target_os = "aix",
        target_os = "android",
        target_os = "freebsd",
        target_os = "fuchsia",
        target_os = "linux",
        target_os = "cygwin",
    )
)))]
fn stream_kernel_state(_stream: &tokio::net::TcpStream) -> &'static str {
    "unsupported"
}

impl axum_server::Address for DebugAddress {
    type Stream = tokio::net::TcpStream;
    type Listener = DebugListener;
}

impl axum_server::AddrListener<tokio::net::TcpStream, DebugAddress> for DebugListener {
    async fn bind_to(addr: DebugAddress) -> io::Result<Self> {
        Ok(Self {
            inner: tokio::net::TcpListener::bind(addr.0).await?,
            transport: "tls",
        })
    }

    async fn accept_stream(&self) -> io::Result<(tokio::net::TcpStream, DebugAddress)> {
        startup_debug::stage(
            "api.listener.accept.wait",
            format_args!(
                "transport={} {} state=open owner=accept_loop",
                self.transport,
                listener_detail(&self.inner)
            ),
        );
        match self.inner.accept().await {
            Ok((stream, addr)) => {
                startup_debug::stage(
                    "api.listener.accept.wake",
                    format_args!(
                        "transport={} {} outcome=accepted state=open owner=accept_loop",
                        self.transport,
                        listener_detail(&self.inner)
                    ),
                );
                Ok((stream, DebugAddress(addr)))
            }
            Err(error) => {
                startup_debug::stage(
                    "api.listener.accept.wake",
                    format_args!(
                        "transport={} {} outcome=error kind={} state=open owner=accept_loop",
                        self.transport,
                        listener_detail(&self.inner),
                        startup_debug::io_error_kind(error.kind())
                    ),
                );
                Err(error)
            }
        }
    }

    fn get_local_addr(&self) -> io::Result<DebugAddress> {
        self.inner.local_addr().map(DebugAddress)
    }
}

impl Drop for DebugListener {
    fn drop(&mut self) {
        startup_debug::stage(
            "api.listener.close.request",
            format_args!(
                "transport={} {} state=closing owner=server",
                self.transport,
                listener_detail(&self.inner)
            ),
        );
    }
}

impl<S, Req> Service<Req> for DebugService<S>
where
    S: Service<Req> + Send + 'static,
    S::Future: Send + 'static,
    S::Response: Send + 'static,
    S::Error: Send + 'static,
    Req: Send + 'static,
{
    type Response = S::Response;
    type Error = S::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, request: Req) -> Self::Future {
        let ordinal = self.ordinal;
        let future = self.inner.call(request);
        Box::pin(async move {
            let result = future.await;
            startup_debug::stage(
                "api.service.exit",
                format_args!(
                    "ordinal={ordinal} result={}",
                    startup_debug::service_outcome(result.is_ok())
                ),
            );
            result
        })
    }
}

#[cfg(test)]
mod loopback_tests {
    use super::{
        DebugAcceptor, DebugListener, accepted_stream_detail, listener_detail,
        listener_kernel_state, network_namespace_inode, tokio_listener_identity,
    };
    use crate::network::tcp_socket::ConfiguredStreamAcceptor;
    use axum::Router;
    use axum::routing::get;
    use rustls::ClientConfig;
    use rustls::pki_types::{CertificateDer, ServerName};
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::net::{TcpListener, TcpStream};
    use tokio::time::{sleep, timeout};
    use tokio_rustls::TlsConnector;

    fn connector(cert: CertificateDer<'static>) -> TlsConnector {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert).expect("test certificate is a valid root");
        let config =
            ClientConfig::builder_with_provider(Arc::new(crate::tls::default_crypto_provider()))
                .with_safe_default_protocol_versions()
                .expect("test crypto provider supports default TLS versions")
                .with_root_certificates(roots)
                .with_no_client_auth();
        TlsConnector::from(Arc::new(config))
    }

    #[tokio::test]
    async fn held_tls_handshake_does_not_block_independent_accept() {
        let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])
            .expect("generate disposable test certificate");
        let cert_der = CertificateDer::from(certified.cert.der().to_vec());
        let client_connector = connector(cert_der.clone());
        let server_config = axum_server::tls_rustls::RustlsConfig::from_pem(
            certified.cert.pem().into_bytes(),
            certified.signing_key.serialize_pem().into_bytes(),
        )
        .await
        .expect("load disposable test certificate");

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = axum_server::Handle::<std::net::SocketAddr>::new();
        let server_handle = handle.clone();
        let acceptor = axum_server::tls_rustls::RustlsAcceptor::new(server_config)
            .acceptor(ConfiguredStreamAcceptor);
        let server_task = tokio::spawn(async move {
            axum_server::from_tcp(listener)
                .expect("test listener is nonblocking")
                .acceptor(DebugAcceptor { inner: acceptor })
                .handle(server_handle)
                .serve(
                    Router::new()
                        .route("/", get(|| async { "ok" }))
                        .into_make_service(),
                )
                .await
        });

        // Connection A reaches TCP accept but deliberately sends no TLS bytes.
        let held = TcpStream::connect(addr).await.unwrap();
        sleep(Duration::from_millis(25)).await;

        // Connection B reaches the OS listener independently. The bounded observation below
        // records whether A's held handshake blocks B's accept/handshake path.
        let second = TcpStream::connect(addr).await.unwrap();
        let connector_b = client_connector.clone();
        let mut second_handshake = tokio::spawn(async move {
            connector_b
                .connect(ServerName::try_from("localhost").unwrap(), second)
                .await
        });
        let second = timeout(Duration::from_secs(1), &mut second_handshake)
            .await
            .expect("independent accept should complete while first handshake is held")
            .expect("second handshake task should not panic")
            .expect("second TLS handshake should succeed while first is held");
        drop(second);

        let first = timeout(
            Duration::from_secs(1),
            client_connector.connect(ServerName::try_from("localhost").unwrap(), held),
        )
        .await
        .expect("first TLS handshake should complete")
        .expect("first TLS handshake should succeed");
        drop(first);

        handle.graceful_shutdown(Some(Duration::from_secs(1)));
        let _ = timeout(Duration::from_secs(2), server_task).await;
    }

    #[cfg(all(
        unix,
        any(
            target_os = "aix",
            target_os = "android",
            target_os = "freebsd",
            target_os = "fuchsia",
            target_os = "linux",
            target_os = "cygwin",
        )
    ))]
    #[tokio::test]
    async fn kernel_listener_state_reports_a_real_listening_socket() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        assert_eq!(listener_kernel_state(&listener), "true");
    }

    #[cfg(all(
        unix,
        any(
            target_os = "aix",
            target_os = "android",
            target_os = "freebsd",
            target_os = "fuchsia",
            target_os = "linux",
            target_os = "cygwin",
        )
    ))]
    #[tokio::test]
    async fn direct_debug_listener_keeps_fd_and_kernel_identity() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let identity = tokio_listener_identity(&listener);
        let debug_listener = DebugListener {
            inner: listener,
            transport: "test",
        };

        assert_eq!(tokio_listener_identity(&debug_listener.inner), identity);
        assert_eq!(listener_kernel_state(&debug_listener.inner), "true");
        let detail = listener_detail(&debug_listener.inner);
        assert!(detail.contains("netns_inode="));
        assert!(detail.contains("socket_inode="));
        assert!(detail.contains("proc_tcp_rows="));
        assert!(detail.contains("proc_tcp_listen="));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn daemon_netns_identity_is_available_on_linux() {
        assert_ne!(network_namespace_inode(), "unavailable");
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn accepted_stream_detail_reports_fd_and_proc_listener() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client = TcpStream::connect(addr).await.unwrap();
        let (server, _) = listener.accept().await.unwrap();

        let detail = accepted_stream_detail(&server);
        assert!(detail.contains("fd="));
        assert!(detail.contains("local_addr=127.0.0.1:"));
        assert!(detail.contains("peer_addr=127.0.0.1:"));
        assert!(detail.contains("stream_kernel_listen=false"));
        assert!(detail.contains("proc_tcp_rows="));
        assert!(detail.contains("proc_tcp_listen="));

        drop(client);
    }
}

async fn observe_api_server_task<E: Send + 'static>(
    task: tokio::task::JoinHandle<Result<(), E>>,
    transport: &'static str,
) {
    match task.await {
        Ok(Ok(())) => startup_debug::stage(
            "api.serve.task.exit",
            format_args!(
                "transport={transport} outcome={}",
                startup_debug::serve_outcome(true)
            ),
        ),
        Ok(Err(_)) => startup_debug::stage(
            "api.serve.task.exit",
            format_args!(
                "transport={transport} outcome={}",
                startup_debug::serve_outcome(false)
            ),
        ),
        Err(join_error) => startup_debug::stage(
            "api.serve.task.exit",
            format_args!(
                "transport={transport} outcome={}",
                startup_debug::task_outcome(join_error.is_panic(), join_error.is_cancelled())
            ),
        ),
    }
}

impl<A, S> axum_server::accept::Accept<tokio::net::TcpStream, S> for DebugAcceptor<A>
where
    A: axum_server::accept::Accept<tokio::net::TcpStream, S> + Clone + Send + Sync + 'static,
    A::Future: Send + 'static,
    A::Stream: Send + 'static,
    A::Service: Send + 'static,
    S: Send + 'static,
{
    type Stream = A::Stream;
    type Service = DebugService<A::Service>;
    type Future = Pin<Box<dyn Future<Output = io::Result<(Self::Stream, Self::Service)>> + Send>>;

    fn accept(&self, stream: tokio::net::TcpStream, service: S) -> Self::Future {
        let ordinal = startup_debug::accept_iteration("tls");
        startup_debug::stage(
            "api.accept.entry",
            format_args!("transport=tls ordinal={ordinal} loop_live=true"),
        );
        startup_debug::stage(
            "api.accept.stream",
            format_args!(
                "transport=tls ordinal={ordinal} {}",
                accepted_stream_detail(&stream)
            ),
        );
        let future = self.inner.clone().accept(stream, service);
        Box::pin(async move {
            let result = future.await;
            match result {
                Ok((stream, service)) => {
                    startup_debug::stage(
                        "api.tls_handshake.exit",
                        format_args!("ordinal={ordinal} result=ok"),
                    );
                    Ok((
                        stream,
                        DebugService {
                            inner: service,
                            ordinal,
                        },
                    ))
                }
                Err(error) => {
                    startup_debug::stage(
                        "api.tls_handshake.exit",
                        format_args!("ordinal={ordinal} result=error"),
                    );
                    Err(error)
                }
            }
        })
    }
}

#[cfg(feature = "backup")]
use crate::backup;
#[cfg(feature = "dashboard")]
use crate::dashboard;

#[allow(clippy::extra_unused_type_parameters)]
pub async fn start_node_inner<C>(
    node_config: Box<NodeConfig>,
    #[cfg(feature = "backup")] backup_source: Option<crate::BackupSource>,
) -> Result<Client, Error>
where
    C: Debug + CacheVariants,
{
    node_config.is_valid()?;

    if crate::tls::default_crypto_provider()
        .install_default()
        .is_err()
    {
        debug!("Error installing default rustls crypto provider, may have been installed already");
    }

    let tls_api_client_config = node_config.tls_api.clone().map(|c| c.client_config());
    let tls_api = node_config.tls_api.is_some();
    let tls_raft = node_config.tls_raft.is_some();
    let tls_no_verify_api = node_config
        .tls_api
        .as_ref()
        .is_some_and(|c| c.danger_tls_no_verify());

    if let Err(err) = crate::v0_17_cold_restart_guard::check_cold_restart(&node_config).await {
        error!("Error during the v0.17 cold restart check for the cluster: {err:?}");
        return Err(err);
    }

    #[cfg(any(feature = "s3", feature = "dashboard"))]
    node_config.init_enc_keys();

    #[cfg(feature = "dashboard")]
    dashboard::init()?;

    #[cfg(all(feature = "backup", feature = "sqlite"))]
    let restore = backup::restore_backup_start(&node_config, backup_source).await?;

    let raft_config = Arc::new(
        node_config
            .raft_config
            .clone()
            .validate()
            .map_err(|err| Error::Config(format!("Invalid Raft config: {err}").into()))?,
    );

    let _do_reset_metadata =
        init::check_execute_reset(&node_config.data_dir, node_config.nodes.len()).await?;
    #[cfg(feature = "sqlite")]
    let raft_db = {
        startup_debug::stage(
            "store.sqlite.entry",
            format_args!("node={}", node_config.node_id),
        );
        let result =
            store::start_raft_db(&node_config, raft_config.clone(), _do_reset_metadata).await;
        startup_debug::stage(
            "store.sqlite.exit",
            format_args!(
                "node={} result={}",
                node_config.node_id,
                if result.is_ok() { "ok" } else { "error" }
            ),
        );
        result?
    };

    #[cfg(feature = "cache")]
    let raft_cache = {
        startup_debug::stage(
            "store.cache.entry",
            format_args!("node={}", node_config.node_id),
        );
        let result = store::start_raft_cache::<C>(&node_config, raft_config.clone()).await;
        startup_debug::stage(
            "store.cache.exit",
            format_args!(
                "node={} result={}",
                node_config.node_id,
                if result.is_ok() { "ok" } else { "error" }
            ),
        );
        result?
    };

    let (api_addr, rpc_addr) = {
        let node = node_config
            .nodes
            .iter()
            .find(|node| node.id == node_config.node_id)
            .cloned()
            .ok_or_else(|| {
                Error::Config(
                    format!(
                        "NodeConfig.node_id {} not found in NodeConfig.nodes",
                        node_config.node_id
                    )
                    .into(),
                )
            })?;

        let api_addr = build_listen_addr(
            &node_config.listen_addr_api,
            &node.addr_api,
            tls_api_client_config.is_some(),
        );
        let addr_raft = build_listen_addr(&node_config.listen_addr_raft, &node.addr_raft, tls_raft);

        (api_addr, addr_raft)
    };

    // Fail loudly if a listen address is not a valid `host:port` - e.g. because
    // `HQL_LISTEN_ADDR_API/RAFT` already contained a port, which would be appended twice here.
    let api_socket_addr = SocketAddr::from_str(&api_addr).map_err(|err| {
        Error::Config(format!("Invalid API listen address '{api_addr}': {err}").into())
    })?;
    let rpc_socket_addr = SocketAddr::from_str(&rpc_addr).map_err(|err| {
        Error::Config(format!("Invalid Raft listen address '{rpc_addr}': {err}").into())
    })?;

    #[cfg(feature = "sqlite")]
    let (tx_client_stream, rx_client_stream) = flume::bounded(1);

    let (api_server_alive, servers_closed) = flume::bounded(0);
    let raft_server_alive = api_server_alive.clone();

    // openraft calls `start` on a committed vote naming this node and `stop` when the leader id
    // moves away from it, which is exactly what `RaftMetrics::current_leader == Some(id)` reports,
    // because openraft names a leader only for a committed vote. The flags turn the client's
    // "am I the leader" check into an atomic load, and they are seeded from the metrics here
    // because the callbacks fire on changes only, never for the state a node starts in.
    #[cfg(feature = "sqlite")]
    let is_leader_db = AppState::leader_flag(&raft_db.raft, node_config.node_id).await;
    #[cfg(feature = "sqlite")]
    let leader_watch_db = AppState::watch_leader(&raft_db.raft, &is_leader_db);
    #[cfg(feature = "cache")]
    let is_leader_cache = AppState::leader_flag(&raft_cache.raft, node_config.node_id).await;
    #[cfg(feature = "cache")]
    let leader_watch_cache = AppState::watch_leader(&raft_cache.raft, &is_leader_cache);

    let state = Arc::new(AppState {
        app_start: Timestamp::now(),
        is_shutting_down: AtomicBool::new(false),
        servers_closed,
        #[cfg(feature = "backup")]
        backups_dir: format!("{}/state_machine/backups", node_config.data_dir),
        #[cfg(feature = "backup")]
        backup_file_prefix: node_config.backup_file_prefix.to_string(),
        id: node_config.node_id,
        #[cfg(feature = "cache")]
        nodes: node_config.nodes.clone(),
        addr_api: api_addr.clone(),
        #[cfg(feature = "sqlite")]
        raft_db,
        #[cfg(feature = "cache")]
        raft_cache,
        #[cfg(feature = "sqlite")]
        is_leader_db,
        #[cfg(feature = "cache")]
        is_leader_cache,
        #[cfg(feature = "sqlite")]
        leader_watch_db,
        #[cfg(feature = "cache")]
        leader_watch_cache,
        raft_lock: Arc::new(Mutex::new(())),
        secret_api: node_config.secret_api.clone(),
        secret_metrics: node_config.secret_metrics.clone(),
        secret_raft: node_config.secret_raft.clone(),
        #[cfg(feature = "dashboard")]
        dashboard: dashboard::DashboardState {
            password_dashboard: node_config.password_dashboard.clone(),
        },
        #[cfg(any(feature = "backup", feature = "dashboard"))]
        client_request_id: std::sync::atomic::AtomicUsize::new(0),
        #[cfg(any(feature = "backup", feature = "dashboard"))]
        tx_client_stream: tx_client_stream.clone(),
        health_check_delay: node_config.health_check_delay,
        shutdown_delay: node_config.shutdown_delay,
        markers: node_config.markers.clone(),
        #[cfg(feature = "s3")]
        s3_config: node_config.s3_config.clone(),
    });

    // A Raft state reset starts a new log at ID 1 on top of the existing DB, exactly like a
    // backup restore. Without a snapshot and a purge of the first log ID, a node that joins later
    // would replay the log from ID 1 and never receive the existing data. A single node 1 is
    // always its own leader here, which `restore_backup_finish` needs.
    #[cfg(all(feature = "backup", feature = "sqlite"))]
    if let backup::RestoreStart::Applied(src) = &restore {
        backup::restore_backup_finish(&state, &node_config.data_dir, src.as_ref()).await;
    } else if _do_reset_metadata && node_config.node_id == 1 && node_config.nodes.len() == 1 {
        backup::restore_backup_finish(&state, &node_config.data_dir, None).await;
    }

    let (tx_shutdown, rx_shutdown) = tokio::sync::watch::channel(None);

    let router_internal = Router::new()
        // .route("/stream", get(raft_server_split::stream))
        .route("/stream/sqlite", get(raft_server::stream_sqlite))
        .route(
            "/stream/sqlite/heartbeat",
            get(raft_server::stream_sqlite_heartbeat),
        )
        .route("/stream/cache", get(raft_server::stream_cache))
        .route(
            "/stream/cache/heartbeat",
            get(raft_server::stream_cache_heartbeat),
        )
        .route("/health", get(api::health))
        .route("/ping", get(api::ping))
        .route("/version", get(api::get_version))
        // .layer(compression_middleware.clone().into_inner())
        .with_state(state.clone());

    info!("rpc internal listening on {}", &rpc_addr);
    startup_debug::stage("raft_rpc.bind.entry", format_args!("addr={rpc_addr}"));

    let shutdown = shutdown_signal(rx_shutdown.clone());
    if let Some(config) = &node_config.tls_raft {
        let listener = create_listening_socket(rpc_socket_addr)
            .await
            .map_err(|err| {
                Error::Config(
                    format!("Cannot bind Raft listen address '{rpc_addr}': {err:?}").into(),
                )
            })?;
        startup_debug::stage("raft_rpc.bind.success", format_args!("addr={rpc_addr}"));

        let config = config.server_config(&node_config.listen_addr_raft).await;
        let handle = axum_server::Handle::<std::net::SocketAddr>::new();
        let h_shutdown = handle.clone();
        task::spawn(Box::pin(async move {
            let _alive = raft_server_alive;
            let acceptor = axum_server::tls_rustls::RustlsAcceptor::new(config)
                .acceptor(ConfiguredStreamAcceptor);
            axum_server::Server::from_listener(listener)
                .acceptor(acceptor)
                .handle(handle)
                .serve(router_internal.into_make_service())
                .await
                .map_err(|err| error!("Raft server stopped: {err}"))
        }));
        let rx = rx_shutdown.clone();
        task::spawn(async move {
            shutdown_signal(rx).await;
            h_shutdown.graceful_shutdown(Some(std::time::Duration::from_secs(10)));
        });
    } else {
        // Bind before spawning so that a bind failure fails startup loudly instead of
        // panicking inside the spawned task with a dropped JoinError.
        let listener = create_listening_socket(rpc_socket_addr)
            .await
            .map_err(|err| {
                Error::Config(
                    format!("Cannot bind Raft listen address '{rpc_addr}': {err:?}").into(),
                )
            })?;
        startup_debug::stage("raft_rpc.bind.success", format_args!("addr={rpc_addr}"));
        task::spawn(Box::pin(async move {
            let _alive = raft_server_alive;
            axum::serve(
                listener.tap_io(configure_tcp_stream),
                router_internal.into_make_service(),
            )
            .with_graceful_shutdown(shutdown)
            .await
            .map_err(|err| error!("Raft server stopped: {err}"))
        }));
    }

    let default_routes = Router::new()
        .nest(
            "/cluster",
            Router::new()
                .route("/add_learner/{raft_type}", post(management::add_learner))
                .route(
                    "/become_member/{raft_type}",
                    post(management::become_member),
                )
                .route(
                    "/membership/{raft_type}",
                    get(management::get_membership)
                        .post(management::post_membership)
                        .delete(management::leave_cluster),
                )
                .route(
                    "/membership",
                    get(management::get_members).delete(management::delete_members),
                )
                .route("/promote", post(management::post_promote))
                .route("/transfer_leader", post(management::post_transfer_leader))
                .route("/metrics/{raft_type}", get(management::metrics))
                .route(
                    "/election",
                    get(management::get_election)
                        .put(management::put_election)
                        .post(management::post_election),
                ),
        )
        .route("/listen", get(api::listen))
        .route("/stream/{raft_type}", get(api::stream))
        .route(
            "/backup",
            post(api::post_create_backup).get(api::get_backup_info),
        )
        .route("/metrics", get(api::get_metrics))
        .route("/health", get(api::health))
        .route("/ready", get(api::ready))
        .route("/ping", get(api::ping))
        .route("/version", get(api::get_version));

    #[cfg(not(feature = "dashboard"))]
    let router_api = default_routes.with_state(state.clone());
    #[cfg(feature = "dashboard")]
    let router_api = if state.dashboard.password_dashboard.is_some() {
        default_routes
            .route("/", get(dashboard::handlers::redirect_to_index))
            .nest(
                "/dashboard",
                Router::new()
                    .route("/", get(dashboard::handlers::redirect_to_index))
                    .nest(
                        "/api",
                        Router::new()
                            .route("/metrics", get(dashboard::handlers::get_metrics))
                            .route("/pow", get(dashboard::handlers::get_pow))
                            .route("/query", post(dashboard::handlers::post_query))
                            .route(
                                "/session",
                                get(dashboard::handlers::get_session)
                                    .post(dashboard::handlers::post_session),
                            )
                            .route("/tables", get(dashboard::handlers::get_tables))
                            .route(
                                "/tables/{filter}",
                                get(dashboard::handlers::get_tables_filtered),
                            ),
                    )
                    .layer(dashboard::middleware::middleware())
                    .fallback(dashboard::static_files::handler),
            )
            .with_state(state.clone())
    } else {
        default_routes.with_state(state.clone())
    };

    #[cfg(feature = "dashboard")]
    dashboard::set_api_tls(node_config.tls_api.is_some());

    let router_api = router_api.layer(axum::middleware::from_fn(startup_debug::dispatch));

    info!("api external listening on {api_addr}");
    startup_debug::stage("api.bind.entry", format_args!("addr={api_addr}"));
    if let Some(config) = &node_config.tls_api {
        let listener = create_listening_socket(api_socket_addr)
            .await
            .map_err(|err| {
                Error::Config(
                    format!("Cannot bind API listen address '{api_addr}': {err:?}").into(),
                )
            })?;
        startup_debug::stage("api.bind.success", format_args!("addr={api_addr}"));
        startup_debug::stage(
            "api.listener.owner",
            format_args!(
                "transport=tls {} owner=api_server stage=spawn",
                listener_detail(&listener)
            ),
        );

        let config = config.server_config(&node_config.listen_addr_api).await;
        let handle = axum_server::Handle::<DebugAddress>::new();
        let ready_handle = handle.clone();
        let h_shutdown = handle.clone();
        let api_task = task::spawn(Box::pin(async move {
            let _alive = api_server_alive;
            let acceptor = axum_server::tls_rustls::RustlsAcceptor::new(config)
                .acceptor(ConfiguredStreamAcceptor);
            let acceptor = DebugAcceptor { inner: acceptor };
            startup_debug::stage("api.accept.loop.entry", "transport=tls");
            startup_debug::stage(
                "api.listener.open",
                format_args!(
                    "transport=tls {} state=open owner=DebugListener stage=direct_tokio",
                    listener_detail(&listener)
                ),
            );
            let result = axum_server::Server::from_listener(DebugListener {
                inner: listener,
                transport: "tls",
            })
            .acceptor(acceptor)
            .handle(handle)
            .serve(router_api.into_make_service())
            .await
            .map_err(|err| error!("API server stopped: {err}"));
            startup_debug::stage(
                "api.serve.exit",
                format_args!(
                    "transport=tls outcome={}",
                    startup_debug::serve_outcome(result.is_ok())
                ),
            );
            result
        }));
        task::spawn(observe_api_server_task(api_task, "tls"));
        wait_for_api_server(&ready_handle).await?;
        let rx = rx_shutdown.clone();
        task::spawn(async move {
            shutdown_signal(rx).await;
            h_shutdown.graceful_shutdown(Some(std::time::Duration::from_secs(10)));
        });
    } else {
        let listener = create_listening_socket(api_socket_addr)
            .await
            .map_err(|err| {
                Error::Config(
                    format!("Cannot bind API listen address '{api_addr}': {err:?}").into(),
                )
            })?;
        startup_debug::stage("api.bind.success", format_args!("addr={api_addr}"));

        let api_task = task::spawn(Box::pin(async move {
            let _alive = api_server_alive;
            startup_debug::stage("api.accept.loop.entry", "transport=tcp");
            let result = axum::serve(
                listener.tap_io(configure_tcp_stream),
                router_api.into_make_service(),
            )
            .with_graceful_shutdown(shutdown_signal(rx_shutdown))
            .await
            .map_err(|err| error!("API server stopped: {err}"));
            startup_debug::stage(
                "api.serve.exit",
                format_args!(
                    "transport=tcp outcome={}",
                    startup_debug::serve_outcome(result.is_ok())
                ),
            );
            result
        }));
        task::spawn(observe_api_server_task(api_task, "tcp"));
        task::yield_now().await;
    }

    startup_debug::stage("api.serve.ready", format_args!("addr={api_addr}"));

    // Pristine node-1 formation performs authenticated HTTP discovery of its peers.  Keep that
    // discovery after the API accept loop is live; otherwise a concurrent fresh cluster can
    // deadlock with every node waiting for a peer whose listener has not been started yet.
    #[cfg(feature = "sqlite")]
    init::init_pristine_node_1_db(&state.raft_db.raft, &node_config).await?;
    #[cfg(feature = "cache")]
    init::init_pristine_node_1_cache(&state.raft_cache.raft, &node_config).await?;

    #[cfg(any(feature = "cache", feature = "sqlite"))]
    let root_ca_pem_api = node_config
        .tls_api
        .as_ref()
        .and_then(|c| c.root_ca_pem())
        .map(|p| p.to_vec());
    let client_identity_pem_api = node_config
        .tls_api
        .as_ref()
        .map(|c| c.client_identity_pem())
        .transpose()?
        .flatten();
    startup_debug::stage(
        "api.server.config",
        format_args!(
            "tls={} tls_no_verify={} root_ca={} client_identity={}",
            tls_api,
            tls_no_verify_api,
            root_ca_pem_api.is_some(),
            client_identity_pem_api.is_some(),
        ),
    );
    #[cfg(feature = "sqlite")]
    let member_db = {
        let st = state.clone();
        let nodes = node_config.nodes.clone();
        let node_id = node_config.node_id;
        let root_ca_pem = root_ca_pem_api.clone();
        let client_identity_pem = client_identity_pem_api.clone();

        task::spawn(Box::pin(async move {
            startup_debug::stage("init.sqlite.entry", format_args!("node={node_id}"));
            let result = init::become_cluster_member(
                st,
                &crate::app_state::RaftType::Sqlite,
                node_id,
                &nodes,
                tls_api,
                tls_no_verify_api,
                root_ca_pem.as_deref(),
                client_identity_pem.as_deref(),
            )
            .await;
            startup_debug::stage(
                "init.sqlite.exit",
                format_args!(
                    "node={node_id} result={}",
                    if result.is_ok() { "ok" } else { "error" }
                ),
            );
            result
        }))
    };

    #[cfg(feature = "cache")]
    let member_cache = {
        let st = state.clone();
        let nodes = node_config.nodes.clone();
        let node_id = node_config.node_id;
        let root_ca_pem = root_ca_pem_api.clone();
        let client_identity_pem = client_identity_pem_api.clone();

        task::spawn(Box::pin(async move {
            startup_debug::stage("init.cache.entry", format_args!("node={node_id}"));
            let result = init::become_cluster_member(
                st,
                &crate::app_state::RaftType::Cache,
                node_id,
                &nodes,
                tls_api,
                tls_no_verify_api,
                root_ca_pem.as_deref(),
                client_identity_pem.as_deref(),
            )
            .await;
            startup_debug::stage(
                "init.cache.exit",
                format_args!(
                    "node={node_id} result={}",
                    if result.is_ok() { "ok" } else { "error" }
                ),
            );
            result
        }))
    };

    #[cfg(feature = "sqlite")]
    member_db.await??;
    #[cfg(all(feature = "backup", feature = "sqlite"))]
    if let backup::RestoreStart::Rejoin(src) = restore {
        task::spawn(backup::discard_pre_restore_state(
            state.clone(),
            node_config.data_dir.to_string(),
            src,
        ));
    }
    #[cfg(feature = "cache")]
    member_cache.await??;

    let client = Client::new_local(
        state,
        tls_api_client_config,
        tls_no_verify_api,
        root_ca_pem_api.clone(),
        client_identity_pem_api,
        #[cfg(feature = "sqlite")]
        tx_client_stream,
        #[cfg(feature = "sqlite")]
        rx_client_stream,
        tx_shutdown,
        #[cfg(feature = "cache")]
        node_config.rate_limit_cache,
        #[cfg(feature = "sqlite")]
        node_config.rate_limit_db,
    )
    .await;

    #[cfg(feature = "backup")]
    backup::start_cron(
        client.clone(),
        node_config.backup_config,
        #[cfg(feature = "s3")]
        node_config.backup_file_prefix.to_string(),
        #[cfg(feature = "s3")]
        node_config.s3_config,
    );

    Ok(client)
}

async fn wait_for_api_server<A: axum_server::Address>(
    handle: &axum_server::Handle<A>,
) -> Result<(), Error> {
    handle
        .listening()
        .await
        .map(|_| ())
        .ok_or_else(|| Error::Config("API server failed to enter its accept loop".into()))
}

/// The port will be split off from the `node_addr`
fn build_listen_addr(listen_addr: &str, node_addr: &str, tls: bool) -> String {
    let port = if let Some((_, port)) = node_addr.rsplit_once(':') {
        port
    } else if tls {
        "443"
    } else {
        "80"
    };
    format!("{listen_addr}:{port}")
}

async fn shutdown_signal(
    mut rx: tokio::sync::watch::Receiver<Option<crate::client::ShutdownResult>>,
) {
    let _ = rx.wait_for(Option::is_some).await;
}

#[cfg(test)]
mod tests {
    use super::wait_for_api_server;
    use axum::Router;
    use std::net::SocketAddr;
    use tokio::net::TcpListener;

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn api_server_readiness_barrier_completes_before_follow_on_startup() {
        let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .expect("test API listener binds");
        let std_listener = listener.into_std().expect("test listener converts");
        let handle = axum_server::Handle::<SocketAddr>::new();
        let ready_handle = handle.clone();

        tokio::spawn(async move {
            axum_server::from_tcp(std_listener)
                .expect("test listener is nonblocking")
                .handle(handle)
                .serve(Router::new().into_make_service())
                .await
                .expect("test API server stays up");
        });

        wait_for_api_server(&ready_handle)
            .await
            .expect("readiness barrier observes the accept loop");
    }
}
