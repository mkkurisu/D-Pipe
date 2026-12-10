// Copyright (c) n0-computer/dumbpipe contributors (MIT OR Apache-2.0).
// SekaiLab / D-Pipe modifications are licensed under GPL-3.0-only.

//! Command line arguments.

mod dual;
mod status;
mod tcp;
mod udp;

use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4, SocketAddrV6, ToSocketAddrs},
    str::FromStr,
    time::Duration,
};

use clap::{Parser, Subcommand};
use d_pipe::EndpointTicket;
use iroh::{
    dns::{DnsResolver, NameserverConfig},
    endpoint::{presets, Accepting, QuicTransportConfig, VarInt},
    tls::CaTlsConfig,
    Endpoint, EndpointAddr, SecretKey,
};
use n0_error::{bail_any, ensure_any, Result, StdResultExt};
use tokio::{io::AsyncWriteExt, select, time::timeout};
use tokio_util::sync::CancellationToken;
#[cfg(unix)]
use {
    std::{io, path::PathBuf},
    tokio::net::{UnixListener, UnixStream},
};

use crate::{
    status::{JsonEmitter, PeerTracker},
    tcp::next_backoff,
};

pub(crate) const ONLINE_TIMEOUT: Duration = Duration::from_secs(5);
const QUIC_KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(5);
const QUIC_MAX_IDLE_TIMEOUT_MS: u32 = 30_000;
// Cap QUIC datagram buffers at 64 KiB (~54 MTU packets) to prevent multi-second Relay bufferbloat.
const QUIC_DATAGRAM_BUFFER_BYTES: usize = 64 * 1024;
const STDIO_CONNECT_ATTEMPTS: u32 = 5;
const DNS_SERVERS_ENV: &str = "SEKAILAB_DNS_SERVERS";
const FALLBACK_DNS_IPV4: [Ipv4Addr; 2] = [Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(8, 8, 8, 8)];

/// Create a dumb pipe between two machines, using an iroh endpoint.
///
/// One side listens, the other side connects. Both sides are identified by a
/// 32 byte endpoint id.
///
/// Connecting to a endpoint id is independent of its IP address. D-Pipe will try
/// to establish a direct connection even through NATs and firewalls. If that
/// fails, it will fall back to using a relay server.
///
/// For all subcommands, you can specify a secret key using the IROH_SECRET
/// environment variable. If you don't, a random one will be generated.
///
/// You can also specify a port for the endpoint. If you don't, a random one
/// will be chosen.
#[derive(Parser, Debug)]
#[clap(version)]
pub struct Args {
    /// Emit newline-delimited JSON ticket and connection status events to stdout.
    #[clap(long, global = true)]
    pub json: bool,

    #[clap(subcommand)]
    pub command: Commands,
}

#[derive(Subcommand, Debug)]
pub enum Commands {
    /// Generate a short endpoint ticket. This ticket can be used to later connect to a
    /// listener that is using the same secret key again.
    ///
    /// This command only really makes sense when you are providing d-pipe with a
    /// secret key.
    GenerateTicket,

    /// Listen on an endpoint and forward stdin/stdout to the first incoming
    /// bidi stream.
    ///
    /// Will print a endpoint ticket on stderr that can be used to connect.
    Listen(ListenArgs),

    /// Listen on an endpoint and forward incoming connections to the specified
    /// host and port. Every incoming bidi stream is forwarded to a new connection.
    ///
    /// Will print a endpoint ticket on stderr that can be used to connect.
    ///
    /// As far as the endpoint is concerned, this is listening. But it is
    /// connecting to a TCP socket for which you have to specify the host and port.
    ListenTcp(ListenTcpArgs),

    /// Connect to an endpoint, open a bidi stream, and forward stdin/stdout.
    ///
    /// A endpoint ticket is required to connect.
    Connect(ConnectArgs),

    /// Connect to an endpoint, open a bidi stream, and forward stdin/stdout
    /// to it.
    ///
    /// A endpoint ticket is required to connect.
    ///
    /// As far as the endpoint is concerned, this is connecting. But it is
    /// listening on a TCP socket for which you have to specify the interface and port.
    ConnectTcp(ConnectTcpArgs),

    /// Listen on an endpoint and forward incoming QUIC datagrams to the specified
    /// UDP host and port (e.g. Minecraft Bedrock / Geyser).
    ///
    /// Allocates an isolated local ephemeral UDP socket per connected peer so RakNet
    /// distinguishes players by source port.
    ListenUdp(ListenUdpArgs),

    /// Connect to an endpoint and bridge a local UDP socket over QUIC datagrams.
    ConnectUdp(ConnectUdpArgs),

    /// Listen on a single endpoint and single ticket for TCP and/or UDP traffic
    /// using ALPN routing (Minecraft Java, Bedrock, or Geyser Cross-Play).
    ListenDual(ListenDualArgs),

    /// Connect to a dual-protocol ticket and expose local TCP and/or UDP listeners
    /// over a single shared endpoint.
    ConnectDual(ConnectDualArgs),

    #[cfg(unix)]
    /// Listen on an endpoint and forward incoming connections to the specified
    /// Unix socket path. Every incoming bidi stream is forwarded to a new connection.
    ///
    /// Will print a endpoint ticket on stderr that can be used to connect.
    ///
    /// As far as the endpoint is concerned, this is listening. But it is
    /// connecting to a Unix socket for which you have to specify the path.
    ListenUnix(ListenUnixArgs),

    #[cfg(unix)]
    /// Connect to an endpoint, open a bidi stream, and forward connections
    /// from the specified Unix socket path.
    ///
    /// A endpoint ticket is required to connect.
    ///
    /// As far as the endpoint is concerned, this is connecting. But it is
    /// listening on a Unix socket for which you have to specify the path.
    ConnectUnix(ConnectUnixArgs),
}

#[derive(Parser, Debug)]
pub struct CommonArgs {
    /// The IPv4 address that the endpoint will listen on.
    ///
    /// If None, defaults to a random free port, but it can be useful to specify a fixed
    /// port, e.g. to configure a firewall rule.
    #[clap(long, default_value = None)]
    pub ipv4_addr: Option<SocketAddrV4>,

    /// The IPv6 address that the endpoint will listen on.
    ///
    /// If None, defaults to a random free port, but it can be useful to specify a fixed
    /// port, e.g. to configure a firewall rule.
    #[clap(long, default_value = None)]
    pub ipv6_addr: Option<SocketAddrV6>,

    /// A custom ALPN to use for the endpoint.
    ///
    /// This is an expert feature that allows d-pipe to be used to interact
    /// with existing iroh protocols.
    ///
    /// When using this option, the connect side must also specify the same ALPN.
    /// The listen side will not expect a handshake, and the connect side will
    /// not send one.
    ///
    /// Alpns are byte strings. To specify an utf8 string, prefix it with `utf8:`.
    /// Otherwise, it will be parsed as a hex string.
    #[clap(long)]
    pub custom_alpn: Option<String>,

    /// The verbosity level. Repeat to increase verbosity.
    #[clap(short = 'v', long, action = clap::ArgAction::Count)]
    pub verbose: u8,
}

impl CommonArgs {
    pub(crate) fn alpn(&self) -> Result<Vec<u8>> {
        Ok(match &self.custom_alpn {
            Some(alpn) => parse_alpn(alpn)?,
            None => d_pipe::ALPN.to_vec(),
        })
    }

    pub(crate) fn is_custom_alpn(&self) -> bool {
        self.custom_alpn.is_some()
    }
}

fn parse_alpn(alpn: &str) -> Result<Vec<u8>> {
    Ok(if let Some(text) = alpn.strip_prefix("utf8:") {
        text.as_bytes().to_vec()
    } else {
        hex::decode(alpn).anyerr()?
    })
}

#[derive(Parser, Debug)]
pub struct ListenArgs {
    /// Immediately close our sending side, indicating that we will not transmit any data
    #[clap(long)]
    pub recv_only: bool,

    #[clap(flatten)]
    pub common: CommonArgs,
}

#[derive(Parser, Debug)]
pub struct ListenTcpArgs {
    #[clap(long)]
    pub host: String,

    #[clap(flatten)]
    pub common: CommonArgs,
}

#[derive(Parser, Debug)]
pub struct ConnectTcpArgs {
    /// The addresses to listen on for incoming tcp connections.
    ///
    /// To listen on all network interfaces, use 0.0.0.0:12345
    #[clap(long)]
    pub addr: String,

    /// The endpoint to connect to
    pub ticket: EndpointTicket,

    #[clap(flatten)]
    pub common: CommonArgs,
}

#[derive(Parser, Debug)]
pub struct ListenUdpArgs {
    /// Local UDP target host and port to forward packets to (e.g. 127.0.0.1:19132).
    #[clap(long, alias = "addr")]
    pub host: String,

    /// Inactivity timeout in seconds before closing idle per-peer UDP sockets.
    #[clap(long, default_value_t = udp::DEFAULT_UDP_IDLE_TIMEOUT_SECS)]
    pub udp_idle_timeout: u64,

    #[clap(flatten)]
    pub common: CommonArgs,
}

#[derive(Parser, Debug)]
pub struct ConnectUdpArgs {
    /// Local UDP interface and port to listen on (e.g. 127.0.0.1:19132).
    #[clap(long)]
    pub addr: String,

    /// The endpoint to connect to
    pub ticket: EndpointTicket,

    /// Inactivity timeout in seconds before closing idle secondary UDP sessions.
    #[clap(long, default_value_t = udp::DEFAULT_UDP_IDLE_TIMEOUT_SECS)]
    pub udp_idle_timeout: u64,

    #[clap(flatten)]
    pub common: CommonArgs,
}

#[derive(Parser, Debug)]
pub struct ListenDualArgs {
    /// Optional local TCP target host:port (e.g. 127.0.0.1:25565 for Minecraft Java).
    #[clap(long)]
    pub tcp: Option<String>,

    /// Optional local UDP target host:port (e.g. 127.0.0.1:19132 for Bedrock/Geyser).
    #[clap(long)]
    pub udp: Option<String>,

    /// Inactivity timeout in seconds before closing idle per-peer UDP sockets.
    #[clap(long, default_value_t = udp::DEFAULT_UDP_IDLE_TIMEOUT_SECS)]
    pub udp_idle_timeout: u64,

    #[clap(flatten)]
    pub common: CommonArgs,
}

#[derive(Parser, Debug)]
pub struct ConnectDualArgs {
    /// The endpoint to connect to
    pub ticket: EndpointTicket,

    /// Optional local TCP listen address (e.g. 127.0.0.1:25565 for Minecraft Java).
    #[clap(long)]
    pub tcp: Option<String>,

    /// Optional local UDP listen address (e.g. 127.0.0.1:19132 for Bedrock/Geyser).
    #[clap(long)]
    pub udp: Option<String>,

    /// Inactivity timeout in seconds before closing idle secondary UDP sessions.
    #[clap(long, default_value_t = udp::DEFAULT_UDP_IDLE_TIMEOUT_SECS)]
    pub udp_idle_timeout: u64,

    #[clap(flatten)]
    pub common: CommonArgs,
}

#[derive(Parser, Debug)]
pub struct ConnectArgs {
    /// The endpoint to connect to
    pub ticket: EndpointTicket,

    /// Immediately close our sending side, indicating that we will not transmit any data
    #[clap(long)]
    pub recv_only: bool,

    #[clap(flatten)]
    pub common: CommonArgs,
}

#[cfg(unix)]
#[derive(Parser, Debug)]
pub struct ListenUnixArgs {
    /// Path to the Unix socket to connect to
    #[clap(long)]
    pub socket_path: PathBuf,

    #[clap(flatten)]
    pub common: CommonArgs,
}

#[cfg(unix)]
#[derive(Parser, Debug)]
pub struct ConnectUnixArgs {
    /// Path to the Unix socket to listen on
    #[clap(long)]
    pub socket_path: PathBuf,

    /// The endpoint to connect to
    pub ticket: EndpointTicket,

    #[clap(flatten)]
    pub common: CommonArgs,
}

/// Get the secret key or generate a new one.
///
/// Print the secret key to stderr if it was generated, so the user can save it.
pub(crate) fn get_or_create_secret() -> Result<SecretKey> {
    match std::env::var("IROH_SECRET") {
        Ok(secret) => SecretKey::from_str(&secret).std_context("invalid secret"),
        Err(_) => {
            let key = SecretKey::generate();
            eprintln!(
                "using secret key {}",
                data_encoding::HEXLOWER.encode(&key.to_bytes())
            );
            Ok(key)
        }
    }
}

fn default_fallback_dns_configs() -> Vec<NameserverConfig> {
    FALLBACK_DNS_IPV4
        .into_iter()
        .map(|ip| NameserverConfig::udp(IpAddr::V4(ip)))
        .collect()
}

fn parse_dns_servers(raw: &str) -> Vec<NameserverConfig> {
    let mut servers = Vec::new();
    for token in raw.split(',') {
        let trimmed = token.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(sock) = SocketAddr::from_str(trimmed) {
            servers.push(NameserverConfig::udp(sock.ip()).with_port(sock.port()));
        } else if let Ok(ip) = IpAddr::from_str(trimmed) {
            servers.push(NameserverConfig::udp(ip));
        } else {
            tracing::warn!(
                "ignoring invalid DNS server entry in {DNS_SERVERS_ENV}: {trimmed:?}"
            );
        }
    }
    servers
}

#[cfg(any(target_os = "linux", test))]
fn resolv_conf_has_nameserver(content: &str) -> bool {
    content.lines().any(|line| {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            return false;
        }
        let mut parts = trimmed.split_whitespace();
        matches!(parts.next(), Some("nameserver"))
            && parts.next().is_some_and(|ip| IpAddr::from_str(ip).is_ok())
    })
}

fn resolve_dns_override_configs(
    env_raw: Option<&str>,
    system_dns_usable: bool,
) -> Option<(Vec<NameserverConfig>, Vec<NameserverConfig>)> {
    if let Some(raw) = env_raw.map(str::trim).filter(|s| !s.is_empty()) {
        let parsed = parse_dns_servers(raw);
        if !parsed.is_empty() {
            return Some((parsed, default_fallback_dns_configs()));
        }
        tracing::warn!(
            "{DNS_SERVERS_ENV} contained no valid IP/SocketAddr entries; falling back to 1.1.1.1 and 8.8.8.8"
        );
        return Some((default_fallback_dns_configs(), Vec::new()));
    }

    if !system_dns_usable {
        tracing::info!(
            "/etc/resolv.conf is missing or has no valid nameservers; using fallback DNS 1.1.1.1 and 8.8.8.8"
        );
        return Some((default_fallback_dns_configs(), Vec::new()));
    }

    None
}

fn build_dns_resolver_override() -> Option<DnsResolver> {
    let env_raw = std::env::var(DNS_SERVERS_ENV).ok();
    #[cfg(target_os = "linux")]
    let system_dns_usable = std::fs::read_to_string("/etc/resolv.conf")
        .map(|content| resolv_conf_has_nameserver(&content))
        .unwrap_or(false);
    #[cfg(not(target_os = "linux"))]
    let system_dns_usable = true;

    let (primary, fallback) = resolve_dns_override_configs(env_raw.as_deref(), system_dns_usable)?;

    let mut dns_builder = DnsResolver::builder().add_nameserver_configs(primary);
    if !fallback.is_empty() {
        dns_builder = dns_builder.fallback_nameserver_configs(fallback);
    }
    if let Ok(tls_cfg) = CaTlsConfig::embedded().client_config(iroh::tls::default_provider()) {
        dns_builder = dns_builder.tls_client_config(tls_cfg);
    }
    Some(dns_builder.build())
}

fn build_quic_transport_config() -> QuicTransportConfig {
    QuicTransportConfig::builder()
        .keep_alive_interval(QUIC_KEEP_ALIVE_INTERVAL)
        .max_idle_timeout(Some(VarInt::from_u32(QUIC_MAX_IDLE_TIMEOUT_MS).into()))
        .datagram_receive_buffer_size(Some(QUIC_DATAGRAM_BUFFER_BYTES))
        .datagram_send_buffer_size(QUIC_DATAGRAM_BUFFER_BYTES)
        .build()
}

/// Create a new iroh endpoint configured with CGNAT-resilient QUIC keep-alives and
/// datagram buffers.
pub(crate) async fn create_endpoint(
    secret_key: SecretKey,
    common: &CommonArgs,
    alpns: Vec<Vec<u8>>,
) -> Result<Endpoint> {
    let transport_config = build_quic_transport_config();

    let mut builder = Endpoint::builder(presets::N0)
        .secret_key(secret_key)
        .alpns(alpns)
        .transport_config(transport_config)
        .ca_tls_config(CaTlsConfig::embedded());
    if let Some(dns_resolver) = build_dns_resolver_override() {
        builder = builder.dns_resolver(dns_resolver);
    }
    if let Some(addr) = common.ipv4_addr {
        builder = builder.bind_addr(addr)?;
    }
    if let Some(addr) = common.ipv6_addr {
        builder = builder.bind_addr(addr)?;
    }
    let endpoint = builder.bind().await.anyerr()?;
    Ok(endpoint)
}

/// Creates a ticket that only includes the id and any relay urls.
pub(crate) fn create_short_ticket(addr: &EndpointAddr) -> EndpointTicket {
    let mut short = EndpointAddr::new(addr.id);
    for relay_url in addr.relay_urls() {
        short = short.with_relay_url(relay_url.clone());
    }
    short.into()
}

fn spawn_ctrl_c_watcher(shutdown: CancellationToken) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let ctrl_c_token = shutdown.clone();
        select! {
            _ = ctrl_c_token.cancelled() => {}
            res = tokio::signal::ctrl_c() => {
                if res.is_ok() {
                    shutdown.cancel();
                }
            }
        }
    })
}

async fn listen_stdio(args: ListenArgs, emitter: JsonEmitter) -> Result<()> {
    let secret_key = get_or_create_secret()?;
    let endpoint = create_endpoint(secret_key, &args.common, vec![args.common.alpn()?]).await?;
    // wait for the endpoint to figure out its home relay and addresses before making a ticket
    if timeout(ONLINE_TIMEOUT, endpoint.online()).await.is_err() {
        eprintln!("Warning: Failed to connect to the home relay");
    }
    let addr = endpoint.addr();
    let short = create_short_ticket(&addr);
    let ticket = EndpointTicket::new(addr.clone());

    if emitter.is_enabled() {
        emitter.emit_ticket(
            &ticket.to_string(),
            &addr.id.to_string(),
            Some(&short.to_string()),
        );
    } else {
        // print the ticket on stderr so it doesn't interfere with the data itself
        //
        // note that the tests rely on the ticket being the last thing printed
        eprintln!("Listening. To connect, use:\nd-pipe connect {ticket}");
        if args.common.verbose > 0 {
            eprintln!("or:\nd-pipe connect {short}");
        }
    }

    let tracker = PeerTracker::new();
    let shutdown = CancellationToken::new();
    let reporter = tracker.spawn_status_reporter(emitter, shutdown.clone());
    let ctrl_c_task = spawn_ctrl_c_watcher(shutdown.clone());

    loop {
        let incoming = select! {
            _ = shutdown.cancelled() => None,
            res = endpoint.accept() => res,
        };
        let Some(connecting) = incoming else {
            break;
        };
        let connection = match connecting.await {
            Ok(connection) => connection,
            Err(cause) => {
                tracing::warn!("error accepting connection: {}", cause);
                // if accept fails, we want to continue accepting connections
                continue;
            }
        };
        let remote_endpoint_id = &connection.remote_id();
        tracing::info!("got connection from {}", remote_endpoint_id);
        let (s, mut r) = match connection.accept_bi().await {
            Ok(x) => x,
            Err(cause) => {
                tracing::warn!("error accepting stream: {}", cause);
                // if accept_bi fails, we want to continue accepting connections
                continue;
            }
        };
        tracing::info!("accepted bidi stream from {}", remote_endpoint_id);
        if !args.common.is_custom_alpn() {
            // read the handshake and verify it
            let mut buf = [0u8; d_pipe::HANDSHAKE.len()];
            r.read_exact(&mut buf).await.anyerr()?;
            ensure_any!(buf == d_pipe::HANDSHAKE, "invalid handshake");
        }
        let _guard = tracker.register(connection.clone());
        if args.recv_only {
            tracing::info!(
                "forwarding stdout to {} (ignoring stdin)",
                remote_endpoint_id
            );
            tcp::forward_bidi(
                tokio::io::empty(),
                tokio::io::stdout(),
                r,
                s,
                shutdown.clone(),
            )
            .await?;
        } else {
            tracing::info!("forwarding stdin/stdout to {}", remote_endpoint_id);
            tcp::forward_bidi(
                tokio::io::stdin(),
                tokio::io::stdout(),
                r,
                s,
                shutdown.clone(),
            )
            .await?;
        }
        // stop accepting connections after the first successful one
        break;
    }

    shutdown.cancel();
    let _ = ctrl_c_task.await;
    let _ = reporter.await;
    endpoint.close().await;
    Ok(())
}

async fn connect_stdio(args: ConnectArgs, emitter: JsonEmitter) -> Result<()> {
    let secret_key = get_or_create_secret()?;
    let endpoint = create_endpoint(secret_key, &args.common, vec![]).await?;
    let addr = args.ticket.endpoint_addr();
    let remote_endpoint_id = addr.id;
    let alpn = args.common.alpn()?;

    let tracker = PeerTracker::new();
    let shutdown = CancellationToken::new();
    let reporter = tracker.spawn_status_reporter(emitter, shutdown.clone());
    let ctrl_c_task = spawn_ctrl_c_watcher(shutdown.clone());

    let mut backoff = Duration::from_millis(500);
    let mut attempt: u32 = 0;
    let connection = loop {
        attempt = attempt.saturating_add(1);
        let res = select! {
            _ = shutdown.cancelled() => bail_any!("cancelled before connecting"),
            res = endpoint.connect(addr.clone(), &alpn) => res,
        };
        match res {
            Ok(conn) => break conn,
            Err(err) if attempt < STDIO_CONNECT_ATTEMPTS => {
                let reason = err.to_string();
                tracing::warn!(
                    "connect attempt {attempt} failed: {reason}; retrying in {backoff:?}"
                );
                emitter.emit_reconnecting(
                    "stdio",
                    attempt,
                    u64::try_from(backoff.as_millis()).unwrap_or(u64::MAX),
                    &reason,
                );
                select! {
                    _ = shutdown.cancelled() => bail_any!("cancelled during reconnect"),
                    _ = tokio::time::sleep(backoff) => {}
                }
                backoff = next_backoff(backoff);
            }
            Err(err) => return Err(err).anyerr(),
        }
    };

    let _guard = tracker.register(connection.clone());
    tracing::info!("connected to {}", remote_endpoint_id);
    // open a bidi stream, try only once
    let (mut s, r) = connection.open_bi().await.anyerr()?;
    tracing::info!("opened bidi stream to {}", remote_endpoint_id);
    // send the handshake unless we are using a custom alpn
    // when using a custom alpn, everything is up to the user
    if !args.common.is_custom_alpn() {
        // the connecting side must write first. we don't know if there will be something
        // on stdin, so just write a handshake.
        s.write_all(&d_pipe::HANDSHAKE).await.anyerr()?;
    }
    if args.recv_only {
        tracing::info!(
            "forwarding stdout to {} (ignoring stdin)",
            remote_endpoint_id
        );
        tcp::forward_bidi(
            tokio::io::empty(),
            tokio::io::stdout(),
            r,
            s,
            shutdown.clone(),
        )
        .await?;
    } else {
        tracing::info!("forwarding stdin/stdout to {}", remote_endpoint_id);
        tcp::forward_bidi(
            tokio::io::stdin(),
            tokio::io::stdout(),
            r,
            s,
            shutdown.clone(),
        )
        .await?;
    }
    tokio::io::stdout().flush().await.anyerr()?;

    shutdown.cancel();
    let _ = ctrl_c_task.await;
    let _ = reporter.await;
    endpoint.close().await;
    Ok(())
}

/// Listen on a tcp port and forward incoming connections to an endpoint.
async fn connect_tcp(args: ConnectTcpArgs, emitter: JsonEmitter) -> Result<()> {
    let addrs: Vec<_> = args
        .addr
        .to_socket_addrs()
        .std_context(format!("invalid host string {}", args.addr))?
        .collect();
    let secret_key = get_or_create_secret()?;
    let endpoint = create_endpoint(secret_key, &args.common, vec![])
        .await
        .std_context("unable to bind endpoint")?;

    // Wait for our own endpoint to be ready before trying to connect.
    if timeout(ONLINE_TIMEOUT, endpoint.online()).await.is_err() {
        eprintln!("Warning: Failed to connect to the home relay");
    }

    let tracker = PeerTracker::new();
    let shutdown = CancellationToken::new();
    let reporter = tracker.spawn_status_reporter(emitter, shutdown.clone());
    let ctrl_c_task = spawn_ctrl_c_watcher(shutdown.clone());

    emitter.emit_listening(Some(&args.addr), None);

    let res = tcp::run_tcp_connector(
        endpoint.clone(),
        args.ticket.endpoint_addr().clone(),
        addrs,
        args.common.alpn()?,
        !args.common.is_custom_alpn(),
        tracker,
        emitter,
        shutdown.clone(),
    )
    .await;

    shutdown.cancel();
    let _ = ctrl_c_task.await;
    let _ = reporter.await;
    endpoint.close().await;
    res
}

/// Listen on an endpoint and forward incoming connections to a tcp socket.
async fn listen_tcp(args: ListenTcpArgs, emitter: JsonEmitter) -> Result<()> {
    let addrs = match args.host.to_socket_addrs() {
        Ok(addrs) => addrs.collect::<Vec<_>>(),
        Err(e) => bail_any!("invalid host string {}: {}", args.host, e),
    };
    let secret_key = get_or_create_secret()?;
    let endpoint = create_endpoint(secret_key, &args.common, vec![args.common.alpn()?]).await?;
    // wait for the endpoint to figure out its address before making a ticket
    if timeout(ONLINE_TIMEOUT, endpoint.online()).await.is_err() {
        eprintln!("Warning: Failed to connect to the home relay");
    }
    let addr = endpoint.addr();
    let short = create_short_ticket(&addr);
    let ticket = EndpointTicket::new(addr.clone());

    if emitter.is_enabled() {
        emitter.emit_ticket(
            &ticket.to_string(),
            &addr.id.to_string(),
            Some(&short.to_string()),
        );
        emitter.emit_listening(Some(&args.host), None);
    } else {
        // print the ticket on stderr so it doesn't interfere with the data itself
        //
        // note that the tests rely on the ticket being the last thing printed
        eprintln!("Forwarding incoming requests to '{}'.", args.host);
        eprintln!("To connect, use e.g.:");
        eprintln!("d-pipe connect-tcp {ticket}");
        if args.common.verbose > 0 {
            eprintln!("or:\nd-pipe connect-tcp {short}");
        }
    }

    tracing::info!("endpoint id is {}", ticket.endpoint_addr().id);
    tracing::info!(
        "relay url is {:?}",
        ticket
            .endpoint_addr()
            .relay_urls()
            .next()
            .map_or("None".to_string(), |url| url.to_string())
    );

    let tracker = PeerTracker::new();
    let shutdown = CancellationToken::new();
    let reporter = tracker.spawn_status_reporter(emitter, shutdown.clone());
    let handshake = !args.common.is_custom_alpn();

    async fn handle_endpoint_accept(
        accepting: Accepting,
        addrs: Vec<std::net::SocketAddr>,
        handshake: bool,
        tracker: PeerTracker,
        shutdown: CancellationToken,
    ) -> Result<()> {
        let connection = accepting.await.std_context("error accepting connection")?;
        tcp::handle_tcp_connection(connection, addrs, handshake, tracker, shutdown).await
    }

    loop {
        let incoming = select! {
            incoming = endpoint.accept() => incoming,
            _ = tokio::signal::ctrl_c() => {
                if !emitter.is_enabled() {
                    eprintln!("got ctrl-c, exiting");
                }
                break;
            }
        };
        let Some(incoming) = incoming else {
            break;
        };
        let accepting = match incoming.accept() {
            Ok(accepting) => accepting,
            Err(err) => {
                tracing::warn!("error accepting connection: {err}");
                continue;
            }
        };
        let addrs = addrs.clone();
        let tracker = tracker.clone();
        let task_shutdown = shutdown.clone();
        tokio::spawn(async move {
            if let Err(cause) =
                handle_endpoint_accept(accepting, addrs, handshake, tracker, task_shutdown).await
            {
                tracing::warn!("error handling connection: {}", cause);
            }
        });
    }

    shutdown.cancel();
    let _ = reporter.await;
    endpoint.close().await;
    Ok(())
}

/// Listen on an endpoint and forward incoming QUIC datagrams to a local UDP target.
async fn listen_udp(args: ListenUdpArgs, emitter: JsonEmitter) -> Result<()> {
    let target_addr = udp::resolve_udp_addr(&args.host)?;
    let alpn = if args.common.is_custom_alpn() {
        args.common.alpn()?
    } else {
        d_pipe::ALPN_UDP.to_vec()
    };
    let secret_key = get_or_create_secret()?;
    let endpoint = create_endpoint(secret_key, &args.common, vec![alpn]).await?;
    if timeout(ONLINE_TIMEOUT, endpoint.online()).await.is_err() {
        eprintln!("Warning: Failed to connect to the home relay");
    }

    let addr = endpoint.addr();
    let short = create_short_ticket(&addr);
    let ticket = EndpointTicket::new(addr.clone());

    if emitter.is_enabled() {
        emitter.emit_ticket(
            &ticket.to_string(),
            &addr.id.to_string(),
            Some(&short.to_string()),
        );
        emitter.emit_listening(None, Some(&args.host));
    } else {
        eprintln!("Forwarding incoming UDP datagrams to '{}'.", args.host);
        eprintln!("To connect, use e.g.:");
        eprintln!("d-pipe connect-udp --addr 127.0.0.1:19132 {ticket}");
        if args.common.verbose > 0 {
            eprintln!("or:\nd-pipe connect-udp --addr 127.0.0.1:19132 {short}");
        }
    }

    let tracker = PeerTracker::new();
    let shutdown = CancellationToken::new();
    let reporter = tracker.spawn_status_reporter(emitter, shutdown.clone());
    let idle_timeout = Duration::from_secs(args.udp_idle_timeout);

    loop {
        let incoming = select! {
            incoming = endpoint.accept() => incoming,
            _ = tokio::signal::ctrl_c() => {
                if !emitter.is_enabled() {
                    eprintln!("got ctrl-c, exiting");
                }
                break;
            }
        };
        let Some(incoming) = incoming else {
            break;
        };
        let accepting = match incoming.accept() {
            Ok(accepting) => accepting,
            Err(err) => {
                tracing::warn!("error accepting UDP connection: {err}");
                continue;
            }
        };
        let tracker = tracker.clone();
        let task_shutdown = shutdown.clone();
        tokio::spawn(async move {
            let connection = match accepting.await {
                Ok(conn) => conn,
                Err(err) => {
                    tracing::warn!("error completing UDP handshake: {err}");
                    return;
                }
            };
            if let Err(cause) = udp::handle_udp_connection(
                connection,
                target_addr,
                idle_timeout,
                tracker,
                task_shutdown,
            )
            .await
            {
                tracing::warn!("error handling UDP session: {cause}");
            }
        });
    }

    shutdown.cancel();
    let _ = reporter.await;
    endpoint.close().await;
    Ok(())
}

/// Bind a local UDP socket and forward datagrams to a remote endpoint over QUIC datagrams.
async fn connect_udp(args: ConnectUdpArgs, emitter: JsonEmitter) -> Result<()> {
    let local_bind = udp::resolve_udp_addr(&args.addr)?;
    let alpn = if args.common.is_custom_alpn() {
        args.common.alpn()?
    } else {
        d_pipe::ALPN_UDP.to_vec()
    };
    let secret_key = get_or_create_secret()?;
    let endpoint = create_endpoint(secret_key, &args.common, vec![])
        .await
        .std_context("unable to bind endpoint")?;

    if timeout(ONLINE_TIMEOUT, endpoint.online()).await.is_err() {
        eprintln!("Warning: Failed to connect to the home relay");
    }

    let tracker = PeerTracker::new();
    let shutdown = CancellationToken::new();
    let reporter = tracker.spawn_status_reporter(emitter, shutdown.clone());
    let ctrl_c_task = spawn_ctrl_c_watcher(shutdown.clone());

    emitter.emit_listening(None, Some(&args.addr));

    let res = udp::run_udp_connector(
        endpoint.clone(),
        args.ticket.endpoint_addr().clone(),
        local_bind,
        alpn,
        Duration::from_secs(args.udp_idle_timeout),
        tracker,
        emitter,
        shutdown.clone(),
    )
    .await;

    shutdown.cancel();
    let _ = ctrl_c_task.await;
    let _ = reporter.await;
    endpoint.close().await;
    res
}

#[cfg(unix)]
/// Listen on an endpoint and forward incoming connections to a Unix socket.
async fn listen_unix(args: ListenUnixArgs, emitter: JsonEmitter) -> Result<()> {
    let socket_path = args.socket_path.clone();
    let secret_key = get_or_create_secret()?;
    let endpoint = create_endpoint(secret_key, &args.common, vec![args.common.alpn()?]).await?;
    // wait for the endpoint to figure out its address before making a ticket
    if timeout(ONLINE_TIMEOUT, endpoint.online()).await.is_err() {
        eprintln!("Warning: Failed to connect to the home relay");
    }
    let addr = endpoint.addr();
    let short = create_short_ticket(&addr);
    let ticket = EndpointTicket::new(addr.clone());

    if emitter.is_enabled() {
        emitter.emit_ticket(
            &ticket.to_string(),
            &addr.id.to_string(),
            Some(&short.to_string()),
        );
    } else {
        // print the ticket on stderr so it doesn't interfere with the data itself
        //
        // note that the tests rely on the ticket being the last thing printed
        eprintln!(
            "Forwarding incoming requests to '{}'.",
            socket_path.display()
        );
        eprintln!("To connect, use e.g.:");
        eprintln!("d-pipe connect-unix --socket-path /path/to/client.sock {ticket}");
        eprintln!("d-pipe connect-tcp --addr 127.0.0.1:8080 {ticket}");
        if args.common.verbose > 0 {
            eprintln!("or:\nd-pipe connect-unix --socket-path /path/to/client.sock {short}");
            eprintln!("d-pipe connect-tcp --addr 127.0.0.1:8080 {short}");
        }
    }

    tracing::info!("endpoint id is {}", ticket.endpoint_addr().id);
    tracing::info!(
        "relay url is {:?}",
        ticket
            .endpoint_addr()
            .relay_urls()
            .next()
            .map_or("None".to_string(), |url| url.to_string())
    );

    let tracker = PeerTracker::new();
    let shutdown = CancellationToken::new();
    let reporter = tracker.spawn_status_reporter(emitter, shutdown.clone());
    let handshake = !args.common.is_custom_alpn();

    // handle a new incoming connection on the endpoint
    async fn handle_endpoint_accept(
        accepting: Accepting,
        socket_path: PathBuf,
        handshake: bool,
        tracker: PeerTracker,
        shutdown: CancellationToken,
    ) -> Result<()> {
        tracing::trace!("accepting connection");
        let connection = accepting.await.std_context("error accepting connection")?;
        let _guard = tracker.register(connection.clone());
        let remote_endpoint_id = &connection.remote_id();
        tracing::info!("got connection from {}", remote_endpoint_id);
        let (s, mut r) = connection
            .accept_bi()
            .await
            .std_context("error accepting stream")?;
        tracing::info!("accepted bidi stream from {}", remote_endpoint_id);
        if handshake {
            // read the handshake and verify it
            tracing::trace!("reading handshake");
            let mut buf = [0u8; d_pipe::HANDSHAKE.len()];
            r.read_exact(&mut buf).await.anyerr()?;
            ensure_any!(buf == d_pipe::HANDSHAKE, "invalid handshake");
            tracing::trace!("handshake verified");
        }
        tracing::trace!("connecting to backend socket {:?}", socket_path);
        let connection = UnixStream::connect(&socket_path)
            .await
            .std_context(format!("error connecting to {socket_path:?}"))?;
        tracing::trace!("connected to backend socket");
        let (read, write) = connection.into_split();
        tracing::trace!("starting forward_bidi");
        tcp::forward_bidi(read, write, r, s, shutdown).await?;
        tracing::trace!("forward_bidi finished");
        Ok(())
    }

    loop {
        let incoming = select! {
            incoming = endpoint.accept() => incoming,
            _ = tokio::signal::ctrl_c() => {
                if !emitter.is_enabled() {
                    eprintln!("got ctrl-c, exiting");
                }
                break;
            }
        };
        let Some(incoming) = incoming else {
            break;
        };
        let accepting = match incoming.accept() {
            Ok(accepting) => accepting,
            Err(err) => {
                tracing::warn!("error accepting connection: {err}");
                continue;
            }
        };
        let socket_path = socket_path.clone();
        let tracker = tracker.clone();
        let task_shutdown = shutdown.clone();
        tokio::spawn(async move {
            if let Err(cause) =
                handle_endpoint_accept(accepting, socket_path, handshake, tracker, task_shutdown)
                    .await
            {
                tracing::warn!("error handling connection: {}", cause);
            }
        });
    }

    shutdown.cancel();
    let _ = reporter.await;
    endpoint.close().await;
    Ok(())
}

#[cfg(unix)]
/// A RAII guard to clean up a Unix socket file.
struct UnixSocketGuard {
    path: PathBuf,
}

#[cfg(unix)]
impl Drop for UnixSocketGuard {
    fn drop(&mut self) {
        if let Err(e) = std::fs::remove_file(&self.path) {
            if e.kind() != std::io::ErrorKind::NotFound {
                tracing::error!("failed to remove socket file {:?}: {}", self.path, e);
            }
        }
    }
}

#[cfg(unix)]
/// Listen on a Unix socket and forward connections to an endpoint.
async fn connect_unix(args: ConnectUnixArgs, emitter: JsonEmitter) -> Result<()> {
    let socket_path = args.socket_path.clone();
    let secret_key = get_or_create_secret()?;
    let endpoint = create_endpoint(secret_key, &args.common, vec![])
        .await
        .std_context("unable to bind endpoint")?;
    tracing::info!("unix listening on {:?}", socket_path);

    // Wait for our own endpoint to be ready before trying to connect.
    if timeout(ONLINE_TIMEOUT, endpoint.online()).await.is_err() {
        eprintln!("Warning: Failed to connect to the home relay");
    }

    // Remove existing socket file if it exists
    if let Err(e) = tokio::fs::remove_file(&socket_path).await {
        if e.kind() != io::ErrorKind::NotFound {
            bail_any!("failed to remove existing socket file: {}", e);
        }
    }

    let addr = args.ticket.endpoint_addr().clone();
    let alpn = args.common.alpn()?;
    let tracker = PeerTracker::new();
    let shutdown = CancellationToken::new();
    let reporter = tracker.spawn_status_reporter(emitter, shutdown.clone());

    tracing::info!("connecting to remote endpoint: {:?}", addr);
    let initial_connection = endpoint
        .connect(addr.clone(), &alpn)
        .await
        .std_context("failed to connect to remote endpoint")?;
    tracing::info!("connected to remote endpoint successfully");

    let (conn_tx, conn_rx) =
        tokio::sync::watch::channel::<Option<iroh::endpoint::Connection>>(Some(initial_connection));
    let accept_conn_rx = conn_rx.clone();

    let unix_listener = UnixListener::bind(&socket_path)
        .with_std_context(|_| format!("failed to bind Unix socket at {socket_path:?}"))?;
    tracing::info!("bound local unix socket: {:?}", socket_path);

    let _guard = UnixSocketGuard {
        path: socket_path.clone(),
    };

    let supervisor = {
        let endpoint = endpoint.clone();
        let addr = addr.clone();
        let alpn = alpn.clone();
        let tracker = tracker.clone();
        let shutdown = shutdown.clone();
        tokio::spawn(async move {
            let mut backoff = Duration::from_millis(500);
            let mut attempt: u32 = 0;
            loop {
                let maybe_conn = conn_rx.borrow().clone();
                if let Some(conn) = maybe_conn {
                    let _peer_guard = tracker.register(conn.clone());
                    let reason = select! {
                        _ = shutdown.cancelled() => break,
                        err = conn.closed() => err.to_string(),
                    };
                    let _ = conn_tx.send(None);
                    drop(_peer_guard);
                    if shutdown.is_cancelled() {
                        break;
                    }
                    attempt = 1;
                    emitter.emit_reconnecting(
                        "unix",
                        attempt,
                        u64::try_from(backoff.as_millis()).unwrap_or(u64::MAX),
                        &reason,
                    );
                    select! {
                        _ = shutdown.cancelled() => break,
                        _ = tokio::time::sleep(backoff) => {}
                    }
                }

                let res = select! {
                    _ = shutdown.cancelled() => break,
                    res = endpoint.connect(addr.clone(), &alpn) => res,
                };
                match res {
                    Ok(conn) => {
                        attempt = 0;
                        backoff = Duration::from_millis(500);
                        let _ = conn_tx.send(Some(conn));
                    }
                    Err(err) => {
                        attempt = attempt.saturating_add(1);
                        emitter.emit_reconnecting(
                            "unix",
                            attempt,
                            u64::try_from(backoff.as_millis()).unwrap_or(u64::MAX),
                            &err.to_string(),
                        );
                        select! {
                            _ = shutdown.cancelled() => break,
                            _ = tokio::time::sleep(backoff) => {}
                        }
                        backoff = next_backoff(backoff);
                    }
                }
            }
        })
    };

    async fn handle_unix_accept(
        next: io::Result<(UnixStream, tokio::net::unix::SocketAddr)>,
        connection: iroh::endpoint::Connection,
        handshake: bool,
        shutdown: CancellationToken,
    ) -> Result<()> {
        tracing::trace!("handling new local connection");
        let (unix_stream, unix_addr) = next.std_context("error accepting unix connection")?;
        let (unix_recv, unix_send) = unix_stream.into_split();
        tracing::trace!("got unix connection from {:?}", unix_addr);

        tracing::trace!("opening bidi stream");
        let (mut endpoint_send, endpoint_recv) = connection
            .open_bi()
            .await
            .std_context("error opening bidi stream")?;
        tracing::trace!("bidi stream opened");

        // send the handshake unless we are using a custom alpn
        // when using a custom alpn, everything is up to the user
        if handshake {
            tracing::trace!("sending handshake");
            endpoint_send
                .write_all(&d_pipe::HANDSHAKE)
                .await
                .anyerr()?;
            tracing::trace!("handshake sent");
        }

        tracing::trace!("starting forward_bidi");
        tcp::forward_bidi(unix_recv, unix_send, endpoint_recv, endpoint_send, shutdown).await?;
        tracing::trace!("forward_bidi finished");
        Ok(())
    }

    tracing::info!("entering accept loop");
    loop {
        let next = tokio::select! {
            stream = unix_listener.accept() => stream,
            _ = tokio::signal::ctrl_c() => {
                if !emitter.is_enabled() {
                    eprintln!("got ctrl-c, exiting");
                }
                break;
            }
        };
        tracing::trace!("accepted a local connection");
        let Some(connection) = accept_conn_rx.borrow().clone() else {
            tracing::warn!("tunnel is currently reconnecting; dropping unix connection");
            continue;
        };
        let handshake = !args.common.is_custom_alpn();
        let task_shutdown = shutdown.clone();
        tokio::spawn(async move {
            tracing::trace!("spawning handler task");
            if let Err(cause) = handle_unix_accept(next, connection, handshake, task_shutdown).await
            {
                tracing::warn!("error handling connection: {}", cause);
            }
            tracing::trace!("handler task finished");
        });
    }

    shutdown.cancel();
    let _ = supervisor.await;
    let _ = reporter.await;
    endpoint.close().await;
    Ok(())
}

async fn generate_ticket(emitter: JsonEmitter) -> Result<()> {
    let secret_key = get_or_create_secret()?;
    let public_key = secret_key.public();
    let addr = EndpointAddr::new(public_key);
    let ticket = EndpointTicket::new(addr);
    if emitter.is_enabled() {
        emitter.emit_ticket(&ticket.to_string(), &public_key.to_string(), None);
    } else {
        println!("{ticket}");
    }
    Ok(())
}

fn sanitize_panic_text(raw: &str) -> String {
    let collapsed = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.is_empty() {
        "unknown panic".to_string()
    } else {
        collapsed
    }
}

fn format_panic_message(info: &std::panic::PanicHookInfo<'_>) -> String {
    let raw_payload = info
        .payload()
        .downcast_ref::<&str>()
        .copied()
        .or_else(|| info.payload().downcast_ref::<String>().map(String::as_str))
        .unwrap_or("non-string panic payload");
    let msg = sanitize_panic_text(raw_payload);
    let current = std::thread::current();
    let thread_name = current.name().unwrap_or("unknown");
    match info.location() {
        Some(loc) => format!(
            "panic: {msg} (at {}:{}:{}, thread '{thread_name}')",
            loc.file(),
            loc.line(),
            loc.column()
        ),
        None => format!("panic: {msg} (thread '{thread_name}')"),
    }
}

fn install_panic_hook() {
    std::panic::set_hook(Box::new(|info| {
        let line = format_panic_message(info);
        let mut stderr = std::io::stderr().lock();
        let _ = std::io::Write::write_all(&mut stderr, line.as_bytes());
        let _ = std::io::Write::write_all(&mut stderr, b"\n");
        let _ = std::io::Write::flush(&mut stderr);
        std::process::exit(101);
    }));
}

async fn run(args: Args, emitter: JsonEmitter) -> Result<()> {
    match args.command {
        Commands::GenerateTicket => generate_ticket(emitter).await,
        Commands::Listen(args) => listen_stdio(args, emitter).await,
        Commands::ListenTcp(args) => listen_tcp(args, emitter).await,
        Commands::Connect(args) => connect_stdio(args, emitter).await,
        Commands::ConnectTcp(args) => connect_tcp(args, emitter).await,
        Commands::ListenUdp(args) => listen_udp(args, emitter).await,
        Commands::ConnectUdp(args) => connect_udp(args, emitter).await,
        Commands::ListenDual(args) => dual::listen_dual(args, emitter).await,
        Commands::ConnectDual(args) => dual::connect_dual(args, emitter).await,

        #[cfg(unix)]
        Commands::ListenUnix(args) => listen_unix(args, emitter).await,

        #[cfg(unix)]
        Commands::ConnectUnix(args) => connect_unix(args, emitter).await,
    }
}

fn main() {
    install_panic_hook();
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();
    let args = Args::parse();
    let emitter = JsonEmitter::new(args.json);
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(err) => {
            eprintln!("error: failed to initialize async runtime: {err}");
            if emitter.is_enabled() {
                emitter.emit_error(&format!("failed to initialize async runtime: {err}"));
            }
            std::process::exit(1);
        }
    };
    match runtime.block_on(run(args, emitter)) {
        Ok(()) => std::process::exit(0),
        Err(err) => {
            eprintln!("error: {err}");
            if emitter.is_enabled() {
                emitter.emit_error(&err.to_string());
            }
            std::process::exit(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_dns_servers_handles_ips_ports_and_invalid_entries() {
        let parsed = parse_dns_servers(" 1.1.1.1 , , 9.9.9.9:5353, bad-host , 8.8.8.8 ");
        assert_eq!(
            parsed,
            vec![
                NameserverConfig::udp(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))),
                NameserverConfig::udp(IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9))).with_port(5353),
                NameserverConfig::udp(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))),
            ]
        );
    }

    #[test]
    fn resolv_conf_has_nameserver_validates_entries() {
        assert!(!resolv_conf_has_nameserver(""));
        assert!(!resolv_conf_has_nameserver("# comment\n; another\nsearch local\n"));
        assert!(!resolv_conf_has_nameserver("nameserver not-an-ip\n"));
        assert!(resolv_conf_has_nameserver("# dns\nnameserver 10.0.0.1\n"));
    }

    #[test]
    fn resolve_dns_override_configs_selects_expected_tier() {
        assert!(resolve_dns_override_configs(None, true).is_none());
        assert!(resolve_dns_override_configs(Some("   "), true).is_none());

        let (primary, fallback) =
            resolve_dns_override_configs(None, false).expect("missing resolv.conf triggers fallback");
        assert_eq!(primary, default_fallback_dns_configs());
        assert!(fallback.is_empty());

        let (primary, fallback) = resolve_dns_override_configs(Some("9.9.9.9"), true)
            .expect("SEKAILAB_DNS_SERVERS overrides system DNS");
        assert_eq!(
            primary,
            vec![NameserverConfig::udp(IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9)))]
        );
        assert_eq!(fallback, default_fallback_dns_configs());

        let (primary, fallback) = resolve_dns_override_configs(Some("invalid"), true)
            .expect("invalid SEKAILAB_DNS_SERVERS falls back safely");
        assert_eq!(primary, default_fallback_dns_configs());
        assert!(fallback.is_empty());
    }

    #[test]
    fn sanitize_panic_text_collapses_whitespace_and_handles_empty() {
        assert_eq!(
            sanitize_panic_text("first line\n   second\tline "),
            "first line second line"
        );
        assert_eq!(sanitize_panic_text("  \n\t "), "unknown panic");
    }

    #[test]
    fn quic_transport_config_tuning_values_are_bounded() {
        assert_eq!(QUIC_KEEP_ALIVE_INTERVAL, Duration::from_secs(5));
        assert_eq!(QUIC_MAX_IDLE_TIMEOUT_MS, 30_000);
        assert_eq!(QUIC_DATAGRAM_BUFFER_BYTES, 64 * 1024);
        let _config = build_quic_transport_config();
    }
}
