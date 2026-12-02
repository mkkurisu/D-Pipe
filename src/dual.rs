// SPDX-License-Identifier: GPL-3.0-only

//! Single-ticket multi-protocol (ALPN-routed) listener and connector for Java, Bedrock,
//! and Geyser Cross-Play servers.

use std::{
    net::{SocketAddr, ToSocketAddrs},
    time::Duration,
};

use iroh::endpoint::Accepting;
use n0_error::{ensure_any, Result, StdResultExt};
use tokio::{select, task::JoinHandle, time::timeout};
use tokio_util::sync::CancellationToken;

use crate::{
    create_endpoint, create_short_ticket, get_or_create_secret,
    status::{JsonEmitter, PeerTracker},
    tcp, udp, ConnectDualArgs, EndpointTicket, ListenDualArgs, ONLINE_TIMEOUT,
};

async fn handle_dual_accept(
    accepting: Accepting,
    tcp_addrs: Option<Vec<SocketAddr>>,
    udp_target: Option<SocketAddr>,
    udp_idle_timeout: Duration,
    handshake: bool,
    tracker: PeerTracker,
    shutdown: CancellationToken,
) -> Result<()> {
    let connection = accepting.await.std_context("error accepting connection")?;
    let alpn = connection.alpn().to_vec();

    if let Some(addrs) = tcp_addrs {
        if alpn == dumbpipe::ALPN_TCP || alpn == dumbpipe::ALPN || !handshake {
            return tcp::handle_tcp_connection(connection, addrs, handshake, tracker, shutdown)
                .await;
        }
    }
    if let Some(target) = udp_target {
        if alpn == dumbpipe::ALPN_UDP || !handshake {
            return udp::handle_udp_connection(
                connection,
                target,
                udp_idle_timeout,
                tracker,
                shutdown,
            )
            .await;
        }
    }

    tracing::warn!(
        "closing connection from {} with unsupported ALPN {:?}",
        connection.remote_id(),
        String::from_utf8_lossy(&alpn)
    );
    connection.close(1u8.into(), b"unsupported alpn");
    Ok(())
}

/// Hosts a single Iroh endpoint and single ticket routing `sekailab/tcp/1` (`DUMBPIPEV0` fallback)
/// and/or `sekailab/udp/1` to local Java/Bedrock/Geyser server ports.
pub async fn listen_dual(args: ListenDualArgs, emitter: JsonEmitter) -> Result<()> {
    ensure_any!(
        args.tcp.is_some() || args.udp.is_some(),
        "at least one of --tcp or --udp must be specified"
    );
    ensure_any!(
        !(args.common.is_custom_alpn() && args.tcp.is_some() && args.udp.is_some()),
        "--custom-alpn cannot be combined with both --tcp and --udp simultaneously"
    );

    let tcp_addrs = match &args.tcp {
        Some(host) => Some(
            host.to_socket_addrs()
                .std_context(format!("invalid TCP host string {host}"))?
                .collect::<Vec<_>>(),
        ),
        None => None,
    };
    let udp_target = match &args.udp {
        Some(host) => Some(udp::resolve_udp_addr(host)?),
        None => None,
    };

    let mut alpns = Vec::new();
    let handshake = !args.common.is_custom_alpn();
    if args.common.is_custom_alpn() {
        alpns.push(args.common.alpn()?);
    } else {
        if tcp_addrs.is_some() {
            alpns.push(dumbpipe::ALPN_TCP.to_vec());
            alpns.push(dumbpipe::ALPN.to_vec());
        }
        if udp_target.is_some() {
            alpns.push(dumbpipe::ALPN_UDP.to_vec());
        }
    }

    let secret_key = get_or_create_secret()?;
    let endpoint = create_endpoint(secret_key, &args.common, alpns).await?;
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
        emitter.emit_listening(args.tcp.as_deref(), args.udp.as_deref());
    } else {
        if let Some(ref tcp_host) = args.tcp {
            eprintln!("Forwarding incoming TCP requests to '{tcp_host}'.");
        }
        if let Some(ref udp_host) = args.udp {
            eprintln!("Forwarding incoming UDP datagrams to '{udp_host}'.");
        }
        let tcp_hint = args
            .tcp
            .as_deref()
            .map_or(String::new(), |t| format!(" --tcp {t}"));
        let udp_hint = args
            .udp
            .as_deref()
            .map_or(String::new(), |u| format!(" --udp {u}"));
        eprintln!("To connect, use e.g.:");
        eprintln!("dumbpipe connect-dual {ticket}{tcp_hint}{udp_hint}");
        if args.common.verbose > 0 {
            eprintln!("or:\ndumbpipe connect-dual {short}{tcp_hint}{udp_hint}");
        }
    }

    let tracker = PeerTracker::new();
    let shutdown = CancellationToken::new();
    let reporter = tracker.spawn_status_reporter(emitter, shutdown.clone());
    let udp_idle_timeout = Duration::from_secs(args.udp_idle_timeout);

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

        let tcp_addrs = tcp_addrs.clone();
        let tracker = tracker.clone();
        let task_shutdown = shutdown.clone();
        tokio::spawn(async move {
            if let Err(cause) = handle_dual_accept(
                accepting,
                tcp_addrs,
                udp_target,
                udp_idle_timeout,
                handshake,
                tracker,
                task_shutdown,
            )
            .await
            {
                tracing::warn!("error handling dual connection: {cause}");
            }
        });
    }

    shutdown.cancel();
    let _ = reporter.await;
    endpoint.close().await;
    Ok(())
}

async fn wait_optional_task(task: &mut Option<JoinHandle<Result<()>>>) -> Result<()> {
    match task {
        Some(handle) => {
            let res = handle.await.anyerr()?;
            *task = None;
            res
        }
        None => std::future::pending().await,
    }
}

/// Connects to a dual-protocol ticket and opens local TCP and/or UDP listeners on one shared endpoint.
pub async fn connect_dual(args: ConnectDualArgs, emitter: JsonEmitter) -> Result<()> {
    ensure_any!(
        args.tcp.is_some() || args.udp.is_some(),
        "at least one of --tcp or --udp must be specified"
    );
    ensure_any!(
        !(args.common.is_custom_alpn() && args.tcp.is_some() && args.udp.is_some()),
        "--custom-alpn cannot be combined with both --tcp and --udp simultaneously"
    );

    let tcp_addrs = match &args.tcp {
        Some(addr) => Some(
            addr.to_socket_addrs()
                .std_context(format!("invalid TCP listen address {addr}"))?
                .collect::<Vec<_>>(),
        ),
        None => None,
    };
    let udp_bind = match &args.udp {
        Some(addr) => Some(udp::resolve_udp_addr(addr)?),
        None => None,
    };

    let secret_key = get_or_create_secret()?;
    let endpoint = create_endpoint(secret_key, &args.common, vec![]).await?;
    if timeout(ONLINE_TIMEOUT, endpoint.online()).await.is_err() {
        eprintln!("Warning: Failed to connect to the home relay");
    }

    let remote_addr = args.ticket.endpoint_addr().clone();
    let tracker = PeerTracker::new();
    let shutdown = CancellationToken::new();
    let reporter = tracker.spawn_status_reporter(emitter, shutdown.clone());
    let handshake = !args.common.is_custom_alpn();
    let custom_alpn = if args.common.is_custom_alpn() {
        Some(args.common.alpn()?)
    } else {
        None
    };

    emitter.emit_listening(args.tcp.as_deref(), args.udp.as_deref());

    let mut tcp_task: Option<JoinHandle<Result<()>>> = tcp_addrs.map(|addrs| {
        let alpn = custom_alpn
            .clone()
            .unwrap_or_else(|| dumbpipe::ALPN_TCP.to_vec());
        tokio::spawn(tcp::run_tcp_connector(
            endpoint.clone(),
            remote_addr.clone(),
            addrs,
            alpn,
            handshake,
            tracker.clone(),
            emitter,
            shutdown.clone(),
        ))
    });

    let mut udp_task: Option<JoinHandle<Result<()>>> = udp_bind.map(|bind_addr| {
        let alpn = custom_alpn
            .clone()
            .unwrap_or_else(|| dumbpipe::ALPN_UDP.to_vec());
        tokio::spawn(udp::run_udp_connector(
            endpoint.clone(),
            remote_addr.clone(),
            bind_addr,
            alpn,
            Duration::from_secs(args.udp_idle_timeout),
            tracker.clone(),
            emitter,
            shutdown.clone(),
        ))
    });

    let mut outcome: Result<()> = Ok(());
    loop {
        if tcp_task.is_none() && udp_task.is_none() {
            break;
        }
        select! {
            _ = tokio::signal::ctrl_c() => {
                if !emitter.is_enabled() {
                    eprintln!("got ctrl-c, exiting");
                }
                break;
            }
            res = wait_optional_task(&mut tcp_task) => {
                if let Err(err) = res {
                    outcome = Err(err);
                    break;
                }
            }
            res = wait_optional_task(&mut udp_task) => {
                if let Err(err) = res {
                    outcome = Err(err);
                    break;
                }
            }
        }
    }

    shutdown.cancel();
    if let Some(handle) = tcp_task {
        if let Err(err) = handle.await.anyerr().and_then(|r| r) {
            if outcome.is_ok() {
                outcome = Err(err);
            }
        }
    }
    if let Some(handle) = udp_task {
        if let Err(err) = handle.await.anyerr().and_then(|r| r) {
            if outcome.is_ok() {
                outcome = Err(err);
            }
        }
    }
    let _ = reporter.await;
    endpoint.close().await;
    outcome
}
