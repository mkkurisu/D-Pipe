// SPDX-License-Identifier: GPL-3.0-only

//! QUIC datagram UDP bridge for Minecraft Bedrock / Geyser (RakNet) tunneling.
//!
//! Host side allocates a dedicated local ephemeral UDP socket per connected peer so RakNet
//! cleanly distinguishes players by source port, enforces `max_datagram_size()` limits, and
//! reaps idle peer sockets automatically.

use std::{
    collections::HashMap,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};

use bytes::Bytes;
use iroh::{endpoint::Connection, Endpoint, EndpointAddr};
use n0_error::{bail_any, Result, StdResultExt};
use tokio::{
    net::UdpSocket,
    sync::{mpsc, watch},
};
use tokio_util::sync::CancellationToken;

use crate::{
    status::{JsonEmitter, PeerTracker},
    tcp::next_backoff,
};

pub const DEFAULT_UDP_IDLE_TIMEOUT_SECS: u64 = 60;
const INITIAL_BACKOFF: Duration = Duration::from_millis(500);
const UDP_RECV_BUF_SIZE: usize = 65_535;
// Bound secondary UDP session queues to avoid multi-second combat lag on congested links.
const EXTRA_SESSION_QUEUE_CAP: usize = 64;

/// Resolves a host/port string to a single [`SocketAddr`], preferring IPv4 for hostnames like `localhost`.
pub fn resolve_udp_addr(addr: &str) -> Result<SocketAddr> {
    if let Ok(exact) = addr.parse::<SocketAddr>() {
        return Ok(exact);
    }
    let resolved: Vec<SocketAddr> = addr
        .to_socket_addrs()
        .std_context(format!("invalid UDP address {addr}"))?
        .collect();
    if let Some(v4) = resolved.iter().copied().find(|sock| sock.is_ipv4()) {
        return Ok(v4);
    }
    if let Some(first) = resolved.into_iter().next() {
        return Ok(first);
    }
    bail_any!("address {addr} did not resolve to any socket address")
}

/// Returns the wildcard ephemeral bind address matching `target`'s IP family.
pub fn ephemeral_bind_addr_for(target: SocketAddr) -> SocketAddr {
    match target {
        SocketAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        SocketAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
    }
}

fn is_transient_udp_error(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::ConnectionReset
            | io::ErrorKind::WouldBlock
            | io::ErrorKind::Interrupted
            | io::ErrorKind::ConnectionRefused
    )
}

fn sanitize_idle_timeout(idle_timeout: Duration) -> Duration {
    idle_timeout.max(Duration::from_secs(1))
}

fn elapsed_ms(start: Instant) -> u64 {
    u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DatagramSizeCheck {
    Allowed,
    Unsupported,
    Oversized { len: usize, max: usize },
}

fn check_datagram_size(
    payload_len: usize,
    max_datagram_size: Option<usize>,
) -> DatagramSizeCheck {
    match max_datagram_size {
        None => DatagramSizeCheck::Unsupported,
        Some(max) if payload_len > max => DatagramSizeCheck::Oversized {
            len: payload_len,
            max,
        },
        Some(_) => DatagramSizeCheck::Allowed,
    }
}

#[derive(Debug, PartialEq, Eq)]
enum EnqueueOutcome {
    Sent,
    DroppedFull,
    Closed(Bytes),
}

fn enqueue_datagram(tx: &mpsc::Sender<Bytes>, payload: Bytes) -> EnqueueOutcome {
    match tx.try_send(payload) {
        Ok(()) => EnqueueOutcome::Sent,
        Err(mpsc::error::TrySendError::Full(_)) => EnqueueOutcome::DroppedFull,
        Err(mpsc::error::TrySendError::Closed(returned)) => EnqueueOutcome::Closed(returned),
    }
}

/// Sends a UDP payload as an unreliable QUIC datagram after checking `conn.max_datagram_size()`.
///
/// Oversized packets are dropped safely without panicking. Returns `false` only if the underlying
/// QUIC connection has closed.
pub fn try_send_datagram(conn: &Connection, payload: &[u8]) -> bool {
    match check_datagram_size(payload.len(), conn.max_datagram_size()) {
        DatagramSizeCheck::Unsupported => {
            tracing::warn!(
                "peer {} does not support QUIC datagrams; dropping {} byte packet",
                conn.remote_id(),
                payload.len()
            );
            return conn.close_reason().is_none();
        }
        DatagramSizeCheck::Oversized { len, max } => {
            tracing::debug!(
                "dropping oversized UDP packet ({len} bytes > max_datagram_size {max} bytes)"
            );
            return true;
        }
        DatagramSizeCheck::Allowed => {}
    }
    match conn.send_datagram(Bytes::copy_from_slice(payload)) {
        Ok(()) => true,
        Err(err) => {
            if conn.close_reason().is_some() {
                false
            } else {
                tracing::debug!("failed to send QUIC datagram: {err}");
                true
            }
        }
    }
}

/// Host-side UDP bridge for a single remote peer connection.
///
/// Allocates a dedicated local ephemeral UDP socket connected to `target_addr` so RakNet isolates
/// each peer by unique local source port, and tears down the socket after `idle_timeout`.
pub async fn handle_udp_connection(
    connection: Connection,
    target_addr: SocketAddr,
    idle_timeout: Duration,
    tracker: PeerTracker,
    shutdown: CancellationToken,
) -> Result<()> {
    let _guard = tracker.register(connection.clone());
    let remote_id = connection.remote_id();
    let idle_timeout = sanitize_idle_timeout(idle_timeout);

    let udp_sock = UdpSocket::bind(ephemeral_bind_addr_for(target_addr))
        .await
        .std_context("failed to bind ephemeral local UDP socket")?;
    udp_sock
        .connect(target_addr)
        .await
        .std_context(format!("failed to connect local UDP socket to {target_addr}"))?;
    let local_port = udp_sock.local_addr().map_or(0, |a| a.port());
    tracing::info!("opened UDP session for {remote_id} (local port {local_port} -> {target_addr})");

    let udp_sock = Arc::new(udp_sock);
    let start = Instant::now();
    let last_activity_ms = Arc::new(AtomicU64::new(0));
    let session_token = shutdown.child_token();

    let quic_to_udp = {
        let conn = connection.clone();
        let udp_sock = udp_sock.clone();
        let last_activity_ms = last_activity_ms.clone();
        let token = session_token.clone();
        tokio::spawn(async move {
            loop {
                let dgram = tokio::select! {
                    _ = token.cancelled() => break,
                    res = conn.read_datagram() => res,
                };
                match dgram {
                    Ok(data) => {
                        last_activity_ms.store(elapsed_ms(start), Ordering::Relaxed);
                        if let Err(err) = udp_sock.send(&data).await {
                            if !is_transient_udp_error(&err) {
                                tracing::debug!(
                                    "error forwarding QUIC datagram to {target_addr}: {err}"
                                );
                            }
                        }
                    }
                    Err(err) => {
                        tracing::debug!("UDP QUIC reader closed for {remote_id}: {err}");
                        token.cancel();
                        break;
                    }
                }
            }
        })
    };

    let udp_to_quic = {
        let conn = connection.clone();
        let udp_sock = udp_sock.clone();
        let last_activity_ms = last_activity_ms.clone();
        let token = session_token.clone();
        tokio::spawn(async move {
            let mut buf = vec![0u8; UDP_RECV_BUF_SIZE];
            loop {
                let recv_res = tokio::select! {
                    _ = token.cancelled() => break,
                    res = udp_sock.recv(&mut buf) => res,
                };
                match recv_res {
                    Ok(n) => {
                        last_activity_ms.store(elapsed_ms(start), Ordering::Relaxed);
                        if !try_send_datagram(&conn, &buf[..n]) {
                            token.cancel();
                            break;
                        }
                    }
                    Err(err) if is_transient_udp_error(&err) => continue,
                    Err(err) => {
                        tracing::warn!("local UDP recv failed for {remote_id}: {err}");
                        token.cancel();
                        break;
                    }
                }
            }
        })
    };

    let idle_ms = u64::try_from(idle_timeout.as_millis()).unwrap_or(u64::MAX);
    let check_period = idle_timeout.clamp(Duration::from_millis(250), Duration::from_secs(5));
    let mut ticker = tokio::time::interval(check_period);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        tokio::select! {
            _ = session_token.cancelled() => break,
            _ = ticker.tick() => {
                let now_ms = elapsed_ms(start);
                let last_ms = last_activity_ms.load(Ordering::Relaxed);
                if now_ms.saturating_sub(last_ms) >= idle_ms {
                    tracing::info!(
                        "closing idle UDP session for {remote_id} (port {local_port} idle >= {idle_timeout:?})"
                    );
                    session_token.cancel();
                    connection.close(0u8.into(), b"udp idle timeout");
                    break;
                }
            }
        }
    }

    let _ = quic_to_udp.await;
    let _ = udp_to_quic.await;
    Ok(())
}

struct ExtraSessionGuard {
    map: Arc<Mutex<HashMap<SocketAddr, mpsc::Sender<Bytes>>>>,
    peer: SocketAddr,
}

impl Drop for ExtraSessionGuard {
    fn drop(&mut self) {
        let mut map = self
            .map
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        map.remove(&self.peer);
    }
}

struct ExtraUdpSession {
    endpoint: Endpoint,
    remote_addr: EndpointAddr,
    alpn: Vec<u8>,
    local_udp: Arc<UdpSocket>,
    peer_src: SocketAddr,
    rx: mpsc::Receiver<Bytes>,
    extra_sessions: Arc<Mutex<HashMap<SocketAddr, mpsc::Sender<Bytes>>>>,
    idle_timeout: Duration,
    tracker: PeerTracker,
    shutdown: CancellationToken,
}

async fn run_extra_udp_session(session: ExtraUdpSession) {
    let ExtraUdpSession {
        endpoint,
        remote_addr,
        alpn,
        local_udp,
        peer_src,
        mut rx,
        extra_sessions,
        idle_timeout,
        tracker,
        shutdown,
    } = session;
    let _cleanup = ExtraSessionGuard {
        map: extra_sessions,
        peer: peer_src,
    };

    let conn = tokio::select! {
        _ = shutdown.cancelled() => return,
        res = endpoint.connect(remote_addr, &alpn) => match res {
            Ok(c) => c,
            Err(err) => {
                tracing::debug!("extra UDP session connect failed for {peer_src}: {err}");
                return;
            }
        }
    };
    let _guard = tracker.register(conn.clone());

    let idle_sleep = tokio::time::sleep(idle_timeout);
    tokio::pin!(idle_sleep);

    loop {
        tokio::select! {
            _ = shutdown.cancelled() => {
                conn.close(0u8.into(), b"shutdown");
                break;
            }
            _ = &mut idle_sleep => {
                tracing::debug!(
                    "extra local UDP session {peer_src} expired after {idle_timeout:?}"
                );
                conn.close(0u8.into(), b"udp idle timeout");
                break;
            }
            maybe_pkt = rx.recv() => {
                let Some(pkt) = maybe_pkt else {
                    break;
                };
                idle_sleep.as_mut().reset(tokio::time::Instant::now() + idle_timeout);
                if !try_send_datagram(&conn, &pkt) {
                    break;
                }
            }
            dgram_res = conn.read_datagram() => {
                match dgram_res {
                    Ok(dgram) => {
                        idle_sleep.as_mut().reset(tokio::time::Instant::now() + idle_timeout);
                        if let Err(err) = local_udp.send_to(&dgram, peer_src).await {
                            if !is_transient_udp_error(&err) {
                                tracing::debug!("error writing UDP reply to {peer_src}: {err}");
                            }
                        }
                    }
                    Err(err) => {
                        tracing::debug!("extra UDP session {peer_src} closed: {err}");
                        break;
                    }
                }
            }
        }
    }
}

/// Client-side UDP bridge: binds `local_bind`, forwards incoming datagrams over QUIC datagrams,
/// writes returned QUIC datagrams back to the local client socket, and automatically reconnects
/// with exponential backoff on connection drops or network switches.
#[allow(clippy::too_many_arguments)]
pub async fn run_udp_connector(
    endpoint: Endpoint,
    remote_addr: EndpointAddr,
    local_bind: SocketAddr,
    alpn: Vec<u8>,
    idle_timeout: Duration,
    tracker: PeerTracker,
    emitter: JsonEmitter,
    shutdown: CancellationToken,
) -> Result<()> {
    let idle_timeout = sanitize_idle_timeout(idle_timeout);
    let local_udp = Arc::new(
        UdpSocket::bind(local_bind)
            .await
            .std_context(format!("error binding UDP socket to {local_bind}"))?,
    );
    tracing::info!("UDP listening on {local_bind}");

    let (primary_conn_tx, primary_conn_rx) = watch::channel::<Option<Connection>>(None);
    let primary_peer: Arc<Mutex<Option<(SocketAddr, Instant)>>> = Arc::new(Mutex::new(None));
    let extra_sessions: Arc<Mutex<HashMap<SocketAddr, mpsc::Sender<Bytes>>>> =
        Arc::new(Mutex::new(HashMap::new()));

    let supervisor = {
        let endpoint = endpoint.clone();
        let remote_addr = remote_addr.clone();
        let alpn = alpn.clone();
        let local_udp = local_udp.clone();
        let primary_peer = primary_peer.clone();
        let tracker = tracker.clone();
        let shutdown = shutdown.clone();
        tokio::spawn(async move {
            let mut backoff = INITIAL_BACKOFF;
            let mut attempt: u32 = 0;

            while !shutdown.is_cancelled() {
                let connect_res = tokio::select! {
                    _ = shutdown.cancelled() => break,
                    res = endpoint.connect(remote_addr.clone(), &alpn) => res,
                };

                match connect_res {
                    Ok(conn) => {
                        attempt = 0;
                        backoff = INITIAL_BACKOFF;
                        tracing::info!("UDP tunnel connected to {}", remote_addr.id);
                        let _guard = tracker.register(conn.clone());
                        let _ = primary_conn_tx.send(Some(conn.clone()));

                        let reason = loop {
                            let dgram = tokio::select! {
                                _ = shutdown.cancelled() => {
                                    conn.close(0u8.into(), b"shutdown");
                                    break String::from("shutdown");
                                }
                                res = conn.read_datagram() => res,
                            };
                            match dgram {
                                Ok(data) => {
                                    let target = {
                                        let mut guard = primary_peer
                                            .lock()
                                            .unwrap_or_else(|poisoned| poisoned.into_inner());
                                        if let Some((addr, ref mut last_seen)) = *guard {
                                            *last_seen = Instant::now();
                                            Some(addr)
                                        } else {
                                            None
                                        }
                                    };
                                    if let Some(client_addr) = target {
                                        if let Err(err) =
                                            local_udp.send_to(&data, client_addr).await
                                        {
                                            if !is_transient_udp_error(&err) {
                                                tracing::debug!(
                                                    "error forwarding UDP reply to {client_addr}: {err}"
                                                );
                                            }
                                        }
                                    }
                                }
                                Err(err) => break err.to_string(),
                            }
                        };

                        let _ = primary_conn_tx.send(None);
                        drop(_guard);

                        if shutdown.is_cancelled() {
                            break;
                        }
                        tracing::warn!("UDP tunnel connection lost ({reason}); reconnecting");
                        emitter.emit_reconnecting(
                            "udp",
                            1,
                            u64::try_from(backoff.as_millis()).unwrap_or(u64::MAX),
                            &reason,
                        );
                        tokio::select! {
                            _ = shutdown.cancelled() => break,
                            _ = tokio::time::sleep(backoff) => {}
                        }
                    }
                    Err(err) => {
                        attempt = attempt.saturating_add(1);
                        let reason = err.to_string();
                        tracing::warn!(
                            "UDP tunnel connect attempt {attempt} failed: {reason}; retrying in {backoff:?}"
                        );
                        emitter.emit_reconnecting(
                            "udp",
                            attempt,
                            u64::try_from(backoff.as_millis()).unwrap_or(u64::MAX),
                            &reason,
                        );
                        tokio::select! {
                            _ = shutdown.cancelled() => break,
                            _ = tokio::time::sleep(backoff) => {}
                        }
                        backoff = next_backoff(backoff);
                    }
                }
            }
        })
    };

    let mut buf = vec![0u8; UDP_RECV_BUF_SIZE];
    loop {
        let recv_res = tokio::select! {
            _ = shutdown.cancelled() => break,
            res = local_udp.recv_from(&mut buf) => res,
        };
        let (n, src) = match recv_res {
            Ok(pair) => pair,
            Err(err) if is_transient_udp_error(&err) => continue,
            Err(err) => {
                tracing::warn!("local UDP recv_from error: {err}");
                break;
            }
        };

        let use_primary = {
            let mut guard = primary_peer
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            match *guard {
                None => {
                    *guard = Some((src, Instant::now()));
                    true
                }
                Some((addr, ref mut last_seen)) if addr == src => {
                    *last_seen = Instant::now();
                    true
                }
                Some((_, last_seen)) if last_seen.elapsed() >= idle_timeout => {
                    *guard = Some((src, Instant::now()));
                    true
                }
                Some(_) => false,
            }
        };

        if use_primary {
            let conn = primary_conn_rx.borrow().clone();
            if let Some(conn) = conn {
                if conn.close_reason().is_none() {
                    let _ = try_send_datagram(&conn, &buf[..n]);
                }
            }
            continue;
        }

        // Concurrent local UDP source port (e.g. second local player or server-list ping):
        // route through a dedicated QUIC connection so the host assigns a separate RakNet port.
        let payload = Bytes::copy_from_slice(&buf[..n]);
        let maybe_spawn = {
            let mut map = extra_sessions
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some(tx) = map.get(&src) {
                match enqueue_datagram(tx, payload) {
                    EnqueueOutcome::Sent => None,
                    EnqueueOutcome::DroppedFull => {
                        tracing::debug!("dropping extra UDP packet for {src}: queue full");
                        None
                    }
                    EnqueueOutcome::Closed(payload) => {
                        let (tx, rx) = mpsc::channel(EXTRA_SESSION_QUEUE_CAP);
                        let _ = enqueue_datagram(&tx, payload);
                        map.insert(src, tx);
                        Some(rx)
                    }
                }
            } else {
                let (tx, rx) = mpsc::channel(EXTRA_SESSION_QUEUE_CAP);
                let _ = enqueue_datagram(&tx, payload);
                map.insert(src, tx);
                Some(rx)
            }
        };

        if let Some(rx) = maybe_spawn {
            tokio::spawn(run_extra_udp_session(ExtraUdpSession {
                endpoint: endpoint.clone(),
                remote_addr: remote_addr.clone(),
                alpn: alpn.clone(),
                local_udp: local_udp.clone(),
                peer_src: src,
                rx,
                extra_sessions: extra_sessions.clone(),
                idle_timeout,
                tracker: tracker.clone(),
                shutdown: shutdown.clone(),
            }));
        }
    }

    let _ = supervisor.await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_udp_addr_prefers_ipv4_for_localhost() {
        let addr = resolve_udp_addr("localhost:19132").expect("localhost should resolve");
        assert!(addr.is_ipv4());
        assert_eq!(addr.port(), 19132);
    }

    #[test]
    fn resolve_udp_addr_preserves_literal_ipv6() {
        let addr = resolve_udp_addr("[::1]:19132").expect("literal IPv6 should parse");
        assert!(addr.is_ipv6());
        assert_eq!(addr.port(), 19132);
    }

    #[test]
    fn ephemeral_bind_matches_target_family() {
        let v4: SocketAddr = "127.0.0.1:19132".parse().unwrap();
        let v6: SocketAddr = "[::1]:19132".parse().unwrap();
        assert_eq!(
            ephemeral_bind_addr_for(v4),
            "0.0.0.0:0".parse::<SocketAddr>().unwrap()
        );
        assert_eq!(
            ephemeral_bind_addr_for(v6),
            "[::]:0".parse::<SocketAddr>().unwrap()
        );
    }

    #[test]
    fn check_datagram_size_handles_boundary_oversized_and_unsupported() {
        assert_eq!(check_datagram_size(0, Some(1200)), DatagramSizeCheck::Allowed);
        assert_eq!(
            check_datagram_size(1200, Some(1200)),
            DatagramSizeCheck::Allowed
        );
        assert_eq!(
            check_datagram_size(1201, Some(1200)),
            DatagramSizeCheck::Oversized {
                len: 1201,
                max: 1200,
            }
        );
        assert_eq!(
            check_datagram_size(100, None),
            DatagramSizeCheck::Unsupported
        );
    }

    #[test]
    fn enqueue_datagram_drops_on_full_and_returns_payload_when_closed() {
        let (tx, rx) = mpsc::channel(2);
        assert_eq!(
            enqueue_datagram(&tx, Bytes::from_static(b"a")),
            EnqueueOutcome::Sent
        );
        assert_eq!(
            enqueue_datagram(&tx, Bytes::from_static(b"b")),
            EnqueueOutcome::Sent
        );
        assert_eq!(
            enqueue_datagram(&tx, Bytes::from_static(b"c")),
            EnqueueOutcome::DroppedFull
        );
        drop(rx);
        assert_eq!(
            enqueue_datagram(&tx, Bytes::from_static(b"d")),
            EnqueueOutcome::Closed(Bytes::from_static(b"d"))
        );
    }
}
