// Copyright (c) n0-computer/dumbpipe contributors (MIT OR Apache-2.0) for stream copy primitives.
// SPDX-License-Identifier: GPL-3.0-only (SekaiLab TCP_NODELAY, multi-stream, and auto-reconnect additions).

//! Low-latency TCP stream forwarding (`TCP_NODELAY`) and auto-reconnecting connector.

use std::{io, net::SocketAddr, sync::Arc, time::Duration};

use iroh::{endpoint::Connection, Endpoint, EndpointAddr, EndpointId};
use n0_error::{bail_any, ensure_any, Result, StdResultExt};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::{TcpListener, TcpStream},
    sync::{watch, Notify},
    time::timeout,
};
use tokio_util::sync::CancellationToken;

use crate::status::{JsonEmitter, PeerTracker};

const INITIAL_BACKOFF: Duration = Duration::from_millis(500);
const MAX_BACKOFF: Duration = Duration::from_secs(5);
const CONNECT_WAIT_TIMEOUT: Duration = Duration::from_secs(10);
const RECONNECT_RETRY_TIMEOUT: Duration = Duration::from_secs(5);

/// Doubles the reconnect delay up to [`MAX_BACKOFF`].
pub fn next_backoff(current: Duration) -> Duration {
    current.saturating_mul(2).min(MAX_BACKOFF)
}

/// Disables Nagle's algorithm (`TCP_NODELAY`) to minimize packet latency for Minecraft Java.
pub fn configure_tcp_stream(stream: &TcpStream) {
    if let Err(err) = stream.set_nodelay(true) {
        tracing::warn!("failed to enable TCP_NODELAY: {err}");
    }
}

fn cancel_token<T>(token: CancellationToken) -> impl Fn(T) -> T {
    move |x| {
        token.cancel();
        x
    }
}

/// Copy from a reader to a noq stream.
///
/// Will send a reset to the other side if the operation is cancelled, and fail
/// with an error.
///
/// Returns the number of bytes copied in case of success.
pub async fn copy_to_noq(
    mut from: impl AsyncRead + Unpin,
    mut send: noq::SendStream,
    token: CancellationToken,
) -> io::Result<u64> {
    tracing::trace!("copying to noq");
    tokio::select! {
        res = tokio::io::copy(&mut from, &mut send) => {
            let size = res?;
            send.finish()?;
            // Wait for the remote to acknowledge it has received all of the data.
            // Closing the endpoint too soon after `finish` may otherwise drop data still in flight.
            send.stopped().await.map_err(io::Error::other)?;
            Ok(size)
        }
        _ = token.cancelled() => {
            // send a reset to the other side immediately
            send.reset(0u8.into()).ok();
            Err(io::Error::other("cancelled"))
        }
    }
}

/// Copy from a noq stream to a writer.
///
/// Will send stop to the other side if the operation is cancelled, and fail
/// with an error.
///
/// Returns the number of bytes copied in case of success.
pub async fn copy_from_noq(
    mut recv: noq::RecvStream,
    mut to: impl AsyncWrite + Unpin,
    token: CancellationToken,
) -> io::Result<u64> {
    tokio::select! {
        res = tokio::io::copy(&mut recv, &mut to) => {
            Ok(res?)
        }
        _ = token.cancelled() => {
            recv.stop(0u8.into()).ok();
            Err(io::Error::other("cancelled"))
        }
    }
}

/// Bidirectionally forward data from a noq stream and an arbitrary tokio
/// reader/writer pair, aborting both sides when either one forwarder is done
/// or when `shutdown` is cancelled.
pub async fn forward_bidi(
    from1: impl AsyncRead + Send + Sync + Unpin + 'static,
    to1: impl AsyncWrite + Send + Sync + Unpin + 'static,
    from2: noq::RecvStream,
    to2: noq::SendStream,
    shutdown: CancellationToken,
) -> Result<()> {
    let token1 = shutdown.child_token();
    let token2 = token1.clone();
    let forward_from_local = tokio::spawn(async move {
        copy_to_noq(from1, to2, token1.clone())
            .await
            .map_err(cancel_token(token1))
    });
    let forward_to_local = tokio::spawn(async move {
        copy_from_noq(from2, to1, token2.clone())
            .await
            .map_err(cancel_token(token2))
    });
    forward_to_local.await.anyerr()?.anyerr()?;
    forward_from_local.await.anyerr()?.anyerr()?;
    Ok(())
}

/// Handles an accepted QUIC connection by forwarding each incoming bidi stream to `addrs`.
///
/// Supports both persistent multi-stream D-Pipe clients and single-stream legacy dumbpipe clients.
pub async fn handle_tcp_connection(
    connection: Connection,
    addrs: Vec<SocketAddr>,
    handshake: bool,
    tracker: PeerTracker,
    shutdown: CancellationToken,
) -> Result<()> {
    let _guard = tracker.register(connection.clone());
    let remote_id = connection.remote_id();
    tracing::info!("got TCP tunnel connection from {remote_id}");

    loop {
        let stream = tokio::select! {
            _ = shutdown.cancelled() => break,
            res = connection.accept_bi() => res,
        };
        let (send, recv) = match stream {
            Ok(pair) => pair,
            Err(cause) => {
                tracing::debug!("TCP tunnel connection from {remote_id} closed: {cause}");
                break;
            }
        };
        let addrs = addrs.clone();
        let stream_shutdown = shutdown.child_token();
        tokio::spawn(async move {
            if let Err(err) =
                handle_tcp_stream(send, recv, addrs, handshake, stream_shutdown).await
            {
                tracing::warn!("error handling TCP stream from {remote_id}: {err}");
            }
        });
    }
    Ok(())
}

async fn handle_tcp_stream(
    send: noq::SendStream,
    mut recv: noq::RecvStream,
    addrs: Vec<SocketAddr>,
    handshake: bool,
    shutdown: CancellationToken,
) -> Result<()> {
    if handshake {
        let mut buf = [0u8; d_pipe::HANDSHAKE.len()];
        recv.read_exact(&mut buf).await.anyerr()?;
        ensure_any!(buf == d_pipe::HANDSHAKE, "invalid handshake");
    }
    let tcp_stream = TcpStream::connect(addrs.as_slice())
        .await
        .std_context(format!("error connecting to {addrs:?}"))?;
    configure_tcp_stream(&tcp_stream);
    let (read, write) = tcp_stream.into_split();
    forward_bidi(read, write, recv, send, shutdown).await
}

async fn acquire_connection(
    conn_rx: &mut watch::Receiver<Option<Connection>>,
    shutdown: &CancellationToken,
    wait_limit: Duration,
) -> Result<Connection> {
    let wait_fut = conn_rx.wait_for(|opt| {
        opt.as_ref()
            .is_some_and(|conn| conn.close_reason().is_none())
    });
    tokio::select! {
        _ = shutdown.cancelled() => bail_any!("cancelled while waiting for tunnel connection"),
        res = timeout(wait_limit, wait_fut) => {
            let guard = res
                .std_context("timed out waiting for tunnel connection")?
                .std_context("tunnel supervisor stopped")?;
            guard
                .clone()
                .ok_or_else(|| n0_error::anyerr!("missing active connection"))
        }
    }
}

async fn handle_local_tcp_accept(
    tcp_stream: TcpStream,
    remote_id: EndpointId,
    handshake: bool,
    conn_tx: Arc<watch::Sender<Option<Connection>>>,
    mut conn_rx: watch::Receiver<Option<Connection>>,
    force_reconnect: Arc<Notify>,
    shutdown: CancellationToken,
) -> Result<()> {
    let conn = acquire_connection(&mut conn_rx, &shutdown, CONNECT_WAIT_TIMEOUT).await?;
    let (mut endpoint_send, endpoint_recv) = match conn.open_bi().await {
        Ok(pair) => pair,
        Err(first_err) => {
            tracing::debug!(
                "open_bi failed on active connection ({first_err}); triggering reconnect"
            );
            let dead_id = conn.stable_id();
            conn_tx.send_if_modified(|slot| {
                if slot.as_ref().is_some_and(|cur| cur.stable_id() == dead_id) {
                    *slot = None;
                    true
                } else {
                    false
                }
            });
            force_reconnect.notify_one();
            let fresh =
                acquire_connection(&mut conn_rx, &shutdown, RECONNECT_RETRY_TIMEOUT).await?;
            fresh
                .open_bi()
                .await
                .std_context(format!("error opening bidi stream to {remote_id}"))?
        }
    };

    if handshake {
        endpoint_send
            .write_all(&d_pipe::HANDSHAKE)
            .await
            .anyerr()?;
    }

    let (tcp_recv, tcp_send) = tcp_stream.into_split();
    forward_bidi(tcp_recv, tcp_send, endpoint_recv, endpoint_send, shutdown).await
}

/// Listens on `local_addrs` and forwards accepted TCP streams over a persistent,
/// auto-reconnecting Iroh QUIC connection.
#[allow(clippy::too_many_arguments)]
pub async fn run_tcp_connector(
    endpoint: Endpoint,
    remote_addr: EndpointAddr,
    local_addrs: Vec<SocketAddr>,
    alpn: Vec<u8>,
    handshake: bool,
    tracker: PeerTracker,
    emitter: JsonEmitter,
    shutdown: CancellationToken,
) -> Result<()> {
    let tcp_listener = TcpListener::bind(local_addrs.as_slice())
        .await
        .std_context(format!("error binding TCP socket to {local_addrs:?}"))?;
    let bound_addr = tcp_listener
        .local_addr()
        .map_or_else(|_| format!("{local_addrs:?}"), |a| a.to_string());
    tracing::info!("TCP listening on {bound_addr}");

    let (conn_tx, conn_rx) = watch::channel::<Option<Connection>>(None);
    let conn_tx = Arc::new(conn_tx);
    let force_reconnect = Arc::new(Notify::new());

    let supervisor = {
        let endpoint = endpoint.clone();
        let remote_addr = remote_addr.clone();
        let alpn = alpn.clone();
        let tracker = tracker.clone();
        let conn_tx = conn_tx.clone();
        let force_reconnect = force_reconnect.clone();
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
                        tracing::info!("TCP tunnel connected to {}", remote_addr.id);
                        let _guard = tracker.register(conn.clone());
                        let _ = conn_tx.send(Some(conn.clone()));

                        let reason = tokio::select! {
                            _ = shutdown.cancelled() => {
                                let _ = conn_tx.send(None);
                                break;
                            }
                            err = conn.closed() => err.to_string(),
                            _ = force_reconnect.notified() => {
                                conn.close(0u8.into(), b"reconnect requested");
                                "reconnect requested".to_string()
                            }
                        };

                        let closed_id = conn.stable_id();
                        conn_tx.send_if_modified(|slot| {
                            if slot
                                .as_ref()
                                .is_some_and(|cur| cur.stable_id() == closed_id)
                            {
                                *slot = None;
                                true
                            } else {
                                false
                            }
                        });
                        drop(_guard);

                        if shutdown.is_cancelled() {
                            break;
                        }
                        tracing::warn!("TCP tunnel connection lost ({reason}); reconnecting");
                        emitter.emit_reconnecting(
                            "tcp",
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
                            "TCP tunnel connect attempt {attempt} failed: {reason}; retrying in {backoff:?}"
                        );
                        emitter.emit_reconnecting(
                            "tcp",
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

    loop {
        let next = tokio::select! {
            _ = shutdown.cancelled() => break,
            res = tcp_listener.accept() => res,
        };
        let (tcp_stream, tcp_addr) = match next {
            Ok(pair) => pair,
            Err(err) => {
                tracing::warn!("error accepting local TCP connection: {err}");
                continue;
            }
        };
        configure_tcp_stream(&tcp_stream);
        tracing::info!("got local TCP connection from {tcp_addr}");

        let conn_tx = conn_tx.clone();
        let conn_rx = conn_rx.clone();
        let force_reconnect = force_reconnect.clone();
        let shutdown = shutdown.clone();
        let remote_id = remote_addr.id;
        tokio::spawn(async move {
            if let Err(err) = handle_local_tcp_accept(
                tcp_stream,
                remote_id,
                handshake,
                conn_tx,
                conn_rx,
                force_reconnect,
                shutdown,
            )
            .await
            {
                tracing::warn!("error handling local TCP connection from {tcp_addr}: {err}");
            }
        });
    }

    let _ = supervisor.await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_doubles_and_caps() {
        let b1 = next_backoff(Duration::from_millis(500));
        assert_eq!(b1, Duration::from_secs(1));
        let b2 = next_backoff(b1);
        assert_eq!(b2, Duration::from_secs(2));
        let b3 = next_backoff(b2);
        assert_eq!(b3, Duration::from_secs(4));
        let b4 = next_backoff(b3);
        assert_eq!(b4, Duration::from_secs(5));
        assert_eq!(next_backoff(b4), Duration::from_secs(5));
    }

    #[tokio::test]
    async fn configure_tcp_stream_enables_nodelay() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("loopback listener should bind");
        let addr = listener.local_addr().expect("listener should have addr");

        let (client_res, accept_res) = tokio::join!(TcpStream::connect(addr), listener.accept());
        let outbound = client_res.expect("client connect should succeed");
        let (accepted, _) = accept_res.expect("server accept should succeed");

        configure_tcp_stream(&outbound);
        configure_tcp_stream(&accepted);

        assert!(outbound.nodelay().expect("outbound nodelay should be readable"));
        assert!(accepted.nodelay().expect("accepted nodelay should be readable"));
    }
}
