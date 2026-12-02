// SPDX-License-Identifier: GPL-3.0-only

//! Newline-delimited JSON status reporting and active peer path tracking.

use std::{
    collections::{HashMap, HashSet},
    fmt::Write as _,
    io::{self, Write as _},
    sync::{Arc, Mutex},
    time::Duration,
};

use iroh::{endpoint::Connection, EndpointId};
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;

static STDOUT_LOCK: Mutex<()> = Mutex::new(());

/// Escapes a string according to RFC 8259 JSON rules.
pub fn json_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

pub fn format_ticket(ticket: &str, endpoint_id: &str, short_ticket: Option<&str>) -> String {
    let mut out = format!(
        "{{\"type\":\"ticket\",\"ticket\":\"{}\",\"endpoint_id\":\"{}\"",
        json_escape(ticket),
        json_escape(endpoint_id),
    );
    if let Some(short) = short_ticket {
        let _ = write!(out, ",\"short_ticket\":\"{}\"", json_escape(short));
    }
    out.push('}');
    out
}

pub fn format_listening(tcp: Option<&str>, udp: Option<&str>) -> String {
    let mut out = String::from("{\"type\":\"listening\"");
    if let Some(addr) = tcp {
        let _ = write!(out, ",\"tcp\":\"{}\"", json_escape(addr));
    }
    if let Some(addr) = udp {
        let _ = write!(out, ",\"udp\":\"{}\"", json_escape(addr));
    }
    out.push('}');
    out
}

pub fn format_status(mode: &str, peers: usize, rtt_ms: Option<u64>) -> String {
    match rtt_ms {
        Some(rtt) => format!(
            "{{\"type\":\"status\",\"mode\":\"{}\",\"peers\":{},\"rtt_ms\":{}}}",
            json_escape(mode),
            peers,
            rtt,
        ),
        None => format!(
            "{{\"type\":\"status\",\"mode\":\"{}\",\"peers\":{},\"rtt_ms\":null}}",
            json_escape(mode),
            peers,
        ),
    }
}

pub fn format_reconnecting(protocol: &str, attempt: u32, backoff_ms: u64, reason: &str) -> String {
    format!(
        "{{\"type\":\"reconnecting\",\"protocol\":\"{}\",\"attempt\":{},\"backoff_ms\":{},\"reason\":\"{}\"}}",
        json_escape(protocol),
        attempt,
        backoff_ms,
        json_escape(reason),
    )
}

pub fn format_error(message: &str) -> String {
    format!(
        "{{\"type\":\"error\",\"message\":\"{}\"}}",
        json_escape(message),
    )
}

/// Emits newline-delimited JSON events to `stdout` when `--json` is enabled.
#[derive(Clone, Copy, Debug)]
pub struct JsonEmitter {
    enabled: bool,
}

impl JsonEmitter {
    pub fn new(enabled: bool) -> Self {
        Self { enabled }
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    fn emit_line(&self, line: &str) {
        if !self.enabled {
            return;
        }
        let _guard = STDOUT_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut stdout = io::stdout().lock();
        let _ = writeln!(stdout, "{line}");
        let _ = stdout.flush();
    }

    pub fn emit_ticket(&self, ticket: &str, endpoint_id: &str, short_ticket: Option<&str>) {
        if self.enabled {
            self.emit_line(&format_ticket(ticket, endpoint_id, short_ticket));
        }
    }

    pub fn emit_listening(&self, tcp: Option<&str>, udp: Option<&str>) {
        if self.enabled {
            self.emit_line(&format_listening(tcp, udp));
        }
    }

    pub fn emit_status(&self, mode: &str, peers: usize, rtt_ms: Option<u64>) {
        if self.enabled {
            self.emit_line(&format_status(mode, peers, rtt_ms));
        }
    }

    pub fn emit_reconnecting(&self, protocol: &str, attempt: u32, backoff_ms: u64, reason: &str) {
        if self.enabled {
            self.emit_line(&format_reconnecting(protocol, attempt, backoff_ms, reason));
        }
    }

    pub fn emit_error(&self, message: &str) {
        if self.enabled {
            self.emit_line(&format_error(message));
        }
    }
}

/// Snapshot of active peer connectivity and latency.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusSnapshot {
    pub mode: &'static str,
    pub peers: usize,
    pub rtt_ms: Option<u64>,
}

/// Tracks active Iroh QUIC connections to report peer count, transport mode, and RTT.
#[derive(Clone, Default)]
pub struct PeerTracker {
    inner: Arc<Mutex<HashMap<usize, Connection>>>,
    notify: Arc<Notify>,
}

/// RAII guard that unregisters a connection from [`PeerTracker`] on drop.
pub struct ConnectionGuard {
    tracker: PeerTracker,
    stable_id: usize,
}

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        {
            let mut map = self
                .tracker
                .inner
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            map.remove(&self.stable_id);
        }
        self.tracker.notify.notify_one();
    }
}

impl PeerTracker {
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers an active connection and returns a guard that removes it when dropped.
    pub fn register(&self, conn: Connection) -> ConnectionGuard {
        let stable_id = conn.stable_id();
        {
            let mut map = self
                .inner
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            map.insert(stable_id, conn);
        }
        self.notify.notify_one();
        ConnectionGuard {
            tracker: self.clone(),
            stable_id,
        }
    }

    /// Computes current connection mode (`direct` / `relay` / `mixed` / `idle`), peer count, and RTT.
    pub fn snapshot(&self) -> StatusSnapshot {
        let conns: Vec<Connection> = {
            let mut map = self
                .inner
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            map.retain(|_, conn| conn.close_reason().is_none());
            map.values().cloned().collect()
        };

        let mut unique_peers: HashSet<EndpointId> = HashSet::new();
        let mut has_direct = false;
        let mut has_relay = false;
        let mut total_rtt_ms: u64 = 0;
        let mut rtt_count: u64 = 0;

        for conn in &conns {
            unique_peers.insert(conn.remote_id());
            let paths = conn.paths();
            let active_path = paths
                .iter()
                .find(|path| path.is_selected())
                .or_else(|| paths.iter().next());
            if let Some(path) = active_path {
                if path.is_ip() {
                    has_direct = true;
                } else if path.is_relay() {
                    has_relay = true;
                }
                let rtt_ms = u64::try_from(path.rtt().as_millis()).unwrap_or(u64::MAX);
                total_rtt_ms = total_rtt_ms.saturating_add(rtt_ms);
                rtt_count += 1;
            }
        }

        let peers = unique_peers.len();
        let mode = if peers == 0 {
            "idle"
        } else if has_direct && has_relay {
            "mixed"
        } else if has_direct {
            "direct"
        } else if has_relay {
            "relay"
        } else {
            "connecting"
        };

        StatusSnapshot {
            mode,
            peers,
            rtt_ms: total_rtt_ms.checked_div(rtt_count),
        }
    }

    /// Spawns a background reporter that emits periodic and state-change JSON status lines.
    pub fn spawn_status_reporter(
        &self,
        emitter: JsonEmitter,
        shutdown: CancellationToken,
    ) -> tokio::task::JoinHandle<()> {
        if !emitter.is_enabled() {
            return tokio::spawn(async {});
        }
        let tracker = self.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(2));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    _ = shutdown.cancelled() => break,
                    _ = interval.tick() => {
                        let snap = tracker.snapshot();
                        emitter.emit_status(snap.mode, snap.peers, snap.rtt_ms);
                    }
                    _ = tracker.notify.notified() => {
                        let snap = tracker.snapshot();
                        emitter.emit_status(snap.mode, snap.peers, snap.rtt_ms);
                    }
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_escape_handles_special_and_control_chars() {
        assert_eq!(
            json_escape("a\"b\\c\nd\te\x00"),
            "a\\\"b\\\\c\\nd\\te\\u0000"
        );
        assert_eq!(json_escape("bağlantı"), "bağlantı");
    }

    #[test]
    fn formatters_produce_expected_ndjson() {
        assert_eq!(
            format_ticket("endpoint123", "id456", None),
            "{\"type\":\"ticket\",\"ticket\":\"endpoint123\",\"endpoint_id\":\"id456\"}"
        );
        assert_eq!(
            format_ticket("endpoint123", "id456", Some("short789")),
            "{\"type\":\"ticket\",\"ticket\":\"endpoint123\",\"endpoint_id\":\"id456\",\"short_ticket\":\"short789\"}"
        );
        assert_eq!(
            format_listening(Some("127.0.0.1:25565"), Some("127.0.0.1:19132")),
            "{\"type\":\"listening\",\"tcp\":\"127.0.0.1:25565\",\"udp\":\"127.0.0.1:19132\"}"
        );
        assert_eq!(
            format_status("direct", 2, Some(24)),
            "{\"type\":\"status\",\"mode\":\"direct\",\"peers\":2,\"rtt_ms\":24}"
        );
        assert_eq!(
            format_status("idle", 0, None),
            "{\"type\":\"status\",\"mode\":\"idle\",\"peers\":0,\"rtt_ms\":null}"
        );
        assert_eq!(
            format_reconnecting("udp", 2, 1000, "timeout\nretry"),
            "{\"type\":\"reconnecting\",\"protocol\":\"udp\",\"attempt\":2,\"backoff_ms\":1000,\"reason\":\"timeout\\nretry\"}"
        );
    }
}
