// Copyright (c) n0-computer/dumbpipe contributors (MIT OR Apache-2.0).
// SekaiLab / D-Pipe additions (ALPN_TCP, ALPN_UDP) are licensed under GPL-3.0-only.

/// The ALPN for dumbpipe.
///
/// It is basically just passing data through 1:1, except that the connecting
/// side will send a fixed size handshake to make sure the stream is created.
pub const ALPN: &[u8] = b"DUMBPIPEV0";

/// ALPN for SekaiLab TCP (e.g. Minecraft Java) tunneling on a shared endpoint.
pub const ALPN_TCP: &[u8] = b"sekailab/tcp/1";

/// ALPN for SekaiLab UDP (e.g. Minecraft Bedrock / Geyser RakNet) datagram tunneling.
pub const ALPN_UDP: &[u8] = b"sekailab/udp/1";

/// The handshake to send when connecting.
///
/// The side that calls open_bi() first must send this handshake, the side that
/// calls accept_bi() must consume it.
pub const HANDSHAKE: [u8; 5] = *b"hello";

pub use iroh_tickets::endpoint::EndpointTicket;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alpn_constants_are_distinct() {
        assert_eq!(ALPN, b"DUMBPIPEV0");
        assert_eq!(ALPN_TCP, b"sekailab/tcp/1");
        assert_eq!(ALPN_UDP, b"sekailab/udp/1");
        assert_ne!(ALPN_TCP, ALPN_UDP);
        assert_ne!(ALPN, ALPN_TCP);
        assert_eq!(&HANDSHAKE, b"hello");
    }
}
