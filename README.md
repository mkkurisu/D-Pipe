# D-Pipe

A low-latency, single-ticket P2P TCP + UDP tunnel built for **SekaiLab_MC**, enabling Minecraft **Java Edition (TCP)**, **Bedrock Edition (UDP)**, and **Geyser Cross-Play (TCP + UDP)** servers to work reliably behind symmetric CGNAT using [iroh](https://crates.io/crates/iroh) QUIC streams and unreliable QUIC datagrams.

> **Upstream Attribution & Licensing**
>
> D-Pipe is a fork of [`n0-computer/dumbpipe`](https://github.com/n0-computer/dumbpipe) (`v0.40.2`, dual-licensed under **MIT OR Apache-2.0** by Rüdiger Klaehn and the n0 team).
> All original copyright notices, [`LICENSE-MIT`](./LICENSE-MIT), and [`LICENSE-APACHE`](./LICENSE-APACHE) are preserved intact.
> All D-Pipe additions and the combined distribution are licensed under **GNU GPLv3** ([`LICENSE`](./LICENSE)). See [`NOTICE`](./NOTICE) for full details.

---

## Key Features

- **Single-Ticket Multi-Protocol ALPN Routing (`listen-dual` / `connect-dual`)**:
  - Hosts a single `iroh` endpoint and generates a single `EndpointTicket` that routes traffic by ALPN:
    - `sekailab/tcp/1` (plus `DUMBPIPEV0` fallback for legacy clients) for TCP / Minecraft Java
    - `sekailab/udp/1` for UDP / Minecraft Bedrock & Geyser RakNet
  - Both `--tcp` and `--udp` are optional (require at least one), so one command handles Java-only, Bedrock-only, or Cross-Play servers.
- **QUIC Datagram UDP Bridge (`listen-udp` / `connect-udp`)**:
  - **Host side**: Opens an isolated local ephemeral UDP socket per connected peer so RakNet accurately distinguishes players by source port.
  - **Client side**: Bridges a local UDP listener over `send_datagram` / `read_datagram`, isolating concurrent local source ports as needed.
  - **Safety & Cleanup**: Checks `conn.max_datagram_size()` and drops oversized packets safely without panicking; automatically cleans up idle peer sockets (`--udp-idle-timeout`, default `60s`).
- **CGNAT Resilience & Minimum Latency**:
  - Configures QUIC `keep_alive_interval` (`5s`) and `max_idle_timeout` (`30s`) so CGNAT mappings stay alive without premature drops.
  - Enables `TCP_NODELAY` (`set_nodelay(true)`) on every local TCP socket to minimize Java ping/movement latency.
  - Client connectors (`connect-tcp`, `connect-udp`, `connect-dual`, `connect-unix`) keep running and automatically reconnect with exponential backoff (`500ms` to `5s`) on network switches (Wi-Fi/mobile) or transient drops.
- **Machine-Readable NDJSON Output (`--json`)**:
  - Global `--json` flag writes structured JSON lines to `stdout` (`ticket`, `listening`, `status`, `reconnecting`, `error`) while keeping diagnostic tracing on `stderr`.

---

## Minecraft Usage (SekaiLab_MC)

### 1. Geyser Cross-Play (Java TCP + Bedrock UDP via Single Ticket)

**Host (where Minecraft + Geyser are running):**

```bash
d-pipe listen-dual --tcp 127.0.0.1:25565 --udp 127.0.0.1:19132 --json
```

**Player / Client:**

```bash
d-pipe connect-dual <ticket> --tcp 127.0.0.1:25565 --udp 127.0.0.1:19132 --json
```

Players can then connect in Minecraft Java to `127.0.0.1:25565` and/or Minecraft Bedrock to `127.0.0.1:19132` using the same ticket.

### 2. Bedrock-Only (`listen-udp` / `connect-udp`)

**Host:**

```bash
d-pipe listen-udp --host 127.0.0.1:19132
```

**Client:**

```bash
d-pipe connect-udp --addr 127.0.0.1:19132 <ticket>
```

You can also use `listen-dual --udp 127.0.0.1:19132` and `connect-dual <ticket> --udp 127.0.0.1:19132` for Bedrock-only, or `--tcp` alone for Java-only.

Optional UDP idle cleanup timeout (default `60` seconds):

```bash
d-pipe listen-udp --host 127.0.0.1:19132 --udp-idle-timeout 90
```

---

## `--json` Output Schema (NDJSON)

When `--json` is passed (valid on all subcommands), D-Pipe prints one JSON object per line to `stdout`:

| Event `type` | Fields | Description |
| --- | --- | --- |
| `ticket` | `ticket` (string), `endpoint_id` (string), `short_ticket` (optional string) | Emitted once the endpoint ticket is generated (`listen*`, `generate-ticket`). |
| `listening` | `tcp` (optional string), `udp` (optional string) | Emitted when local forwarder/listener targets are active. |
| `status` | `mode` (`"idle"` \| `"direct"` \| `"relay"` \| `"mixed"` \| `"connecting"`), `peers` (number), `rtt_ms` (number \| `null`) | Emitted every 2 seconds and on peer connect/disconnect. |
| `reconnecting` | `protocol` (`"tcp"` \| `"udp"` \| `"stdio"` \| `"unix"`), `attempt` (number), `backoff_ms` (number), `reason` (string) | Emitted when a client tunnel drops or fails and retries with backoff. |
| `error` | `message` (string) | Emitted on fatal command failure before exiting with status code `1`. |

Example stream:

```json
{"type":"ticket","ticket":"endpoint...","endpoint_id":"...","short_ticket":"endpoint..."}
{"type":"listening","tcp":"127.0.0.1:25565","udp":"127.0.0.1:19132"}
{"type":"status","mode":"idle","peers":0,"rtt_ms":null}
{"type":"status","mode":"direct","peers":2,"rtt_ms":24}
{"type":"reconnecting","protocol":"udp","attempt":1,"backoff_ms":500,"reason":"connection lost"}
```

---

## Building from Source

Requires Rust `1.91` or newer:

```bash
cargo build --locked --release
```

Pre-built binaries for `x86_64-unknown-linux-gnu`, `x86_64-pc-windows-msvc`, `aarch64-apple-darwin`, `x86_64-apple-darwin`, and `aarch64-linux-android` are produced automatically via GitHub Actions (`.github/workflows/build.yml`).

---

## Original `dumbpipe` Examples

All original `dumbpipe` subcommands (`generate-ticket`, `listen`, `connect`, `listen-tcp`, `connect-tcp`, `listen-unix`, `connect-unix`) continue to work as upstream.

### Stream video using [ffmpeg / ffplay](https://ffmpeg.org/)

Sender side (Linux):

```bash
ffmpeg -f v4l2 -i /dev/video0 -r 30 -preset ultrafast -vcodec libx264 -tune zerolatency -f mpegts - | d-pipe listen
```

Receiver side:

```bash
d-pipe connect <ticket> | ffplay -f mpegts -fflags nobuffer -framedrop -
```

### Forward a TCP web server

Host:

```bash
d-pipe listen-tcp --host localhost:3000
```

Client:

```bash
d-pipe connect-tcp --addr 0.0.0.0:3001 <ticket>
```

### Forward a Unix Socket Application (Linux/macOS)

Host:

```bash
d-pipe listen-unix --socket-path /var/run/my-app.sock
```

Client:

```bash
d-pipe connect-unix --socket-path /tmp/client.sock <ticket>
```

### Custom ALPNs

```bash
echo request1.bin | d-pipe connect <ticket> --custom-alpn utf8:/iroh-bytes/2 > response1.bin
```
