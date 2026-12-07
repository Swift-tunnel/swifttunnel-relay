# SwiftTunnel Relay

High-performance game traffic relay server (UDP + optional Linux TUN offload for UDP/TCP). Inspired by ExitLag/WTFast architecture.

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

## Overview

SwiftTunnel Relay provides **sub-millisecond latency overhead** for game packet forwarding with zero encryption overhead, designed for competitive gaming where every millisecond and p99 jitter spike matters.

**Trade-off:** No encryption. Use this when latency is more important than privacy (e.g., gaming on trusted networks).

## Protocol

```
Client -> Relay:  [session_id:8][IPv4 packet with destination]
Client -> Relay:  [session_id:8][0xA1][token_len:2][relay_ticket_utf8]
Client -> Relay:  [session_id:8][0xA3][seq:4][client_ts_mono_ms:8]
Client -> Relay:  [session_id:8][0xA5][rtt_us_be_u32]
Client -> Relay:  [session_id:8][0xA6][req_id:2][host_count:1][(len:1, host)*]
Relay -> Game:    [UDP payload only]
Game -> Relay:    [UDP response]
Relay -> Client:  [session_id:8][reconstructed IPv4 packet]
Relay -> Client:  [session_id:8][0xA2][status]
Relay -> Client:  [session_id:8][0xA4][seq:4][client_ts_mono_ms:8][server_rx_ts_mono_ms:8]
Relay -> Client:  [session_id:8][0xA7][req_id:2][answer_count:1][(len:1, host, ip_count:1, ipv4*)*]
```

The `Relay -> Game` / `Game -> Relay` lines describe the default user-space UDP datapath. When `RELAY_TUN_UDP=true`, the client-facing framing stays the same, but the relay forwards the full inner IPv4 packet through the Linux TUN device (`swifttun0`) instead of per-flow UDP sockets.

## Architecture

Both `v2` (default) and `v1` share a single modular core:

- **Shared ingress & control plane (`src/ingress.rs`)**: Auth handoff, ping/pong (`0xA3`/`0xA4`), client RTT reports (`0xA5`), bounded cached Roblox DNS resolve (`0xA6`/`0xA7`), keepalives, destination policy, account budgets, and TUN dispatch. Both datapaths run the exact same control plane so features cannot drift.
- **Offloaded auth worker (`relay-auth`)**: Ed25519 ticket verification runs off the RX hot thread behind a lock-free pre-auth rate limiter (`PendingAuthLimiter`), so signature floods cannot stall gameplay packet forwarding.
- **Lock-minimized session & budget hot path (`src/session.rs`, `src/account_budget.rs`)**: Traffic counters, packed IPv4 endpoints, auth state, and lease expiry live in atomics directly inside `SessionRecord` (no separate `session_traffic` map, no lock-ordering deadlocks). Steady-state packets hit coherent RX-local caches and lock-free atomic counters with zero write locks and zero mutexes.
- **Zero-Tokio sharded `v2` datapath (`src/datapath_v2.rs`, `src/pool.rs`)**:
  - Linux `recvmmsg(MSG_WAITFORONE)` RX batching and `sendmmsg` TX batching (0 us idle overhead, up to 32 packets/syscall under load).
  - Coalesced shard `Waker::wake()` skipped while a shard is awake.
  - `EPOLLET`-safe round-robin flow and inbox draining with immediate atomic global flow accounting.
  - Lock-free, cache-line-aligned LIFO `BufferPool` with lazy OS page allocation (minimal idle RSS, L1/L2 cache reuse) and non-`Copy` RAII `PoolBuf` handles.
- **Single-thread non-blocking `mio` HTTP server (`src/http_api.rs`)**: Serves both the public `/health` probe (`0.0.0.0:${RELAY_HEALTH_PORT}`) and the localhost authenticated `/v1/*` telemetry API (`127.0.0.1:${RELAY_STATS_PORT}`) with zero threads spawned per connection, strict connection caps, 5-second deadlines, and constant-time bearer token verification.
- **Unified maintenance thread (`relay-maint`)**: Handles 1-second connection snapshots, 30-second lease/idle session eviction, TUN cleanup, rate-limiter/replay-cache/budget pruning, and 60-second stats logging.

## Installation

### From Source

```bash
git clone https://github.com/Swift-tunnel/swifttunnel-relay.git
cd swifttunnel-relay
cargo build --release
# Binary will be at target/release/swifttunnel-relay
```

### Cross-compile for Linux

```bash
rustup target add x86_64-unknown-linux-gnu
cargo build --release --target x86_64-unknown-linux-gnu
```

## Usage

### Basic

```bash
# Run on default port 51821 (auth required by default)
RELAY_AUTH_PUBLIC_KEY_B64=... RELAY_SERVER_ID=sg-01 ./swifttunnel-relay

# Enable localhost telemetry API
RELAY_STATS_TOKEN=change-me RELAY_STATS_PORT=51822 ./swifttunnel-relay

# Local development without auth (explicit opt-in required)
RELAY_AUTH_MODE=off RELAY_ALLOW_INSECURE=1 ./swifttunnel-relay

# Print version without binding ports
./swifttunnel-relay --version
```

### Local Latency Probe

Measure control-plane RTT, jitter, and loss using `0xA3`/`0xA4` ping/pong frames:

```bash
# Auth-required relay (session_id is automatically derived from the ticket's `sid` claim)
python3 probe-relay.py --ticket-file /path/to/relay-ticket.txt --icmp --repeat 5 <relay-host>

# Quick single-ping smoke test (exits non-zero on timeout or auth failure)
python3 test-relay.py --ticket-file /path/to/relay-ticket.txt <relay-host>
```

### Relay Datapath Speedtest

Validate real tunneled UDP forwarding with the cookie-gated speedtest tool:

```bash
# On destination host (server enforces HMAC address-ownership cookies & hard packet/byte caps)
python3 relay-speedtest.py server --bind 0.0.0.0 --port 9000

# From client
python3 relay-speedtest.py client \
  --relay-host <relay-host> \
  --target-host <target-host> \
  --target-port 9000 \
  --ticket-file /path/to/relay-ticket.txt \
  --payload-bytes 1200 \
  --upload-packets 4000 \
  --download-packets 4000 \
  --upload-gap-us 50 \
  --download-gap-us 50 \
  --timeout-ms 5000
```

### Environment Variables

| Variable | Default | Description |
|----------|---------|-------------|
| `RELAY_PORT` | `51821` | UDP port to listen on |
| `RELAY_HEALTH_PORT` | `8081` | Public unauthenticated HTTP `/health` port (`0` disables) |
| `RELAY_STATS_PORT` | `51822` | Localhost HTTP telemetry port (`127.0.0.1` only) |
| `RELAY_STATS_TOKEN` | _(unset)_ | Enables/authenticates localhost telemetry API when set |
| `RELAY_AUTH_MODE` | `required` | Relay auth mode. Both `required` and `optional` require a signed ticket; `off` requires `RELAY_ALLOW_INSECURE=1` |
| `RELAY_AUTH_PUBLIC_KEY_B64` | _(unset)_ | Ed25519 public key (32 bytes, base64/base64url; required when auth != `off`) |
| `RELAY_SERVER_ID` | _(unset)_ | Server identifier expected in ticket `srv` claim |
| `RELAY_ALLOW_INSECURE` | _(unset)_ | Must be `1` before `RELAY_AUTH_MODE=off` is accepted |
| `RELAY_DATAPATH` | `v2` | Datapath: `v2` (sharded mio, zero-Tokio) or `v1` (Tokio per-flow tasks) |
| `RELAY_SHARDS` | _(physical CPU count)_ | Shard count for `v2` (`1..=256`) |
| `RELAY_V2_POOL_SLOTS` | `8192` | Maximum packet buffer pool slots for `v2` (`512..=262144`, lazily allocated) |
| `RELAY_V2_SHARD_QUEUE` | `4096` | Per-shard inbound queue depth for `v2` (`256..=262144`) |
| `RELAY_V2_TX_QUEUE` | `8192` | TX queue depth for `v2` control/data (`256..=262144`) |
| `RELAY_SOCKET_RCVBUF_BYTES` | `4194304` | Main UDP socket `SO_RCVBUF` |
| `RELAY_SOCKET_SNDBUF_BYTES` | `4194304` | Main UDP socket `SO_SNDBUF` |
| `RELAY_FLOW_RCVBUF_BYTES` | `524288` | `v2` per-flow socket `SO_RCVBUF` |
| `RELAY_FLOW_SNDBUF_BYTES` | `524288` | `v2` per-flow socket `SO_SNDBUF` |
| `RELAY_FLOW_CHANNEL_CAPACITY` | `256` | `v1` only: bounded channel size per flow (`8..=4096`) |
| `RELAY_TCP_ENABLED` | `false` | Enable TCP tunneling via Linux TUN device (`v3-relay.service` sets `true`; requires `setup-tun.sh`) |
| `RELAY_TUN_UDP` | `false` | Forward UDP IPv4 packets through Linux TUN device (experimental, keep `false` in production) |
| `RELAY_DEST_POLICY_MODE` | `observe` | Destination allowlist mode: `off`, `observe`, or `enforce` |
| `RELAY_DEST_ALLOWLIST_FILE` | _(unset)_ | Path to allowlist generated by `update-dest-allowlist.sh` (required for `enforce`) |
| `RELAY_DEST_TCP_PORTS` | `80,443` | Comma-separated allowed TCP destination ports on listed networks |
| `RELAY_ACCOUNT_BUDGET_MODE` | `observe` | Account-wide budget mode: `observe` or `enforce` |
| `RELAY_ACCOUNT_PACKETS_PER_SECOND` | `0` | Per-account packets/sec limit (`0` = unlimited) |
| `RELAY_ACCOUNT_BYTES_PER_SECOND` | `0` | Per-account bytes/sec limit (`0` = unlimited) |
| `RELAY_ACCOUNT_NEW_FLOWS_PER_MINUTE` | `0` | Per-account new flows/min limit (`0` = unlimited) |
| `RUST_LOG` | `info` | Log level (`trace`, `debug`, `info`, `warn`, `error`) |

### Auth Ack Status Codes (`0xA2`)

- `0` `ok`
- `1` `bad_format`
- `2` `bad_signature`
- `3` `expired`
- `4` `sid_mismatch`
- `5` `server_mismatch`
- `6` `auth_disabled`
- `7` `replay` (single-use `jti` already seen; logged at `warn`)
- `8` `owner_mismatch` (session already owned by a different `user_id`; logged at `warn`)
- `9` `reauth_required` (authenticated session received traffic from a different source endpoint)

### TUN Setup (Linux)

Run once per server before enabling `RELAY_TCP_ENABLED=true` or `RELAY_TUN_UDP=true`:

```bash
sudo ./setup-tun.sh
```

This loads the `tun` module, enables `net.ipv4.ip_forward`, raises `net.core.rmem_max`/`wmem_max` ceilings (without inflating unrelated host sockets' default buffers), configures NAT masquerade for `10.200.0.0/16`, clamps TCP MSS to `1340` (fitting the 1400-byte `swifttun0` MTU), installs ordered FORWARD rules dropping private/loopback/IMDS/CGNAT/multicast/reserved destinations, and installs optional per-destination TCP SYN/connection limits. The relay brings `swifttun0` up with `10.200.0.1/16` on every start and uses O(1) RFC 1624 incremental checksum updates for both unfragmented and fragmented IPv4 packets.

### Destination Allowlist Updates

```bash
sudo ./update-dest-allowlist.sh /etc/swifttunnel/dest-allowlist.txt
```

Fetches Roblox's announced IPv4 prefixes (AS22697, AS11281) and AWS CloudFront TCP edge prefixes, validates completeness, and atomically replaces the target file.

### HTTP Telemetry & Health Endpoints

**Public health endpoint** (`http://<relay>:${RELAY_HEALTH_PORT}/health`):
- Unauthenticated, returns `{"status":"ok","server_id":...,"uptime_seconds":...,"version":...}`.

**Localhost telemetry API** (`http://127.0.0.1:${RELAY_STATS_PORT}`, requires `Authorization: Bearer ${RELAY_STATS_TOKEN}`):
- `GET /v1/stats` — relay-level traffic counters, rolling bps rates, pool exhaustion, drop-reason breakdown, and runtime config.
- `GET /v1/config` — runtime datapath, auth, TUN, queue, and effective socket buffer configuration.
- `GET /v1/connections` — 1-second cached snapshot of live sessions.
- `GET /v1/dest-policy` — destination allowlist mode, counters, and bounded unlisted `/24` sample.
- `GET /v1/account-budgets` — per-account packet/byte/flow totals, peaks, p95, breaches, and drops.

## Firewall

```bash
# Relay UDP port
sudo ufw allow 51821/udp

# Optional public health check
sudo ufw allow 8081/tcp

# Optional speedtest server port
sudo ufw allow 9000/udp
```

## License

MIT License - see [LICENSE](LICENSE) for details.
