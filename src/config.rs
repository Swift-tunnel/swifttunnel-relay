//! Process configuration, wire-protocol constants, and socket helpers.
//!
//! All `RELAY_*` environment variables are parsed once at startup and passed as
//! immutable values so hot packet paths never touch the process environment.

use anyhow::{Context, Result};
use base64::engine::general_purpose::{
    STANDARD as BASE64_STANDARD, URL_SAFE as BASE64_URL_SAFE,
    URL_SAFE_NO_PAD as BASE64_URL_SAFE_NO_PAD,
};
use base64::Engine as _;
use serde::Serialize;
use socket2::{Domain, Protocol, SockRef, Socket, Type};
use std::env;
use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};
use std::time::Duration;

pub(crate) const RELAY_VERSION: &str = env!("CARGO_PKG_VERSION");

pub(crate) const SESSION_ID_LEN: usize = 8;
pub(crate) const IP_HEADER_MIN: usize = 20;
pub(crate) const UDP_HEADER_SIZE: usize = 8;
pub(crate) const MAX_PACKET_SIZE: usize = 1600;

pub(crate) const DEFAULT_PORT: u16 = 51821;
pub(crate) const DEFAULT_STATS_PORT: u16 = 51822;
/// Public, unauthenticated health probe port (`http://<relay>:8081/health`).
pub(crate) const DEFAULT_HEALTH_PORT: u16 = 8081;

// Control-plane frame types.
pub(crate) const AUTH_HELLO_FRAME_TYPE: u8 = 0xA1;
pub(crate) const AUTH_ACK_FRAME_TYPE: u8 = 0xA2;
pub(crate) const PING_FRAME_TYPE: u8 = 0xA3;
pub(crate) const PONG_FRAME_TYPE: u8 = 0xA4;
pub(crate) const RTT_REPORT_FRAME_TYPE: u8 = 0xA5;
pub(crate) const RESOLVE_REQUEST_FRAME_TYPE: u8 = 0xA6;
pub(crate) const RESOLVE_RESPONSE_FRAME_TYPE: u8 = 0xA7;

pub(crate) const PING_FRAME_LEN: usize = SESSION_ID_LEN + 1 + 4 + 8;
pub(crate) const PONG_FRAME_LEN: usize = SESSION_ID_LEN + 1 + 4 + 8 + 8;
pub(crate) const RTT_REPORT_FRAME_LEN: usize = SESSION_ID_LEN + 1 + 4;

// Auth ack status codes.
pub(crate) const AUTH_ACK_OK: u8 = 0;
pub(crate) const AUTH_ACK_BAD_FORMAT: u8 = 1;
pub(crate) const AUTH_ACK_BAD_SIGNATURE: u8 = 2;
pub(crate) const AUTH_ACK_EXPIRED: u8 = 3;
pub(crate) const AUTH_ACK_SID_MISMATCH: u8 = 4;
pub(crate) const AUTH_ACK_SERVER_MISMATCH: u8 = 5;
pub(crate) const AUTH_ACK_AUTH_DISABLED: u8 = 6;
pub(crate) const AUTH_ACK_REPLAY: u8 = 7;
pub(crate) const AUTH_ACK_OWNER_MISMATCH: u8 = 8;
pub(crate) const AUTH_ACK_REAUTH_REQUIRED: u8 = 9;

pub(crate) const MAX_AUTH_TOKEN_LEN: usize = 4096;
pub(crate) const AUTH_CLOCK_SKEW_SECS: u64 = 30;
pub(crate) const RELAY_ALLOW_INSECURE_ENV: &str = "RELAY_ALLOW_INSECURE";

// Session, flow, and rate limits.
pub(crate) const SESSION_TIMEOUT: Duration = Duration::from_secs(180);
pub(crate) const CLEANUP_INTERVAL: Duration = Duration::from_secs(30);
pub(crate) const FLOW_GRACE_PERIOD: Duration = Duration::from_secs(30);

pub(crate) const SOURCE_RATE_IDLE_TTL_SECS: u64 = 120;
pub(crate) const REPLAY_CACHE_PRUNE_INTERVAL_SECS: u64 = 30;
pub(crate) const MAX_REPLAY_CACHE_ENTRIES: usize = 262_144;

pub(crate) const MAX_PACKETS_PER_SOURCE_WINDOW: u32 = 50_000;
pub(crate) const MAX_NEW_SESSIONS_PER_SOURCE_WINDOW: u32 = 256;
pub(crate) const MAX_NEW_FLOWS_PER_SOURCE_WINDOW: u32 = 4096;
pub(crate) const MAX_PENDING_AUTH_PER_BUCKET: u32 = 64;
pub(crate) const MAX_SESSIONS_TOTAL: usize = 65_536;
pub(crate) const MAX_SESSIONS_PER_SRC_IP: usize = 512;
pub(crate) const MAX_FLOWS_TOTAL: usize = 262_144;
pub(crate) const MAX_FLOWS_PER_SESSION: usize = 1024;

// v1 tuning.
pub(crate) const DEFAULT_FLOW_CHANNEL_CAPACITY: usize = 256;
pub(crate) const MIN_FLOW_CHANNEL_CAPACITY: usize = 8;
pub(crate) const MAX_FLOW_CHANNEL_CAPACITY: usize = 4096;

// v2 tuning defaults & bounds.
pub(crate) const DEFAULT_POOL_SLOTS: usize = 8192;
pub(crate) const MIN_POOL_SLOTS: usize = 512;
pub(crate) const MAX_POOL_SLOTS: usize = 262_144;

pub(crate) const DEFAULT_SHARD_QUEUE_CAP: usize = 4096;
pub(crate) const MIN_SHARD_QUEUE_CAP: usize = 256;
pub(crate) const MAX_SHARD_QUEUE_CAP: usize = 262_144;

pub(crate) const DEFAULT_TX_QUEUE_CAP: usize = 8192;
pub(crate) const MIN_TX_QUEUE_CAP: usize = 256;
pub(crate) const MAX_TX_QUEUE_CAP: usize = 262_144;

pub(crate) const DEFAULT_SOCKET_RCVBUF_BYTES: usize = 4 * 1024 * 1024;
pub(crate) const DEFAULT_SOCKET_SNDBUF_BYTES: usize = 4 * 1024 * 1024;
/// 512 KiB per flow socket absorbs high-rate game bursts without multi-megabyte
/// per-flow bufferbloat. Operators can still override via RELAY_FLOW_*BUF_BYTES.
pub(crate) const DEFAULT_FLOW_SOCKET_RCVBUF_BYTES: usize = 512 * 1024;
pub(crate) const DEFAULT_FLOW_SOCKET_SNDBUF_BYTES: usize = 512 * 1024;

pub(crate) const MAX_DATA_QUEUE_AGE_MS: u64 = 250;
pub(crate) const MAIN_SOCKET_SEND_TIMEOUT: Duration = Duration::from_millis(5);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RelayAuthMode {
    Off,
    Optional,
    Required,
}

impl RelayAuthMode {
    pub(crate) fn from_env(value: Option<String>) -> Self {
        match value
            .as_deref()
            .map(str::trim)
            .map(str::to_ascii_lowercase)
            .as_deref()
        {
            Some("required") => Self::Required,
            Some("optional") => Self::Optional,
            Some("off") => Self::Off,
            _ => Self::Required,
        }
    }

    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Optional => "optional",
            Self::Required => "required",
        }
    }

    /// Both `optional` and `required` gate forwarding on a valid signed ticket.
    /// Only `off` (requiring `RELAY_ALLOW_INSECURE=1`) permits unauthenticated traffic.
    #[inline]
    pub(crate) fn requires_auth(self) -> bool {
        !matches!(self, Self::Off)
    }
}

#[derive(Clone)]
pub(crate) struct RelayAuthConfig {
    pub(crate) mode: RelayAuthMode,
    pub(crate) public_key: Option<[u8; 32]>,
    pub(crate) server_id: Option<String>,
}

impl RelayAuthConfig {
    pub(crate) fn from_env() -> Result<Self> {
        let mode = RelayAuthMode::from_env(env::var("RELAY_AUTH_MODE").ok());
        if mode == RelayAuthMode::Off {
            if env::var(RELAY_ALLOW_INSECURE_ENV).ok().as_deref() != Some("1") {
                anyhow::bail!(
                    "RELAY_AUTH_MODE=off requires RELAY_ALLOW_INSECURE=1; refusing to start open relay"
                );
            }
            return Ok(Self {
                mode,
                public_key: None,
                server_id: None,
            });
        }

        let key_b64 = env::var("RELAY_AUTH_PUBLIC_KEY_B64")
            .context("RELAY_AUTH_PUBLIC_KEY_B64 is required when RELAY_AUTH_MODE != off")?;
        let key_bytes = decode_base64_flexible(key_b64.trim())
            .context("RELAY_AUTH_PUBLIC_KEY_B64 is not valid base64/base64url")?;
        let key: [u8; 32] = key_bytes.as_slice().try_into().map_err(|_| {
            anyhow::anyhow!(
                "RELAY_AUTH_PUBLIC_KEY_B64 must decode to 32 bytes (got {})",
                key_bytes.len()
            )
        })?;

        let server_id = env::var("RELAY_SERVER_ID")
            .context("RELAY_SERVER_ID is required when RELAY_AUTH_MODE != off")?;
        if server_id.trim().is_empty() {
            anyhow::bail!("RELAY_SERVER_ID cannot be empty");
        }

        Ok(Self {
            mode,
            public_key: Some(key),
            server_id: Some(server_id),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RelayDatapath {
    V1,
    V2,
}

pub(crate) fn get_relay_datapath() -> RelayDatapath {
    parse_relay_datapath(env::var("RELAY_DATAPATH").ok().as_deref())
}

pub(crate) fn parse_relay_datapath(raw: Option<&str>) -> RelayDatapath {
    match raw.map(str::trim).map(str::to_ascii_lowercase).as_deref() {
        Some("v1") | Some("tokio") => RelayDatapath::V1,
        Some("v2") | Some("sharded") => RelayDatapath::V2,
        _ => RelayDatapath::V2,
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct RelayV2Tuning {
    pub(crate) shard_count: usize,
    pub(crate) pool_slots: usize,
    pub(crate) shard_queue_cap: usize,
    pub(crate) tx_queue_cap: usize,
    pub(crate) socket_rcvbuf_bytes: usize,
    pub(crate) socket_sndbuf_bytes: usize,
    pub(crate) flow_rcvbuf_bytes: usize,
    pub(crate) flow_sndbuf_bytes: usize,
}

impl RelayV2Tuning {
    pub(crate) fn from_env() -> Self {
        let default_shards = num_cpus::get_physical().max(1);
        Self {
            shard_count: parse_usize_env("RELAY_SHARDS")
                .unwrap_or(default_shards)
                .clamp(1, 256),
            pool_slots: parse_usize_env("RELAY_V2_POOL_SLOTS")
                .unwrap_or(DEFAULT_POOL_SLOTS)
                .clamp(MIN_POOL_SLOTS, MAX_POOL_SLOTS),
            shard_queue_cap: parse_usize_env("RELAY_V2_SHARD_QUEUE")
                .unwrap_or(DEFAULT_SHARD_QUEUE_CAP)
                .clamp(MIN_SHARD_QUEUE_CAP, MAX_SHARD_QUEUE_CAP),
            tx_queue_cap: parse_usize_env("RELAY_V2_TX_QUEUE")
                .unwrap_or(DEFAULT_TX_QUEUE_CAP)
                .clamp(MIN_TX_QUEUE_CAP, MAX_TX_QUEUE_CAP),
            socket_rcvbuf_bytes: parse_usize_env("RELAY_SOCKET_RCVBUF_BYTES")
                .unwrap_or(DEFAULT_SOCKET_RCVBUF_BYTES)
                .clamp(256 * 1024, 64 * 1024 * 1024),
            socket_sndbuf_bytes: parse_usize_env("RELAY_SOCKET_SNDBUF_BYTES")
                .unwrap_or(DEFAULT_SOCKET_SNDBUF_BYTES)
                .clamp(256 * 1024, 64 * 1024 * 1024),
            flow_rcvbuf_bytes: parse_usize_env("RELAY_FLOW_RCVBUF_BYTES")
                .unwrap_or(DEFAULT_FLOW_SOCKET_RCVBUF_BYTES)
                .clamp(64 * 1024, 64 * 1024 * 1024),
            flow_sndbuf_bytes: parse_usize_env("RELAY_FLOW_SNDBUF_BYTES")
                .unwrap_or(DEFAULT_FLOW_SOCKET_SNDBUF_BYTES)
                .clamp(64 * 1024, 64 * 1024 * 1024),
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct SocketBufferSizes {
    pub(crate) requested_rcvbuf_bytes: usize,
    pub(crate) requested_sndbuf_bytes: usize,
    pub(crate) effective_rcvbuf_bytes: usize,
    pub(crate) effective_sndbuf_bytes: usize,
}

#[derive(Clone, Serialize)]
pub(crate) struct RelayRuntimeConfig {
    pub(crate) version: String,
    pub(crate) datapath: String,
    pub(crate) listen_port: u16,
    pub(crate) stats_port: u16,
    pub(crate) auth_mode: String,
    pub(crate) server_id: Option<String>,
    pub(crate) tcp_enabled: bool,
    pub(crate) tun_udp_enabled: bool,
    pub(crate) flow_channel_capacity: usize,
    pub(crate) v2: RelayV2RuntimeConfig,
}

#[derive(Clone, Serialize)]
pub(crate) struct RelayV2RuntimeConfig {
    pub(crate) shard_count: usize,
    pub(crate) pool_slots: usize,
    pub(crate) shard_queue_cap: usize,
    pub(crate) tx_queue_cap: usize,
    pub(crate) main_socket_rcvbuf_requested: usize,
    pub(crate) main_socket_sndbuf_requested: usize,
    pub(crate) main_socket_rcvbuf_effective: usize,
    pub(crate) main_socket_sndbuf_effective: usize,
    pub(crate) flow_socket_rcvbuf_requested: usize,
    pub(crate) flow_socket_sndbuf_requested: usize,
}

impl RelayRuntimeConfig {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn build(
        datapath: RelayDatapath,
        listen_port: u16,
        stats_port: u16,
        auth_config: &RelayAuthConfig,
        tcp_enabled: bool,
        tun_udp_enabled: bool,
        flow_channel_capacity: usize,
        tuning: RelayV2Tuning,
        main_socket_buffers: SocketBufferSizes,
    ) -> Self {
        Self {
            version: RELAY_VERSION.to_string(),
            datapath: match datapath {
                RelayDatapath::V1 => "v1".to_string(),
                RelayDatapath::V2 => "v2".to_string(),
            },
            listen_port,
            stats_port,
            auth_mode: auth_config.mode.as_str().to_string(),
            server_id: auth_config.server_id.clone(),
            tcp_enabled,
            tun_udp_enabled,
            flow_channel_capacity,
            v2: RelayV2RuntimeConfig {
                shard_count: tuning.shard_count,
                pool_slots: tuning.pool_slots,
                shard_queue_cap: tuning.shard_queue_cap,
                tx_queue_cap: tuning.tx_queue_cap,
                main_socket_rcvbuf_requested: main_socket_buffers.requested_rcvbuf_bytes,
                main_socket_sndbuf_requested: main_socket_buffers.requested_sndbuf_bytes,
                main_socket_rcvbuf_effective: main_socket_buffers.effective_rcvbuf_bytes,
                main_socket_sndbuf_effective: main_socket_buffers.effective_sndbuf_bytes,
                flow_socket_rcvbuf_requested: tuning.flow_rcvbuf_bytes,
                flow_socket_sndbuf_requested: tuning.flow_sndbuf_bytes,
            },
        }
    }
}

pub(crate) fn parse_usize_env(name: &str) -> Option<usize> {
    env::var(name)
        .ok()
        .as_deref()
        .map(str::trim)
        .and_then(|raw| raw.parse::<usize>().ok())
}

pub(crate) fn get_listen_port() -> u16 {
    env::var("RELAY_PORT")
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(DEFAULT_PORT)
}

pub(crate) fn get_stats_port() -> u16 {
    env::var("RELAY_STATS_PORT")
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(DEFAULT_STATS_PORT)
}

pub(crate) fn get_health_port() -> u16 {
    env::var("RELAY_HEALTH_PORT")
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(DEFAULT_HEALTH_PORT)
}

pub(crate) fn get_stats_token() -> Option<String> {
    env::var("RELAY_STATS_TOKEN")
        .ok()
        .filter(|token| !token.trim().is_empty())
}

pub(crate) fn parse_flow_channel_capacity(raw: Option<&str>) -> usize {
    raw.map(str::trim)
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or(DEFAULT_FLOW_CHANNEL_CAPACITY)
        .clamp(MIN_FLOW_CHANNEL_CAPACITY, MAX_FLOW_CHANNEL_CAPACITY)
}

pub(crate) fn get_flow_channel_capacity() -> usize {
    parse_flow_channel_capacity(env::var("RELAY_FLOW_CHANNEL_CAPACITY").ok().as_deref())
}

pub(crate) fn decode_base64_flexible(input: &str) -> Option<Vec<u8>> {
    BASE64_URL_SAFE_NO_PAD
        .decode(input)
        .ok()
        .or_else(|| BASE64_URL_SAFE.decode(input).ok())
        .or_else(|| BASE64_STANDARD.decode(input).ok())
}

/// Bind the relay's main client-facing UDP socket with tuned OS buffers.
pub(crate) fn bind_main_socket(
    listen_port: u16,
    tuning: RelayV2Tuning,
) -> Result<(UdpSocket, SocketBufferSizes)> {
    let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))
        .context("Failed to create UDP socket")?;
    socket
        .set_reuse_address(true)
        .context("Failed to set SO_REUSEADDR")?;
    socket
        .set_recv_buffer_size(tuning.socket_rcvbuf_bytes)
        .context("Failed to set SO_RCVBUF")?;
    socket
        .set_send_buffer_size(tuning.socket_sndbuf_bytes)
        .context("Failed to set SO_SNDBUF")?;
    let addr = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, listen_port);
    socket
        .bind(&addr.into())
        .context("Failed to bind UDP socket")?;
    let std_socket: UdpSocket = socket.into();
    std_socket
        .set_write_timeout(Some(MAIN_SOCKET_SEND_TIMEOUT))
        .context("Failed to set main socket write timeout")?;
    let sock_ref = SockRef::from(&std_socket);
    let effective_rcvbuf_bytes = sock_ref.recv_buffer_size().unwrap_or(0);
    let effective_sndbuf_bytes = sock_ref.send_buffer_size().unwrap_or(0);
    Ok((
        std_socket,
        SocketBufferSizes {
            requested_rcvbuf_bytes: tuning.socket_rcvbuf_bytes,
            requested_sndbuf_bytes: tuning.socket_sndbuf_bytes,
            effective_rcvbuf_bytes,
            effective_sndbuf_bytes,
        },
    ))
}

#[cfg(test)]
pub(crate) fn test_runtime_config() -> RelayRuntimeConfig {
    RelayRuntimeConfig {
        version: RELAY_VERSION.to_string(),
        datapath: "v2".to_string(),
        listen_port: DEFAULT_PORT,
        stats_port: DEFAULT_STATS_PORT,
        auth_mode: RelayAuthMode::Off.as_str().to_string(),
        server_id: None,
        tcp_enabled: false,
        tun_udp_enabled: false,
        flow_channel_capacity: DEFAULT_FLOW_CHANNEL_CAPACITY,
        v2: RelayV2RuntimeConfig {
            shard_count: 1,
            pool_slots: DEFAULT_POOL_SLOTS,
            shard_queue_cap: DEFAULT_SHARD_QUEUE_CAP,
            tx_queue_cap: DEFAULT_TX_QUEUE_CAP,
            main_socket_rcvbuf_requested: DEFAULT_SOCKET_RCVBUF_BYTES,
            main_socket_sndbuf_requested: DEFAULT_SOCKET_SNDBUF_BYTES,
            main_socket_rcvbuf_effective: DEFAULT_SOCKET_RCVBUF_BYTES,
            main_socket_sndbuf_effective: DEFAULT_SOCKET_SNDBUF_BYTES,
            flow_socket_rcvbuf_requested: DEFAULT_FLOW_SOCKET_RCVBUF_BYTES,
            flow_socket_sndbuf_requested: DEFAULT_FLOW_SOCKET_SNDBUF_BYTES,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn datapath_parsing() {
        assert_eq!(parse_relay_datapath(None), RelayDatapath::V2);
        assert_eq!(parse_relay_datapath(Some("v1")), RelayDatapath::V1);
        assert_eq!(parse_relay_datapath(Some("tokio")), RelayDatapath::V1);
        assert_eq!(parse_relay_datapath(Some("  V1  ")), RelayDatapath::V1);
        assert_eq!(parse_relay_datapath(Some("v2")), RelayDatapath::V2);
        assert_eq!(parse_relay_datapath(Some("Sharded")), RelayDatapath::V2);
        assert_eq!(parse_relay_datapath(Some("unknown")), RelayDatapath::V2);
    }

    #[test]
    fn auth_mode_parsing() {
        assert_eq!(RelayAuthMode::from_env(None), RelayAuthMode::Required);
        assert_eq!(
            RelayAuthMode::from_env(Some(" REQUIRED ".into())),
            RelayAuthMode::Required
        );
        assert_eq!(
            RelayAuthMode::from_env(Some("optional".into())),
            RelayAuthMode::Optional
        );
        assert_eq!(
            RelayAuthMode::from_env(Some("off".into())),
            RelayAuthMode::Off
        );
        assert!(!RelayAuthMode::Off.requires_auth());
        assert!(RelayAuthMode::Optional.requires_auth());
        assert!(RelayAuthMode::Required.requires_auth());
    }

    #[test]
    fn flow_channel_capacity_clamps() {
        assert_eq!(
            parse_flow_channel_capacity(None),
            DEFAULT_FLOW_CHANNEL_CAPACITY
        );
        assert_eq!(
            parse_flow_channel_capacity(Some("2")),
            MIN_FLOW_CHANNEL_CAPACITY
        );
        assert_eq!(
            parse_flow_channel_capacity(Some("999999")),
            MAX_FLOW_CHANNEL_CAPACITY
        );
        assert_eq!(parse_flow_channel_capacity(Some("512")), 512);
    }

    #[test]
    fn base64_flexible_accepts_all_variants() {
        assert_eq!(
            decode_base64_flexible(&BASE64_URL_SAFE_NO_PAD.encode(b"hello")),
            Some(b"hello".to_vec())
        );
        assert_eq!(
            decode_base64_flexible(&BASE64_URL_SAFE.encode(b"hello")),
            Some(b"hello".to_vec())
        );
        assert_eq!(
            decode_base64_flexible(&BASE64_STANDARD.encode(b"hello")),
            Some(b"hello".to_vec())
        );
        assert_eq!(decode_base64_flexible("!!!not-valid!!!"), None);
    }
}
