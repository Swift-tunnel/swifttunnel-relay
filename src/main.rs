//! SwiftTunnel V3 UDP Relay Server
//!
//! Ultra-low-latency game packet forwarding server (UDP + optional Linux TUN
//! offload for TCP/UDP). Modular architecture with a single shared ingress,
//! auth, DNS resolve, HTTP telemetry, and maintenance core backing both the
//! sharded `v2` (default, zero-Tokio) and `v1` (Tokio per-flow) datapaths.

mod account_budget;
mod auth;
mod clock;
mod config;
mod datapath_v1;
mod datapath_v2;
mod dest_policy;
mod http_api;
mod ingress;
mod packet;
mod pool;
mod resolve;
mod session;
mod stats;
mod tcp_tun;

use anyhow::Result;
use auth::{PendingAuthLimiter, RelayTicketReplayCache};
use config::{
    bind_main_socket, get_flow_channel_capacity, get_health_port, get_listen_port,
    get_relay_datapath, get_stats_port, get_stats_token, RelayAuthConfig, RelayDatapath,
    RelayRuntimeConfig, RelayV2Tuning, RELAY_VERSION,
};
use dashmap::DashMap;
use http_api::HttpServerHandles;
use ingress::SharedRelayState;
use session::{SessionMap, SourceRateLimiter};
use stats::{Stats, StatsApiContext};
use std::env;
use std::sync::atomic::AtomicU64;
use std::sync::Arc;
use std::time::Instant;

fn main() -> Result<()> {
    if handle_cli_args()? {
        return Ok(());
    }

    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();

    let listen_port = get_listen_port();
    let stats_port = get_stats_port();
    let health_port = get_health_port();
    let stats_token = get_stats_token();
    let auth_config = RelayAuthConfig::from_env()?;
    let datapath = get_relay_datapath();
    let tuning = RelayV2Tuning::from_env();
    let flow_channel_capacity = get_flow_channel_capacity();

    let started_at = Instant::now();
    let sessions: Arc<SessionMap> = Arc::new(DashMap::new());
    let stats = Arc::new(Stats::new());

    log::info!("╔════════════════════════════════════════════╗");
    log::info!("║     SwiftTunnel V3 UDP Relay v{}        ║", RELAY_VERSION);
    log::info!("║     Low Latency Game Packet Forwarding     ║");
    log::info!("╚════════════════════════════════════════════╝");
    log::info!("{}", dest_policy::describe());
    log::info!("Relay auth mode: {}", auth_config.mode.as_str());

    let (main_socket, main_socket_buffers) = bind_main_socket(listen_port, tuning)?;
    log::info!("Listening on 0.0.0.0:{}", listen_port);

    // Optional Linux TUN forwarding (TCP and/or UDP offload).
    let mut tcp_enabled = env::var("RELAY_TCP_ENABLED")
        .ok()
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("true"));
    let mut tun_udp_enabled = env::var("RELAY_TUN_UDP")
        .ok()
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("true"));

    let (tun_handler, tun_tx_sender, tun_cleanup) = if tcp_enabled || tun_udp_enabled {
        log::info!(
            "TUN forwarding enabled (RELAY_TCP_ENABLED={}, RELAY_TUN_UDP={})",
            tcp_enabled,
            tun_udp_enabled
        );
        match tcp_tun::TunHandler::new() {
            Ok((handler, sender, cleanup)) => (Some(handler), Some(sender), Some(cleanup)),
            Err(e) => {
                log::error!(
                    "Failed to create relay TUN handler: {}. TUN forwarding disabled.",
                    e
                );
                tcp_enabled = false;
                tun_udp_enabled = false;
                (None, None, None)
            }
        }
    } else {
        log::info!(
            "TUN forwarding disabled (set RELAY_TCP_ENABLED=true and/or RELAY_TUN_UDP=true)"
        );
        (None, None, None)
    };

    let runtime_config = RelayRuntimeConfig::build(
        datapath,
        listen_port,
        stats_port,
        &auth_config,
        tcp_enabled,
        tun_udp_enabled,
        flow_channel_capacity,
        tuning,
        main_socket_buffers,
    );

    let stats_snapshot_enabled = stats_token.is_some();
    let http_handles = HttpServerHandles::bind(health_port, stats_port, stats_token);
    let stats_ctx = StatsApiContext::new(
        Arc::clone(&sessions),
        Arc::clone(&stats),
        runtime_config,
        started_at,
    );

    let shared = Arc::new(SharedRelayState {
        auth_config,
        sessions,
        source_session_counts: Arc::new(DashMap::new()),
        source_limiter: Arc::new(SourceRateLimiter::new()),
        replay_cache: Arc::new(RelayTicketReplayCache::new()),
        pending_auth: Arc::new(PendingAuthLimiter::new()),
        stats,
        eviction_epoch: Arc::new(AtomicU64::new(0)),
        tcp_enabled,
        tun_udp_enabled,
        tun_tx_sender,
    });

    match datapath {
        RelayDatapath::V2 => datapath_v2::run_datapath_v2(
            main_socket,
            tuning,
            shared,
            stats_ctx,
            http_handles,
            stats_snapshot_enabled,
            tun_handler,
            tun_cleanup,
        ),
        RelayDatapath::V1 => datapath_v1::run_datapath_v1(
            main_socket,
            flow_channel_capacity,
            shared,
            stats_ctx,
            http_handles,
            stats_snapshot_enabled,
            tun_handler,
            tun_cleanup,
        ),
    }
}

fn handle_cli_args() -> Result<bool> {
    let mut args = env::args().skip(1);
    let Some(arg) = args.next() else {
        return Ok(false);
    };
    match arg.as_str() {
        "-V" | "--version" => {
            println!("swifttunnel-relay {}", RELAY_VERSION);
            Ok(true)
        }
        "-h" | "--help" => {
            println!(
                "swifttunnel-relay {}\n\nUsage: swifttunnel-relay [--version|--help]\n\nConfiguration is provided through RELAY_* environment variables.",
                RELAY_VERSION
            );
            Ok(true)
        }
        other => anyhow::bail!(
            "unknown argument '{}'; use --help for supported options",
            other
        ),
    }
}
