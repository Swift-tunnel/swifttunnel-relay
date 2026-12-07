//! Cache-line-isolated relay statistics and JSON telemetry serialization.

use crate::clock::unix_timestamp_secs;
use crate::config::{RelayRuntimeConfig, RELAY_VERSION};
use crate::session::SessionMap;
use serde::Serialize;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

const STATS_RATE_SAMPLE_MIN_MS: u64 = 1000;

#[derive(Debug, Clone, Copy)]
#[repr(usize)]
pub(crate) enum DropReason {
    Auth = 0,
    RateLimit = 1,
    Capacity = 2,
    TooSmall = 3,
    Parse = 4,
    Fragment = 5,
    ForbiddenDst = 6,
    TcpDisabled = 7,
    Pool = 8,
    StaleQueue = 9,
    ShardQueue = 10,
    TxQueue = 11,
    TunQueue = 12,
    FlowQueue = 13,
    FlowCreate = 14,
    FlowSend = 15,
    SocketSend = 16,
}

impl DropReason {
    const COUNT: usize = 17;
}

pub(crate) struct DropReasonCounters {
    counts: [AtomicU64; DropReason::COUNT],
}

impl DropReasonCounters {
    fn new() -> Self {
        Self {
            counts: std::array::from_fn(|_| AtomicU64::new(0)),
        }
    }

    #[inline]
    fn increment(&self, reason: DropReason) {
        self.counts[reason as usize].fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub(crate) fn load(&self, reason: DropReason) -> u64 {
        self.counts[reason as usize].load(Ordering::Relaxed)
    }

    pub(crate) fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "auth": self.load(DropReason::Auth),
            "rate_limit": self.load(DropReason::RateLimit),
            "capacity": self.load(DropReason::Capacity),
            "too_small": self.load(DropReason::TooSmall),
            "parse": self.load(DropReason::Parse),
            "fragment": self.load(DropReason::Fragment),
            "forbidden_dst": self.load(DropReason::ForbiddenDst),
            "tcp_disabled": self.load(DropReason::TcpDisabled),
            "pool": self.load(DropReason::Pool),
            "stale_queue": self.load(DropReason::StaleQueue),
            "shard_queue": self.load(DropReason::ShardQueue),
            "tx_queue": self.load(DropReason::TxQueue),
            "tun_queue": self.load(DropReason::TunQueue),
            "flow_queue": self.load(DropReason::FlowQueue),
            "flow_create": self.load(DropReason::FlowCreate),
            "flow_send": self.load(DropReason::FlowSend),
            "socket_send": self.load(DropReason::SocketSend),
        })
    }
}

/// Cache-line padded RX hot counters (eliminates false sharing with TX thread).
#[repr(align(64))]
pub(crate) struct RxCounters {
    pub(crate) packets_in: AtomicU64,
    pub(crate) bytes_in: AtomicU64,
    pub(crate) dropped_in: AtomicU64,
    pub(crate) tcp_forwarded: AtomicU64,
    pub(crate) tun_udp_forwarded: AtomicU64,
}

/// Cache-line padded TX hot counters (eliminates false sharing with RX thread).
#[repr(align(64))]
pub(crate) struct TxCounters {
    pub(crate) packets_out: AtomicU64,
    pub(crate) bytes_out: AtomicU64,
    pub(crate) dropped_out: AtomicU64,
    pub(crate) pool_exhausted: AtomicU64,
}

/// Global relay statistics.
pub(crate) struct Stats {
    pub(crate) rx: RxCounters,
    pub(crate) tx: TxCounters,
    pub(crate) active_flows: AtomicU64,
    pub(crate) active_sessions: AtomicU64,
    pub(crate) throttled_users: AtomicU64,
    pub(crate) drop_reasons: DropReasonCounters,
}

impl Stats {
    pub(crate) fn new() -> Self {
        Self {
            rx: RxCounters {
                packets_in: AtomicU64::new(0),
                bytes_in: AtomicU64::new(0),
                dropped_in: AtomicU64::new(0),
                tcp_forwarded: AtomicU64::new(0),
                tun_udp_forwarded: AtomicU64::new(0),
            },
            tx: TxCounters {
                packets_out: AtomicU64::new(0),
                bytes_out: AtomicU64::new(0),
                dropped_out: AtomicU64::new(0),
                pool_exhausted: AtomicU64::new(0),
            },
            active_flows: AtomicU64::new(0),
            active_sessions: AtomicU64::new(0),
            throttled_users: AtomicU64::new(0),
            drop_reasons: DropReasonCounters::new(),
        }
    }

    #[inline]
    pub(crate) fn drop_in(&self, reason: DropReason) {
        self.rx.dropped_in.fetch_add(1, Ordering::Relaxed);
        self.drop_reasons.increment(reason);
    }

    #[inline]
    pub(crate) fn drop_out(&self, reason: DropReason) {
        self.tx.dropped_out.fetch_add(1, Ordering::Relaxed);
        self.drop_reasons.increment(reason);
    }
}

pub(crate) struct StatsRateWindow {
    pub(crate) last_sample_at: Option<Instant>,
    pub(crate) last_bytes_in: u64,
    pub(crate) last_bytes_out: u64,
    pub(crate) inbound_bps: u64,
    pub(crate) outbound_bps: u64,
}

impl StatsRateWindow {
    pub(crate) fn new() -> Self {
        Self {
            last_sample_at: None,
            last_bytes_in: 0,
            last_bytes_out: 0,
            inbound_bps: 0,
            outbound_bps: 0,
        }
    }
}

pub(crate) struct StatsApiContext {
    pub(crate) sessions: Arc<SessionMap>,
    pub(crate) stats: Arc<Stats>,
    pub(crate) runtime_config: RelayRuntimeConfig,
    pub(crate) started_at: Instant,
    pub(crate) rate_window: Mutex<StatsRateWindow>,
    pub(crate) connections_snapshot: RwLock<String>,
}

impl StatsApiContext {
    pub(crate) fn new(
        sessions: Arc<SessionMap>,
        stats: Arc<Stats>,
        runtime_config: RelayRuntimeConfig,
        started_at: Instant,
    ) -> Arc<Self> {
        Arc::new(Self {
            sessions,
            stats,
            runtime_config,
            started_at,
            rate_window: Mutex::new(StatsRateWindow::new()),
            connections_snapshot: RwLock::new(empty_connections_payload()),
        })
    }
}

pub(crate) fn empty_connections_payload() -> String {
    format!(
        "{{\"timestamp\":{},\"connections\":[]}}",
        unix_timestamp_secs()
    )
}

pub(crate) fn render_connections_snapshot_payload(context: &StatsApiContext) -> String {
    context
        .connections_snapshot
        .read()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clone()
}

pub(crate) fn store_connections_snapshot(context: &StatsApiContext, payload: String) {
    let mut snapshot = context
        .connections_snapshot
        .write()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    *snapshot = payload;
}

pub(crate) fn sample_stats_rates(
    context: &StatsApiContext,
    bytes_in: u64,
    bytes_out: u64,
    now: Instant,
) -> (u64, u64) {
    let mut window = context
        .rate_window
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());

    match window.last_sample_at {
        None => {
            window.last_sample_at = Some(now);
            window.last_bytes_in = bytes_in;
            window.last_bytes_out = bytes_out;
        }
        Some(last_sample_at) => {
            let elapsed = now.saturating_duration_since(last_sample_at);
            if elapsed >= Duration::from_millis(STATS_RATE_SAMPLE_MIN_MS) {
                let elapsed_secs = elapsed.as_secs_f64();
                if elapsed_secs > 0.0 {
                    let delta_in = bytes_in.saturating_sub(window.last_bytes_in);
                    let delta_out = bytes_out.saturating_sub(window.last_bytes_out);

                    window.inbound_bps = (delta_in as f64 / elapsed_secs).round() as u64;
                    window.outbound_bps = (delta_out as f64 / elapsed_secs).round() as u64;
                    window.last_sample_at = Some(now);
                    window.last_bytes_in = bytes_in;
                    window.last_bytes_out = bytes_out;
                }
            }
        }
    }

    (window.inbound_bps, window.outbound_bps)
}

pub(crate) fn render_stats_payload(context: &StatsApiContext) -> String {
    let bytes_in = context.stats.rx.bytes_in.load(Ordering::Relaxed);
    let bytes_out = context.stats.tx.bytes_out.load(Ordering::Relaxed);
    let dropped_in = context.stats.rx.dropped_in.load(Ordering::Relaxed);
    let dropped_out = context.stats.tx.dropped_out.load(Ordering::Relaxed);
    let elapsed_secs = context.started_at.elapsed().as_secs();
    let (inbound_bps, outbound_bps) =
        sample_stats_rates(context, bytes_in, bytes_out, Instant::now());
    let dropped_pps = (dropped_in + dropped_out)
        .checked_div(elapsed_secs)
        .unwrap_or(0);

    let active_sessions = context.stats.active_sessions.load(Ordering::Relaxed);
    serde_json::json!({
        "version": RELAY_VERSION,
        "timestamp": unix_timestamp_secs(),
        "active_users": active_sessions,
        "active_sessions": active_sessions,
        "throttled_users": context.stats.throttled_users.load(Ordering::Relaxed),
        "inbound_bps": inbound_bps,
        "outbound_bps": outbound_bps,
        "dropped_in": dropped_in,
        "dropped_out": dropped_out,
        "dropped_pps": dropped_pps,
        "pool_exhausted": context.stats.tx.pool_exhausted.load(Ordering::Relaxed),
        "tcp_forwarded": context.stats.rx.tcp_forwarded.load(Ordering::Relaxed),
        "tun_udp_forwarded": context.stats.rx.tun_udp_forwarded.load(Ordering::Relaxed),
        "drops": context.stats.drop_reasons.to_json(),
        "config": context.runtime_config,
    })
    .to_string()
}

pub(crate) fn render_config_payload(context: &StatsApiContext) -> String {
    serde_json::json!({
        "timestamp": unix_timestamp_secs(),
        "config": context.runtime_config,
    })
    .to_string()
}

pub(crate) fn render_health_payload(context: &StatsApiContext) -> String {
    #[derive(Serialize)]
    struct Health<'a> {
        status: &'static str,
        server_id: &'a str,
        uptime_seconds: u64,
        version: &'static str,
    }
    serde_json::to_string(&Health {
        status: "ok",
        server_id: context.runtime_config.server_id.as_deref().unwrap_or(""),
        uptime_seconds: context.started_at.elapsed().as_secs(),
        version: RELAY_VERSION,
    })
    .unwrap_or_else(|_| "{\"status\":\"ok\"}".to_string())
}

#[derive(Serialize)]
struct ConnectionRowJson {
    user_id: String,
    session_id: String,
    auth_state: &'static str,
    connected_at: u64,
    last_activity_at: u64,
    bytes_in: u64,
    bytes_out: u64,
    client_endpoint: String,
    packets_in: u64,
    packets_out: u64,
    rtt_us: u64,
}

#[derive(Serialize)]
struct ConnectionsPayloadJson {
    timestamp: u64,
    connections: Vec<ConnectionRowJson>,
}

/// Render `/v1/connections` via `serde_json` (RFC 8259 compliant escaping).
pub(crate) fn render_connections_payload(context: &StatsApiContext) -> String {
    let mut rows: Vec<ConnectionRowJson> = context
        .sessions
        .iter()
        .map(|entry| {
            let snap = entry.value().snapshot_row();
            ConnectionRowJson {
                user_id: snap.user_id,
                session_id: format!("{:016x}", u64::from_be_bytes(snap.session_id)),
                auth_state: snap.auth_state.as_str(),
                connected_at: snap.connected_at,
                last_activity_at: snap.last_activity_at,
                bytes_in: snap.bytes_in,
                bytes_out: snap.bytes_out,
                client_endpoint: snap.client_endpoint.to_string(),
                packets_in: snap.packets_in,
                packets_out: snap.packets_out,
                rtt_us: snap.rtt_us,
            }
        })
        .collect();

    rows.sort_unstable_by_key(|row| std::cmp::Reverse(row.last_activity_at));

    serde_json::to_string(&ConnectionsPayloadJson {
        timestamp: unix_timestamp_secs(),
        connections: rows,
    })
    .unwrap_or_else(|_| empty_connections_payload())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::test_runtime_config;
    use crate::session::SessionRecord;
    use dashmap::DashMap;

    fn make_ctx() -> Arc<StatsApiContext> {
        StatsApiContext::new(
            Arc::new(DashMap::new()),
            Arc::new(Stats::new()),
            test_runtime_config(),
            Instant::now(),
        )
    }

    #[test]
    fn stats_payload_rates_drops_and_poison_recovery() {
        let ctx = make_ctx();
        ctx.stats.drop_in(DropReason::Auth);
        ctx.stats.drop_in(DropReason::ForbiddenDst);
        ctx.stats.drop_out(DropReason::TxQueue);
        ctx.stats.tx.pool_exhausted.store(17, Ordering::Relaxed);
        ctx.stats.rx.bytes_in.store(5_000, Ordering::Relaxed);
        ctx.stats.tx.bytes_out.store(8_000, Ordering::Relaxed);
        {
            let mut w = ctx.rate_window.lock().unwrap();
            w.last_sample_at = Some(Instant::now() - Duration::from_secs(2));
            w.last_bytes_in = 1_000;
            w.last_bytes_out = 2_000;
        }
        let parsed: serde_json::Value = serde_json::from_str(&render_stats_payload(&ctx)).unwrap();
        assert_eq!(parsed["dropped_in"], 2);
        assert_eq!(parsed["dropped_out"], 1);
        assert_eq!(parsed["drops"]["auth"], 1);
        assert_eq!(parsed["drops"]["forbidden_dst"], 1);
        assert_eq!(parsed["drops"]["tx_queue"], 1);
        assert_eq!(parsed["pool_exhausted"], 17);
        assert!((1_900..=2_100).contains(&parsed["inbound_bps"].as_u64().unwrap()));
        assert!((2_900..=3_100).contains(&parsed["outbound_bps"].as_u64().unwrap()));

        // Poisoned mutex & RwLock still recover cleanly.
        let c2 = Arc::clone(&ctx);
        let _ = std::thread::spawn(move || {
            let _g = c2.rate_window.lock().unwrap();
            panic!("poison");
        })
        .join();
        assert!(ctx.rate_window.is_poisoned());
        let _: serde_json::Value = serde_json::from_str(&render_stats_payload(&ctx)).unwrap();

        let c3 = Arc::clone(&ctx);
        let _ = std::thread::spawn(move || {
            let _g = c3.connections_snapshot.write().unwrap();
            panic!("poison");
        })
        .join();
        assert!(ctx.connections_snapshot.is_poisoned());
        store_connections_snapshot(&ctx, "{\"timestamp\":9,\"connections\":[]}".into());
        assert!(render_connections_snapshot_payload(&ctx).contains("\"timestamp\":9"));
    }

    #[test]
    fn connections_payload_sorts_and_escapes_control_chars() {
        let ctx = make_ctx();
        let s1 = SessionRecord::new_authenticated(
            1u64.to_be_bytes(),
            "user\"with\\ctrl\x01\n".into(),
            Some(9999),
            "1.1.1.1:1000".parse().unwrap(),
            100,
            100,
        );
        s1.record_ingress(500, 100, 100);
        let s2 = SessionRecord::new_legacy(
            2u64.to_be_bytes(),
            "2.2.2.2:2000".parse().unwrap(),
            200,
            200,
        );
        ctx.sessions.insert(1u64.to_be_bytes(), s1);
        ctx.sessions.insert(2u64.to_be_bytes(), s2);

        let raw = render_connections_payload(&ctx);
        let parsed: serde_json::Value = serde_json::from_str(&raw).unwrap();
        let conns = parsed["connections"].as_array().unwrap();
        assert_eq!(conns.len(), 2);
        assert_eq!(conns[0]["client_endpoint"], "2.2.2.2:2000");
        assert_eq!(conns[1]["user_id"], "user\"with\\ctrl\x01\n");
        assert_eq!(conns[1]["bytes_in"], 500);
    }
}
