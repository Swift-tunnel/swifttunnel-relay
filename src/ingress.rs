//! Shared ingress packet pipeline, offloaded auth worker, and unified
//! maintenance thread used identically by both `v1` and `v2` datapaths.
//!
//! Having a single ingress/control/cleanup engine guarantees v1 and v2 can
//! never drift on control frames, auth semantics, lease expiry, or telemetry.

use crate::account_budget::{self, RxFlowCache};
use crate::auth::{
    log_auth_verify_error, parse_auth_hello_token, verify_relay_ticket_once, PendingAuthLimiter,
    RelayAuthVerifyError, RelayTicketReplayCache,
};
use crate::clock::{exact_mono_ms, mono_timestamp_ms, refresh_coarse, unix_timestamp_secs};
use crate::config::{
    RelayAuthConfig, AUTH_ACK_AUTH_DISABLED, AUTH_ACK_FRAME_TYPE, AUTH_ACK_OK,
    AUTH_ACK_OWNER_MISMATCH, AUTH_ACK_REAUTH_REQUIRED, AUTH_CLOCK_SKEW_SECS, AUTH_HELLO_FRAME_TYPE,
    CLEANUP_INTERVAL, FLOW_GRACE_PERIOD, IP_HEADER_MIN, MAX_SESSIONS_PER_SRC_IP,
    MAX_SESSIONS_TOTAL, PING_FRAME_LEN, PING_FRAME_TYPE, PONG_FRAME_LEN, PONG_FRAME_TYPE,
    RESOLVE_REQUEST_FRAME_TYPE, RTT_REPORT_FRAME_LEN, RTT_REPORT_FRAME_TYPE, SESSION_ID_LEN,
    SESSION_TIMEOUT,
};
use crate::packet::{parse_ip_packet_full, OriginalPacketInfo, ParsedPacket};
use crate::pool::BufferPool;
use crate::resolve::{build_resolve_response, parse_resolve_request, ResolveJob, RobloxResolver};
use crate::session::{
    allow_source_event, decrement_source_session_count, increment_source_session_count,
    source_session_count, update_source_session_count_for_rebind, RxSourceRateCache, SessionMap,
    SessionRecord, SourceLimitKind, SourceRateLimiter,
};
use crate::stats::{
    render_connections_payload, store_connections_snapshot, DropReason, Stats, StatsApiContext,
};
use crate::tcp_tun::{InboundTunPacket, TunPayload, TunSessionCleanup};
use crossbeam_channel::Sender;
use dashmap::mapref::entry::Entry;
use dashmap::DashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

const AUTH_QUEUE_CAP: usize = 1024;

/// Backend-agnostic control-plane frame sender (used by RX, auth worker, and DNS resolver).
pub(crate) trait ControlSink: Send + Sync + 'static {
    fn send_control_frame(&self, addr: SocketAddr, session_id: [u8; SESSION_ID_LEN], bytes: &[u8]);
}

/// Datapath-specific UDP forwarding hooks.
pub(crate) trait UdpForwardBackend {
    fn forward_udp(
        &mut self,
        session: &Arc<SessionRecord>,
        client_addr: SocketAddr,
        game_addr: SocketAddr,
        original_info: OriginalPacketInfo,
        payload: &[u8],
        now_ms: u64,
    );

    fn on_keepalive(&mut self, session_id: [u8; SESSION_ID_LEN], client_addr: SocketAddr);
}

/// Callback invoked by the unified maintenance thread when a session expires.
pub(crate) type SessionRemoveHook = Arc<dyn Fn([u8; SESSION_ID_LEN]) + Send + Sync>;

/// Optional buffer pool for zero-copy TUN handoff (enabled on v2).
pub(crate) type OptionalPool = Option<Arc<BufferPool>>;

struct AuthJob {
    session_id: [u8; SESSION_ID_LEN],
    client_addr: SocketAddr,
    token: String,
    frame_len: usize,
}

type SessionCacheEntry = ([u8; SESSION_ID_LEN], Arc<SessionRecord>);

/// Coherent RX-local session cache avoiding DashMap lookups on steady-state
/// packets. Automatically invalidated whenever `eviction_epoch` advances.
struct RxSessionCache {
    seen_epoch: u64,
    slots: Box<[Option<SessionCacheEntry>]>,
}

impl RxSessionCache {
    fn new() -> Self {
        Self {
            seen_epoch: 0,
            slots: vec![None; 256].into_boxed_slice(),
        }
    }

    #[inline]
    fn slot_index(sid: [u8; SESSION_ID_LEN]) -> usize {
        let mut h = u64::from_ne_bytes(sid);
        h ^= h >> 33;
        h = h.wrapping_mul(0xff51afd7ed558ccd);
        ((h ^ (h >> 33)) as usize) & 255
    }

    #[inline]
    fn get(
        &mut self,
        sessions: &SessionMap,
        eviction_epoch: &AtomicU64,
        sid: [u8; SESSION_ID_LEN],
    ) -> Option<Arc<SessionRecord>> {
        let cur_epoch = eviction_epoch.load(Ordering::Acquire);
        if cur_epoch != self.seen_epoch {
            self.slots.fill(None);
            self.seen_epoch = cur_epoch;
        }
        let idx = Self::slot_index(sid);
        if let Some((cached_sid, ref rec)) = self.slots[idx] {
            if cached_sid == sid {
                return Some(Arc::clone(rec));
            }
        }
        let rec = sessions.get(&sid).map(|e| Arc::clone(e.value()))?;
        self.slots[idx] = Some((sid, Arc::clone(&rec)));
        Some(rec)
    }

    #[inline]
    fn put(&mut self, sid: [u8; SESSION_ID_LEN], rec: Arc<SessionRecord>) {
        let idx = Self::slot_index(sid);
        self.slots[idx] = Some((sid, rec));
    }
}

/// Shared state across RX, auth worker, maintenance thread, and HTTP API.
pub(crate) struct SharedRelayState {
    pub(crate) auth_config: RelayAuthConfig,
    pub(crate) sessions: Arc<SessionMap>,
    pub(crate) source_session_counts: Arc<DashMap<IpAddr, u64>>,
    pub(crate) source_limiter: Arc<SourceRateLimiter>,
    pub(crate) replay_cache: Arc<RelayTicketReplayCache>,
    pub(crate) pending_auth: Arc<PendingAuthLimiter>,
    pub(crate) stats: Arc<Stats>,
    pub(crate) eviction_epoch: Arc<AtomicU64>,
    pub(crate) tcp_enabled: bool,
    pub(crate) tun_udp_enabled: bool,
    pub(crate) tun_tx_sender: Option<Sender<InboundTunPacket>>,
}

/// Single-threaded RX ingress processor shared by v1 and v2.
pub(crate) struct IngressEngine {
    shared: Arc<SharedRelayState>,
    control_sink: Arc<dyn ControlSink>,
    auth_tx: Sender<AuthJob>,
    resolver: RobloxResolver,
    pool: OptionalPool,
    session_cache: RxSessionCache,
    source_rate_cache: RxSourceRateCache,
    flow_cache: RxFlowCache,
}

impl IngressEngine {
    pub(crate) fn new(
        shared: Arc<SharedRelayState>,
        control_sink: Arc<dyn ControlSink>,
        pool: OptionalPool,
    ) -> Self {
        let auth_tx = spawn_auth_worker(Arc::clone(&shared), Arc::clone(&control_sink));
        let sink_for_dns = Arc::clone(&control_sink);
        let resolver = RobloxResolver::start(move |addr, sid, response| {
            sink_for_dns.send_control_frame(addr, sid, &response);
        });

        Self {
            shared,
            control_sink,
            auth_tx,
            resolver,
            pool,
            session_cache: RxSessionCache::new(),
            source_rate_cache: RxSourceRateCache::new(),
            flow_cache: RxFlowCache::new(),
        }
    }

    /// Process one incoming client UDP frame.
    #[inline]
    pub(crate) fn handle_packet<B: UdpForwardBackend>(
        &mut self,
        buf: &[u8],
        client_addr: SocketAddr,
        backend: &mut B,
    ) {
        let len = buf.len();
        let stats = &self.shared.stats;
        stats.rx.packets_in.fetch_add(1, Ordering::Relaxed);
        stats.rx.bytes_in.fetch_add(len as u64, Ordering::Relaxed);

        if len < SESSION_ID_LEN {
            stats.drop_in(DropReason::TooSmall);
            return;
        }

        let mut session_id = [0u8; SESSION_ID_LEN];
        session_id.copy_from_slice(&buf[..SESSION_ID_LEN]);

        let now_ms = mono_timestamp_ms();
        let now_unix = unix_timestamp_secs();
        let now_sec = now_ms / 1000;
        let auth_required = self.shared.auth_config.mode.requires_auth();

        // Auth hello (`0xA1`): offloaded to the dedicated `relay-auth` thread so
        // Ed25519 signature floods never stall gameplay packet reception.
        if len >= SESSION_ID_LEN + 3 && buf[SESSION_ID_LEN] == AUTH_HELLO_FRAME_TYPE {
            self.handle_auth_hello(buf, len, session_id, client_addr, now_sec);
            return;
        }

        // Look up existing session via coherent RX-local cache (zero DashMap locks in steady state).
        let session = match self.session_cache.get(
            &self.shared.sessions,
            &self.shared.eviction_epoch,
            session_id,
        ) {
            Some(existing) => {
                if auth_required {
                    if !existing.client_addr_matches(client_addr) {
                        if self.shared.pending_auth.allow(client_addr.ip(), now_sec) {
                            send_small_ack(
                                self.control_sink.as_ref(),
                                client_addr,
                                session_id,
                                AUTH_ACK_REAUTH_REQUIRED,
                            );
                        }
                        stats.drop_in(DropReason::Auth);
                        return;
                    }
                    if !existing.auth_is_current(now_unix) {
                        stats.drop_in(DropReason::Auth);
                        return;
                    }
                } else if !existing.client_addr_matches(client_addr) {
                    let old_addr = existing.set_client_addr(client_addr);
                    update_source_session_count_for_rebind(
                        &self.shared.source_session_counts,
                        old_addr.ip(),
                        client_addr.ip(),
                    );
                }

                if !self.source_rate_cache.allow(
                    &self.shared.source_limiter,
                    stats,
                    client_addr,
                    SourceLimitKind::Packet,
                    now_sec,
                ) {
                    return;
                }

                existing.record_ingress(len, now_ms, now_unix);
                existing
            }
            None => {
                if auth_required {
                    stats.drop_in(DropReason::Auth);
                    return;
                }
                let Some(created) = self.admit_legacy_session(
                    session_id,
                    client_addr,
                    len,
                    now_ms,
                    now_unix,
                    now_sec,
                ) else {
                    return;
                };
                created
            }
        };

        // Fast path: IPv4 data packets (`version == 4` -> high nibble 0x40) skip
        // all control-frame checks in a single branch.
        if len >= SESSION_ID_LEN + IP_HEADER_MIN && (buf[SESSION_ID_LEN] >> 4) == 4 {
            self.handle_ip_data(
                &buf[SESSION_ID_LEN..len],
                &session,
                client_addr,
                now_ms,
                backend,
            );
            return;
        }

        self.handle_non_ipv4_frame(buf, len, &session, client_addr, backend);
    }

    #[cold]
    fn handle_auth_hello(
        &mut self,
        buf: &[u8],
        len: usize,
        session_id: [u8; SESSION_ID_LEN],
        client_addr: SocketAddr,
        now_sec: u64,
    ) {
        if !self.shared.auth_config.mode.requires_auth() {
            send_small_ack(
                self.control_sink.as_ref(),
                client_addr,
                session_id,
                AUTH_ACK_AUTH_DISABLED,
            );
            return;
        }
        if !self.shared.pending_auth.allow(client_addr.ip(), now_sec) {
            self.shared.stats.drop_in(DropReason::RateLimit);
            return;
        }
        let token = match parse_auth_hello_token(buf, len) {
            Ok(tok) => tok.to_string(),
            Err(err) => {
                send_small_ack(
                    self.control_sink.as_ref(),
                    client_addr,
                    session_id,
                    err.ack_status(),
                );
                return;
            }
        };

        if self
            .auth_tx
            .try_send(AuthJob {
                session_id,
                client_addr,
                token,
                frame_len: len,
            })
            .is_err()
        {
            self.shared.stats.drop_in(DropReason::RateLimit);
        }
    }

    #[cold]
    fn admit_legacy_session(
        &mut self,
        session_id: [u8; SESSION_ID_LEN],
        client_addr: SocketAddr,
        len: usize,
        now_ms: u64,
        now_unix: u64,
        now_sec: u64,
    ) -> Option<Arc<SessionRecord>> {
        let stats = &self.shared.stats;
        if !self.source_rate_cache.allow(
            &self.shared.source_limiter,
            stats,
            client_addr,
            SourceLimitKind::Packet,
            now_sec,
        ) {
            return None;
        }
        if self.shared.sessions.len() >= MAX_SESSIONS_TOTAL
            || source_session_count(&self.shared.source_session_counts, client_addr.ip())
                >= MAX_SESSIONS_PER_SRC_IP as u64
        {
            stats.drop_in(DropReason::Capacity);
            return None;
        }
        if !self.source_rate_cache.allow(
            &self.shared.source_limiter,
            stats,
            client_addr,
            SourceLimitKind::NewSession,
            now_sec,
        ) {
            return None;
        }

        let rec = match self.shared.sessions.entry(session_id) {
            Entry::Occupied(entry) => Arc::clone(entry.get()),
            Entry::Vacant(entry) => {
                let rec = SessionRecord::new_legacy(session_id, client_addr, now_ms, now_unix);
                entry.insert(Arc::clone(&rec));
                increment_source_session_count(
                    &self.shared.source_session_counts,
                    client_addr.ip(),
                );
                stats.active_sessions.fetch_add(1, Ordering::Relaxed);
                rec
            }
        };
        rec.record_ingress(len, now_ms, now_unix);
        self.session_cache.put(session_id, Arc::clone(&rec));
        Some(rec)
    }

    #[inline]
    fn handle_ip_data<B: UdpForwardBackend>(
        &mut self,
        ip_packet: &[u8],
        session: &Arc<SessionRecord>,
        client_addr: SocketAddr,
        now_ms: u64,
        backend: &mut B,
    ) {
        let stats = &self.shared.stats;
        let parsed = match parse_ip_packet_full(ip_packet) {
            Some(p) => p,
            None => {
                stats.drop_in(DropReason::Parse);
                return;
            }
        };

        if matches!(parsed, ParsedPacket::ForbiddenDst) {
            stats.drop_in(DropReason::ForbiddenDst);
            return;
        }

        if !account_budget::allow_inbound(
            session.budget_account(),
            session.is_authenticated(),
            session.session_id,
            ip_packet,
            &mut self.flow_cache,
        ) {
            stats.drop_in(DropReason::RateLimit);
            return;
        }

        match parsed {
            ParsedPacket::ForbiddenDst => unreachable!(),
            ParsedPacket::Udp {
                game_addr,
                payload,
                original_info,
                raw_ip_packet,
            } => {
                session.maybe_set_legacy_src_ip(original_info.src_ip);
                if self.shared.tun_udp_enabled {
                    self.send_to_tun(session, raw_ip_packet, 17);
                    return;
                }
                backend.forward_udp(
                    session,
                    client_addr,
                    game_addr,
                    original_info,
                    payload,
                    now_ms,
                );
            }
            ParsedPacket::Tcp {
                original_info,
                raw_ip_packet,
            } => {
                session.maybe_set_legacy_src_ip(original_info.src_ip);
                if self.shared.tcp_enabled {
                    self.send_to_tun(session, raw_ip_packet, 6);
                } else {
                    stats.drop_in(DropReason::TcpDisabled);
                }
            }
            ParsedPacket::Fragment {
                protocol,
                src_ip,
                raw_ip_packet,
            } => {
                session.maybe_set_legacy_src_ip(src_ip);
                let can_tun = (protocol == 17 && self.shared.tun_udp_enabled)
                    || (protocol == 6 && self.shared.tcp_enabled);
                if can_tun {
                    self.send_to_tun(session, raw_ip_packet, protocol);
                } else {
                    stats.drop_in(DropReason::Fragment);
                }
            }
        }
    }

    fn send_to_tun(&self, session: &Arc<SessionRecord>, raw_ip_packet: &[u8], protocol: u8) {
        let stats = &self.shared.stats;
        let Some(ref tun_sender) = self.shared.tun_tx_sender else {
            stats.drop_in(DropReason::TunQueue);
            return;
        };

        let payload = if let Some(ref pool) = self.pool {
            let Some(mut buf) = pool.try_acquire() else {
                stats.drop_in(DropReason::Pool);
                stats.tx.pool_exhausted.fetch_add(1, Ordering::Relaxed);
                return;
            };
            if raw_ip_packet.len() > buf.spare_mut().len() {
                stats.drop_in(DropReason::Parse);
                return;
            }
            buf.spare_mut()[..raw_ip_packet.len()].copy_from_slice(raw_ip_packet);
            buf.set_len(raw_ip_packet.len());
            TunPayload::Pool(buf)
        } else {
            TunPayload::Owned(raw_ip_packet.to_vec())
        };

        if tun_sender
            .try_send(InboundTunPacket {
                session: Arc::clone(session),
                payload,
            })
            .is_err()
        {
            stats.drop_in(DropReason::TunQueue);
        } else if protocol == 6 {
            stats.rx.tcp_forwarded.fetch_add(1, Ordering::Relaxed);
        } else {
            stats.rx.tun_udp_forwarded.fetch_add(1, Ordering::Relaxed);
        }
    }

    #[cold]
    fn handle_non_ipv4_frame<B: UdpForwardBackend>(
        &mut self,
        buf: &[u8],
        len: usize,
        session: &Arc<SessionRecord>,
        client_addr: SocketAddr,
        backend: &mut B,
    ) {
        let session_id = session.session_id;

        // Keepalive (8 bytes, session_id only).
        if len == SESSION_ID_LEN {
            backend.on_keepalive(session_id, client_addr);
            return;
        }

        let frame_type = buf[SESSION_ID_LEN];
        match frame_type {
            PING_FRAME_TYPE if len == PING_FRAME_LEN => {
                let mut pong = [0u8; PONG_FRAME_LEN];
                pong[..SESSION_ID_LEN].copy_from_slice(&session_id);
                pong[SESSION_ID_LEN] = PONG_FRAME_TYPE;
                // Copy seq (4B) + client_ts_mono_ms (8B) directly.
                pong[SESSION_ID_LEN + 1..SESSION_ID_LEN + 13]
                    .copy_from_slice(&buf[SESSION_ID_LEN + 1..SESSION_ID_LEN + 13]);
                pong[SESSION_ID_LEN + 13..SESSION_ID_LEN + 21]
                    .copy_from_slice(&exact_mono_ms().to_be_bytes());
                self.control_sink
                    .send_control_frame(client_addr, session_id, &pong);
            }
            PONG_FRAME_TYPE if len == PONG_FRAME_LEN => {
                // Defensive ignore of client-originated pong.
            }
            RTT_REPORT_FRAME_TYPE if len == RTT_REPORT_FRAME_LEN => {
                let rtt_us = u32::from_be_bytes([
                    buf[SESSION_ID_LEN + 1],
                    buf[SESSION_ID_LEN + 2],
                    buf[SESSION_ID_LEN + 3],
                    buf[SESSION_ID_LEN + 4],
                ]);
                session.last_rtt_us.store(rtt_us as u64, Ordering::Relaxed);
            }
            RESOLVE_REQUEST_FRAME_TYPE => {
                if let Some((request_id, hosts)) = parse_resolve_request(buf, len) {
                    log::info!(
                        "Resolve request {} for {} host(s) from session {:016x}",
                        request_id,
                        hosts.len(),
                        u64::from_be_bytes(session_id)
                    );
                    if let Some(cached) = self.resolver.try_cached_answers(&hosts) {
                        let resp = build_resolve_response(&session_id, request_id, &cached);
                        self.control_sink
                            .send_control_frame(client_addr, session_id, &resp);
                    } else if !self.resolver.enqueue(ResolveJob {
                        session_id,
                        client_addr,
                        request_id,
                        hosts,
                    }) {
                        self.shared.stats.drop_in(DropReason::RateLimit);
                    }
                }
            }
            _ => {
                if len < SESSION_ID_LEN + IP_HEADER_MIN {
                    self.shared.stats.drop_in(DropReason::TooSmall);
                } else {
                    self.shared.stats.drop_in(DropReason::Parse);
                }
            }
        }
    }
}

#[inline]
fn send_small_ack(
    sink: &dyn ControlSink,
    client_addr: SocketAddr,
    session_id: [u8; SESSION_ID_LEN],
    status: u8,
) {
    let mut frame = [0u8; SESSION_ID_LEN + 2];
    frame[..SESSION_ID_LEN].copy_from_slice(&session_id);
    frame[SESSION_ID_LEN] = AUTH_ACK_FRAME_TYPE;
    frame[SESSION_ID_LEN + 1] = status;
    sink.send_control_frame(client_addr, session_id, &frame);
}

fn spawn_auth_worker(
    shared: Arc<SharedRelayState>,
    control_sink: Arc<dyn ControlSink>,
) -> Sender<AuthJob> {
    let (tx, rx) = crossbeam_channel::bounded::<AuthJob>(AUTH_QUEUE_CAP);
    std::thread::Builder::new()
        .name("relay-auth".into())
        .spawn(move || {
            while let Ok(job) = rx.recv() {
                process_auth_job(&shared, control_sink.as_ref(), job);
            }
        })
        .expect("failed to spawn relay-auth thread");
    tx
}

fn process_auth_job(shared: &SharedRelayState, sink: &dyn ControlSink, job: AuthJob) {
    let now_unix = unix_timestamp_secs();
    let now_ms = mono_timestamp_ms();
    let now_sec = now_ms / 1000;

    let ticket = match verify_relay_ticket_once(
        &job.token,
        job.session_id,
        &shared.auth_config,
        now_unix,
        &shared.replay_cache,
    ) {
        Ok(ticket) => ticket,
        Err(err) => {
            log_auth_verify_error(err, job.client_addr, job.session_id);
            send_small_ack(sink, job.client_addr, job.session_id, err.ack_status());
            return;
        }
    };

    if !allow_source_event(
        &shared.source_limiter,
        &shared.stats,
        job.client_addr,
        SourceLimitKind::Packet,
        now_sec,
    ) {
        return;
    }

    let is_new = !shared.sessions.contains_key(&job.session_id);
    if is_new {
        if shared.sessions.len() >= MAX_SESSIONS_TOTAL
            || source_session_count(&shared.source_session_counts, job.client_addr.ip())
                >= MAX_SESSIONS_PER_SRC_IP as u64
        {
            shared.stats.drop_in(DropReason::Capacity);
            return;
        }
        if !allow_source_event(
            &shared.source_limiter,
            &shared.stats,
            job.client_addr,
            SourceLimitKind::NewSession,
            now_sec,
        ) {
            return;
        }
    }

    let lease_exp = ticket.lease.then_some(ticket.exp);
    match shared.sessions.entry(job.session_id) {
        Entry::Occupied(entry) => {
            let rec = Arc::clone(entry.get());
            drop(entry);
            match rec.apply_authenticated_ticket(
                ticket.user_id,
                lease_exp,
                job.client_addr,
                now_ms,
                now_unix,
            ) {
                Ok(old_addr) => {
                    update_source_session_count_for_rebind(
                        &shared.source_session_counts,
                        old_addr.ip(),
                        job.client_addr.ip(),
                    );
                    rec.record_ingress(job.frame_len, now_ms, now_unix);
                    send_small_ack(sink, job.client_addr, job.session_id, AUTH_ACK_OK);
                }
                Err(()) => {
                    log_auth_verify_error(
                        RelayAuthVerifyError::OwnerMismatch,
                        job.client_addr,
                        job.session_id,
                    );
                    send_small_ack(
                        sink,
                        job.client_addr,
                        job.session_id,
                        AUTH_ACK_OWNER_MISMATCH,
                    );
                }
            }
        }
        Entry::Vacant(entry) => {
            let rec = SessionRecord::new_authenticated(
                job.session_id,
                ticket.user_id,
                lease_exp,
                job.client_addr,
                now_ms,
                now_unix,
            );
            rec.record_ingress(job.frame_len, now_ms, now_unix);
            entry.insert(rec);
            increment_source_session_count(&shared.source_session_counts, job.client_addr.ip());
            shared.stats.active_sessions.fetch_add(1, Ordering::Relaxed);
            send_small_ack(sink, job.client_addr, job.session_id, AUTH_ACK_OK);
        }
    }
}

/// Spawn the single unified maintenance thread handling:
/// - Coarse clock refresh (non-Linux)
/// - 1s `/v1/connections` snapshot refresh (when stats API enabled)
/// - 30s session lease/idle expiry, TUN cleanup, rate-limiter & replay-cache
///   pruning, and account-budget maintenance
/// - 60s periodic stats logging
pub(crate) fn spawn_maintenance_thread(
    shared: Arc<SharedRelayState>,
    stats_ctx: Arc<StatsApiContext>,
    stats_snapshot_enabled: bool,
    tun_cleanup: Option<TunSessionCleanup>,
    on_session_removed: SessionRemoveHook,
    flow_count_reader: Arc<dyn Fn() -> u64 + Send + Sync>,
) {
    // Prime coarse clock immediately before RX starts.
    refresh_coarse();

    std::thread::Builder::new()
        .name("relay-maint".into())
        .spawn(move || {
            #[cfg(target_os = "linux")]
            let tick = Duration::from_secs(1);
            #[cfg(not(target_os = "linux"))]
            let tick = Duration::from_millis(50);

            let started = Instant::now();
            let mut next_snapshot = Instant::now() + Duration::from_secs(1);
            let mut next_cleanup = Instant::now() + CLEANUP_INTERVAL;
            let mut next_log = Instant::now() + Duration::from_secs(60);

            let session_idle_limit_ms = (SESSION_TIMEOUT + FLOW_GRACE_PERIOD).as_millis() as u64;
            let lease_grace_secs = FLOW_GRACE_PERIOD.as_secs() + AUTH_CLOCK_SKEW_SECS;

            loop {
                std::thread::sleep(tick);
                #[cfg(not(target_os = "linux"))]
                refresh_coarse();

                let now = Instant::now();

                if stats_snapshot_enabled && now >= next_snapshot {
                    next_snapshot = now + Duration::from_secs(1);
                    let payload = render_connections_payload(&stats_ctx);
                    store_connections_snapshot(&stats_ctx, payload);
                }

                if now >= next_cleanup {
                    next_cleanup = now + CLEANUP_INTERVAL;
                    let now_ms = mono_timestamp_ms();
                    let now_unix = unix_timestamp_secs();
                    let now_sec = now_ms / 1000;

                    let mut removed = 0u32;
                    shared.sessions.retain(|sid, session| {
                        let lease_long_over = session.lease_expires_at_unix().is_some_and(|exp| {
                            now_unix >= exp.saturating_add(lease_grace_secs)
                        });
                        let idle = now_ms.saturating_sub(session.last_activity_ms())
                            >= session_idle_limit_ms;
                        if lease_long_over || idle {
                            decrement_source_session_count(
                                &shared.source_session_counts,
                                session.client_addr().ip(),
                            );
                            shared.stats.active_sessions.fetch_sub(1, Ordering::Relaxed);
                            on_session_removed(*sid);
                            removed += 1;
                            return false;
                        }
                        true
                    });

                    if removed > 0 {
                        shared.eviction_epoch.fetch_add(1, Ordering::Release);
                        log::info!(
                            "Cleanup: sessions_removed={}, sessions={}",
                            removed,
                            shared.sessions.len()
                        );
                    }

                    if let Some(ref tun) = tun_cleanup {
                        tun.remove_expired(|sid| shared.sessions.contains_key(sid));
                    }
                    shared.source_limiter.prune_idle(now_sec);
                    shared.replay_cache.prune_now(now_unix);
                    account_budget::maintain_now();
                }

                if now >= next_log {
                    next_log = now + Duration::from_secs(60);
                    let elapsed = started.elapsed().as_secs_f64().max(1.0);
                    let pkts_in = shared.stats.rx.packets_in.load(Ordering::Relaxed);
                    let pkts_out = shared.stats.tx.packets_out.load(Ordering::Relaxed);
                    let bytes_in = shared.stats.rx.bytes_in.load(Ordering::Relaxed);
                    let bytes_out = shared.stats.tx.bytes_out.load(Ordering::Relaxed);
                    let dropped_in = shared.stats.rx.dropped_in.load(Ordering::Relaxed);
                    let dropped_out = shared.stats.tx.dropped_out.load(Ordering::Relaxed);
                    let pool_exhausted = shared.stats.tx.pool_exhausted.load(Ordering::Relaxed);
                    let flows = flow_count_reader();
                    shared.stats.active_flows.store(flows, Ordering::Relaxed);

                    log::info!(
                        "Stats: in={} out={} ({:.1}/{:.1} MB), {:.0} pkt/s, sessions={}, flows={}, dropped={}+{}, pool_exhausted={}",
                        pkts_in,
                        pkts_out,
                        bytes_in as f64 / 1_000_000.0,
                        bytes_out as f64 / 1_000_000.0,
                        (pkts_in + pkts_out) as f64 / elapsed,
                        shared.stats.active_sessions.load(Ordering::Relaxed),
                        flows,
                        dropped_in,
                        dropped_out,
                        pool_exhausted,
                    );
                }
            }
        })
        .expect("failed to spawn relay-maint thread");
}
