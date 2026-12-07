//! Lock-minimized session store and lock-free per-source rate limiter.
//!
//! Key design improvements over the original implementation:
//! - Traffic counters (`bytes_in/out`, `packets_in/out`, `last_rtt_us`) live
//!   directly inside [`SessionRecord`], eliminating the separate
//!   `session_traffic` DashMap and making `sessions <-> session_traffic` lock
//!   inversions structurally impossible.
//! - IPv4 `client_addr`, `auth_state`, `lease_expires_at_unix`, and activity
//!   timestamps are stored in atomics so steady-state RX, shard, and TX paths
//!   perform **zero write locks**.
//! - An authenticated session's [`account_budget::Account`] handle is bound
//!   once in a `OnceLock` (session ownership never transfers), eliminating
//!   per-packet `DashMap` lookups into the budget table.
//! - [`SourceRateLimiter`] packs `(window_sec, count)` into `AtomicU64` buckets
//!   so hot-path checks only take a shared read lock (or hit an RX-local cache).

use crate::account_budget::{self, Account};
use crate::config::{
    MAX_NEW_FLOWS_PER_SOURCE_WINDOW, MAX_NEW_SESSIONS_PER_SOURCE_WINDOW,
    MAX_PACKETS_PER_SOURCE_WINDOW, MAX_SESSIONS_TOTAL, SESSION_ID_LEN, SOURCE_RATE_IDLE_TTL_SECS,
};
use crate::stats::{DropReason, Stats};
use dashmap::DashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::atomic::{AtomicU64, AtomicU8, Ordering};
use std::sync::{Arc, OnceLock, RwLock};

const AUTH_STATE_LEGACY: u8 = 0;
const AUTH_STATE_AUTHENTICATED: u8 = 1;
const PACKED_V4_TAG: u64 = 1u64 << 63;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SessionAuthState {
    Legacy,
    Authenticated,
}

impl SessionAuthState {
    #[inline]
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Legacy => "legacy",
            Self::Authenticated => "authenticated",
        }
    }

    #[inline]
    fn from_u8(raw: u8) -> Self {
        if raw == AUTH_STATE_AUTHENTICATED {
            Self::Authenticated
        } else {
            Self::Legacy
        }
    }
}

#[inline]
fn pack_ipv4_addr(addr: SocketAddr) -> Option<u64> {
    match addr {
        SocketAddr::V4(v4) => {
            let ip = u32::from(*v4.ip()) as u64;
            let port = v4.port() as u64;
            Some(PACKED_V4_TAG | (ip << 16) | port)
        }
        SocketAddr::V6(_) => None,
    }
}

#[inline]
fn unpack_ipv4_addr(packed: u64) -> Option<SocketAddr> {
    if (packed & PACKED_V4_TAG) == 0 {
        return None;
    }
    let ip = Ipv4Addr::from(((packed >> 16) & 0xFFFF_FFFF) as u32);
    let port = (packed & 0xFFFF) as u16;
    Some(SocketAddr::V4(SocketAddrV4::new(ip, port)))
}

/// Default identity until we observe a tunnel source IP or strict auth identity.
pub(crate) fn derive_user_id(session_id: [u8; SESSION_ID_LEN]) -> String {
    format!("session-{:016x}", u64::from_be_bytes(session_id))
}

struct SessionMeta {
    user_id: String,
    /// Fallback client endpoint when IPv6 is used (or always kept in sync).
    client_addr_fallback: SocketAddr,
}

/// Unified session record holding both auth/lease state and traffic counters.
///
/// Hot-path reads and writes use only relaxed/acquire-release atomics.
pub(crate) struct SessionRecord {
    pub(crate) session_id: [u8; SESSION_ID_LEN],
    pub(crate) created_at_unix: u64,
    auth_state: AtomicU8,
    /// `0` means no lease (legacy); `> 0` is the Unix expiry timestamp.
    lease_expires_at_unix: AtomicU64,
    /// Packed IPv4 `SocketAddr` when high bit is set; `0` means use `meta`.
    client_addr_v4: AtomicU64,
    /// Coarse monotonic ms of last activity (for idle cleanup).
    last_activity_ms: AtomicU64,
    /// Coarse Unix seconds of last activity (for telemetry snapshots).
    last_activity_unix: AtomicU64,
    // Embedded per-session traffic counters.
    pub(crate) bytes_in: AtomicU64,
    pub(crate) bytes_out: AtomicU64,
    pub(crate) packets_in: AtomicU64,
    pub(crate) packets_out: AtomicU64,
    pub(crate) last_rtt_us: AtomicU64,
    /// Bound once when the session authenticates (ownership never transfers).
    budget_account: OnceLock<Arc<Account>>,
    /// Cold metadata touched only on creation, auth/rebind, legacy src-IP
    /// update, or the 1-second connections snapshot.
    meta: RwLock<SessionMeta>,
}

/// Snapshot view of a session for `/v1/connections`.
pub(crate) struct SessionSnapshotRow {
    pub(crate) user_id: String,
    pub(crate) session_id: [u8; SESSION_ID_LEN],
    pub(crate) auth_state: SessionAuthState,
    pub(crate) connected_at: u64,
    pub(crate) last_activity_at: u64,
    pub(crate) bytes_in: u64,
    pub(crate) bytes_out: u64,
    pub(crate) client_endpoint: SocketAddr,
    pub(crate) packets_in: u64,
    pub(crate) packets_out: u64,
    pub(crate) rtt_us: u64,
}

impl SessionRecord {
    pub(crate) fn new_legacy(
        session_id: [u8; SESSION_ID_LEN],
        client_addr: SocketAddr,
        now_ms: u64,
        now_unix: u64,
    ) -> Arc<Self> {
        let packed = pack_ipv4_addr(client_addr).unwrap_or(0);
        Arc::new(Self {
            session_id,
            created_at_unix: now_unix,
            auth_state: AtomicU8::new(AUTH_STATE_LEGACY),
            lease_expires_at_unix: AtomicU64::new(0),
            client_addr_v4: AtomicU64::new(packed),
            last_activity_ms: AtomicU64::new(now_ms),
            last_activity_unix: AtomicU64::new(now_unix),
            bytes_in: AtomicU64::new(0),
            bytes_out: AtomicU64::new(0),
            packets_in: AtomicU64::new(0),
            packets_out: AtomicU64::new(0),
            last_rtt_us: AtomicU64::new(0),
            budget_account: OnceLock::new(),
            meta: RwLock::new(SessionMeta {
                user_id: derive_user_id(session_id),
                client_addr_fallback: client_addr,
            }),
        })
    }

    pub(crate) fn new_authenticated(
        session_id: [u8; SESSION_ID_LEN],
        user_id: String,
        lease_expires_at_unix: Option<u64>,
        client_addr: SocketAddr,
        now_ms: u64,
        now_unix: u64,
    ) -> Arc<Self> {
        let packed = pack_ipv4_addr(client_addr).unwrap_or(0);
        let budget = OnceLock::new();
        if let Some(acct) = account_budget::bind_account(&user_id) {
            let _ = budget.set(acct);
        }
        Arc::new(Self {
            session_id,
            created_at_unix: now_unix,
            auth_state: AtomicU8::new(AUTH_STATE_AUTHENTICATED),
            lease_expires_at_unix: AtomicU64::new(lease_expires_at_unix.unwrap_or(0)),
            client_addr_v4: AtomicU64::new(packed),
            last_activity_ms: AtomicU64::new(now_ms),
            last_activity_unix: AtomicU64::new(now_unix),
            bytes_in: AtomicU64::new(0),
            bytes_out: AtomicU64::new(0),
            packets_in: AtomicU64::new(0),
            packets_out: AtomicU64::new(0),
            last_rtt_us: AtomicU64::new(0),
            budget_account: budget,
            meta: RwLock::new(SessionMeta {
                user_id,
                client_addr_fallback: client_addr,
            }),
        })
    }

    #[inline]
    pub(crate) fn auth_state(&self) -> SessionAuthState {
        SessionAuthState::from_u8(self.auth_state.load(Ordering::Acquire))
    }

    #[inline]
    pub(crate) fn is_authenticated(&self) -> bool {
        self.auth_state.load(Ordering::Acquire) == AUTH_STATE_AUTHENTICATED
    }

    #[inline]
    pub(crate) fn lease_expires_at_unix(&self) -> Option<u64> {
        let v = self.lease_expires_at_unix.load(Ordering::Acquire);
        (v != 0).then_some(v)
    }

    /// Return the current client endpoint in ~1 ns for IPv4 (atomic load).
    #[inline]
    pub(crate) fn client_addr(&self) -> SocketAddr {
        let packed = self.client_addr_v4.load(Ordering::Acquire);
        if let Some(addr) = unpack_ipv4_addr(packed) {
            return addr;
        }
        self.meta
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .client_addr_fallback
    }

    /// Lock-free endpoint comparison for IPv4.
    #[inline]
    pub(crate) fn client_addr_matches(&self, addr: SocketAddr) -> bool {
        if let Some(target) = pack_ipv4_addr(addr) {
            let cur = self.client_addr_v4.load(Ordering::Acquire);
            if cur != 0 {
                return cur == target;
            }
        }
        self.client_addr() == addr
    }

    /// Update client endpoint (called on legacy NAT rebind or verified auth rebind).
    pub(crate) fn set_client_addr(&self, addr: SocketAddr) -> SocketAddr {
        let old = self.client_addr();
        if old == addr {
            return old;
        }
        {
            let mut meta = self.meta.write().unwrap_or_else(|e| e.into_inner());
            meta.client_addr_fallback = addr;
        }
        self.client_addr_v4
            .store(pack_ipv4_addr(addr).unwrap_or(0), Ordering::Release);
        old
    }

    /// Paid coverage check (return path): legacy sessions have `None` and stay
    /// open; leased sessions stop immediately at expiry.
    #[inline]
    pub(crate) fn lease_is_current(&self, now_unix: u64) -> bool {
        let exp = self.lease_expires_at_unix.load(Ordering::Acquire);
        exp == 0 || now_unix < exp
    }

    /// Auth + active lease check (ingress / authenticated forwarding).
    #[inline]
    pub(crate) fn auth_is_current(&self, now_unix: u64) -> bool {
        self.is_authenticated() && {
            let exp = self.lease_expires_at_unix.load(Ordering::Acquire);
            exp != 0 && now_unix < exp
        }
    }

    /// Resolve the validated endpoint at final send time.
    #[inline]
    pub(crate) fn forwarding_addr(&self, auth_required: bool, now_unix: u64) -> Option<SocketAddr> {
        let current = if auth_required {
            self.auth_is_current(now_unix)
        } else {
            self.lease_is_current(now_unix)
        };
        current.then(|| self.client_addr())
    }

    /// Authenticated sessions reject endpoint changes unless proven by a fresh
    /// auth hello frame.
    #[cfg(test)]
    #[inline]
    pub(crate) fn source_allowed(
        &self,
        auth_required: bool,
        client_addr: SocketAddr,
        is_auth_hello: bool,
    ) -> bool {
        if !auth_required || !self.is_authenticated() {
            return true;
        }
        is_auth_hello || self.client_addr_matches(client_addr)
    }

    /// Attempt to bind/renew authentication on an existing session.
    /// Returns `Err(())` on owner conflict (different authenticated `user_id`).
    pub(crate) fn apply_authenticated_ticket(
        &self,
        user_id: String,
        lease_expires_at_unix: Option<u64>,
        client_addr: SocketAddr,
        now_ms: u64,
        now_unix: u64,
    ) -> Result<SocketAddr, ()> {
        let mut meta = self.meta.write().unwrap_or_else(|e| e.into_inner());
        if self.is_authenticated() && meta.user_id != user_id {
            return Err(());
        }
        let old_addr = meta.client_addr_fallback;
        meta.user_id = user_id.clone();
        meta.client_addr_fallback = client_addr;
        drop(meta);

        if self.budget_account.get().is_none() {
            if let Some(acct) = account_budget::bind_account(&user_id) {
                let _ = self.budget_account.set(acct);
            }
        }
        self.client_addr_v4
            .store(pack_ipv4_addr(client_addr).unwrap_or(0), Ordering::Release);
        self.lease_expires_at_unix
            .store(lease_expires_at_unix.unwrap_or(0), Ordering::Release);
        self.auth_state
            .store(AUTH_STATE_AUTHENTICATED, Ordering::Release);
        self.touch(now_ms, now_unix);
        Ok(old_addr)
    }

    /// Best-effort tunnel source IP identity when running in legacy (`off`) mode.
    #[inline]
    pub(crate) fn maybe_set_legacy_src_ip(&self, src_ip: Ipv4Addr) {
        if self.is_authenticated() {
            return;
        }
        let mut meta = self.meta.write().unwrap_or_else(|e| e.into_inner());
        if !self.is_authenticated() {
            let ip_str = src_ip.to_string();
            if meta.user_id != ip_str {
                meta.user_id = ip_str;
            }
        }
    }

    #[inline]
    pub(crate) fn budget_account(&self) -> Option<&Arc<Account>> {
        self.budget_account.get()
    }

    #[inline]
    pub(crate) fn touch(&self, now_ms: u64, now_unix: u64) {
        self.last_activity_ms.store(now_ms, Ordering::Relaxed);
        self.last_activity_unix.store(now_unix, Ordering::Relaxed);
    }

    #[inline]
    pub(crate) fn record_ingress(&self, packet_len: usize, now_ms: u64, now_unix: u64) {
        self.bytes_in
            .fetch_add(packet_len as u64, Ordering::Relaxed);
        self.packets_in.fetch_add(1, Ordering::Relaxed);
        self.touch(now_ms, now_unix);
    }

    #[inline]
    pub(crate) fn record_egress(&self, packet_len: usize, now_unix: u64) {
        self.bytes_out
            .fetch_add(packet_len as u64, Ordering::Relaxed);
        self.packets_out.fetch_add(1, Ordering::Relaxed);
        self.last_activity_unix.store(now_unix, Ordering::Relaxed);
    }

    #[inline]
    pub(crate) fn last_activity_ms(&self) -> u64 {
        self.last_activity_ms.load(Ordering::Relaxed)
    }

    pub(crate) fn snapshot_row(&self) -> SessionSnapshotRow {
        let meta = self.meta.read().unwrap_or_else(|e| e.into_inner());
        let user_id = meta.user_id.clone();
        let fallback_addr = meta.client_addr_fallback;
        drop(meta);

        let endpoint =
            unpack_ipv4_addr(self.client_addr_v4.load(Ordering::Acquire)).unwrap_or(fallback_addr);
        SessionSnapshotRow {
            user_id,
            session_id: self.session_id,
            auth_state: self.auth_state(),
            connected_at: self.created_at_unix,
            last_activity_at: self.last_activity_unix.load(Ordering::Relaxed),
            bytes_in: self.bytes_in.load(Ordering::Relaxed),
            bytes_out: self.bytes_out.load(Ordering::Relaxed),
            client_endpoint: endpoint,
            packets_in: self.packets_in.load(Ordering::Relaxed),
            packets_out: self.packets_out.load(Ordering::Relaxed),
            rtt_us: self.last_rtt_us.load(Ordering::Relaxed),
        }
    }
}

pub(crate) type SessionMap = DashMap<[u8; SESSION_ID_LEN], Arc<SessionRecord>>;

// ---------------------------------------------------------------------------
// Per-source session count helpers
// ---------------------------------------------------------------------------

pub(crate) fn source_session_count(
    source_session_counts: &DashMap<IpAddr, u64>,
    source_ip: IpAddr,
) -> u64 {
    source_session_counts
        .get(&source_ip)
        .map_or(0, |count| *count)
}

pub(crate) fn increment_source_session_count(
    source_session_counts: &DashMap<IpAddr, u64>,
    source_ip: IpAddr,
) {
    let mut count = source_session_counts.entry(source_ip).or_insert(0);
    *count += 1;
}

pub(crate) fn decrement_source_session_count(
    source_session_counts: &DashMap<IpAddr, u64>,
    source_ip: IpAddr,
) {
    let mut remove = false;
    if let Some(mut count) = source_session_counts.get_mut(&source_ip) {
        if *count > 1 {
            *count -= 1;
            return;
        }
        remove = true;
    }
    if remove {
        source_session_counts.remove_if(&source_ip, |_, v| *v <= 1);
    }
}

pub(crate) fn update_source_session_count_for_rebind(
    source_session_counts: &DashMap<IpAddr, u64>,
    old_ip: IpAddr,
    new_ip: IpAddr,
) {
    if old_ip == new_ip {
        return;
    }
    decrement_source_session_count(source_session_counts, old_ip);
    increment_source_session_count(source_session_counts, new_ip);
}

// ---------------------------------------------------------------------------
// Lock-free per-source rate limiter
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SourceLimitKind {
    Packet,
    NewSession,
    NewFlow,
}

/// Lock-free per-source 1-second counters packed as `(window_sec: u32 << 32) | count: u32`.
pub(crate) struct AtomicSourceRate {
    packets: AtomicU64,
    new_sessions: AtomicU64,
    new_flows: AtomicU64,
    last_seen_sec: AtomicU64,
}

impl AtomicSourceRate {
    fn new(now_sec: u64) -> Self {
        Self {
            packets: AtomicU64::new(0),
            new_sessions: AtomicU64::new(0),
            new_flows: AtomicU64::new(0),
            last_seen_sec: AtomicU64::new(now_sec),
        }
    }

    #[inline]
    pub(crate) fn allow(&self, kind: SourceLimitKind, now_sec: u64) -> bool {
        if now_sec > self.last_seen_sec.load(Ordering::Relaxed) {
            self.last_seen_sec.store(now_sec, Ordering::Relaxed);
        }
        let (bucket, limit) = match kind {
            SourceLimitKind::Packet => (&self.packets, MAX_PACKETS_PER_SOURCE_WINDOW),
            SourceLimitKind::NewSession => (&self.new_sessions, MAX_NEW_SESSIONS_PER_SOURCE_WINDOW),
            SourceLimitKind::NewFlow => (&self.new_flows, MAX_NEW_FLOWS_PER_SOURCE_WINDOW),
        };
        let sec = now_sec as u32;
        let mut cur = bucket.load(Ordering::Relaxed);
        loop {
            let cur_sec = (cur >> 32) as u32;
            let cur_count = cur as u32;
            let next = if cur_sec != sec {
                ((sec as u64) << 32) | 1
            } else if cur_count >= limit {
                return false;
            } else {
                ((sec as u64) << 32) | ((cur_count + 1) as u64)
            };
            match bucket.compare_exchange_weak(cur, next, Ordering::Relaxed, Ordering::Relaxed) {
                Ok(_) => return true,
                Err(observed) => cur = observed,
            }
        }
    }
}

/// Per-source packet / new-session / new-flow rate limiter.
///
/// Steady-state lookups only acquire a shared DashMap read lock (or hit an
/// RX-local cache). Idle pruning is triggered from the maintenance thread so
/// `retain()` never stalls packet reception.
pub(crate) struct SourceRateLimiter {
    sources: DashMap<IpAddr, Arc<AtomicSourceRate>>,
}

impl SourceRateLimiter {
    pub(crate) fn new() -> Self {
        Self {
            sources: DashMap::new(),
        }
    }

    /// Look up or admit a source rate entry. Returns `None` if at global cap.
    #[inline]
    pub(crate) fn get_or_admit(&self, ip: IpAddr, now_sec: u64) -> Option<Arc<AtomicSourceRate>> {
        if let Some(entry) = self.sources.get(&ip) {
            return Some(Arc::clone(entry.value()));
        }
        if self.sources.len() >= MAX_SESSIONS_TOTAL {
            return None;
        }
        let entry = self
            .sources
            .entry(ip)
            .or_insert_with(|| Arc::new(AtomicSourceRate::new(now_sec)));
        Some(Arc::clone(entry.value()))
    }

    #[inline]
    pub(crate) fn allow(&self, ip: IpAddr, kind: SourceLimitKind, now_sec: u64) -> bool {
        let Some(state) = self.get_or_admit(ip, now_sec) else {
            return false;
        };
        state.allow(kind, now_sec)
    }

    /// Prune idle source entries. Called from the background maintenance thread.
    pub(crate) fn prune_idle(&self, now_sec: u64) {
        self.sources.retain(|_, state| {
            now_sec.saturating_sub(state.last_seen_sec.load(Ordering::Relaxed))
                < SOURCE_RATE_IDLE_TTL_SECS
        });
    }
}

type SourceRateCacheEntry = (IpAddr, Arc<AtomicSourceRate>);

/// Single-threaded RX-side cache of `(IpAddr, Arc<AtomicSourceRate>)` avoiding
/// even shared DashMap lookups for steady-state packets.
pub(crate) struct RxSourceRateCache {
    slots: Box<[Option<SourceRateCacheEntry>]>,
}

impl RxSourceRateCache {
    pub(crate) fn new() -> Self {
        Self {
            slots: vec![None; 256].into_boxed_slice(),
        }
    }

    #[inline]
    fn slot_index(ip: IpAddr) -> usize {
        let key = match ip {
            IpAddr::V4(v4) => u32::from(v4) as usize,
            IpAddr::V6(v6) => {
                let s = v6.segments();
                (s[0] as usize) ^ (s[3] as usize) ^ (s[6] as usize) ^ (s[7] as usize)
            }
        };
        key.wrapping_mul(0x9e37_79b9) & 255
    }

    #[inline]
    pub(crate) fn allow(
        &mut self,
        limiter: &SourceRateLimiter,
        stats: &Stats,
        client_addr: SocketAddr,
        kind: SourceLimitKind,
        now_sec: u64,
    ) -> bool {
        let ip = client_addr.ip();
        let idx = Self::slot_index(ip);
        if let Some((cached_ip, ref state)) = self.slots[idx] {
            if cached_ip == ip {
                if state.allow(kind, now_sec) {
                    return true;
                }
                stats.record_rate_limit_drop();
                return false;
            }
        }

        let Some(state) = limiter.get_or_admit(ip, now_sec) else {
            stats.record_rate_limit_drop();
            return false;
        };
        let allowed = state.allow(kind, now_sec);
        self.slots[idx] = Some((ip, state));
        if !allowed {
            stats.record_rate_limit_drop();
        }
        allowed
    }
}

#[inline]
pub(crate) fn allow_source_event(
    limiter: &SourceRateLimiter,
    stats: &Stats,
    client_addr: SocketAddr,
    kind: SourceLimitKind,
    now_sec: u64,
) -> bool {
    if limiter.allow(client_addr.ip(), kind, now_sec) {
        return true;
    }
    stats.record_rate_limit_drop();
    false
}

/// Drop helper kept for clarity.
impl Stats {
    #[inline]
    pub(crate) fn record_rate_limit_drop(&self) {
        self.throttled_users.fetch_add(1, Ordering::Relaxed);
        self.drop_in(DropReason::RateLimit);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_vs_authenticated_lease_and_forwarding() {
        let sid = 1u64.to_be_bytes();
        let old: SocketAddr = "198.51.100.10:40000".parse().unwrap();
        let new: SocketAddr = "198.51.100.10:40001".parse().unwrap();

        let legacy = SessionRecord::new_legacy(sid, old, 1000, 100);
        assert!(legacy.lease_is_current(10_000));
        assert!(!legacy.auth_is_current(10_000));
        assert_eq!(legacy.forwarding_addr(false, 10_000), Some(old));
        assert_eq!(legacy.forwarding_addr(true, 10_000), None);

        let auth = SessionRecord::new_authenticated(sid, "owner".into(), Some(200), old, 1000, 100);
        assert!(auth.auth_is_current(199));
        assert!(!auth.auth_is_current(200));
        assert!(auth.lease_is_current(199));
        assert!(!auth.lease_is_current(200));
        assert_eq!(auth.forwarding_addr(true, 199), Some(old));
        assert_eq!(auth.forwarding_addr(true, 200), None);

        // Forged source port/IP rejected without auth hello.
        assert!(!auth.source_allowed(true, new, false));
        assert!(auth.source_allowed(true, new, true));

        // Owner conflict rejected; same owner rebind succeeds.
        assert!(auth
            .apply_authenticated_ticket("other".into(), Some(300), new, 2000, 150)
            .is_err());
        assert_eq!(auth.client_addr(), old);

        assert_eq!(
            auth.apply_authenticated_ticket("owner".into(), Some(300), new, 2000, 150),
            Ok(old)
        );
        assert_eq!(auth.client_addr(), new);
        assert_eq!(auth.forwarding_addr(true, 250), Some(new));
    }

    #[test]
    fn source_rate_limiter_buckets_reset_and_prune() {
        let limiter = SourceRateLimiter::new();
        let ip: IpAddr = "203.0.113.10".parse().unwrap();
        let stale: IpAddr = "203.0.113.11".parse().unwrap();

        assert!(limiter.allow(stale, SourceLimitKind::Packet, 10));
        for _ in 0..MAX_NEW_SESSIONS_PER_SOURCE_WINDOW {
            assert!(limiter.allow(ip, SourceLimitKind::NewSession, 10));
        }
        assert!(!limiter.allow(ip, SourceLimitKind::NewSession, 10));
        // Independent bucket still allows flows and packets.
        assert!(limiter.allow(ip, SourceLimitKind::NewFlow, 10));
        assert!(limiter.allow(ip, SourceLimitKind::Packet, 10));
        // Next second resets the bucket.
        assert!(limiter.allow(ip, SourceLimitKind::NewSession, 11));

        // Prune removes stale IP past idle TTL while keeping active IP.
        limiter.allow(ip, SourceLimitKind::Packet, 200);
        limiter.prune_idle(200);
        assert!(!limiter.sources.contains_key(&stale));
        assert!(limiter.sources.contains_key(&ip));
    }

    #[test]
    fn source_session_counts_rebind_and_decrement() {
        let counts = DashMap::new();
        let a: IpAddr = "198.51.100.1".parse().unwrap();
        let b: IpAddr = "198.51.100.2".parse().unwrap();
        increment_source_session_count(&counts, a);
        assert_eq!(source_session_count(&counts, a), 1);
        update_source_session_count_for_rebind(&counts, a, b);
        assert_eq!(source_session_count(&counts, a), 0);
        assert_eq!(source_session_count(&counts, b), 1);
        decrement_source_session_count(&counts, b);
        assert_eq!(source_session_count(&counts, b), 0);
    }
}
