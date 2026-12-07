//! Account-wide observation and optional enforcement across sessions/datapaths.
//!
//! Hot-path optimization:
//! - Current-second packet/byte counters, totals, peaks, breaches, and drops
//!   are lock-free atomics.
//! - Outbound packets (`out == true`) and inbound packets on already-tracked
//!   flows **never acquire a mutex or touch any HashMap**.
//! - The per-account mutex is only taken on 1-second sample rollover, first
//!   sighting / 30-second refresh of a flow, 30-second maintenance, and HTTP
//!   snapshot rendering.

use crate::clock::mono_timestamp_ms;
use crate::config::{MAX_FLOWS_TOTAL, MAX_SESSIONS_TOTAL};
use dashmap::DashMap;
use serde_json::{json, Value};
use std::{
    collections::{HashMap, VecDeque},
    net::Ipv4Addr,
    sync::{
        atomic::{AtomicU64, AtomicUsize, Ordering},
        Arc, LazyLock, Mutex,
    },
};

const FLOW_IDLE_SECONDS: u64 = 120;
const ACCOUNT_IDLE_SECONDS: u64 = 600;
/// How often the RX-local cache refreshes an existing flow's last-seen second
/// inside the account's flow table (well inside `FLOW_IDLE_SECONDS`).
pub(crate) const FLOW_CACHE_REFRESH_SECS: u64 = 30;

static BUDGETS: LazyLock<Budgets> = LazyLock::new(|| Budgets::new(Policy::from_env()));

#[derive(Clone, Default)]
struct Policy {
    enforce: bool,
    packets: u64,
    bytes: u64,
    new_flows: u64,
    server_id: String,
}

impl Policy {
    fn from_env() -> Self {
        let number = |key| {
            std::env::var(key)
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(0)
        };
        Self {
            enforce: std::env::var("RELAY_ACCOUNT_BUDGET_MODE").is_ok_and(|s| s == "enforce"),
            packets: number("RELAY_ACCOUNT_PACKETS_PER_SECOND"),
            bytes: number("RELAY_ACCOUNT_BYTES_PER_SECOND"),
            new_flows: number("RELAY_ACCOUNT_NEW_FLOWS_PER_MINUTE"),
            server_id: std::env::var("RELAY_SERVER_ID").unwrap_or_default(),
        }
    }
}

#[derive(Hash, Eq, PartialEq, Clone, Copy)]
pub(crate) struct Flow {
    pub(crate) sid: [u8; 8],
    pub(crate) proto: u8,
    pub(crate) src: Ipv4Addr,
    pub(crate) dst: Ipv4Addr,
    pub(crate) sport: u16,
    pub(crate) dport: u16,
}

impl Flow {
    #[inline]
    pub(crate) fn parse(sid: [u8; 8], p: &[u8]) -> Option<Self> {
        if p.len() < 20 || p[0] >> 4 != 4 || !matches!(p[9], 6 | 17) {
            return None;
        }
        if u16::from_be_bytes([p[6], p[7]]) & 0x1fff != 0 {
            return None;
        }
        let offset = ((p[0] & 15) as usize) * 4;
        if offset < 20 || p.len() < offset + 4 {
            return None;
        }
        Some(Self {
            sid,
            proto: p[9],
            src: Ipv4Addr::new(p[12], p[13], p[14], p[15]),
            dst: Ipv4Addr::new(p[16], p[17], p[18], p[19]),
            sport: u16::from_be_bytes([p[offset], p[offset + 1]]),
            dport: u16::from_be_bytes([p[offset + 2], p[offset + 3]]),
        })
    }

    #[inline]
    pub(crate) fn fast_hash(self) -> usize {
        let mut h = u64::from_ne_bytes(self.sid);
        let a = ((u32::from(self.src) as u64) << 32) | (u32::from(self.dst) as u64);
        let b = ((self.sport as u64) << 24) | ((self.dport as u64) << 8) | (self.proto as u64);
        h ^= a;
        h = h.wrapping_mul(0xff51afd7ed558ccd);
        h ^= b;
        h ^= h >> 33;
        h = h.wrapping_mul(0xc4ceb9fe1a85ec53);
        (h ^ (h >> 33)) as usize
    }
}

/// Single-threaded RX-side direct-mapped cache of recently registered flows.
/// Avoids locking the per-account flow mutex for steady-state gameplay packets.
pub(crate) struct RxFlowCache {
    slots: Box<[Option<(Flow, u64)>]>,
}

impl RxFlowCache {
    pub(crate) fn new() -> Self {
        Self {
            slots: vec![None; 1024].into_boxed_slice(),
        }
    }

    #[inline]
    pub(crate) fn is_fresh(&self, flow: Flow, now_sec: u64) -> bool {
        let idx = flow.fast_hash() & (self.slots.len() - 1);
        matches!(
            self.slots[idx],
            Some((cached, seen)) if cached == flow && now_sec.saturating_sub(seen) < FLOW_CACHE_REFRESH_SECS
        )
    }

    #[inline]
    pub(crate) fn record(&mut self, flow: Flow, now_sec: u64) {
        let idx = flow.fast_hash() & (self.slots.len() - 1);
        self.slots[idx] = Some((flow, now_sec));
    }
}

struct SlowState {
    minute: u64,
    samples: VecDeque<[u64; 4]>,
    new_flows: u64,
    total_new_flows: u64,
    peak_flows: usize,
    flows: HashMap<Flow, u64>,
}

impl SlowState {
    fn new(now: u64) -> Self {
        Self {
            minute: now / 60,
            samples: VecDeque::with_capacity(60),
            new_flows: 0,
            total_new_flows: 0,
            peak_flows: 0,
            flows: HashMap::new(),
        }
    }
}

/// Per-account budget handle cached directly on [`crate::session::SessionRecord`]
/// once authenticated, avoiding DashMap lookups on every packet.
pub(crate) struct Account {
    current_second: AtomicU64,
    counts: [AtomicU64; 4],
    totals: [AtomicU64; 4],
    peaks: [AtomicU64; 4],
    breaches: AtomicU64,
    drops: AtomicU64,
    untracked: AtomicU64,
    last_used: AtomicU64,
    slow: Mutex<SlowState>,
    slots: Arc<AtomicUsize>,
}

impl Account {
    fn new(now: u64, slots: Arc<AtomicUsize>) -> Self {
        Self {
            current_second: AtomicU64::new(now),
            counts: [
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
            ],
            totals: [
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
            ],
            peaks: [
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
            ],
            breaches: AtomicU64::new(0),
            drops: AtomicU64::new(0),
            untracked: AtomicU64::new(0),
            last_used: AtomicU64::new(now),
            slow: Mutex::new(SlowState::new(now)),
            slots,
        }
    }

    #[cold]
    fn roll_second(&self, now: u64) {
        let mut slow = self.slow.lock().unwrap_or_else(|e| e.into_inner());
        let cur = self.current_second.load(Ordering::Relaxed);
        if now <= cur {
            return;
        }
        let sample = [
            self.counts[0].swap(0, Ordering::AcqRel),
            self.counts[1].swap(0, Ordering::AcqRel),
            self.counts[2].swap(0, Ordering::AcqRel),
            self.counts[3].swap(0, Ordering::AcqRel),
        ];
        if slow.samples.len() == 60 {
            slow.samples.pop_front();
        }
        slow.samples.push_back(sample);
        if slow.minute != now / 60 {
            slow.new_flows = 0;
            slow.minute = now / 60;
        }
        self.current_second.store(now, Ordering::Release);
    }

    #[inline]
    fn bump_peak(&self, index: usize, value: u64) {
        if value > self.peaks[index].load(Ordering::Relaxed) {
            self.peaks[index].fetch_max(value, Ordering::Relaxed);
        }
    }

    #[allow(clippy::too_many_arguments)]
    #[inline]
    fn record(
        &self,
        policy: &Policy,
        flow_limit: usize,
        out: bool,
        bytes: usize,
        flow: Option<Flow>,
        flow_known_fresh: bool,
        now: u64,
    ) -> bool {
        if now > self.last_used.load(Ordering::Relaxed) {
            self.last_used.fetch_max(now, Ordering::Relaxed);
        }

        let cur_sec = self.current_second.load(Ordering::Acquire);
        let now = now.max(cur_sec);
        if now > cur_sec {
            self.roll_second(now);
        }

        let offset = if out { 2 } else { 0 };
        let other = if out { 0 } else { 2 };
        let c_pkt = self.counts[offset].fetch_add(1, Ordering::Relaxed) + 1;
        let c_bytes = self.counts[offset + 1]
            .fetch_add(bytes as u64, Ordering::Relaxed)
            .saturating_add(bytes as u64);
        self.totals[offset].fetch_add(1, Ordering::Relaxed);
        self.totals[offset + 1].fetch_add(bytes as u64, Ordering::Relaxed);
        self.bump_peak(offset, c_pkt);
        self.bump_peak(offset + 1, c_bytes);

        let pkt_exceeded = policy.packets > 0
            && c_pkt.saturating_add(self.counts[other].load(Ordering::Relaxed)) > policy.packets;
        let byte_exceeded = policy.bytes > 0
            && c_bytes.saturating_add(self.counts[other + 1].load(Ordering::Relaxed))
                > policy.bytes;

        // Fast path: outbound packets and already-tracked inbound flows never lock `slow`.
        if flow.is_none() || flow_known_fresh {
            if pkt_exceeded || byte_exceeded {
                self.breaches.fetch_add(1, Ordering::Relaxed);
                if policy.enforce {
                    self.drops.fetch_add(1, Ordering::Relaxed);
                    return false;
                }
            }
            return true;
        }

        // Slow path: new flow admission or periodic 30s flow-table refresh.
        self.record_flow_slow(
            policy,
            flow_limit,
            flow.expect("checked Some above"),
            now,
            pkt_exceeded || byte_exceeded,
        )
    }

    #[cold]
    fn record_flow_slow(
        &self,
        policy: &Policy,
        flow_limit: usize,
        key: Flow,
        now: u64,
        rate_exceeded: bool,
    ) -> bool {
        let mut slow = self.slow.lock().unwrap_or_else(|e| e.into_inner());
        if slow.minute != now / 60 {
            slow.new_flows = 0;
            slow.minute = now / 60;
        }
        if slow
            .flows
            .get(&key)
            .is_some_and(|seen| now.saturating_sub(*seen) >= FLOW_IDLE_SECONDS)
        {
            slow.flows.remove(&key);
            self.slots.fetch_sub(1, Ordering::Relaxed);
        }

        let new_flow = !slow.flows.contains_key(&key);
        let exceeded = rate_exceeded
            || (new_flow && policy.new_flows > 0 && slow.new_flows >= policy.new_flows);
        if exceeded {
            self.breaches.fetch_add(1, Ordering::Relaxed);
            if policy.enforce {
                self.drops.fetch_add(1, Ordering::Relaxed);
                return false;
            }
        }

        if new_flow {
            if !try_increment_below(&self.slots, flow_limit) {
                self.untracked.fetch_add(1, Ordering::Relaxed);
                if policy.enforce {
                    self.drops.fetch_add(1, Ordering::Relaxed);
                }
                return !policy.enforce;
            }
            slow.new_flows += 1;
            slow.total_new_flows += 1;
        }
        slow.flows.insert(key, now);
        slow.peak_flows = slow.peak_flows.max(slow.flows.len());
        true
    }
}

#[inline]
fn try_increment_below(counter: &AtomicUsize, limit: usize) -> bool {
    let mut cur = counter.load(Ordering::Relaxed);
    loop {
        if cur >= limit {
            return false;
        }
        match counter.compare_exchange_weak(cur, cur + 1, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => return true,
            Err(observed) => cur = observed,
        }
    }
}

impl Drop for Account {
    fn drop(&mut self) {
        let slow = self.slow.get_mut().unwrap_or_else(|e| e.into_inner());
        self.slots.fetch_sub(slow.flows.len(), Ordering::Relaxed);
    }
}

struct Budgets {
    policy: Policy,
    accounts: DashMap<String, Arc<Account>>,
    slots: Arc<AtomicUsize>,
    admission: Mutex<()>,
    capacity_packets: AtomicU64,
    capacity_drops: AtomicU64,
    account_limit: usize,
    flow_limit: usize,
}

impl Budgets {
    fn new(policy: Policy) -> Self {
        Self {
            policy,
            accounts: DashMap::new(),
            slots: Arc::new(AtomicUsize::new(0)),
            admission: Mutex::new(()),
            capacity_packets: AtomicU64::new(0),
            capacity_drops: AtomicU64::new(0),
            account_limit: MAX_SESSIONS_TOTAL,
            flow_limit: MAX_FLOWS_TOTAL,
        }
    }

    fn account(&self, user: &str, now: u64) -> Option<Arc<Account>> {
        if let Some(account) = self.accounts.get(user) {
            return Some(Arc::clone(account.value()));
        }
        let _admission = self.admission.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(account) = self.accounts.get(user) {
            return Some(Arc::clone(account.value()));
        }
        if self.accounts.len() >= self.account_limit {
            return None;
        }
        Some(Arc::clone(
            self.accounts
                .entry(user.to_string())
                .or_insert_with(|| Arc::new(Account::new(now, Arc::clone(&self.slots))))
                .value(),
        ))
    }

    fn event_account(
        &self,
        account: &Account,
        out: bool,
        bytes: usize,
        flow: Option<Flow>,
        flow_known_fresh: bool,
        now: u64,
    ) -> bool {
        account.record(
            &self.policy,
            self.flow_limit,
            out,
            bytes,
            flow,
            flow_known_fresh,
            now,
        )
    }

    fn event_missing_capacity(&self) -> bool {
        self.capacity_packets.fetch_add(1, Ordering::Relaxed);
        if self.policy.enforce {
            self.capacity_drops.fetch_add(1, Ordering::Relaxed);
        }
        !self.policy.enforce
    }

    #[cfg(test)]
    fn event(&self, user: &str, out: bool, bytes: usize, flow: Option<Flow>, now: u64) -> bool {
        let Some(account) = self.account(user, now) else {
            return self.event_missing_capacity();
        };
        self.event_account(&account, out, bytes, flow, false, now)
    }

    fn maintain(&self, now: u64) {
        self.accounts.retain(|_, account| {
            now.saturating_sub(account.last_used.load(Ordering::Relaxed)) < ACCOUNT_IDLE_SECONDS
                || Arc::strong_count(account) > 1
        });
        for account in self.accounts.iter() {
            let mut slow = account.slow.lock().unwrap_or_else(|e| e.into_inner());
            let before = slow.flows.len();
            slow.flows
                .retain(|_, seen| now.saturating_sub(*seen) < FLOW_IDLE_SECONDS);
            self.slots
                .fetch_sub(before - slow.flows.len(), Ordering::Relaxed);
        }
    }

    fn snapshot(&self) -> Value {
        let now = mono_timestamp_ms() / 1000;
        let rows: Vec<_> = self
            .accounts
            .iter()
            .map(|entry| {
                let account = entry.value();
                let slow = account.slow.lock().unwrap_or_else(|e| e.into_inner());
                let cur_counts = [
                    account.counts[0].load(Ordering::Relaxed),
                    account.counts[1].load(Ordering::Relaxed),
                    account.counts[2].load(Ordering::Relaxed),
                    account.counts[3].load(Ordering::Relaxed),
                ];
                let totals = [
                    account.totals[0].load(Ordering::Relaxed),
                    account.totals[1].load(Ordering::Relaxed),
                    account.totals[2].load(Ordering::Relaxed),
                    account.totals[3].load(Ordering::Relaxed),
                ];
                let peaks = [
                    account.peaks[0].load(Ordering::Relaxed),
                    account.peaks[1].load(Ordering::Relaxed),
                    account.peaks[2].load(Ordering::Relaxed),
                    account.peaks[3].load(Ordering::Relaxed),
                ];
                let p95: Vec<_> = (0..4)
                    .map(|i| {
                        let mut values: Vec<_> = slow.samples.iter().map(|v| v[i]).collect();
                        values.push(cur_counts[i]);
                        values.sort_unstable();
                        values[(values.len() * 95).div_ceil(100).saturating_sub(1)]
                    })
                    .collect();
                let recent_flows = slow
                    .flows
                    .values()
                    .filter(|seen| now.saturating_sub(**seen) < FLOW_IDLE_SECONDS)
                    .count();
                json!({
                    "account": entry.key(),
                    "totals": totals,
                    "peak_per_second": peaks,
                    "p95_recent_active_seconds": p95,
                    "new_flows_this_minute": if slow.minute == now / 60 { slow.new_flows } else { 0 },
                    "total_new_flows": slow.total_new_flows,
                    "flows_seen_within_120s": recent_flows,
                    "peak_tracked_flows": slow.peak_flows,
                    "budget_breaches": account.breaches.load(Ordering::Relaxed),
                    "dropped_packets": account.drops.load(Ordering::Relaxed),
                    "untracked_flow_packets": account.untracked.load(Ordering::Relaxed),
                })
            })
            .collect();
        json!({
            "server_id": self.policy.server_id,
            "mode": if self.policy.enforce { "enforce" } else { "observe" },
            "counter_order": ["packets_in", "bytes_in", "packets_out", "bytes_out"],
            "limits": {
                "packets_per_second": self.policy.packets,
                "bytes_per_second": self.policy.bytes,
                "new_flows_per_minute": self.policy.new_flows,
            },
            "untracked_account_packets": self.capacity_packets.load(Ordering::Relaxed),
            "capacity_dropped_packets": self.capacity_drops.load(Ordering::Relaxed),
            "accounts": rows,
        })
    }
}

/// Resolve and bind an `Account` handle when a session authenticates.
pub(crate) fn bind_account(user: &str) -> Option<Arc<Account>> {
    BUDGETS.account(user, mono_timestamp_ms() / 1000)
}

/// Lock-free outbound budget check using a session's cached `Account` handle.
#[inline]
pub(crate) fn allow_outbound(
    account: Option<&Arc<Account>>,
    authenticated: bool,
    bytes: usize,
) -> bool {
    if !authenticated {
        return true;
    }
    let Some(account) = account else {
        return BUDGETS.event_missing_capacity();
    };
    BUDGETS.event_account(
        account,
        true,
        bytes,
        None,
        false,
        mono_timestamp_ms() / 1000,
    )
}

/// Inbound budget check using a session's cached `Account` handle and an
/// RX-local flow cache to bypass per-packet mutex acquisition on known flows.
#[inline]
pub(crate) fn allow_inbound(
    account: Option<&Arc<Account>>,
    authenticated: bool,
    sid: [u8; 8],
    packet: &[u8],
    flow_cache: &mut RxFlowCache,
) -> bool {
    if !authenticated {
        return true;
    }
    let Some(account) = account else {
        return BUDGETS.event_missing_capacity();
    };
    let now = mono_timestamp_ms() / 1000;
    let flow = Flow::parse(sid, packet);
    let known_fresh = flow.is_some_and(|f| flow_cache.is_fresh(f, now));
    let allowed = BUDGETS.event_account(account, false, packet.len(), flow, known_fresh, now);
    if allowed && !known_fresh {
        if let Some(f) = flow {
            flow_cache.record(f, now);
        }
    }
    allowed
}

pub(crate) fn snapshot() -> String {
    BUDGETS.snapshot().to_string()
}

pub(crate) fn maintain_now() {
    BUDGETS.maintain(mono_timestamp_ms() / 1000);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn flow(sid: u64) -> Flow {
        Flow {
            sid: sid.to_be_bytes(),
            proto: 17,
            src: Ipv4Addr::LOCALHOST,
            dst: Ipv4Addr::new(1, 1, 1, 1),
            sport: 100,
            dport: 200,
        }
    }

    #[test]
    fn sessions_and_directions_share_packet_and_byte_limits() {
        let budget = Budgets::new(Policy {
            enforce: true,
            packets: 2,
            bytes: 100,
            new_flows: 0,
            ..Policy::default()
        });
        assert!(budget.event("one", false, 40, Some(flow(1)), 1));
        assert!(budget.event("one", true, 40, None, 1));
        assert!(!budget.event("one", false, 1, Some(flow(2)), 1));
        assert!(budget.event("other", false, 40, Some(flow(2)), 1));
        assert!(!budget.event("one", false, 101, None, 2));
        assert!(budget.event("one", false, 40, None, 3));
    }

    #[test]
    fn flow_churn_is_account_wide_and_observe_never_enforces_configured_limits() {
        let budget = Budgets::new(Policy {
            enforce: true,
            new_flows: 1,
            ..Policy::default()
        });
        assert!(budget.event("one", false, 40, Some(flow(1)), 1));
        assert!(!budget.event("one", false, 40, Some(flow(2)), 1));
        assert!(budget.event("one", false, 40, Some(flow(2)), 61));

        let observe = Budgets::new(Policy {
            packets: 1,
            bytes: 1,
            new_flows: 1,
            ..Policy::default()
        });
        for sid in 1..10 {
            assert!(observe.event("one", false, 100, Some(flow(sid)), 1));
        }
        assert_eq!(observe.snapshot()["accounts"][0]["budget_breaches"], 9);
        assert_eq!(observe.snapshot()["accounts"][0]["dropped_packets"], 0);
    }

    #[test]
    fn stale_flows_release_the_shared_tracking_capacity() {
        let budget = Budgets::new(Policy::default());
        budget.event("one", false, 40, Some(flow(1)), 1);
        assert_eq!(budget.slots.load(Ordering::Relaxed), 1);
        budget.event("one", false, 40, Some(flow(2)), 122);
        budget.maintain(122);
        assert_eq!(budget.slots.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn delayed_threads_cannot_reopen_an_old_window() {
        let budget = Budgets::new(Policy {
            enforce: true,
            packets: 1,
            ..Policy::default()
        });
        assert!(budget.event("one", false, 1, None, 61));
        assert!(!budget.event("one", false, 1, None, 60));
        assert!(!budget.event("one", false, 1, None, 61));
    }

    #[test]
    fn capacity_preserves_tracked_accounts_and_recovers_after_idle() {
        for enforce in [false, true] {
            let mut budget = Budgets::new(Policy {
                enforce,
                ..Policy::default()
            });
            budget.account_limit = 1;
            budget.flow_limit = 1;
            assert!(budget.event("one", false, 40, Some(flow(1)), 1));
            assert_eq!(budget.event("two", false, 40, None, 1), !enforce);
            assert_eq!(budget.event("one", false, 40, Some(flow(2)), 1), !enforce);
            assert!(budget.event("one", false, 40, Some(flow(1)), 1));
            assert_eq!(budget.accounts.len(), 1);
            assert_eq!(budget.slots.load(Ordering::Relaxed), 1);
            budget.maintain(602);
            assert_eq!(budget.slots.load(Ordering::Relaxed), 0);
            assert!(budget.event("two", false, 40, Some(flow(2)), 602));
        }
    }

    #[test]
    fn concurrent_accounts_cannot_exceed_capacity() {
        let mut budget = Budgets::new(Policy::default());
        budget.account_limit = 2;
        std::thread::scope(|scope| {
            for i in 0..16 {
                let budget = &budget;
                scope.spawn(move || {
                    budget.event(&i.to_string(), false, 1, None, 1);
                });
            }
        });
        assert_eq!(budget.accounts.len(), 2);
    }

    /// Manual release-mode microbenchmark comparing lock-free fast path.
    #[test]
    #[ignore = "manual release-mode packet policy microbenchmark"]
    fn packet_policy_microbenchmark() {
        use std::{hint::black_box, time::Instant};
        let budget = Budgets::new(Policy::default());
        let account = budget.account("benchmark-owner", 1).unwrap();
        let mut packet = [0u8; 100];
        packet[0] = 0x45;
        packet[9] = 17;
        packet[12..16].copy_from_slice(&[10, 0, 0, 1]);
        packet[16..20].copy_from_slice(&[192, 0, 2, 1]);

        for threads in [1, 4] {
            let barrier = std::sync::Barrier::new(threads);
            std::thread::scope(|scope| {
                let handles: Vec<_> = (1..=threads)
                    .map(|worker| {
                        let (budget, account, barrier, packet) =
                            (&budget, &account, &barrier, &packet);
                        scope.spawn(move || {
                            let sid = (worker as u64).to_be_bytes();
                            let mut cache = RxFlowCache::new();
                            let f = Flow::parse(sid, packet).unwrap();
                            budget.event_account(account, false, 100, Some(f), false, 1);
                            cache.record(f, 1);
                            let mut samples = Vec::new();
                            barrier.wait();
                            let started = Instant::now();
                            for n in 0..500_000 {
                                let measured = (n % 1024 == 0).then(Instant::now);
                                let now = mono_timestamp_ms() / 1000;
                                let flow = Flow::parse(sid, packet);
                                let fresh = flow.is_some_and(|fl| cache.is_fresh(fl, now));
                                black_box(budget.event_account(
                                    account,
                                    false,
                                    packet.len(),
                                    flow,
                                    fresh,
                                    now,
                                ));
                                if let Some(start) = measured {
                                    samples.push(start.elapsed().as_nanos());
                                }
                            }
                            (started.elapsed().as_nanos() / 500_000, samples)
                        })
                    })
                    .collect();
                let mut samples = Vec::new();
                let mut per_worker = Vec::new();
                for handle in handles {
                    let (mean, mut values) = handle.join().unwrap();
                    per_worker.push(mean);
                    samples.append(&mut values);
                }
                samples.sort_unstable();
                println!(
                    "threads={threads} lock_free_budget mean_ns_by_worker={per_worker:?} p50_ns={} p95_ns={} p99_ns={}",
                    samples[samples.len() / 2],
                    samples[samples.len() * 95 / 100],
                    samples[samples.len() * 99 / 100]
                );
            });
        }
    }
}
