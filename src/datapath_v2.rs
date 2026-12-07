//! Ultra-low-latency sharded `mio` datapath (`v2`).
//!
//! Architecture:
//! - **1 RX thread (`relay-rx`)**: Linux `recvmmsg(MSG_WAITFORONE)` batching
//!   (up to 32 packets/syscall, 0 us idle penalty), shared [`IngressEngine`],
//!   coalesced per-batch shard `Waker::wake()` skipped when the shard is awake.
//! - **N Shard threads (`relay-shard-i`)**: `mio::Poll` over connected per-flow
//!   UDP sockets, zero `DashMap` lookups on return path (flows hold
//!   `Arc<SessionRecord>`), `EPOLLET`-safe round-robin burst draining (no lost
//!   edges or inbox stranding), immediate atomic `total_flows` enforcement.
//! - **1 TX thread (`relay-tx`)**: `select_biased!` prioritizing control over
//!   data, Linux `sendmmsg` batching (up to 32 packets/syscall), zero `DashMap`
//!   lookups, RAII [`PoolBuf`] release on drop.
//! - **Zero Tokio runtime** in v2 and **zero extra supervisor threads** (uses
//!   RAII [`CriticalThreadGuard`]).

use crate::account_budget;
use crate::clock::{mono_timestamp_ms, unix_timestamp_secs};
use crate::config::{
    RelayV2Tuning, CLEANUP_INTERVAL, FLOW_GRACE_PERIOD, MAX_DATA_QUEUE_AGE_MS,
    MAX_FLOWS_PER_SESSION, MAX_FLOWS_TOTAL, MAX_PACKET_SIZE, SESSION_ID_LEN, SESSION_TIMEOUT,
};
use crate::http_api::HttpServerHandles;
use crate::ingress::{
    spawn_maintenance_thread, ControlSink, IngressEngine, SharedRelayState, UdpForwardBackend,
};
use crate::packet::{write_response_ip_packet_into_with_tos, OriginalPacketInfo};
use crate::pool::{BufferPool, PoolBuf};
use crate::session::{allow_source_event, SessionRecord, SourceLimitKind, SourceRateLimiter};
use crate::stats::{DropReason, Stats, StatsApiContext};
use crate::tcp_tun::{TunHandler, TunSessionCleanup};
use anyhow::{Context, Result};
use crossbeam_channel::{Receiver, Sender};
use mio::net::UdpSocket as MioUdpSocket;
use mio::{Events, Interest, Poll, Token, Waker};
use socket2::{Domain, Protocol, Socket, Type};
use std::collections::{HashMap, VecDeque};
use std::io::ErrorKind;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

const MAX_FLOW_RECV_BURST: usize = 64;
const MAX_INBOX_DRAIN_BURST: usize = 1024;
const TX_BATCH_MAX: usize = 32;
#[cfg(target_os = "linux")]
const RX_BATCH_MAX: usize = 32;

/// RAII guard replacing dedicated supervisor OS threads: if any critical thread
/// exits or panics unexpectedly, log the failure and terminate cleanly so
/// systemd restarts the process.
struct CriticalThreadGuard {
    name: String,
    armed: bool,
}

impl CriticalThreadGuard {
    fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            armed: true,
        }
    }
}

impl Drop for CriticalThreadGuard {
    fn drop(&mut self) {
        if self.armed {
            if std::thread::panicking() {
                log::error!("{} thread panicked; terminating relay", self.name);
            } else {
                log::error!(
                    "{} thread exited unexpectedly; terminating relay",
                    self.name
                );
            }
            std::process::exit(70);
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct FlowKey {
    session_id: [u8; SESSION_ID_LEN],
    game_addr: SocketAddr,
}

struct FlowState {
    socket: MioUdpSocket,
    session: Arc<SessionRecord>,
    client_addr: SocketAddr,
    original_info: OriginalPacketInfo,
    last_activity_ms: u64,
    marked_for_removal_ms: Option<u64>,
    token: Token,
}

enum ShardMsg {
    ClientPacket {
        session: Arc<SessionRecord>,
        client_addr: SocketAddr,
        game_addr: SocketAddr,
        original_info: OriginalPacketInfo,
        payload: PoolBuf,
        enqueued_ms: u64,
    },
    Keepalive {
        session_id: [u8; SESSION_ID_LEN],
        client_addr: SocketAddr,
    },
    RemoveSession {
        session_id: [u8; SESSION_ID_LEN],
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum QueuedPacketKind {
    Data,
    Control,
}

struct TxPacket {
    addr: SocketAddr,
    session: Option<Arc<SessionRecord>>,
    buf: PoolBuf,
    enqueued_ms: u64,
    kind: QueuedPacketKind,
}

/// Control sink that writes control frames directly into `PoolBuf` and submits
/// them to the priority `tx_control` channel on `relay-tx`.
struct V2ControlSink {
    pool: Arc<BufferPool>,
    tx_control: Sender<TxPacket>,
    sessions: Arc<crate::session::SessionMap>,
    stats: Arc<Stats>,
}

impl ControlSink for V2ControlSink {
    fn send_control_frame(&self, addr: SocketAddr, session_id: [u8; SESSION_ID_LEN], bytes: &[u8]) {
        if bytes.len() > MAX_PACKET_SIZE {
            self.stats.drop_out(DropReason::SocketSend);
            return;
        }
        let Some(mut buf) = self.pool.try_acquire() else {
            self.stats.drop_out(DropReason::Pool);
            self.stats.tx.pool_exhausted.fetch_add(1, Ordering::Relaxed);
            return;
        };
        buf.spare_mut()[..bytes.len()].copy_from_slice(bytes);
        buf.set_len(bytes.len());

        let session = self
            .sessions
            .get(&session_id)
            .map(|e| Arc::clone(e.value()));
        let packet = TxPacket {
            addr,
            session,
            buf,
            enqueued_ms: mono_timestamp_ms(),
            kind: QueuedPacketKind::Control,
        };
        if self.tx_control.try_send(packet).is_err() {
            self.stats.drop_out(DropReason::TxQueue);
        }
    }
}

/// RX-side UDP backend dispatching packets to shards with batch-coalesced wakes.
struct V2UdpBackend {
    pool: Arc<BufferPool>,
    stats: Arc<Stats>,
    shard_senders: Vec<Sender<ShardMsg>>,
    shard_wakers: Vec<Arc<Waker>>,
    shard_sleeping: Arc<Vec<AtomicBool>>,
    /// Bitset / flags of shards touched in the current RX batch.
    dirty_shards: Vec<bool>,
}

impl V2UdpBackend {
    fn new(
        pool: Arc<BufferPool>,
        stats: Arc<Stats>,
        shard_senders: Vec<Sender<ShardMsg>>,
        shard_wakers: Vec<Arc<Waker>>,
        shard_sleeping: Arc<Vec<AtomicBool>>,
    ) -> Self {
        let count = shard_senders.len();
        Self {
            pool,
            stats,
            shard_senders,
            shard_wakers,
            shard_sleeping,
            dirty_shards: vec![false; count],
        }
    }

    #[inline]
    fn mark_dirty(&mut self, shard_id: usize) {
        self.dirty_shards[shard_id] = true;
    }

    /// Wake only shards that received messages in this batch AND are currently
    /// asleep inside `poll.poll()`.
    #[inline]
    fn flush_wakes(&mut self) {
        for (shard_id, dirty) in self.dirty_shards.iter_mut().enumerate() {
            if *dirty {
                *dirty = false;
                if self.shard_sleeping[shard_id].load(Ordering::SeqCst) {
                    let _ = self.shard_wakers[shard_id].wake();
                }
            }
        }
    }
}

impl UdpForwardBackend for V2UdpBackend {
    #[inline]
    fn forward_udp(
        &mut self,
        session: &Arc<SessionRecord>,
        client_addr: SocketAddr,
        game_addr: SocketAddr,
        original_info: OriginalPacketInfo,
        payload: &[u8],
        now_ms: u64,
    ) {
        let Some(mut buf) = self.pool.try_acquire() else {
            self.stats.drop_in(DropReason::Pool);
            self.stats.tx.pool_exhausted.fetch_add(1, Ordering::Relaxed);
            return;
        };
        if payload.len() > buf.spare_mut().len() {
            self.stats.drop_in(DropReason::Parse);
            return;
        }
        buf.spare_mut()[..payload.len()].copy_from_slice(payload);
        buf.set_len(payload.len());

        let shard_id = shard_for_session(session.session_id, self.shard_senders.len());
        if self.shard_senders[shard_id]
            .try_send(ShardMsg::ClientPacket {
                session: Arc::clone(session),
                client_addr,
                game_addr,
                original_info,
                payload: buf,
                enqueued_ms: now_ms,
            })
            .is_err()
        {
            self.stats.drop_in(DropReason::ShardQueue);
        } else {
            self.mark_dirty(shard_id);
        }
    }

    fn on_keepalive(&mut self, session_id: [u8; SESSION_ID_LEN], client_addr: SocketAddr) {
        let shard_id = shard_for_session(session_id, self.shard_senders.len());
        if self.shard_senders[shard_id]
            .try_send(ShardMsg::Keepalive {
                session_id,
                client_addr,
            })
            .is_err()
        {
            self.stats.drop_in(DropReason::ShardQueue);
        } else {
            self.mark_dirty(shard_id);
        }
    }
}

/// Deterministic, avalanche-mixed shard assignment for a session ID.
#[inline]
pub(crate) fn shard_for_session(session_id: [u8; SESSION_ID_LEN], shard_count: usize) -> usize {
    let mut sid = u64::from_be_bytes(session_id);
    sid ^= sid >> 33;
    sid = sid.wrapping_mul(0xff51afd7ed558ccd);
    sid ^= sid >> 33;
    sid = sid.wrapping_mul(0xc4ceb9fe1a85ec53);
    sid ^= sid >> 33;
    (sid as usize) % shard_count
}

#[inline]
fn should_drop_stale_queued_packet(kind: QueuedPacketKind, enqueued_ms: u64, now_ms: u64) -> bool {
    kind == QueuedPacketKind::Data && now_ms.saturating_sub(enqueued_ms) > MAX_DATA_QUEUE_AGE_MS
}

#[inline]
fn try_increment_flows(total_flows: &AtomicUsize) -> bool {
    let mut cur = total_flows.load(Ordering::Relaxed);
    loop {
        if cur >= MAX_FLOWS_TOTAL {
            return false;
        }
        match total_flows.compare_exchange_weak(cur, cur + 1, Ordering::Relaxed, Ordering::Relaxed)
        {
            Ok(_) => return true,
            Err(observed) => cur = observed,
        }
    }
}

fn create_flow_socket(game_addr: SocketAddr, tuning: RelayV2Tuning) -> Result<MioUdpSocket> {
    let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))
        .context("Failed to create flow UDP socket")?;
    socket
        .set_recv_buffer_size(tuning.flow_rcvbuf_bytes)
        .context("Failed to set flow SO_RCVBUF")?;
    socket
        .set_send_buffer_size(tuning.flow_sndbuf_bytes)
        .context("Failed to set flow SO_SNDBUF")?;
    if let Err(e) = socket.set_recv_tos(true) {
        log::debug!("Failed to enable IP_RECVTOS on flow socket: {}", e);
    }
    socket
        .bind(&SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0).into())
        .context("Failed to bind flow socket")?;
    let std_socket: UdpSocket = socket.into();
    std_socket
        .set_nonblocking(true)
        .context("Failed to set flow socket nonblocking")?;
    std_socket
        .connect(game_addr)
        .context("Failed to connect flow socket")?;
    Ok(MioUdpSocket::from_std(std_socket))
}

#[cfg(unix)]
#[inline]
fn recv_flow_response(
    socket: &MioUdpSocket,
    buf: &mut [u8],
) -> std::io::Result<(usize, Option<u8>)> {
    use std::os::fd::AsRawFd;

    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr().cast(),
        iov_len: buf.len(),
    };
    let mut control = [0u8; 64];
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1 as _;
    msg.msg_control = control.as_mut_ptr().cast();
    msg.msg_controllen = control.len() as _;

    let len = unsafe { libc::recvmsg(socket.as_raw_fd(), &mut msg, libc::MSG_DONTWAIT) };
    if len < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let tos = unsafe { extract_ipv4_tos_from_control(&msg) };
    Ok((len as usize, tos))
}

#[cfg(unix)]
#[inline]
unsafe fn extract_ipv4_tos_from_control(msg: &libc::msghdr) -> Option<u8> {
    let mut cmsg = libc::CMSG_FIRSTHDR(msg);
    while !cmsg.is_null() {
        let header = &*cmsg;
        if header.cmsg_level == libc::IPPROTO_IP && header.cmsg_type == libc::IP_TOS {
            let data = libc::CMSG_DATA(cmsg);
            return Some(*data);
        }
        cmsg = libc::CMSG_NXTHDR(msg, cmsg);
    }
    None
}

#[cfg(not(unix))]
#[inline]
fn recv_flow_response(
    socket: &MioUdpSocket,
    buf: &mut [u8],
) -> std::io::Result<(usize, Option<u8>)> {
    socket.recv(buf).map(|len| (len, None))
}

fn remove_flow_from_session_index(
    session_flows: &mut HashMap<[u8; SESSION_ID_LEN], Vec<SocketAddr>>,
    flow: &FlowKey,
) {
    let Some(list) = session_flows.get_mut(&flow.session_id) else {
        return;
    };
    if let Some(pos) = list.iter().position(|addr| *addr == flow.game_addr) {
        list.swap_remove(pos);
    }
    if list.is_empty() {
        session_flows.remove(&flow.session_id);
    }
}

fn allocate_flow_token(
    next_token: &mut usize,
    token_to_flow: &HashMap<Token, FlowKey>,
) -> Option<Token> {
    if *next_token == 0 {
        *next_token = 1;
    }
    let start = *next_token;
    loop {
        let token = Token(*next_token);
        *next_token = next_token.wrapping_add(1);
        if *next_token == 0 {
            *next_token = 1;
        }
        if token == Token(0) || token_to_flow.contains_key(&token) {
            if *next_token == start {
                return None;
            }
            continue;
        }
        return Some(token);
    }
}

/// Drain up to `MAX_FLOW_RECV_BURST` packets from one flow socket.
/// Returns `true` if the burst cap was hit before `WouldBlock` (so the caller
/// must re-queue this token for round-robin draining without losing `EPOLLET`).
#[inline]
fn drain_flow_socket(
    shard_id: usize,
    flow_key: FlowKey,
    flow: &mut FlowState,
    recv_buf: &mut [u8; MAX_PACKET_SIZE],
    pool: &Arc<BufferPool>,
    tx_data: &Sender<TxPacket>,
    stats: &Stats,
) -> bool {
    let mut hit_burst_cap = false;
    for iter in 0..MAX_FLOW_RECV_BURST {
        match recv_flow_response(&flow.socket, recv_buf) {
            Ok((len, response_tos)) => {
                let now_unix = unix_timestamp_secs();
                // Check paid lease BEFORE refreshing activity.
                if !flow.session.lease_is_current(now_unix) {
                    // Drain and discard remaining queued datagrams up to burst cap
                    // so kernel buffer doesn't stay saturated under EPOLLET.
                    continue;
                }

                let now_ms = mono_timestamp_ms();
                flow.last_activity_ms = now_ms;
                flow.marked_for_removal_ms = None;
                flow.session.touch(now_ms, now_unix);

                let Some(mut out_buf) = pool.try_acquire() else {
                    stats.drop_out(DropReason::Pool);
                    stats.tx.pool_exhausted.fetch_add(1, Ordering::Relaxed);
                    // Continue draining/shedding load rather than stranding EPOLLET.
                    continue;
                };

                let dst = out_buf.spare_mut();
                dst[..SESSION_ID_LEN].copy_from_slice(&flow_key.session_id);
                let Some(ip_len) = write_response_ip_packet_into_with_tos(
                    &mut dst[SESSION_ID_LEN..],
                    &recv_buf[..len],
                    flow.original_info,
                    response_tos.unwrap_or(flow.original_info.tos),
                ) else {
                    stats.drop_out(DropReason::Parse);
                    continue;
                };
                out_buf.set_len(SESSION_ID_LEN + ip_len);

                let packet = TxPacket {
                    addr: flow.client_addr,
                    session: Some(Arc::clone(&flow.session)),
                    buf: out_buf,
                    enqueued_ms: now_ms,
                    kind: QueuedPacketKind::Data,
                };
                if tx_data.try_send(packet).is_err() {
                    stats.drop_out(DropReason::TxQueue);
                }

                if iter + 1 == MAX_FLOW_RECV_BURST {
                    hit_burst_cap = true;
                }
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock => break,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => {
                log::debug!(
                    "V2 shard {} flow {} recv error: {} (kind={:?})",
                    shard_id,
                    flow_key.game_addr,
                    e,
                    e.kind()
                );
                break;
            }
        }
    }
    hit_burst_cap
}

#[allow(clippy::too_many_arguments)]
fn run_shard(
    shard_id: usize,
    tuning: RelayV2Tuning,
    inbox: Receiver<ShardMsg>,
    tx_data: Sender<TxPacket>,
    pool: Arc<BufferPool>,
    stats: Arc<Stats>,
    total_flows: Arc<AtomicUsize>,
    shard_sleeping: Arc<Vec<AtomicBool>>,
    source_limiter: Arc<SourceRateLimiter>,
    waker_pub: Sender<(usize, Arc<Waker>)>,
) -> Result<()> {
    let _guard = CriticalThreadGuard::new(format!("relay-shard-{}", shard_id));
    const TOKEN_WAKE: Token = Token(0);

    let mut poll = Poll::new().context("Failed to create mio Poll")?;
    let waker =
        Arc::new(Waker::new(poll.registry(), TOKEN_WAKE).context("Failed to create mio Waker")?);
    waker_pub
        .send((shard_id, Arc::clone(&waker)))
        .expect("waker publish must succeed");

    let mut events = Events::with_capacity(1024);
    let mut next_token: usize = 1;
    let mut token_to_flow: HashMap<Token, FlowKey> = HashMap::new();
    let mut flows: HashMap<FlowKey, FlowState> = HashMap::new();
    let mut session_flows: HashMap<[u8; SESSION_ID_LEN], Vec<SocketAddr>> = HashMap::new();
    let mut deferred_tokens: VecDeque<Token> = VecDeque::new();

    let mut recv_buf = [0u8; MAX_PACKET_SIZE];
    let mut cleanup_at = Instant::now() + CLEANUP_INTERVAL;
    let session_timeout_ms = SESSION_TIMEOUT.as_millis() as u64;
    let grace_period_ms = FLOW_GRACE_PERIOD.as_millis() as u64;
    let mut more_work = false;

    log::info!("V2 shard {} started", shard_id);

    loop {
        let timeout = if more_work {
            Some(Duration::ZERO)
        } else {
            // Announce sleeping BEFORE checking inbox (SeqCst fence prevents lost wakeups).
            shard_sleeping[shard_id].store(true, Ordering::SeqCst);
            if !inbox.is_empty() || !deferred_tokens.is_empty() {
                shard_sleeping[shard_id].store(false, Ordering::Relaxed);
                Some(Duration::ZERO)
            } else {
                Some(cleanup_at.saturating_duration_since(Instant::now()))
            }
        };

        if let Err(e) = poll.poll(&mut events, timeout) {
            if e.kind() == ErrorKind::Interrupted {
                continue;
            }
            return Err(e).context("mio poll failed");
        }
        shard_sleeping[shard_id].store(false, Ordering::Relaxed);
        more_work = false;

        // 1. Drain any flow sockets deferred from the previous round (EPOLLET fairness).
        let deferred_count = deferred_tokens.len();
        for _ in 0..deferred_count {
            let Some(token) = deferred_tokens.pop_front() else {
                break;
            };
            let Some(&flow_key) = token_to_flow.get(&token) else {
                continue;
            };
            let Some(flow) = flows.get_mut(&flow_key) else {
                continue;
            };
            if drain_flow_socket(
                shard_id,
                flow_key,
                flow,
                &mut recv_buf,
                &pool,
                &tx_data,
                &stats,
            ) {
                deferred_tokens.push_back(token);
                more_work = true;
            }
        }

        // 2. Process newly signalled mio events.
        for event in events.iter() {
            let token = event.token();
            if token == TOKEN_WAKE {
                continue;
            }
            let Some(&flow_key) = token_to_flow.get(&token) else {
                continue;
            };
            let Some(flow) = flows.get_mut(&flow_key) else {
                continue;
            };
            if drain_flow_socket(
                shard_id,
                flow_key,
                flow,
                &mut recv_buf,
                &pool,
                &tx_data,
                &stats,
            ) {
                deferred_tokens.push_back(token);
                more_work = true;
            }
        }

        // 3. Drain shard inbox up to `MAX_INBOX_DRAIN_BURST`.
        let mut drained = 0usize;
        while drained < MAX_INBOX_DRAIN_BURST {
            let Ok(msg) = inbox.try_recv() else {
                break;
            };
            drained += 1;
            match msg {
                ShardMsg::ClientPacket {
                    session,
                    client_addr,
                    game_addr,
                    original_info,
                    payload,
                    enqueued_ms,
                } => {
                    let now_ms = mono_timestamp_ms();
                    if should_drop_stale_queued_packet(QueuedPacketKind::Data, enqueued_ms, now_ms)
                    {
                        stats.drop_in(DropReason::StaleQueue);
                        continue;
                    }

                    let session_id = session.session_id;
                    let key = FlowKey {
                        session_id,
                        game_addr,
                    };

                    let flow = match flows.get_mut(&key) {
                        Some(existing) => existing,
                        None => {
                            if session_flows.get(&session_id).map_or(0, Vec::len)
                                >= MAX_FLOWS_PER_SESSION
                            {
                                stats.drop_in(DropReason::Capacity);
                                continue;
                            }
                            if !allow_source_event(
                                &source_limiter,
                                &stats,
                                client_addr,
                                SourceLimitKind::NewFlow,
                                now_ms / 1000,
                            ) {
                                continue;
                            }
                            if !try_increment_flows(&total_flows) {
                                stats.drop_in(DropReason::Capacity);
                                continue;
                            }

                            let mut socket = match create_flow_socket(game_addr, tuning) {
                                Ok(sock) => sock,
                                Err(e) => {
                                    total_flows.fetch_sub(1, Ordering::Relaxed);
                                    log::debug!(
                                        "V2 shard {} failed to create flow socket for {}: {}",
                                        shard_id,
                                        game_addr,
                                        e
                                    );
                                    stats.drop_in(DropReason::FlowCreate);
                                    continue;
                                }
                            };

                            let Some(token) = allocate_flow_token(&mut next_token, &token_to_flow)
                            else {
                                total_flows.fetch_sub(1, Ordering::Relaxed);
                                log::error!(
                                    "V2 shard {} token allocator exhausted (flows={})",
                                    shard_id,
                                    flows.len()
                                );
                                stats.drop_in(DropReason::FlowCreate);
                                continue;
                            };

                            if let Err(e) =
                                poll.registry()
                                    .register(&mut socket, token, Interest::READABLE)
                            {
                                total_flows.fetch_sub(1, Ordering::Relaxed);
                                log::debug!(
                                    "V2 shard {} failed to register flow socket for {}: {}",
                                    shard_id,
                                    game_addr,
                                    e
                                );
                                stats.drop_in(DropReason::FlowCreate);
                                continue;
                            }

                            token_to_flow.insert(token, key);
                            session_flows.entry(session_id).or_default().push(game_addr);
                            flows.entry(key).or_insert(FlowState {
                                socket,
                                session: Arc::clone(&session),
                                client_addr,
                                original_info,
                                last_activity_ms: now_ms,
                                marked_for_removal_ms: None,
                                token,
                            })
                        }
                    };

                    flow.session = session;
                    flow.client_addr = client_addr;
                    flow.original_info = original_info;
                    flow.last_activity_ms = now_ms;
                    flow.marked_for_removal_ms = None;

                    match flow.socket.send(payload.as_slice()) {
                        Ok(_) => {}
                        Err(e) if e.kind() == ErrorKind::WouldBlock => {
                            stats.drop_in(DropReason::FlowSend);
                        }
                        Err(e) => {
                            log::debug!(
                                "V2 shard {} flow {} send error: {} (kind={:?})",
                                shard_id,
                                game_addr,
                                e,
                                e.kind()
                            );
                        }
                    }
                    // `payload` (`PoolBuf`) releases itself automatically on drop!
                }
                ShardMsg::Keepalive {
                    session_id,
                    client_addr,
                } => {
                    if let Some(flow_list) = session_flows.get(&session_id) {
                        let now_ms = mono_timestamp_ms();
                        for &game_addr in flow_list.iter() {
                            let key = FlowKey {
                                session_id,
                                game_addr,
                            };
                            if let Some(flow) = flows.get_mut(&key) {
                                flow.client_addr = client_addr;
                                flow.last_activity_ms = now_ms;
                                flow.marked_for_removal_ms = None;
                            }
                        }
                    }
                }
                ShardMsg::RemoveSession { session_id } => {
                    if let Some(flow_list) = session_flows.remove(&session_id) {
                        let mut removed = 0usize;
                        for game_addr in flow_list {
                            let key = FlowKey {
                                session_id,
                                game_addr,
                            };
                            if let Some(mut flow) = flows.remove(&key) {
                                let _ = poll.registry().deregister(&mut flow.socket);
                                token_to_flow.remove(&flow.token);
                                removed += 1;
                            }
                        }
                        if removed > 0 {
                            total_flows.fetch_sub(removed, Ordering::Relaxed);
                        }
                    }
                }
            }
        }
        if drained == MAX_INBOX_DRAIN_BURST && !inbox.is_empty() {
            more_work = true;
        }

        // 4. Periodic flow idle cleanup.
        if Instant::now() >= cleanup_at {
            cleanup_at = Instant::now() + CLEANUP_INTERVAL;
            let now_ms = mono_timestamp_ms();
            let mut removed = 0usize;
            let mut marked = 0u32;
            let mut revived = 0u32;

            flows.retain(|key, flow| {
                let idle_ms = now_ms.saturating_sub(flow.last_activity_ms);
                if let Some(marked_ms) = flow.marked_for_removal_ms {
                    if now_ms.saturating_sub(marked_ms) >= grace_period_ms {
                        let _ = poll.registry().deregister(&mut flow.socket);
                        token_to_flow.remove(&flow.token);
                        remove_flow_from_session_index(&mut session_flows, key);
                        removed += 1;
                        return false;
                    }
                    if idle_ms < 10_000 {
                        flow.marked_for_removal_ms = None;
                        revived += 1;
                    }
                    return true;
                }
                if idle_ms >= session_timeout_ms {
                    flow.marked_for_removal_ms = Some(now_ms);
                    marked += 1;
                }
                true
            });

            if removed > 0 {
                total_flows.fetch_sub(removed, Ordering::Relaxed);
            }
            if removed > 0 || marked > 0 || revived > 0 {
                log::debug!(
                    "V2 shard {} cleanup: marked={}, revived={}, removed={}, flows={}",
                    shard_id,
                    marked,
                    revived,
                    removed,
                    flows.len()
                );
            }
        }
    }
}

/// Validate a queued TX packet against staleness, lease/auth, and account budget.
#[inline]
fn prepare_tx_packet(
    stats: &Stats,
    auth_required: bool,
    now_ms: u64,
    now_unix: u64,
    mut packet: TxPacket,
) -> Option<TxPacket> {
    if should_drop_stale_queued_packet(packet.kind, packet.enqueued_ms, now_ms) {
        stats.drop_out(DropReason::StaleQueue);
        return None;
    }

    if packet.kind == QueuedPacketKind::Data {
        let Some(ref session) = packet.session else {
            stats.drop_out(DropReason::Auth);
            return None;
        };
        let Some(addr) = session.forwarding_addr(auth_required, now_unix) else {
            stats.drop_out(DropReason::Auth);
            return None;
        };
        packet.addr = addr;

        let ip_len = packet.buf.len().saturating_sub(SESSION_ID_LEN);
        if !account_budget::allow_outbound(
            session.budget_account(),
            session.is_authenticated(),
            ip_len,
        ) {
            stats.drop_out(DropReason::RateLimit);
            return None;
        }
    }

    Some(packet)
}

#[inline]
fn record_tx_sent(stats: &Stats, packet: &TxPacket, now_unix: u64) {
    let len = packet.buf.len();
    stats.tx.packets_out.fetch_add(1, Ordering::Relaxed);
    stats.tx.bytes_out.fetch_add(len as u64, Ordering::Relaxed);
    if let Some(ref session) = packet.session {
        session.record_egress(len, now_unix);
    }
}

fn send_single_tx(socket: &UdpSocket, stats: &Stats, packet: &TxPacket, now_unix: u64) {
    if let Err(e) = socket.send_to(packet.buf.as_slice(), packet.addr) {
        log::trace!("TX send error to {}: {}", packet.addr, e);
        stats.drop_out(DropReason::SocketSend);
    } else {
        record_tx_sent(stats, packet, now_unix);
    }
}

/// Flush a batch of validated TX packets. On Linux, batches > 1 use a single
/// `sendmmsg` syscall; single packets use `send_to` with zero overhead.
fn flush_tx_batch(socket: &UdpSocket, stats: &Stats, batch: &mut Vec<TxPacket>, now_unix: u64) {
    if batch.is_empty() {
        return;
    }
    if batch.len() == 1 {
        send_single_tx(socket, stats, &batch[0], now_unix);
        batch.clear();
        return;
    }

    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;

        // Only IPv4 destinations go into `sendmmsg` (main socket is AF_INET).
        let mut addrs: [libc::sockaddr_in; TX_BATCH_MAX] = unsafe { std::mem::zeroed() };
        let mut iovs: [libc::iovec; TX_BATCH_MAX] = unsafe { std::mem::zeroed() };
        let mut msgs: [libc::mmsghdr; TX_BATCH_MAX] = unsafe { std::mem::zeroed() };
        let mut count = 0usize;

        for pkt in batch.iter() {
            if let SocketAddr::V4(v4) = pkt.addr {
                addrs[count].sin_family = libc::AF_INET as libc::sa_family_t;
                addrs[count].sin_port = v4.port().to_be();
                addrs[count].sin_addr = libc::in_addr {
                    s_addr: u32::from(*v4.ip()).to_be(),
                };
                let slice = pkt.buf.as_slice();
                iovs[count].iov_base = slice.as_ptr() as *mut libc::c_void;
                iovs[count].iov_len = slice.len();
                count += 1;
            } else {
                send_single_tx(socket, stats, pkt, now_unix);
            }
        }

        if count > 0 {
            for i in 0..count {
                msgs[i].msg_hdr.msg_name =
                    (&addrs[i] as *const libc::sockaddr_in) as *mut libc::c_void;
                msgs[i].msg_hdr.msg_namelen =
                    std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
                msgs[i].msg_hdr.msg_iov = &mut iovs[i];
                msgs[i].msg_hdr.msg_iovlen = 1 as _;
            }
            let sent = unsafe {
                libc::sendmmsg(
                    socket.as_raw_fd(),
                    msgs.as_mut_ptr(),
                    count as libc::c_uint,
                    0,
                )
            };
            let sent_ok = if sent < 0 { 0usize } else { sent as usize };
            let mut v4_idx = 0usize;
            for pkt in batch.iter() {
                if matches!(pkt.addr, SocketAddr::V4(_)) {
                    if v4_idx < sent_ok {
                        record_tx_sent(stats, pkt, now_unix);
                    } else {
                        stats.drop_out(DropReason::SocketSend);
                    }
                    v4_idx += 1;
                }
            }
        }
        batch.clear();
    }

    #[cfg(not(target_os = "linux"))]
    {
        for pkt in batch.iter() {
            send_single_tx(socket, stats, pkt, now_unix);
        }
        batch.clear();
    }
}

fn run_tx_loop(
    tx_socket: UdpSocket,
    tx_control_r: Receiver<TxPacket>,
    tx_data_r: Receiver<TxPacket>,
    stats: Arc<Stats>,
    auth_required: bool,
) -> Result<()> {
    let _guard = CriticalThreadGuard::new("relay-tx");
    let mut batch: Vec<TxPacket> = Vec::with_capacity(TX_BATCH_MAX);

    loop {
        let first = crossbeam_channel::select_biased! {
            recv(tx_control_r) -> msg => match msg {
                Ok(pkt) => pkt,
                Err(_) => break,
            },
            recv(tx_data_r) -> msg => match msg {
                Ok(pkt) => pkt,
                Err(_) => break,
            },
        };

        let now_ms = mono_timestamp_ms();
        let now_unix = unix_timestamp_secs();

        if let Some(valid) = prepare_tx_packet(&stats, auth_required, now_ms, now_unix, first) {
            batch.push(valid);
        }

        // Opportunistically drain queued packets for `sendmmsg` batching without
        // blocking when idle.
        while batch.len() < TX_BATCH_MAX {
            let next = tx_control_r.try_recv().or_else(|_| tx_data_r.try_recv());
            let Ok(pkt) = next else {
                break;
            };
            if let Some(valid) = prepare_tx_packet(&stats, auth_required, now_ms, now_unix, pkt) {
                batch.push(valid);
            }
        }

        flush_tx_batch(&tx_socket, &stats, &mut batch, now_unix);
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn run_rx_loop(
    rx_socket: UdpSocket,
    mut ingress: IngressEngine,
    mut backend: V2UdpBackend,
) -> Result<()> {
    use std::os::fd::AsRawFd;
    let _guard = CriticalThreadGuard::new("relay-rx");

    let mut bufs: Vec<[u8; MAX_PACKET_SIZE]> = vec![[0u8; MAX_PACKET_SIZE]; RX_BATCH_MAX];
    let mut addrs: [libc::sockaddr_in; RX_BATCH_MAX] = unsafe { std::mem::zeroed() };
    let mut iovs: [libc::iovec; RX_BATCH_MAX] = unsafe { std::mem::zeroed() };
    let mut msgs: [libc::mmsghdr; RX_BATCH_MAX] = unsafe { std::mem::zeroed() };

    for i in 0..RX_BATCH_MAX {
        iovs[i].iov_base = bufs[i].as_mut_ptr().cast();
        iovs[i].iov_len = MAX_PACKET_SIZE;
    }

    let fd = rx_socket.as_raw_fd();
    loop {
        for i in 0..RX_BATCH_MAX {
            msgs[i].msg_hdr.msg_name =
                (&mut addrs[i] as *mut libc::sockaddr_in) as *mut libc::c_void;
            msgs[i].msg_hdr.msg_namelen =
                std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
            msgs[i].msg_hdr.msg_iov = &mut iovs[i];
            msgs[i].msg_hdr.msg_iovlen = 1 as _;
            msgs[i].msg_hdr.msg_control = std::ptr::null_mut();
            msgs[i].msg_hdr.msg_controllen = 0 as _;
            msgs[i].msg_hdr.msg_flags = 0;
            msgs[i].msg_len = 0;
        }

        // `MSG_WAITFORONE` blocks for the first packet and drains up to 31 more
        // immediately without blocking, giving 0 us idle latency overhead.
        let n = unsafe {
            libc::recvmmsg(
                fd,
                msgs.as_mut_ptr(),
                RX_BATCH_MAX as libc::c_uint,
                libc::MSG_WAITFORONE,
                std::ptr::null_mut(),
            )
        };
        if n < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == ErrorKind::Interrupted {
                continue;
            }
            log::warn!("RX recvmmsg error: {}", err);
            continue;
        }

        let count = n as usize;
        for i in 0..count {
            let len = (msgs[i].msg_len as usize).min(MAX_PACKET_SIZE);
            let ip = Ipv4Addr::from(u32::from_be(addrs[i].sin_addr.s_addr));
            let port = u16::from_be(addrs[i].sin_port);
            let client_addr = SocketAddr::V4(SocketAddrV4::new(ip, port));
            ingress.handle_packet(&bufs[i][..len], client_addr, &mut backend);
        }
        backend.flush_wakes();
    }
}

#[cfg(not(target_os = "linux"))]
fn run_rx_loop(
    rx_socket: UdpSocket,
    mut ingress: IngressEngine,
    mut backend: V2UdpBackend,
) -> Result<()> {
    let _guard = CriticalThreadGuard::new("relay-rx");
    let mut buf = [0u8; MAX_PACKET_SIZE];
    loop {
        let (len, client_addr) = match rx_socket.recv_from(&mut buf) {
            Ok(r) => r,
            Err(e) => {
                if e.kind() == ErrorKind::Interrupted {
                    continue;
                }
                log::warn!("Recv error: {}", e);
                continue;
            }
        };
        ingress.handle_packet(&buf[..len], client_addr, &mut backend);
        backend.flush_wakes();
    }
}

/// Run the v2 sharded datapath (no Tokio runtime spawned).
#[allow(clippy::too_many_arguments)]
pub(crate) fn run_datapath_v2(
    main_socket: UdpSocket,
    tuning: RelayV2Tuning,
    shared: Arc<SharedRelayState>,
    stats_ctx: Arc<StatsApiContext>,
    http_handles: HttpServerHandles,
    stats_snapshot_enabled: bool,
    tun_handler: Option<TunHandler>,
    tun_cleanup: Option<TunSessionCleanup>,
) -> Result<()> {
    let shard_count = tuning.shard_count;
    log::info!("Relay datapath: v2 (sharded mio, zero-Tokio)");
    log::info!("  Shards: {} (env RELAY_SHARDS)", shard_count);
    log::info!(
        "  Pool slots: {} (env RELAY_V2_POOL_SLOTS)",
        tuning.pool_slots
    );
    log::info!(
        "  Shard queue: {} (env RELAY_V2_SHARD_QUEUE)",
        tuning.shard_queue_cap
    );
    log::info!(
        "  TX queue: {} (env RELAY_V2_TX_QUEUE)",
        tuning.tx_queue_cap
    );

    http_handles.spawn(Arc::clone(&stats_ctx))?;

    let pool = BufferPool::new(tuning.pool_slots);
    let rx_socket = main_socket
        .try_clone()
        .context("Failed to clone RX socket")?;
    let tx_socket = main_socket;

    let (tx_control_s, tx_control_r) = crossbeam_channel::bounded::<TxPacket>(tuning.tx_queue_cap);
    let (tx_data_s, tx_data_r) = crossbeam_channel::bounded::<TxPacket>(tuning.tx_queue_cap);

    // Wire TUN response reader straight into the single `relay-tx` thread (zero Vec allocations).
    if let Some(handler) = tun_handler {
        let pool_tun = Arc::clone(&pool);
        let tx_data_tun = tx_data_s.clone();
        let stats_tun = Arc::clone(&shared.stats);
        handler
            .spawn(Arc::new(move |session, framed_bytes| {
                if framed_bytes.len() > MAX_PACKET_SIZE {
                    stats_tun.drop_out(DropReason::Parse);
                    return;
                }
                let Some(mut buf) = pool_tun.try_acquire() else {
                    stats_tun.drop_out(DropReason::Pool);
                    stats_tun.tx.pool_exhausted.fetch_add(1, Ordering::Relaxed);
                    return;
                };
                buf.spare_mut()[..framed_bytes.len()].copy_from_slice(framed_bytes);
                buf.set_len(framed_bytes.len());
                let pkt = TxPacket {
                    addr: session.client_addr(),
                    session: Some(session),
                    buf,
                    enqueued_ms: mono_timestamp_ms(),
                    kind: QueuedPacketKind::Data,
                };
                if tx_data_tun.try_send(pkt).is_err() {
                    stats_tun.drop_out(DropReason::TxQueue);
                }
            }))
            .context("Failed to start TUN threads")?;
    }

    // Spawn single TX thread.
    let stats_tx = Arc::clone(&shared.stats);
    let auth_required = shared.auth_config.mode.requires_auth();
    std::thread::Builder::new()
        .name("relay-tx".into())
        .spawn(move || {
            if let Err(e) = run_tx_loop(tx_socket, tx_control_r, tx_data_r, stats_tx, auth_required)
            {
                log::error!("TX thread error: {}", e);
            }
        })
        .context("Failed to spawn TX thread")?;

    // Spawn N shard threads.
    let total_flows = Arc::new(AtomicUsize::new(0));
    let shard_sleeping: Arc<Vec<AtomicBool>> =
        Arc::new((0..shard_count).map(|_| AtomicBool::new(false)).collect());
    let mut shard_senders = Vec::with_capacity(shard_count);
    let (waker_pub_s, waker_pub_r) = crossbeam_channel::bounded::<(usize, Arc<Waker>)>(shard_count);

    for shard_id in 0..shard_count {
        let (shard_s, shard_r) = crossbeam_channel::bounded::<ShardMsg>(tuning.shard_queue_cap);
        shard_senders.push(shard_s);

        let tx_data = tx_data_s.clone();
        let pool_s = Arc::clone(&pool);
        let stats_s = Arc::clone(&shared.stats);
        let total_flows_s = Arc::clone(&total_flows);
        let sleeping_s = Arc::clone(&shard_sleeping);
        let limiter_s = Arc::clone(&shared.source_limiter);
        let waker_pub = waker_pub_s.clone();

        std::thread::Builder::new()
            .name(format!("relay-shard-{}", shard_id))
            .spawn(move || {
                if let Err(e) = run_shard(
                    shard_id,
                    tuning,
                    shard_r,
                    tx_data,
                    pool_s,
                    stats_s,
                    total_flows_s,
                    sleeping_s,
                    limiter_s,
                    waker_pub,
                ) {
                    log::error!("V2 shard {} exited with error: {}", shard_id, e);
                }
            })
            .context("Failed to spawn shard thread")?;
    }
    drop(waker_pub_s);

    let mut shard_wakers: Vec<Option<Arc<Waker>>> = vec![None; shard_count];
    for _ in 0..shard_count {
        let (id, waker) = waker_pub_r
            .recv()
            .context("Failed to receive shard waker")?;
        shard_wakers[id] = Some(waker);
    }
    let shard_wakers: Vec<Arc<Waker>> = shard_wakers
        .into_iter()
        .map(|item| item.expect("every shard must publish a waker"))
        .collect();

    // Unified maintenance thread (clock, snapshot, session/lease cleanup, stats log).
    let senders_cleanup = shard_senders.clone();
    let wakers_cleanup = shard_wakers.clone();
    let sleeping_cleanup = Arc::clone(&shard_sleeping);
    let on_session_removed = Arc::new(move |session_id: [u8; SESSION_ID_LEN]| {
        let shard_id = shard_for_session(session_id, senders_cleanup.len());
        if senders_cleanup[shard_id]
            .try_send(ShardMsg::RemoveSession { session_id })
            .is_ok()
            && sleeping_cleanup[shard_id].load(Ordering::SeqCst)
        {
            let _ = wakers_cleanup[shard_id].wake();
        }
    });
    let total_flows_reader = Arc::clone(&total_flows);
    let flow_count_reader = Arc::new(move || total_flows_reader.load(Ordering::Relaxed) as u64);

    spawn_maintenance_thread(
        Arc::clone(&shared),
        stats_ctx,
        stats_snapshot_enabled,
        tun_cleanup,
        on_session_removed,
        flow_count_reader,
    );

    // Control sink + shared IngressEngine + V2UdpBackend.
    let control_sink = Arc::new(V2ControlSink {
        pool: Arc::clone(&pool),
        tx_control: tx_control_s,
        sessions: Arc::clone(&shared.sessions),
        stats: Arc::clone(&shared.stats),
    });
    let ingress = IngressEngine::new(Arc::clone(&shared), control_sink, Some(Arc::clone(&pool)));
    let backend = V2UdpBackend::new(
        pool,
        Arc::clone(&shared.stats),
        shard_senders,
        shard_wakers,
        shard_sleeping,
    );

    // Run RX directly on the main thread (saves one more OS thread!).
    run_rx_loop(rx_socket, ingress, backend)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stale_queue_drops_only_old_data_packets() {
        assert!(should_drop_stale_queued_packet(
            QueuedPacketKind::Data,
            1000,
            1000 + MAX_DATA_QUEUE_AGE_MS + 1
        ));
        assert!(!should_drop_stale_queued_packet(
            QueuedPacketKind::Data,
            1000,
            1000 + MAX_DATA_QUEUE_AGE_MS
        ));
        assert!(!should_drop_stale_queued_packet(
            QueuedPacketKind::Control,
            1000,
            1000 + MAX_DATA_QUEUE_AGE_MS + 500
        ));
    }

    #[test]
    fn shard_for_session_distributes_deterministically() {
        let sid = [0xAA, 0xBB, 0xCC, 0xDD, 0x11, 0x22, 0x33, 0x44];
        assert_eq!(shard_for_session(sid, 8), shard_for_session(sid, 8));
        assert_eq!(shard_for_session(sid, 1), 0);

        let mut counts = [0u32; 8];
        for i in 0u64..256 {
            counts[shard_for_session(i.to_be_bytes(), 8)] += 1;
        }
        assert!(counts.iter().all(|&c| c > 0));
    }

    #[test]
    fn token_allocation_skips_zero_occupied_and_wraps() {
        let mut next = 0usize;
        let mut map = HashMap::new();
        assert_eq!(allocate_flow_token(&mut next, &map), Some(Token(1)));

        let key = FlowKey {
            session_id: [1; 8],
            game_addr: "127.0.0.1:1000".parse().unwrap(),
        };
        map.insert(Token(2), key);
        assert_eq!(allocate_flow_token(&mut next, &map), Some(Token(3)));

        let mut wrap = usize::MAX;
        assert_eq!(
            allocate_flow_token(&mut wrap, &map),
            Some(Token(usize::MAX))
        );
        assert_eq!(allocate_flow_token(&mut wrap, &map), Some(Token(1)));
    }

    #[test]
    fn remove_flow_from_session_index_cleans_empty_session() {
        let flow_a = FlowKey {
            session_id: [1; 8],
            game_addr: "127.0.0.1:7000".parse().unwrap(),
        };
        let flow_b = FlowKey {
            session_id: [1; 8],
            game_addr: "127.0.0.1:7001".parse().unwrap(),
        };
        let mut index = HashMap::new();
        index.insert([1; 8], vec![flow_a.game_addr, flow_b.game_addr]);
        remove_flow_from_session_index(&mut index, &flow_a);
        assert_eq!(index[&[1; 8]], vec![flow_b.game_addr]);
        remove_flow_from_session_index(&mut index, &flow_b);
        assert!(index.is_empty());
    }
}
