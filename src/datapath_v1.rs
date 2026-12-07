//! Tokio per-flow UDP datapath (`v1`) sharing the exact same [`IngressEngine`],
//! HTTP server, TUN handler, auth worker, DNS resolver, and maintenance thread
//! as `v2`.
//!
//! Improvements over the old monolithic v1 copy:
//! - Zero duplicated control/auth/cleanup/stats code (shares `ingress.rs`).
//! - Bounded response channel (no unbounded OOM risk).
//! - Lease-expiry eviction works identically to v2.
//! - Removes the `"?" .parse().unwrap()` panic on `local_addr()`.

use crate::account_budget;
use crate::clock::{mono_timestamp_ms, unix_timestamp_secs};
use crate::config::{
    CLEANUP_INTERVAL, FLOW_GRACE_PERIOD, MAX_FLOWS_PER_SESSION, MAX_FLOWS_TOTAL, MAX_PACKET_SIZE,
    SESSION_ID_LEN, SESSION_TIMEOUT,
};
use crate::http_api::HttpServerHandles;
use crate::ingress::{
    spawn_maintenance_thread, ControlSink, IngressEngine, SharedRelayState, UdpForwardBackend,
};
use crate::packet::{build_response_ip_packet_with_tos, OriginalPacketInfo};
use crate::session::{allow_source_event, SessionRecord, SourceLimitKind};
use crate::stats::{DropReason, Stats, StatsApiContext};
use crate::tcp_tun::{TunHandler, TunSessionCleanup};
use anyhow::{Context, Result};
use dashmap::mapref::entry::Entry;
use dashmap::DashMap;
use std::io::ErrorKind;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::sync::mpsc::error::TrySendError;

const V1_RESPONSE_QUEUE_CAP: usize = 8192;
const V1_CONTROL_QUEUE_CAP: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct V1FlowKey {
    session_id: [u8; SESSION_ID_LEN],
    game_addr: SocketAddr,
}

struct FlowEntry {
    tx: mpsc::Sender<Vec<u8>>,
    generation: Arc<()>,
    client_addr: SocketAddr,
    last_activity_ms: u64,
    original_info: OriginalPacketInfo,
    marked_for_removal_ms: Option<u64>,
}

struct V1OutPacket {
    addr: SocketAddr,
    session: Option<Arc<SessionRecord>>,
    data: Vec<u8>,
    is_data: bool,
}

struct V1ControlSink {
    tx: mpsc::Sender<V1OutPacket>,
    sessions: Arc<crate::session::SessionMap>,
    stats: Arc<Stats>,
}

impl ControlSink for V1ControlSink {
    fn send_control_frame(&self, addr: SocketAddr, session_id: [u8; SESSION_ID_LEN], bytes: &[u8]) {
        let session = self
            .sessions
            .get(&session_id)
            .map(|e| Arc::clone(e.value()));
        if self
            .tx
            .try_send(V1OutPacket {
                addr,
                session,
                data: bytes.to_vec(),
                is_data: false,
            })
            .is_err()
        {
            self.stats.drop_out(DropReason::TxQueue);
        }
    }
}

struct V1UdpBackend {
    shared: Arc<SharedRelayState>,
    flows: Arc<DashMap<V1FlowKey, FlowEntry>>,
    session_flow_keys: Arc<DashMap<[u8; SESSION_ID_LEN], Vec<V1FlowKey>>>,
    response_tx: mpsc::Sender<V1OutPacket>,
    flow_channel_capacity: usize,
    rt: tokio::runtime::Handle,
}

impl UdpForwardBackend for V1UdpBackend {
    fn forward_udp(
        &mut self,
        session: &Arc<SessionRecord>,
        client_addr: SocketAddr,
        game_addr: SocketAddr,
        original_info: OriginalPacketInfo,
        payload: &[u8],
        now_ms: u64,
    ) {
        let session_id = session.session_id;
        let flow_key = V1FlowKey {
            session_id,
            game_addr,
        };
        let stats = &self.shared.stats;

        let new_flow = !self.flows.contains_key(&flow_key);
        if new_flow {
            if self.flows.len() >= MAX_FLOWS_TOTAL
                || self
                    .session_flow_keys
                    .get(&session_id)
                    .map_or(0, |keys| keys.len())
                    >= MAX_FLOWS_PER_SESSION
            {
                stats.drop_in(DropReason::Capacity);
                return;
            }
            if !allow_source_event(
                &self.shared.source_limiter,
                stats,
                client_addr,
                SourceLimitKind::NewFlow,
                now_ms / 1000,
            ) {
                return;
            }
        }

        match self.flows.entry(flow_key) {
            Entry::Occupied(mut entry) => {
                let flow = entry.get_mut();
                flow.last_activity_ms = now_ms;
                flow.client_addr = client_addr;
                flow.original_info = original_info;
                flow.marked_for_removal_ms = None;

                match flow.tx.try_send(payload.to_vec()) {
                    Ok(_) => {}
                    Err(TrySendError::Full(_)) => {
                        stats.drop_in(DropReason::FlowQueue);
                    }
                    Err(TrySendError::Closed(_)) => {
                        let generation = Arc::clone(&flow.generation);
                        drop(entry);
                        remove_v1_flow(&self.flows, &self.session_flow_keys, flow_key, &generation);
                    }
                }
            }
            Entry::Vacant(entry) => {
                if !new_flow {
                    drop(entry);
                    stats.drop_in(DropReason::FlowCreate);
                    return;
                }

                let (tx, rx) = mpsc::channel(self.flow_channel_capacity);
                if tx.try_send(payload.to_vec()).is_err() {
                    stats.drop_in(DropReason::FlowQueue);
                }

                let generation = Arc::new(());
                entry.insert(FlowEntry {
                    tx,
                    generation: Arc::clone(&generation),
                    client_addr,
                    last_activity_ms: now_ms,
                    original_info,
                    marked_for_removal_ms: None,
                });
                self.session_flow_keys
                    .entry(session_id)
                    .or_default()
                    .push(flow_key);

                let response_tx = self.response_tx.clone();
                let flows_ref = Arc::clone(&self.flows);
                let session_flow_keys_ref = Arc::clone(&self.session_flow_keys);
                let stats_ref = Arc::clone(&self.shared.stats);
                let session_ref = Arc::clone(session);

                self.rt.spawn(async move {
                    run_flow_handler(
                        flow_key,
                        generation,
                        session_ref,
                        rx,
                        response_tx,
                        flows_ref,
                        session_flow_keys_ref,
                        stats_ref,
                    )
                    .await;
                });
            }
        }
    }

    fn on_keepalive(&mut self, session_id: [u8; SESSION_ID_LEN], client_addr: SocketAddr) {
        let now_ms = mono_timestamp_ms();
        if let Some(flow_keys) = self.session_flow_keys.get(&session_id) {
            for &flow_key in flow_keys.iter() {
                if let Some(mut entry) = self.flows.get_mut(&flow_key) {
                    entry.last_activity_ms = now_ms;
                    entry.client_addr = client_addr;
                    entry.marked_for_removal_ms = None;
                }
            }
        }
    }
}

#[inline]
fn is_transient_recv_error(e: &std::io::Error) -> bool {
    matches!(
        e.kind(),
        ErrorKind::WouldBlock
            | ErrorKind::TimedOut
            | ErrorKind::Interrupted
            | ErrorKind::ConnectionReset
    )
}

#[inline]
fn is_transient_send_error(e: &std::io::Error) -> bool {
    matches!(
        e.kind(),
        ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
    )
}

fn remove_v1_flow(
    flows: &DashMap<V1FlowKey, FlowEntry>,
    session_flow_keys: &DashMap<[u8; SESSION_ID_LEN], Vec<V1FlowKey>>,
    flow_key: V1FlowKey,
    generation: &Arc<()>,
) {
    let index = session_flow_keys.entry(flow_key.session_id);
    if flows
        .remove_if(&flow_key, |_, flow| {
            Arc::ptr_eq(&flow.generation, generation)
        })
        .is_none()
    {
        return;
    }
    if let Entry::Occupied(mut entry) = index {
        entry.get_mut().retain(|key| *key != flow_key);
        if entry.get().is_empty() {
            entry.remove();
        }
    }
}

fn bind_v1_flow_socket() -> std::io::Result<UdpSocket> {
    let socket = socket2::Socket::new(
        socket2::Domain::IPV4,
        socket2::Type::DGRAM,
        Some(socket2::Protocol::UDP),
    )?;
    socket.bind(&SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0).into())?;
    let std_socket: std::net::UdpSocket = socket.into();
    std_socket.set_nonblocking(true)?;
    UdpSocket::from_std(std_socket)
}

#[allow(clippy::too_many_arguments)]
async fn run_flow_handler(
    flow_key: V1FlowKey,
    generation: Arc<()>,
    session: Arc<SessionRecord>,
    mut rx: mpsc::Receiver<Vec<u8>>,
    response_tx: mpsc::Sender<V1OutPacket>,
    flows: Arc<DashMap<V1FlowKey, FlowEntry>>,
    session_flow_keys: Arc<DashMap<[u8; SESSION_ID_LEN], Vec<V1FlowKey>>>,
    stats: Arc<Stats>,
) {
    let socket = match bind_v1_flow_socket() {
        Ok(s) => s,
        Err(e) => {
            log::warn!("Failed to create v1 flow socket: {}", e);
            stats.drop_in(DropReason::FlowCreate);
            remove_v1_flow(&flows, &session_flow_keys, flow_key, &generation);
            return;
        }
    };

    if let Err(e) = socket.connect(flow_key.game_addr).await {
        log::warn!("Failed to connect v1 flow to {}: {}", flow_key.game_addr, e);
        stats.drop_in(DropReason::FlowCreate);
        remove_v1_flow(&flows, &session_flow_keys, flow_key, &generation);
        return;
    }

    let mut recv_buf = [0u8; MAX_PACKET_SIZE];
    let mut consecutive_recv_errors: u32 = 0;
    let mut consecutive_send_errors: u32 = 0;

    loop {
        tokio::select! {
            packet = rx.recv() => {
                match packet {
                    Some(data) => {
                        match socket.send(&data).await {
                            Ok(_) => consecutive_send_errors = 0,
                            Err(e) if is_transient_send_error(&e) => continue,
                            Err(_) => {
                                consecutive_send_errors += 1;
                                if consecutive_send_errors >= 5 {
                                    break;
                                }
                                tokio::time::sleep(Duration::from_millis(10)).await;
                            }
                        }
                    }
                    None => break,
                }
            }
            result = socket.recv(&mut recv_buf) => {
                match result {
                    Ok(len) => {
                        consecutive_recv_errors = 0;
                        let now_unix = unix_timestamp_secs();
                        if !session.lease_is_current(now_unix) {
                            break;
                        }

                        let (client_addr, original_info) = match flows.get(&flow_key) {
                            Some(entry) if Arc::ptr_eq(&entry.generation, &generation) => {
                                (entry.client_addr, entry.original_info)
                            }
                            _ => break,
                        };

                        let ip_pkt = build_response_ip_packet_with_tos(
                            &recv_buf[..len],
                            original_info,
                            original_info.tos,
                        );
                        let mut frame = Vec::with_capacity(SESSION_ID_LEN + ip_pkt.len());
                        frame.extend_from_slice(&flow_key.session_id);
                        frame.extend_from_slice(&ip_pkt);

                        if response_tx
                            .try_send(V1OutPacket {
                                addr: client_addr,
                                session: Some(Arc::clone(&session)),
                                data: frame,
                                is_data: true,
                            })
                            .is_err()
                        {
                            stats.drop_out(DropReason::TxQueue);
                        }

                        let now_ms = mono_timestamp_ms();
                        if let Some(mut entry) = flows.get_mut(&flow_key) {
                            if Arc::ptr_eq(&entry.generation, &generation) {
                                entry.last_activity_ms = now_ms;
                                entry.marked_for_removal_ms = None;
                            }
                        }
                        session.touch(now_ms, now_unix);
                    }
                    Err(e) if is_transient_recv_error(&e) => continue,
                    Err(_) => {
                        consecutive_recv_errors += 1;
                        if consecutive_recv_errors >= 5 {
                            break;
                        }
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                }
            }
            _ = tokio::time::sleep(CLEANUP_INTERVAL) => {
                if !flows
                    .get(&flow_key)
                    .is_some_and(|e| Arc::ptr_eq(&e.generation, &generation))
                {
                    break;
                }
            }
        }
    }

    remove_v1_flow(&flows, &session_flow_keys, flow_key, &generation);
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn run_datapath_v1(
    main_socket: std::net::UdpSocket,
    flow_channel_capacity: usize,
    shared: Arc<SharedRelayState>,
    stats_ctx: Arc<StatsApiContext>,
    http_handles: HttpServerHandles,
    stats_snapshot_enabled: bool,
    tun_handler: Option<TunHandler>,
    tun_cleanup: Option<TunSessionCleanup>,
) -> Result<()> {
    log::info!("Relay datapath: v1 (tokio per-flow tasks)");
    log::info!(
        "  Flow channel capacity: {} (env RELAY_FLOW_CHANNEL_CAPACITY)",
        flow_channel_capacity
    );

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("Failed to build Tokio runtime for v1 datapath")?;

    http_handles.spawn(Arc::clone(&stats_ctx))?;

    rt.block_on(async move {
        main_socket
            .set_nonblocking(true)
            .context("Failed to set non-blocking for tokio")?;
        let socket =
            Arc::new(UdpSocket::from_std(main_socket).context("Failed to wrap tokio UdpSocket")?);

        let flows: Arc<DashMap<V1FlowKey, FlowEntry>> = Arc::new(DashMap::new());
        let session_flow_keys: Arc<DashMap<[u8; SESSION_ID_LEN], Vec<V1FlowKey>>> =
            Arc::new(DashMap::new());

        let (control_tx, mut control_rx) = mpsc::channel::<V1OutPacket>(V1_CONTROL_QUEUE_CAP);
        let (response_tx, mut response_rx) = mpsc::channel::<V1OutPacket>(V1_RESPONSE_QUEUE_CAP);

        if let Some(handler) = tun_handler {
            let tx_tun = response_tx.clone();
            let stats_tun = Arc::clone(&shared.stats);
            handler
                .spawn(Arc::new(move |session, framed_bytes| {
                    if tx_tun
                        .try_send(V1OutPacket {
                            addr: session.client_addr(),
                            session: Some(session),
                            data: framed_bytes.to_vec(),
                            is_data: true,
                        })
                        .is_err()
                    {
                        stats_tun.drop_out(DropReason::TxQueue);
                    }
                }))
                .context("Failed to start TUN threads")?;
        }

        // Unified bounded TX sender task (prioritizing control over data).
        let socket_sender = Arc::clone(&socket);
        let stats_out = Arc::clone(&shared.stats);
        let auth_required = shared.auth_config.mode.requires_auth();
        tokio::spawn(async move {
            loop {
                let pkt = tokio::select! {
                    biased;
                    c = control_rx.recv() => match c {
                        Some(p) => p,
                        None => break,
                    },
                    d = response_rx.recv() => match d {
                        Some(p) => p,
                        None => break,
                    },
                };

                let now_unix = unix_timestamp_secs();
                let mut target_addr = pkt.addr;
                if pkt.is_data {
                    let Some(ref session) = pkt.session else {
                        stats_out.drop_out(DropReason::Auth);
                        continue;
                    };
                    let Some(addr) = session.forwarding_addr(auth_required, now_unix) else {
                        stats_out.drop_out(DropReason::Auth);
                        continue;
                    };
                    target_addr = addr;
                    let ip_len = pkt.data.len().saturating_sub(SESSION_ID_LEN);
                    if !account_budget::allow_outbound(
                        session.budget_account(),
                        session.is_authenticated(),
                        ip_len,
                    ) {
                        stats_out.drop_out(DropReason::RateLimit);
                        continue;
                    }
                }

                if let Err(e) = socket_sender.send_to(&pkt.data, target_addr).await {
                    log::trace!("v1 send error to {}: {}", target_addr, e);
                    stats_out.drop_out(DropReason::SocketSend);
                } else {
                    let len = pkt.data.len();
                    stats_out.tx.packets_out.fetch_add(1, Ordering::Relaxed);
                    stats_out
                        .tx
                        .bytes_out
                        .fetch_add(len as u64, Ordering::Relaxed);
                    if let Some(ref session) = pkt.session {
                        session.record_egress(len, now_unix);
                    }
                }
            }
        });

        // v1 flow-idle cleanup task.
        let flows_cleanup = Arc::clone(&flows);
        let index_cleanup = Arc::clone(&session_flow_keys);
        let sessions_cleanup = Arc::clone(&shared.sessions);
        tokio::spawn(async move {
            let mut timer = tokio::time::interval(CLEANUP_INTERVAL);
            let timeout_ms = SESSION_TIMEOUT.as_millis() as u64;
            let grace_ms = FLOW_GRACE_PERIOD.as_millis() as u64;
            loop {
                timer.tick().await;
                let now_ms = mono_timestamp_ms();
                flows_cleanup.retain(|_, flow| {
                    let idle = now_ms.saturating_sub(flow.last_activity_ms);
                    if let Some(marked) = flow.marked_for_removal_ms {
                        if now_ms.saturating_sub(marked) >= grace_ms {
                            return false;
                        }
                        if idle < 10_000 {
                            flow.marked_for_removal_ms = None;
                        }
                        return true;
                    }
                    if idle >= timeout_ms {
                        flow.marked_for_removal_ms = Some(now_ms);
                    }
                    true
                });
                index_cleanup.retain(|sid, keys| {
                    keys.retain(|k| flows_cleanup.contains_key(k));
                    !keys.is_empty() && sessions_cleanup.contains_key(sid)
                });
            }
        });

        // Unified maintenance thread (session/lease cleanup, TUN cleanup, snapshots, stats).
        let flows_remove = Arc::clone(&flows);
        let index_remove = Arc::clone(&session_flow_keys);
        let on_session_removed = Arc::new(move |sid: [u8; SESSION_ID_LEN]| {
            if let Some((_, keys)) = index_remove.remove(&sid) {
                for key in keys {
                    flows_remove.remove(&key);
                }
            }
        });
        let flows_count = Arc::clone(&flows);
        let flow_count_reader = Arc::new(move || flows_count.len() as u64);

        spawn_maintenance_thread(
            Arc::clone(&shared),
            stats_ctx,
            stats_snapshot_enabled,
            tun_cleanup,
            on_session_removed,
            flow_count_reader,
        );

        let control_sink = Arc::new(V1ControlSink {
            tx: control_tx,
            sessions: Arc::clone(&shared.sessions),
            stats: Arc::clone(&shared.stats),
        });
        let mut ingress = IngressEngine::new(Arc::clone(&shared), control_sink, None);
        let mut backend = V1UdpBackend {
            shared,
            flows,
            session_flow_keys,
            response_tx,
            flow_channel_capacity,
            rt: tokio::runtime::Handle::current(),
        };

        let mut buf = [0u8; MAX_PACKET_SIZE];
        loop {
            let (len, client_addr) = match socket.recv_from(&mut buf).await {
                Ok(r) => r,
                Err(e) => {
                    log::warn!("Recv error: {}", e);
                    continue;
                }
            };
            ingress.handle_packet(&buf[..len], client_addr, &mut backend);
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cleanup_preserves_replacement_flow_generation() {
        let flows = DashMap::new();
        let index = DashMap::new();
        let sid = 0x0123_4567_89ab_cdef_u64.to_be_bytes();
        let key_a = V1FlowKey {
            session_id: sid,
            game_addr: "1.1.1.1:1000".parse().unwrap(),
        };
        let key_b = V1FlowKey {
            session_id: sid,
            game_addr: "2.2.2.2:2000".parse().unwrap(),
        };
        let old_gen = Arc::new(());
        let new_gen = Arc::new(());
        let (tx, _rx) = mpsc::channel(1);
        flows.insert(
            key_a,
            FlowEntry {
                tx,
                generation: Arc::clone(&new_gen),
                client_addr: "127.0.0.1:1".parse().unwrap(),
                last_activity_ms: 1,
                original_info: OriginalPacketInfo {
                    src_ip: "10.0.0.2".parse().unwrap(),
                    dst_ip: "1.1.1.1".parse().unwrap(),
                    src_port: 12345,
                    dst_port: 1000,
                    tos: 0,
                },
                marked_for_removal_ms: None,
            },
        );
        index.insert(sid, vec![key_a, key_b]);

        // Removing with stale generation must preserve replacement.
        remove_v1_flow(&flows, &index, key_a, &old_gen);
        assert!(Arc::ptr_eq(
            &flows.get(&key_a).unwrap().generation,
            &new_gen
        ));
        assert_eq!(index.get(&sid).unwrap().len(), 2);

        // Removing with current generation cleans both flow and index.
        remove_v1_flow(&flows, &index, key_a, &new_gen);
        assert!(!flows.contains_key(&key_a));
        assert_eq!(index.get(&sid).unwrap().as_slice(), &[key_b]);
    }
}
