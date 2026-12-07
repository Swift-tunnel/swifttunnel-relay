//! TUN-based IPv4 tunneling for SwiftTunnel relay (TCP + optional UDP offload).
//!
//! Improvements over the previous implementation:
//! - Excludes `10.200.0.1` (the TUN interface's own IP) from session IP assignment.
//! - Uses RAII [`TunFd`] so `tun_fd` is never leaked if interface setup fails.
//! - Synchronizes `ip_to_session` and `session_to_ip` under a single `RwLock`
//!   (read lock on steady-state packets, write lock only on new session
//!   assignment and 30-second expiration), eliminating orphaned reverse-map leaks.
//! - Uses O(1) RFC 1624 incremental checksum updates for both fragmented and
//!   non-fragmented TCP/UDP packets (avoiding O(N) payload scanning and
//!   preserving end-to-end error detection).
//! - Validates IPv4 version on packets read from TUN (ignoring Linux IPv6 RS/multicast).
//! - Supports zero-allocation [`PoolBuf`] handoff directly into the v2 TX queue.

#[cfg(any(target_os = "linux", test))]
use crate::config::IP_HEADER_MIN as MIN_IPV4_HEADER_LEN;
use crate::config::SESSION_ID_LEN;
#[cfg(any(target_os = "linux", test))]
use crate::packet::{adjust_checksum_for_ipv4_addr_change, calculate_ip_checksum};
use crate::pool::PoolBuf;
use crate::session::SessionRecord;
use std::collections::HashMap;
use std::net::Ipv4Addr;
#[cfg(any(target_os = "linux", test))]
use std::sync::atomic::AtomicU32;
#[cfg(target_os = "linux")]
use std::sync::atomic::Ordering;
use std::sync::{Arc, RwLock};

#[cfg(target_os = "linux")]
use crossbeam_channel::Receiver;
#[cfg(target_os = "linux")]
use std::process::Command;

/// Maximum packet size for TUN reads (matches `MAX_PACKET_SIZE` minus framing headroom).
#[cfg(target_os = "linux")]
const TUN_BUF_SIZE: usize = crate::config::MAX_PACKET_SIZE - SESSION_ID_LEN;

#[cfg(any(target_os = "linux", test))]
const IPPROTO_TCP: u8 = 6;
#[cfg(any(target_os = "linux", test))]
const IPPROTO_UDP: u8 = 17;
#[cfg(target_os = "linux")]
const TUN_DEVICE_NAME: &str = "swifttun0";
#[cfg(target_os = "linux")]
const TUN_INTERFACE_CIDR: &str = "10.200.0.1/16";

/// Inbound IPv4 packet payload (zero-copy `PoolBuf` in v2, `Vec<u8>` in v1).
#[allow(dead_code)]
pub(crate) enum TunPayload {
    Pool(PoolBuf),
    Owned(Vec<u8>),
}

#[cfg(target_os = "linux")]
impl TunPayload {
    #[inline]
    fn as_mut_slice(&mut self) -> &mut [u8] {
        match self {
            Self::Pool(buf) => buf.as_mut_slice(),
            Self::Owned(vec) => vec.as_mut_slice(),
        }
    }
}

/// Inbound IPv4 packet queued from RX to the TUN writer thread.
#[allow(dead_code)]
pub(crate) struct InboundTunPacket {
    pub(crate) session: Arc<SessionRecord>,
    pub(crate) payload: TunPayload,
}

/// Mapping info stored for each active TUN session.
#[allow(dead_code)]
struct SessionMapping {
    session: Arc<SessionRecord>,
    #[cfg(any(target_os = "linux", test))]
    original_src_ip: AtomicU32,
}

#[derive(Default)]
struct TunTable {
    ip_to_session: HashMap<Ipv4Addr, Arc<SessionMapping>>,
    session_to_ip: HashMap<[u8; SESSION_ID_LEN], Ipv4Addr>,
}

/// Handle for cleaning up expired TUN sessions from the maintenance loop.
#[derive(Clone)]
pub(crate) struct TunSessionCleanup {
    table: Arc<RwLock<TunTable>>,
}

impl TunSessionCleanup {
    /// Atomically remove expired TUN mappings from both tables so reverse
    /// entries can never be orphaned.
    pub(crate) fn remove_expired<F>(&self, session_alive: F)
    where
        F: Fn(&[u8; SESSION_ID_LEN]) -> bool,
    {
        let mut table = self.table.write().unwrap_or_else(|e| e.into_inner());
        let TunTable {
            ref mut ip_to_session,
            ref mut session_to_ip,
        } = *table;
        session_to_ip.retain(|sid, ip| {
            let alive = session_alive(sid);
            if !alive {
                ip_to_session.remove(ip);
            }
            alive
        });
    }
}

/// Sink callback invoked by the TUN reader thread for each response IPv4 packet.
/// `frame_buf` contains `[session_id:8][rewritten IPv4 packet]`.
pub(crate) type TunResponseCallback = Arc<dyn Fn(Arc<SessionRecord>, &[u8]) + Send + Sync>;

// ---------------------------------------------------------------------------
// Linux TUN implementation
// ---------------------------------------------------------------------------

#[cfg(target_os = "linux")]
mod platform {
    use super::*;
    use crossbeam_channel::Sender;
    use std::os::unix::io::RawFd;

    const TUNSETIFF: libc::c_ulong = 0x4004_54ca;
    const IFF_TUN: libc::c_short = 0x0001;
    const IFF_NO_PI: libc::c_short = 0x1000;
    const IFNAMSIZ: usize = 16;

    #[repr(C)]
    struct Ifreq {
        ifr_name: [u8; IFNAMSIZ],
        ifr_flags: libc::c_short,
        _pad: [u8; 22],
    }

    /// RAII wrapper around the TUN file descriptor so early setup errors never
    /// leak the fd.
    struct TunFd(RawFd);

    impl TunFd {
        fn raw(&self) -> RawFd {
            self.0
        }
    }

    impl Drop for TunFd {
        fn drop(&mut self) {
            unsafe {
                libc::close(self.0);
            }
        }
    }

    fn create_tun_device(name: &str) -> Result<TunFd, std::io::Error> {
        let dev_path = b"/dev/net/tun\0";
        let fd = unsafe { libc::open(dev_path.as_ptr() as *const libc::c_char, libc::O_RDWR) };
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let tun_fd = TunFd(fd);

        let mut ifr = Ifreq {
            ifr_name: [0u8; IFNAMSIZ],
            ifr_flags: IFF_TUN | IFF_NO_PI,
            _pad: [0u8; 22],
        };
        let name_bytes = name.as_bytes();
        let copy_len = name_bytes.len().min(IFNAMSIZ - 1);
        ifr.ifr_name[..copy_len].copy_from_slice(&name_bytes[..copy_len]);

        let ret = unsafe { libc::ioctl(tun_fd.raw(), TUNSETIFF, &ifr as *const Ifreq) };
        if ret < 0 {
            return Err(std::io::Error::last_os_error());
        }

        log::info!("TUN device '{}' created (fd={})", name, tun_fd.raw());
        Ok(tun_fd)
    }

    pub(crate) struct TunHandler {
        tun_fd: TunFd,
        table: Arc<RwLock<TunTable>>,
        rx_receiver: Receiver<InboundTunPacket>,
    }

    impl TunHandler {
        const TUN_MTU: &str = "1400";

        fn run_ip_command(args: &[&str]) -> Result<(), std::io::Error> {
            let status = Command::new("ip").args(args).status()?;
            if status.success() {
                Ok(())
            } else {
                Err(std::io::Error::other(format!(
                    "ip {} failed with {}",
                    args.join(" "),
                    status
                )))
            }
        }

        fn configure_tun_interface(name: &str) -> Result<(), std::io::Error> {
            Self::run_ip_command(&["link", "set", "dev", name, "mtu", Self::TUN_MTU])?;
            Self::run_ip_command(&["link", "set", "dev", name, "up"])?;
            Self::run_ip_command(&["addr", "replace", TUN_INTERFACE_CIDR, "dev", name])?;
            Ok(())
        }

        pub(crate) fn new(
        ) -> Result<(Self, Sender<InboundTunPacket>, TunSessionCleanup), std::io::Error> {
            let tun_fd = create_tun_device(TUN_DEVICE_NAME)?;
            // If interface configuration fails, `tun_fd` drops and closes automatically.
            Self::configure_tun_interface(TUN_DEVICE_NAME)?;

            let (inbound_tx, inbound_rx) = crossbeam_channel::bounded::<InboundTunPacket>(4096);
            let table = Arc::new(RwLock::new(TunTable::default()));
            let cleanup = TunSessionCleanup {
                table: Arc::clone(&table),
            };

            Ok((
                Self {
                    tun_fd,
                    table,
                    rx_receiver: inbound_rx,
                },
                inbound_tx,
                cleanup,
            ))
        }

        /// Spawn the `tun-writer` and `tun-reader` threads. The TUN fd remains
        /// open for the lifetime of both threads.
        pub(crate) fn spawn(self, on_response: TunResponseCallback) -> Result<(), std::io::Error> {
            let tun_fd = Arc::new(self.tun_fd);
            let fd_w = Arc::clone(&tun_fd);
            let table_w = Arc::clone(&self.table);
            let rx_receiver = self.rx_receiver;

            std::thread::Builder::new()
                .name("tun-writer".into())
                .spawn(move || {
                    Self::tun_writer_loop(&fd_w, rx_receiver, table_w);
                })?;

            let fd_r = tun_fd;
            let table_r = self.table;
            std::thread::Builder::new()
                .name("tun-reader".into())
                .spawn(move || {
                    Self::tun_reader_loop(&fd_r, table_r, on_response);
                })?;

            Ok(())
        }

        fn get_or_assign_tun_ip(
            table: &RwLock<TunTable>,
            session: &Arc<SessionRecord>,
            original_src_ip: Ipv4Addr,
        ) -> Option<Ipv4Addr> {
            let sid = session.session_id;
            let src_u32 = u32::from(original_src_ip);

            // Fast path: shared read lock + atomic update of original_src_ip.
            {
                let guard = table.read().unwrap_or_else(|e| e.into_inner());
                if let Some(&tun_ip) = guard.session_to_ip.get(&sid) {
                    if let Some(mapping) = guard.ip_to_session.get(&tun_ip) {
                        if mapping.session.session_id == sid {
                            if mapping.original_src_ip.load(Ordering::Relaxed) != src_u32 {
                                mapping.original_src_ip.store(src_u32, Ordering::Relaxed);
                            }
                            return Some(tun_ip);
                        }
                    }
                }
            }

            // Slow path: assign a collision-free TUN IP under write lock.
            let mut guard = table.write().unwrap_or_else(|e| e.into_inner());
            if let Some(&tun_ip) = guard.session_to_ip.get(&sid) {
                if let Some(mapping) = guard.ip_to_session.get(&tun_ip) {
                    if mapping.session.session_id == sid {
                        mapping.original_src_ip.store(src_u32, Ordering::Relaxed);
                        return Some(tun_ip);
                    }
                }
            }

            let tun_ip = assign_session_ip(&sid, &guard.ip_to_session)?;
            guard.session_to_ip.insert(sid, tun_ip);
            guard.ip_to_session.insert(
                tun_ip,
                Arc::new(SessionMapping {
                    session: Arc::clone(session),
                    original_src_ip: AtomicU32::new(src_u32),
                }),
            );
            log::info!(
                "TUN session {:016x} assigned TUN IP {}",
                u64::from_be_bytes(sid),
                tun_ip
            );
            Some(tun_ip)
        }

        fn tun_writer_loop(
            tun_fd: &TunFd,
            rx_receiver: Receiver<InboundTunPacket>,
            table: Arc<RwLock<TunTable>>,
        ) {
            while let Ok(mut pkt) = rx_receiver.recv() {
                let ip_packet = pkt.payload.as_mut_slice();
                if ip_packet.len() < MIN_IPV4_HEADER_LEN || (ip_packet[0] >> 4) != 4 {
                    continue;
                }
                if !matches!(ip_packet[9], IPPROTO_TCP | IPPROTO_UDP) {
                    continue;
                }

                let original_src_ip =
                    Ipv4Addr::new(ip_packet[12], ip_packet[13], ip_packet[14], ip_packet[15]);
                let Some(tun_ip) =
                    Self::get_or_assign_tun_ip(&table, &pkt.session, original_src_ip)
                else {
                    log::warn!(
                        "TUN session {:016x} has no collision-free TUN IP; dropping packet",
                        u64::from_be_bytes(pkt.session.session_id)
                    );
                    continue;
                };

                rewrite_src_ip(ip_packet, tun_ip);

                let written = unsafe {
                    libc::write(
                        tun_fd.raw(),
                        ip_packet.as_ptr() as *const libc::c_void,
                        ip_packet.len(),
                    )
                };
                if written < 0 {
                    log::warn!(
                        "tun-writer: write failed: {}",
                        std::io::Error::last_os_error()
                    );
                }
            }
            log::info!("tun-writer: inbound channel closed, exiting");
        }

        fn tun_reader_loop(
            tun_fd: &TunFd,
            table: Arc<RwLock<TunTable>>,
            on_response: TunResponseCallback,
        ) {
            // Single stack frame buffer: `[session_id:8][IPv4 packet]` — zero heap allocations!
            let mut frame = [0u8; SESSION_ID_LEN + TUN_BUF_SIZE];

            loop {
                let n = unsafe {
                    libc::read(
                        tun_fd.raw(),
                        frame[SESSION_ID_LEN..].as_mut_ptr() as *mut libc::c_void,
                        TUN_BUF_SIZE,
                    )
                };
                if n < 0 {
                    let err = std::io::Error::last_os_error();
                    if err.kind() == std::io::ErrorKind::Interrupted {
                        continue;
                    }
                    log::warn!("tun-reader: read failed: {}", err);
                    std::thread::sleep(std::time::Duration::from_millis(10));
                    continue;
                }
                let n = n as usize;
                if n < MIN_IPV4_HEADER_LEN {
                    continue;
                }

                let ip_packet = &mut frame[SESSION_ID_LEN..SESSION_ID_LEN + n];
                // Ignore non-IPv4 packets (e.g., Linux IPv6 RS/multicast on link up).
                if (ip_packet[0] >> 4) != 4 {
                    continue;
                }

                let dst_ip =
                    Ipv4Addr::new(ip_packet[16], ip_packet[17], ip_packet[18], ip_packet[19]);
                let lookup = {
                    let guard = table.read().unwrap_or_else(|e| e.into_inner());
                    guard.ip_to_session.get(&dst_ip).map(|m| {
                        (
                            Arc::clone(&m.session),
                            Ipv4Addr::from(m.original_src_ip.load(Ordering::Relaxed)),
                        )
                    })
                };
                let Some((session, original_src_ip)) = lookup else {
                    continue;
                };

                rewrite_dst_ip(ip_packet, original_src_ip);
                frame[..SESSION_ID_LEN].copy_from_slice(&session.session_id);
                on_response(session, &frame[..SESSION_ID_LEN + n]);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Non-Linux stub
// ---------------------------------------------------------------------------

#[cfg(not(target_os = "linux"))]
mod platform {
    use super::*;
    use crossbeam_channel::Sender;

    pub(crate) struct TunHandler;

    impl TunHandler {
        pub(crate) fn new(
        ) -> Result<(Self, Sender<InboundTunPacket>, TunSessionCleanup), std::io::Error> {
            Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "TUN-based IPv4 tunneling is only supported on Linux",
            ))
        }

        pub(crate) fn spawn(self, _on_response: TunResponseCallback) -> Result<(), std::io::Error> {
            unreachable!("TunHandler::new always fails on non-Linux")
        }
    }
}

pub(crate) use platform::TunHandler;

// ---------------------------------------------------------------------------
// IP assignment
// ---------------------------------------------------------------------------

/// Deterministically assign a TUN IP in `10.200.0.0/16` from `session_id`.
///
/// Skips `10.200.0.0` (network), `10.200.0.1` (the `swifttun0` host address),
/// and `10.200.255.255` (broadcast).
#[cfg(any(target_os = "linux", test))]
fn assign_session_ip(
    session_id: &[u8; SESSION_ID_LEN],
    ip_to_session: &HashMap<Ipv4Addr, Arc<SessionMapping>>,
) -> Option<Ipv4Addr> {
    for pair_idx in 0..4 {
        let a = session_id[pair_idx * 2];
        let b = session_id[pair_idx * 2 + 1];

        if (a == 0 && (b == 0 || b == 1)) || (a == 255 && b == 255) {
            continue;
        }

        let candidate = Ipv4Addr::new(10, 200, a, b);
        let collision = ip_to_session
            .get(&candidate)
            .is_some_and(|m| m.session.session_id != *session_id);
        if !collision {
            return Some(candidate);
        }
    }
    None
}

// ---------------------------------------------------------------------------
// O(1) packet rewriting helpers
// ---------------------------------------------------------------------------

#[cfg(any(target_os = "linux", test))]
const IP_SRC_OFFSET: usize = 12;
#[cfg(any(target_os = "linux", test))]
const IP_DST_OFFSET: usize = 16;

/// Rewrite an IPv4 address at `offset` and update IPv4 + L4 checksums in O(1).
#[cfg(any(target_os = "linux", test))]
fn rewrite_ip_field(packet: &mut [u8], offset: usize, new_ip: Ipv4Addr) {
    if packet.len() < MIN_IPV4_HEADER_LEN || packet.len() < offset + 4 {
        return;
    }
    let ihl = ((packet[0] & 0x0F) as usize) * 4;
    if ihl < MIN_IPV4_HEADER_LEN || packet.len() < ihl {
        return;
    }

    let old_ip = Ipv4Addr::new(
        packet[offset],
        packet[offset + 1],
        packet[offset + 2],
        packet[offset + 3],
    );
    if old_ip == new_ip {
        return;
    }

    packet[offset..offset + 4].copy_from_slice(&new_ip.octets());
    recalculate_ip_checksum(packet, ihl);

    // Non-initial fragments (fragment offset != 0) carry no transport header.
    let fragment_offset = u16::from_be_bytes([packet[6], packet[7]]) & 0x1FFF;
    if fragment_offset != 0 {
        return;
    }

    // Both unfragmented packets and fragment 0 carry the L4 checksum at a fixed
    // offset. RFC 1624 O(1) incremental adjustment avoids O(N) payload scanning
    // and preserves end-to-end error detection.
    match packet[9] {
        IPPROTO_TCP => update_tcp_checksum_incremental(packet, ihl, old_ip, new_ip),
        IPPROTO_UDP => update_udp_checksum_incremental(packet, ihl, old_ip, new_ip),
        _ => {}
    }
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn rewrite_src_ip(packet: &mut [u8], new_src: Ipv4Addr) {
    rewrite_ip_field(packet, IP_SRC_OFFSET, new_src);
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn rewrite_dst_ip(packet: &mut [u8], new_dst: Ipv4Addr) {
    rewrite_ip_field(packet, IP_DST_OFFSET, new_dst);
}

#[cfg(any(target_os = "linux", test))]
#[inline]
fn update_tcp_checksum_incremental(
    packet: &mut [u8],
    ihl: usize,
    old_ip: Ipv4Addr,
    new_ip: Ipv4Addr,
) {
    if packet.len() < ihl + 18 {
        return;
    }
    let off = ihl + 16;
    let old_csum = u16::from_be_bytes([packet[off], packet[off + 1]]);
    let new_csum = adjust_checksum_for_ipv4_addr_change(old_csum, old_ip, new_ip);
    packet[off..off + 2].copy_from_slice(&new_csum.to_be_bytes());
}

#[cfg(any(target_os = "linux", test))]
#[inline]
fn update_udp_checksum_incremental(
    packet: &mut [u8],
    ihl: usize,
    old_ip: Ipv4Addr,
    new_ip: Ipv4Addr,
) {
    if packet.len() < ihl + 8 {
        return;
    }
    let off = ihl + 6;
    let old_csum = u16::from_be_bytes([packet[off], packet[off + 1]]);
    // IPv4 UDP checksum 0 means "omitted"; preserve that mode.
    if old_csum == 0 {
        return;
    }
    let adjusted = adjust_checksum_for_ipv4_addr_change(old_csum, old_ip, new_ip);
    let adjusted = if adjusted == 0 { 0xFFFF } else { adjusted };
    packet[off..off + 2].copy_from_slice(&adjusted.to_be_bytes());
}

#[cfg(any(target_os = "linux", test))]
#[inline]
fn recalculate_ip_checksum(packet: &mut [u8], ihl: usize) {
    packet[10] = 0;
    packet[11] = 0;
    let checksum = calculate_ip_checksum(&packet[..ihl]);
    packet[10..12].copy_from_slice(&checksum.to_be_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;

    fn compute_l4_checksum(packet: &[u8], proto: u8) -> u16 {
        let ihl = ((packet[0] & 0x0F) as usize) * 4;
        let total_len = u16::from_be_bytes([packet[2], packet[3]]) as usize;
        let l4_len = total_len - ihl;
        let mut pseudo = [0u8; 12];
        pseudo[0..4].copy_from_slice(&packet[12..16]);
        pseudo[4..8].copy_from_slice(&packet[16..20]);
        pseudo[9] = proto;
        pseudo[10..12].copy_from_slice(&(l4_len as u16).to_be_bytes());

        let mut buf = Vec::with_capacity(12 + l4_len);
        buf.extend_from_slice(&pseudo);
        buf.extend_from_slice(&packet[ihl..ihl + l4_len]);
        let csum_off = if proto == IPPROTO_TCP {
            12 + 16
        } else {
            12 + 6
        };
        buf[csum_off] = 0;
        buf[csum_off + 1] = 0;
        let csum = calculate_ip_checksum(&buf);
        if proto == IPPROTO_UDP && csum == 0 {
            0xFFFF
        } else {
            csum
        }
    }

    fn make_tcp_packet(src: Ipv4Addr, dst: Ipv4Addr) -> Vec<u8> {
        let mut pkt = vec![0u8; 44];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&44u16.to_be_bytes());
        pkt[8] = 64;
        pkt[9] = IPPROTO_TCP;
        pkt[12..16].copy_from_slice(&src.octets());
        pkt[16..20].copy_from_slice(&dst.octets());
        pkt[20..22].copy_from_slice(&12345u16.to_be_bytes());
        pkt[22..24].copy_from_slice(&443u16.to_be_bytes());
        pkt[32] = 0x50;
        pkt[40..44].copy_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);
        recalculate_ip_checksum(&mut pkt, 20);
        let tcp_csum = compute_l4_checksum(&pkt, IPPROTO_TCP);
        pkt[36..38].copy_from_slice(&tcp_csum.to_be_bytes());
        pkt
    }

    fn make_udp_packet(src: Ipv4Addr, dst: Ipv4Addr, with_checksum: bool) -> Vec<u8> {
        let mut pkt = vec![0u8; 32];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&32u16.to_be_bytes());
        pkt[8] = 64;
        pkt[9] = IPPROTO_UDP;
        pkt[12..16].copy_from_slice(&src.octets());
        pkt[16..20].copy_from_slice(&dst.octets());
        pkt[20..22].copy_from_slice(&12345u16.to_be_bytes());
        pkt[22..24].copy_from_slice(&50000u16.to_be_bytes());
        pkt[24..26].copy_from_slice(&12u16.to_be_bytes());
        pkt[28..32].copy_from_slice(&[0xAA, 0xBB, 0xCC, 0xDD]);
        recalculate_ip_checksum(&mut pkt, 20);
        if with_checksum {
            let udp_csum = compute_l4_checksum(&pkt, IPPROTO_UDP);
            pkt[26..28].copy_from_slice(&udp_csum.to_be_bytes());
        }
        pkt
    }

    fn make_udp_fragment_pair(src: Ipv4Addr, dst: Ipv4Addr) -> (Vec<u8>, Vec<u8>) {
        let payload = b"fragmented-udp-checksum-path";
        let udp_len = 8 + payload.len();
        let mut udp = Vec::with_capacity(udp_len);
        udp.extend_from_slice(&12345u16.to_be_bytes());
        udp.extend_from_slice(&50000u16.to_be_bytes());
        udp.extend_from_slice(&(udp_len as u16).to_be_bytes());
        udp.extend_from_slice(&0u16.to_be_bytes());
        udp.extend_from_slice(payload);

        let mut pseudo = [0u8; 12];
        pseudo[0..4].copy_from_slice(&src.octets());
        pseudo[4..8].copy_from_slice(&dst.octets());
        pseudo[9] = IPPROTO_UDP;
        pseudo[10..12].copy_from_slice(&(udp_len as u16).to_be_bytes());
        let mut csum_in = pseudo.to_vec();
        csum_in.extend_from_slice(&udp);
        let csum = calculate_ip_checksum(&csum_in);
        let csum = if csum == 0 { 0xFFFF } else { csum };
        udp[6..8].copy_from_slice(&csum.to_be_bytes());

        let build = |slice: &[u8], offset_blocks: u16, mf: bool| {
            let total = (20 + slice.len()) as u16;
            let mut pkt = vec![0u8; total as usize];
            pkt[0] = 0x45;
            pkt[2..4].copy_from_slice(&total.to_be_bytes());
            pkt[4..6].copy_from_slice(&0x1234u16.to_be_bytes());
            let fb = (offset_blocks & 0x1FFF) | if mf { 0x2000 } else { 0 };
            pkt[6..8].copy_from_slice(&fb.to_be_bytes());
            pkt[8] = 64;
            pkt[9] = IPPROTO_UDP;
            pkt[12..16].copy_from_slice(&src.octets());
            pkt[16..20].copy_from_slice(&dst.octets());
            pkt[20..].copy_from_slice(slice);
            recalculate_ip_checksum(&mut pkt, 20);
            pkt
        };
        (build(&udp[..24], 0, true), build(&udp[24..], 3, false))
    }

    fn verify_ip(pkt: &[u8]) -> bool {
        let ihl = ((pkt[0] & 0x0F) as usize) * 4;
        let v = calculate_ip_checksum(&pkt[..ihl]);
        v == 0 || v == 0xFFFF
    }

    #[test]
    fn incremental_tcp_and_udp_rewrites_keep_checksums_valid() {
        let mut tcp = make_tcp_packet(Ipv4Addr::new(192, 168, 1, 100), Ipv4Addr::new(1, 2, 3, 4));
        rewrite_src_ip(&mut tcp, Ipv4Addr::new(10, 200, 42, 7));
        assert!(verify_ip(&tcp));
        assert_eq!(
            u16::from_be_bytes([tcp[36], tcp[37]]),
            compute_l4_checksum(&tcp, IPPROTO_TCP)
        );

        rewrite_dst_ip(&mut tcp, Ipv4Addr::new(10, 0, 0, 1));
        assert!(verify_ip(&tcp));
        assert_eq!(
            u16::from_be_bytes([tcp[36], tcp[37]]),
            compute_l4_checksum(&tcp, IPPROTO_TCP)
        );

        let mut udp = make_udp_packet(
            Ipv4Addr::new(192, 168, 1, 100),
            Ipv4Addr::new(1, 1, 1, 1),
            true,
        );
        rewrite_src_ip(&mut udp, Ipv4Addr::new(10, 200, 42, 7));
        rewrite_dst_ip(&mut udp, Ipv4Addr::new(10, 0, 0, 1));
        assert!(verify_ip(&udp));
        assert_eq!(
            u16::from_be_bytes([udp[26], udp[27]]),
            compute_l4_checksum(&udp, IPPROTO_UDP)
        );

        // UDP zero-checksum omitted mode stays zero.
        let mut udp_zero = make_udp_packet(
            Ipv4Addr::new(192, 168, 1, 100),
            Ipv4Addr::new(1, 1, 1, 1),
            false,
        );
        rewrite_src_ip(&mut udp_zero, Ipv4Addr::new(10, 200, 42, 7));
        assert_eq!(u16::from_be_bytes([udp_zero[26], udp_zero[27]]), 0);
        assert!(verify_ip(&udp_zero));
    }

    #[test]
    fn fragmented_udp_rewrites_survive_reassembly() {
        let (mut first, mut second) =
            make_udp_fragment_pair(Ipv4Addr::new(192, 168, 1, 100), Ipv4Addr::new(1, 1, 1, 1));
        let orig_tail = second[20..].to_vec();

        rewrite_src_ip(&mut first, Ipv4Addr::new(10, 200, 42, 7));
        rewrite_src_ip(&mut second, Ipv4Addr::new(10, 200, 42, 7));
        assert_eq!(second[20..], orig_tail);
        assert!(verify_ip(&first) && verify_ip(&second));

        let mut reassembled = first.clone();
        let total = (20 + first.len() - 20 + second.len() - 20) as u16;
        reassembled[2..4].copy_from_slice(&total.to_be_bytes());
        reassembled[6..8].copy_from_slice(&0u16.to_be_bytes());
        reassembled.extend_from_slice(&second[20..]);
        recalculate_ip_checksum(&mut reassembled, 20);
        assert_eq!(
            u16::from_be_bytes([reassembled[26], reassembled[27]]),
            compute_l4_checksum(&reassembled, IPPROTO_UDP)
        );
    }

    #[test]
    fn assign_session_ip_skips_network_interface_and_broadcast() {
        let mut map = HashMap::new();
        // Skips (0,0), (0,1) [interface IP!], and (255,255) -> picks (0xAA, 0xBB).
        let sid = [0x00, 0x00, 0x00, 0x01, 0xFF, 0xFF, 0xAA, 0xBB];
        assert_eq!(
            assign_session_ip(&sid, &map),
            Some(Ipv4Addr::new(10, 200, 0xAA, 0xBB))
        );

        // All reserved pairs return None.
        let all_reserved = [0x00, 0x00, 0x00, 0x01, 0xFF, 0xFF, 0x00, 0x01];
        assert_eq!(assign_session_ip(&all_reserved, &map), None);

        // Collision falls back to next byte pair.
        let s1 = [0x2A, 0x07, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66];
        let ip1 = assign_session_ip(&s1, &map).unwrap();
        assert_eq!(ip1, Ipv4Addr::new(10, 200, 0x2A, 0x07));
        map.insert(
            ip1,
            Arc::new(SessionMapping {
                session: SessionRecord::new_legacy(s1, "127.0.0.1:1".parse().unwrap(), 1, 1),
                original_src_ip: AtomicU32::new(0),
            }),
        );
        let s2 = [0x2A, 0x07, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC];
        assert_eq!(
            assign_session_ip(&s2, &map),
            Some(Ipv4Addr::new(10, 200, 0x77, 0x88))
        );
    }

    #[test]
    fn cleanup_removes_both_forward_and_reverse_entries() {
        let table = Arc::new(RwLock::new(TunTable::default()));
        let sid = [1, 2, 3, 4, 5, 6, 7, 8];
        let ip = Ipv4Addr::new(10, 200, 1, 2);
        {
            let mut g = table.write().unwrap();
            g.session_to_ip.insert(sid, ip);
            g.ip_to_session.insert(
                ip,
                Arc::new(SessionMapping {
                    session: SessionRecord::new_legacy(sid, "127.0.0.1:1".parse().unwrap(), 1, 1),
                    original_src_ip: AtomicU32::new(0),
                }),
            );
        }
        let cleanup = TunSessionCleanup {
            table: Arc::clone(&table),
        };
        cleanup.remove_expired(|_| false);
        let g = table.read().unwrap();
        assert!(g.session_to_ip.is_empty());
        assert!(g.ip_to_session.is_empty());
    }
}
