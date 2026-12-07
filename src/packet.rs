//! Fast, zero-allocation IPv4/UDP/TCP packet parsing, destination filtering,
//! response packet reconstruction, and RFC 1071 / RFC 1624 checksum routines.

use crate::config::{IP_HEADER_MIN, UDP_HEADER_SIZE};
use crate::dest_policy;
use std::net::{Ipv4Addr, SocketAddr};

/// Original client packet header metadata needed to reconstruct UDP responses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct OriginalPacketInfo {
    /// Client's source IP (tunnel IP like 10.0.0.x).
    pub(crate) src_ip: Ipv4Addr,
    /// Game server IP.
    pub(crate) dst_ip: Ipv4Addr,
    /// Client's source port.
    pub(crate) src_port: u16,
    /// Game server port.
    pub(crate) dst_port: u16,
    /// Client packet DSCP/ECN byte; fallback when upstream TOS is unavailable.
    pub(crate) tos: u8,
}

/// Parsed result from [`parse_ip_packet_full`].
pub(crate) enum ParsedPacket<'a> {
    Udp {
        game_addr: SocketAddr,
        payload: &'a [u8],
        original_info: OriginalPacketInfo,
        raw_ip_packet: &'a [u8],
    },
    Tcp {
        original_info: OriginalPacketInfo,
        raw_ip_packet: &'a [u8],
    },
    Fragment {
        protocol: u8,
        src_ip: Ipv4Addr,
        raw_ip_packet: &'a [u8],
    },
    ForbiddenDst,
}

/// Well-known UDP amplification/reflection ports refused by the relay.
///
/// Short-circuits in a single comparison (`port > 32414`) for >99% of game
/// traffic on ephemeral ports.
#[inline]
pub(crate) fn is_forbidden_dst_port(port: u16) -> bool {
    if port > 32414 {
        return false;
    }
    matches!(
        port,
        0     // invalid / probing
        | 7   // echo
        | 17  // qotd
        | 19  // chargen
        | 53  // DNS
        | 69  // TFTP
        | 111 // rpcbind/portmap
        | 123 // NTP
        | 137 // NetBIOS-NS
        | 161 // SNMP
        | 162 // SNMP trap
        | 389 // LDAP/CLDAP
        | 520 // RIP
        | 623 // IPMI
        | 1434 // MSSQL browser
        | 1900 // SSDP
        | 3702 // WS-Discovery
        | 5093 // Sentinel
        | 5351 // NAT-PMP
        | 5353 // mDNS
        | 10001 // Ubiquiti discovery
        | 11211 // memcached
        | 32414 // Plex discovery
    )
}

/// Block private, loopback, link-local (including cloud IMDS 169.254.169.254),
/// CGNAT (100.64.0.0/10), multicast, broadcast, this-network (0.0.0.0/8), and
/// reserved (240.0.0.0/4) IPv4 destinations.
#[inline]
pub(crate) fn is_forbidden_dst(ip: Ipv4Addr) -> bool {
    let [a, b, _, _] = ip.octets();
    a == 0
        || a == 10
        || a == 127
        || (a == 100 && (b & 0xC0) == 64) // 100.64.0.0/10 CGNAT
        || (a == 169 && b == 254) // 169.254.0.0/16 link-local / IMDS
        || (a == 172 && (b & 0xF0) == 16) // 172.16.0.0/12 private
        || (a == 192 && b == 168) // 192.168.0.0/16 private
        || a >= 224 // 224.0.0.0/4 multicast + 240.0.0.0/4 reserved + 255.255.255.255 broadcast
}

/// Parse an IPv4 packet and enforce destination address/port policies.
#[inline]
pub(crate) fn parse_ip_packet_full(packet: &[u8]) -> Option<ParsedPacket<'_>> {
    if packet.len() < IP_HEADER_MIN {
        return None;
    }

    let ver_ihl = packet[0];
    if (ver_ihl >> 4) != 4 {
        return None;
    }

    let ihl = ((ver_ihl & 0x0F) as usize) * 4;
    if ihl < IP_HEADER_MIN || packet.len() < ihl {
        return None;
    }

    let total_len = u16::from_be_bytes([packet[2], packet[3]]) as usize;
    if total_len < ihl || total_len > packet.len() {
        return None;
    }
    let packet = &packet[..total_len];
    let protocol = packet[9];
    let src_ip = Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]);
    let dst_ip = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);

    let fragment_bits = u16::from_be_bytes([packet[6], packet[7]]);
    if (fragment_bits & 0x3FFF) != 0 {
        let fragment_offset = fragment_bits & 0x1FFF;
        let dst_port = if fragment_offset == 0 && matches!(protocol, 6 | 17) {
            if packet.len() < ihl + 4 {
                return None;
            }
            Some(u16::from_be_bytes([packet[ihl + 2], packet[ihl + 3]]))
        } else {
            None
        };
        if is_forbidden_dst(dst_ip)
            || (protocol == 17 && dst_port.is_some_and(is_forbidden_dst_port))
            || !dest_policy::permits(protocol, dst_ip, dst_port)
        {
            return Some(ParsedPacket::ForbiddenDst);
        }
        return Some(ParsedPacket::Fragment {
            protocol,
            src_ip,
            raw_ip_packet: packet,
        });
    }

    match protocol {
        17 => {
            let udp_start = ihl;
            if packet.len() < udp_start + UDP_HEADER_SIZE {
                return None;
            }

            let src_port = u16::from_be_bytes([packet[udp_start], packet[udp_start + 1]]);
            let dst_port = u16::from_be_bytes([packet[udp_start + 2], packet[udp_start + 3]]);
            let udp_len =
                u16::from_be_bytes([packet[udp_start + 4], packet[udp_start + 5]]) as usize;
            if udp_len < UDP_HEADER_SIZE || udp_start + udp_len > packet.len() {
                return None;
            }

            if is_forbidden_dst(dst_ip)
                || is_forbidden_dst_port(dst_port)
                || !dest_policy::permits(17, dst_ip, Some(dst_port))
            {
                return Some(ParsedPacket::ForbiddenDst);
            }

            let payload_start = udp_start + UDP_HEADER_SIZE;
            let payload_end = udp_start + udp_len;

            Some(ParsedPacket::Udp {
                game_addr: SocketAddr::from((dst_ip, dst_port)),
                payload: &packet[payload_start..payload_end],
                original_info: OriginalPacketInfo {
                    src_ip,
                    dst_ip,
                    src_port,
                    dst_port,
                    tos: packet[1],
                },
                raw_ip_packet: packet,
            })
        }
        6 => {
            const TCP_HEADER_MIN: usize = 20;
            let tcp_start = ihl;
            if packet.len() < tcp_start + TCP_HEADER_MIN {
                return None;
            }

            let src_port = u16::from_be_bytes([packet[tcp_start], packet[tcp_start + 1]]);
            let dst_port = u16::from_be_bytes([packet[tcp_start + 2], packet[tcp_start + 3]]);
            let tcp_header_len = ((packet[tcp_start + 12] >> 4) as usize) * 4;
            if tcp_header_len < TCP_HEADER_MIN || packet.len() < tcp_start + tcp_header_len {
                return None;
            }

            if is_forbidden_dst(dst_ip) || !dest_policy::permits(6, dst_ip, Some(dst_port)) {
                return Some(ParsedPacket::ForbiddenDst);
            }

            Some(ParsedPacket::Tcp {
                original_info: OriginalPacketInfo {
                    src_ip,
                    dst_ip,
                    src_port,
                    dst_port,
                    tos: packet[1],
                },
                raw_ip_packet: packet,
            })
        }
        _ => None,
    }
}

/// Write a reconstructed IPv4+UDP response packet directly into `dst` (zero allocations).
///
/// Computes the 20-byte IPv4 header checksum directly in registers from the
/// variable fields without a second pass over the header bytes.
#[inline]
pub(crate) fn write_response_ip_packet_into_with_tos(
    dst: &mut [u8],
    udp_payload: &[u8],
    original: OriginalPacketInfo,
    tos: u8,
) -> Option<usize> {
    let udp_len = UDP_HEADER_SIZE + udp_payload.len();
    let total_len = IP_HEADER_MIN + udp_len;
    if total_len > dst.len() || total_len > u16::MAX as usize {
        return None;
    }

    let packet = &mut dst[..total_len];
    let src_octets = original.dst_ip.octets();
    let dst_octets = original.src_ip.octets();
    let total_len_u16 = total_len as u16;

    // Constant IPv4 words:
    //   word0 = 0x4500 | tos
    //   word1 = total_len
    //   word2 = 0x0000 (ID)
    //   word3 = 0x4000 (DF)
    //   word4 = 0x4011 (TTL=64, proto=UDP 17)
    //   word5 = 0x0000 (checksum slot)
    //   words 6..9 = src_ip, dst_ip
    let mut sum: u32 = (0x4500u32 | tos as u32)
        + (total_len_u16 as u32)
        + 0x4000u32
        + 0x4011u32
        + (u16::from_be_bytes([src_octets[0], src_octets[1]]) as u32)
        + (u16::from_be_bytes([src_octets[2], src_octets[3]]) as u32)
        + (u16::from_be_bytes([dst_octets[0], dst_octets[1]]) as u32)
        + (u16::from_be_bytes([dst_octets[2], dst_octets[3]]) as u32);
    sum = (sum & 0xFFFF) + (sum >> 16);
    sum = (sum & 0xFFFF) + (sum >> 16);
    let ip_checksum = !(sum as u16);

    // === IP Header (20 bytes) ===
    packet[0] = 0x45;
    packet[1] = tos;
    packet[2..4].copy_from_slice(&total_len_u16.to_be_bytes());
    packet[4] = 0;
    packet[5] = 0;
    packet[6] = 0x40; // DF
    packet[7] = 0;
    packet[8] = 64; // TTL
    packet[9] = 17; // UDP
    packet[10..12].copy_from_slice(&ip_checksum.to_be_bytes());
    packet[12..16].copy_from_slice(&src_octets);
    packet[16..20].copy_from_slice(&dst_octets);

    // === UDP Header (8 bytes) ===
    let udp_start = IP_HEADER_MIN;
    packet[udp_start..udp_start + 2].copy_from_slice(&original.dst_port.to_be_bytes());
    packet[udp_start + 2..udp_start + 4].copy_from_slice(&original.src_port.to_be_bytes());
    packet[udp_start + 4..udp_start + 6].copy_from_slice(&(udp_len as u16).to_be_bytes());
    packet[udp_start + 6] = 0;
    packet[udp_start + 7] = 0;

    let payload_start = udp_start + UDP_HEADER_SIZE;
    packet[payload_start..].copy_from_slice(udp_payload);

    Some(total_len)
}

#[cfg(test)]
#[inline]
pub(crate) fn write_response_ip_packet_into(
    dst: &mut [u8],
    udp_payload: &[u8],
    original: OriginalPacketInfo,
) -> Option<usize> {
    write_response_ip_packet_into_with_tos(dst, udp_payload, original, original.tos)
}

/// Build an owned IPv4+UDP response packet (used by v1 datapath and tests).
pub(crate) fn build_response_ip_packet_with_tos(
    udp_payload: &[u8],
    original: OriginalPacketInfo,
    tos: u8,
) -> Vec<u8> {
    let total_len = IP_HEADER_MIN + UDP_HEADER_SIZE + udp_payload.len();
    let mut packet = vec![0u8; total_len];
    write_response_ip_packet_into_with_tos(&mut packet, udp_payload, original, tos);
    packet
}

#[cfg(test)]
pub(crate) fn build_response_ip_packet(
    udp_payload: &[u8],
    original: OriginalPacketInfo,
) -> Vec<u8> {
    build_response_ip_packet_with_tos(udp_payload, original, original.tos)
}

/// Calculate RFC 1071 one's-complement checksum. Unrolled fast path for
/// standard 20-byte IPv4 headers.
#[cfg(any(target_os = "linux", test))]
#[inline]
pub(crate) fn calculate_ip_checksum(header: &[u8]) -> u16 {
    if header.len() == 20 {
        let mut sum: u32 = (u16::from_be_bytes([header[0], header[1]]) as u32)
            + (u16::from_be_bytes([header[2], header[3]]) as u32)
            + (u16::from_be_bytes([header[4], header[5]]) as u32)
            + (u16::from_be_bytes([header[6], header[7]]) as u32)
            + (u16::from_be_bytes([header[8], header[9]]) as u32)
            + (u16::from_be_bytes([header[10], header[11]]) as u32)
            + (u16::from_be_bytes([header[12], header[13]]) as u32)
            + (u16::from_be_bytes([header[14], header[15]]) as u32)
            + (u16::from_be_bytes([header[16], header[17]]) as u32)
            + (u16::from_be_bytes([header[18], header[19]]) as u32);
        sum = (sum & 0xFFFF) + (sum >> 16);
        sum = (sum & 0xFFFF) + (sum >> 16);
        return !(sum as u16);
    }

    let mut sum: u32 = 0;
    let (chunks, remainder) = header.as_chunks::<2>();
    for pair in chunks {
        sum = sum.wrapping_add(u16::from_be_bytes(*pair) as u32);
    }
    if let Some(&last) = remainder.first() {
        sum = sum.wrapping_add((last as u32) << 8);
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

/// RFC 1624 Eq. 3 O(1) incremental checksum adjustment when replacing one IPv4 address.
#[cfg(any(target_os = "linux", test))]
#[inline]
pub(crate) fn adjust_checksum_for_ipv4_addr_change(
    checksum: u16,
    old_ip: Ipv4Addr,
    new_ip: Ipv4Addr,
) -> u16 {
    let old = old_ip.octets();
    let new = new_ip.octets();

    let old_hi = u16::from_be_bytes([old[0], old[1]]);
    let old_lo = u16::from_be_bytes([old[2], old[3]]);
    let new_hi = u16::from_be_bytes([new[0], new[1]]);
    let new_lo = u16::from_be_bytes([new[2], new[3]]);

    let mut sum = (!checksum as u32)
        + (!old_hi as u32)
        + (new_hi as u32)
        + (!old_lo as u32)
        + (new_lo as u32);

    sum = (sum & 0xFFFF) + (sum >> 16);
    sum = (sum & 0xFFFF) + (sum >> 16);
    !(sum as u16)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stamp_ipv4_lengths(packet: &mut [u8]) {
        let total_len = packet.len() as u16;
        packet[2..4].copy_from_slice(&total_len.to_be_bytes());
        let ihl = ((packet[0] & 0x0f) as usize) * 4;
        match packet[9] {
            17 if packet.len() >= ihl + UDP_HEADER_SIZE => {
                let udp_len = (packet.len() - ihl) as u16;
                packet[ihl + 4..ihl + 6].copy_from_slice(&udp_len.to_be_bytes());
            }
            6 if packet.len() >= ihl + 20 => {
                let data_offset = ihl + 12;
                if packet[data_offset] == 0 {
                    packet[data_offset] = 0x50;
                }
            }
            _ => {}
        }
    }

    #[test]
    fn forbidden_destinations_and_ports() {
        for ip in [
            Ipv4Addr::new(169, 254, 169, 254),
            Ipv4Addr::new(10, 0, 0, 1),
            Ipv4Addr::new(172, 16, 0, 1),
            Ipv4Addr::new(172, 31, 255, 255),
            Ipv4Addr::new(192, 168, 1, 1),
            Ipv4Addr::new(127, 0, 0, 1),
            Ipv4Addr::new(224, 0, 0, 251),
            Ipv4Addr::new(255, 255, 255, 255),
            Ipv4Addr::new(100, 64, 0, 1),
            Ipv4Addr::new(100, 127, 255, 255),
            Ipv4Addr::new(0, 1, 2, 3),
            Ipv4Addr::new(240, 0, 0, 1),
        ] {
            assert!(is_forbidden_dst(ip), "{ip} must be forbidden");
        }
        for ip in [
            Ipv4Addr::new(128, 116, 50, 10),
            Ipv4Addr::new(100, 63, 255, 255),
            Ipv4Addr::new(100, 128, 0, 1),
            Ipv4Addr::new(172, 15, 255, 255),
            Ipv4Addr::new(172, 32, 0, 1),
        ] {
            assert!(!is_forbidden_dst(ip), "{ip} must be allowed");
        }

        for port in [0, 19, 53, 123, 161, 389, 1900, 11211, 32414] {
            assert!(is_forbidden_dst_port(port), "udp/{port} must be forbidden");
        }
        for port in [443, 49152, 53640, 61337, 65535] {
            assert!(!is_forbidden_dst_port(port), "udp/{port} must be allowed");
        }
    }

    #[test]
    fn parse_udp_tcp_fragments_and_reject_malformed() {
        // Valid UDP with options (IHL=6) and trailing padding trimmed.
        let mut pkt = vec![0u8; 44];
        pkt[0] = 0x46;
        pkt[9] = 17;
        pkt[12..16].copy_from_slice(&[10, 0, 0, 5]);
        pkt[16..20].copy_from_slice(&[128, 116, 1, 1]);
        pkt[24..26].copy_from_slice(&5000u16.to_be_bytes());
        pkt[26..28].copy_from_slice(&55000u16.to_be_bytes());
        pkt[28..30].copy_from_slice(&12u16.to_be_bytes());
        pkt[32..36].copy_from_slice(&[1, 2, 3, 4]);
        pkt[2..4].copy_from_slice(&36u16.to_be_bytes());

        match parse_ip_packet_full(&pkt).expect("valid UDP") {
            ParsedPacket::Udp {
                game_addr,
                payload,
                original_info,
                raw_ip_packet,
            } => {
                assert_eq!(game_addr, "128.116.1.1:55000".parse().unwrap());
                assert_eq!(payload, &[1, 2, 3, 4]);
                assert_eq!(original_info.src_port, 5000);
                assert_eq!(raw_ip_packet.len(), 36);
            }
            _ => panic!("expected Udp"),
        }

        // Valid TCP.
        let mut tcp = vec![0u8; 44];
        tcp[0] = 0x45;
        tcp[9] = 6;
        tcp[12..16].copy_from_slice(&[10, 0, 0, 5]);
        tcp[16..20].copy_from_slice(&[1, 2, 3, 4]);
        tcp[20..22].copy_from_slice(&54321u16.to_be_bytes());
        tcp[22..24].copy_from_slice(&443u16.to_be_bytes());
        stamp_ipv4_lengths(&mut tcp);
        assert!(matches!(
            parse_ip_packet_full(&tcp),
            Some(ParsedPacket::Tcp { .. })
        ));

        // Fragmented UDP.
        let mut frag = vec![0u8; 36];
        frag[0] = 0x45;
        frag[9] = 17;
        frag[12..16].copy_from_slice(&[10, 0, 0, 5]);
        frag[16..20].copy_from_slice(&[8, 8, 8, 8]);
        frag[22..24].copy_from_slice(&50000u16.to_be_bytes());
        stamp_ipv4_lengths(&mut frag);
        frag[6] = 0x20;
        assert!(matches!(
            parse_ip_packet_full(&frag),
            Some(ParsedPacket::Fragment { protocol: 17, .. })
        ));

        // IMDS blocked.
        let mut imds = vec![0u8; 32];
        imds[0] = 0x45;
        imds[9] = 17;
        imds[12..16].copy_from_slice(&[10, 0, 0, 5]);
        imds[16..20].copy_from_slice(&[169, 254, 169, 254]);
        imds[22..24].copy_from_slice(&80u16.to_be_bytes());
        stamp_ipv4_lengths(&mut imds);
        assert!(matches!(
            parse_ip_packet_full(&imds),
            Some(ParsedPacket::ForbiddenDst)
        ));

        // Malformed cases rejected.
        assert!(parse_ip_packet_full(&[0u8; 19]).is_none());
        assert!(parse_ip_packet_full(&[0x65; 32]).is_none());
        assert!(parse_ip_packet_full(&[0x44; 32]).is_none());
    }

    #[test]
    fn response_packet_checksum_and_roundtrip() {
        let orig = OriginalPacketInfo {
            src_ip: "8.8.8.8".parse().unwrap(),
            dst_ip: "1.2.3.4".parse().unwrap(),
            src_port: 54321,
            dst_port: 12345,
            tos: 0x2e,
        };
        let payload = b"hello game";
        let built = build_response_ip_packet(payload, orig);

        let verify = calculate_ip_checksum(&built[..IP_HEADER_MIN]);
        assert!(verify == 0 || verify == 0xFFFF, "bad checksum {verify:#x}");

        let mut buf = vec![0u8; built.len() + 16];
        let n = write_response_ip_packet_into(&mut buf, payload, orig).unwrap();
        assert_eq!(&buf[..n], &built[..]);

        // Verify TOS override also produces a valid checksum.
        let tos_pkt = build_response_ip_packet_with_tos(payload, orig, 0x03);
        assert_eq!(tos_pkt[1], 0x03);
        let verify_tos = calculate_ip_checksum(&tos_pkt[..IP_HEADER_MIN]);
        assert!(verify_tos == 0 || verify_tos == 0xFFFF);

        // Buffer too small returns None.
        let mut small = vec![0u8; built.len() - 1];
        assert_eq!(
            write_response_ip_packet_into(&mut small, payload, orig),
            None
        );

        // Roundtrip parse verifies swapped endpoints.
        match parse_ip_packet_full(&built).unwrap() {
            ParsedPacket::Udp {
                game_addr,
                payload: parsed_payload,
                original_info,
                ..
            } => {
                assert_eq!(game_addr, "8.8.8.8:54321".parse().unwrap());
                assert_eq!(original_info.src_ip, Ipv4Addr::new(1, 2, 3, 4));
                assert_eq!(original_info.src_port, 12345);
                assert_eq!(parsed_payload, payload);
            }
            _ => panic!("expected Udp"),
        }
    }
}
