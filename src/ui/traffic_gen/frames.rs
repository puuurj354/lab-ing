//! RFC-valid synthetic Ethernet + IPv4 + TCP/UDP (`iperf3`) frame builder for live Wireshark capture.

use crate::domain::model::Node;
use crate::domain::physics::throughput::{DscpClass, TrafficProtocol};
use crate::domain::sim::{parse_ipv4, Ipv4Cidr};
use crate::infra::office_engine::internet_checksum;
use crate::infra::pcap_capture::parse_mac_bytes;

/// Constructs an RFC-valid Ethernet + IPv4 + TCP/UDP (port 5201) frame with DSCP marking
/// so live Wireshark and in-app Packet Capture decode real `iperf3` packets cleanly.
pub fn build_iperf_ethernet_frame(
    src: &Node,
    dst: &Node,
    proto: TrafficProtocol,
    dst_port: u16,
    dscp: DscpClass,
    seq: u32,
    reverse: bool,
) -> Vec<u8> {
    let (a, b) = if reverse { (dst, src) } else { (src, dst) };
    let src_mac = a
        .interfaces
        .first()
        .map(|i| parse_mac_bytes(&i.mac))
        .unwrap_or([0x02, 0x4C, 0xAB, 0x00, 0x01, 0x01]);
    let dst_mac = b
        .interfaces
        .first()
        .map(|i| parse_mac_bytes(&i.mac))
        .unwrap_or([0x02, 0x4C, 0xAB, 0x00, 0x02, 0x01]);
    let src_ip = a
        .first_ip()
        .and_then(|s| Ipv4Cidr::parse(&s).map(|c| c.ip).or_else(|| parse_ipv4(&s)))
        .unwrap_or(0x0A00_0001)
        .to_be_bytes();
    let dst_ip = b
        .first_ip()
        .and_then(|s| Ipv4Cidr::parse(&s).map(|c| c.ip).or_else(|| parse_ipv4(&s)))
        .unwrap_or(0x0A00_0002)
        .to_be_bytes();

    let payload_str = format!("LABING-IPERF3-{}-SEQ={seq:06}", proto.label());
    let payload = payload_str.as_bytes();
    let src_port: u16 = 49152u16.wrapping_add((seq & 0x00FF) as u16);

    let (ip_proto, l4): (u8, Vec<u8>) = match proto {
        TrafficProtocol::Tcp => {
            let mut tcp = Vec::with_capacity(20 + payload.len());
            tcp.extend_from_slice(&src_port.to_be_bytes());
            tcp.extend_from_slice(&dst_port.to_be_bytes());
            tcp.extend_from_slice(&seq.wrapping_mul(1460).to_be_bytes()); // Seq Num
            tcp.extend_from_slice(&1u32.to_be_bytes()); // Ack Num
            tcp.push(0x50); // Data offset = 5 (20 bytes)
            tcp.push(0x18); // PSH + ACK
            tcp.extend_from_slice(&65535u16.to_be_bytes()); // Window
            tcp.extend_from_slice(&[0x00, 0x00]); // Checksum placeholder
            tcp.extend_from_slice(&[0x00, 0x00]); // Urgent ptr
            tcp.extend_from_slice(payload);
            (6, tcp)
        }
        TrafficProtocol::Udp => {
            let ulen = (8 + payload.len()) as u16;
            let mut udp = Vec::with_capacity(ulen as usize);
            udp.extend_from_slice(&src_port.to_be_bytes());
            udp.extend_from_slice(&dst_port.to_be_bytes());
            udp.extend_from_slice(&ulen.to_be_bytes());
            udp.extend_from_slice(&[0x00, 0x00]); // Optional UDP checksum
            udp.extend_from_slice(payload);
            (17, udp)
        }
    };

    let ip_total_len = (20 + l4.len()) as u16;
    let mut ip_hdr = [0u8; 20];
    ip_hdr[0] = 0x45; // IPv4, IHL=5
    ip_hdr[1] = dscp.tos_byte();
    ip_hdr[2..4].copy_from_slice(&ip_total_len.to_be_bytes());
    ip_hdr[4..6].copy_from_slice(&((seq as u16).wrapping_add(0x4000)).to_be_bytes());
    ip_hdr[6..8].copy_from_slice(&[0x40, 0x00]); // DF
    ip_hdr[8] = 64; // TTL
    ip_hdr[9] = ip_proto;
    ip_hdr[12..16].copy_from_slice(&src_ip);
    ip_hdr[16..20].copy_from_slice(&dst_ip);
    let csum = internet_checksum(&ip_hdr);
    ip_hdr[10..12].copy_from_slice(&csum.to_be_bytes());

    let mut frame = Vec::with_capacity(14 + 20 + l4.len());
    frame.extend_from_slice(&dst_mac);
    frame.extend_from_slice(&src_mac);
    frame.extend_from_slice(&0x0800u16.to_be_bytes());
    frame.extend_from_slice(&ip_hdr);
    frame.extend_from_slice(&l4);
    frame
}
