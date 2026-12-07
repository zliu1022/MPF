// Inner-IP traffic classifier: decides which packets ride the DIRECT
// low-latency path (duplicated, no FEC) vs the bulk RaptorQ block path.
//
// Interactive: ICMP/ICMPv6, DNS/DoT/NTP/DHCP, TCP connection control
// (SYN/FIN/RST), small-payload ssh/telnet, small UDP (games/RTC control),
// QUIC handshake-sized datagrams, DSCP EF/CS6/CS7.
// Bulk: everything else — including pure TCP ACKs, which are high-rate and
// are better packed into blocks (flush timer keeps their delay ~flush_ms).

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Class {
    Interactive,
    Bulk,
}

pub fn classify(pkt: &[u8], direct_max: usize) -> Class {
    if pkt.len() > direct_max {
        return Class::Bulk;
    }
    if pkt.is_empty() {
        return Class::Bulk;
    }
    match pkt[0] >> 4 {
        4 => classify_v4(pkt),
        6 => classify_v6(pkt),
        _ => Class::Bulk,
    }
}

fn dscp_interactive(dscp: u8) -> bool {
    dscp == 46 || dscp >= 48 // EF, CS6, CS7
}

fn classify_v4(p: &[u8]) -> Class {
    if p.len() < 20 {
        return Class::Bulk;
    }
    let ihl = ((p[0] & 0x0f) as usize) * 4;
    if ihl < 20 || p.len() < ihl {
        return Class::Bulk;
    }
    if dscp_interactive(p[1] >> 2) {
        return Class::Interactive;
    }
    // fragments (offset != 0) can't be parsed for L4 — send bulk
    let frag = u16::from_be_bytes([p[6], p[7]]);
    if frag & 0x1fff != 0 {
        return Class::Bulk;
    }
    let proto = p[9];
    let l4 = &p[ihl..];
    classify_l4(proto, l4, p.len() - ihl)
}

fn classify_v6(p: &[u8]) -> Class {
    if p.len() < 40 {
        return Class::Bulk;
    }
    let tc = ((p[0] & 0x0f) << 4) | (p[1] >> 4);
    if dscp_interactive(tc >> 2) {
        return Class::Interactive;
    }
    let mut nh = p[6];
    let mut off = 40usize;
    // walk a bounded number of extension headers
    for _ in 0..4 {
        match nh {
            0 | 43 | 60 => {
                if p.len() < off + 8 {
                    return Class::Bulk;
                }
                let next = p[off];
                let hlen = 8 + (p[off + 1] as usize) * 8;
                nh = next;
                off += hlen;
            }
            44 => return Class::Bulk, // fragment
            _ => break,
        }
    }
    if p.len() < off {
        return Class::Bulk;
    }
    classify_l4(nh, &p[off..], p.len() - off)
}

fn classify_l4(proto: u8, l4: &[u8], l4_len: usize) -> Class {
    match proto {
        1 | 58 => Class::Interactive, // ICMP / ICMPv6
        17 => {
            if l4.len() < 8 {
                return Class::Bulk;
            }
            let sport = u16::from_be_bytes([l4[0], l4[1]]);
            let dport = u16::from_be_bytes([l4[2], l4[3]]);
            let pay = l4_len.saturating_sub(8);
            match (sport, dport) {
                (53, _) | (_, 53) | (853, _) | (_, 853) | (123, _) | (_, 123) => Class::Interactive,
                (5353, _) | (_, 5353) | (67, _) | (_, 67) | (68, _) | (_, 68) => Class::Interactive,
                (443, _) | (_, 443) => {
                    // QUIC: handshake/control datagrams are small; stream data is big
                    if pay < 600 {
                        Class::Interactive
                    } else {
                        Class::Bulk
                    }
                }
                _ => {
                    if pay <= 300 {
                        Class::Interactive
                    } else {
                        Class::Bulk
                    }
                }
            }
        }
        6 => {
            if l4.len() < 20 {
                return Class::Bulk;
            }
            let sport = u16::from_be_bytes([l4[0], l4[1]]);
            let dport = u16::from_be_bytes([l4[2], l4[3]]);
            let doff = ((l4[12] >> 4) as usize) * 4;
            let flags = l4[13];
            let pay = l4_len.saturating_sub(doff);
            // SYN / FIN / RST: connection control — lowest latency path
            if flags & 0x07 != 0 {
                return Class::Interactive;
            }
            // interactive terminals
            if (sport == 22 || dport == 22 || sport == 23 || dport == 23) && pay <= 300 {
                return Class::Interactive;
            }
            if (sport == 53 || dport == 53) && pay <= 300 {
                return Class::Interactive;
            }
            // Pure ACKs (no payload) ride DIRECT: packed into blocks they
            // inherit the bulk queue's delay — at 300ms RTT with a standing
            // down-queue the reverse ACK clock arrives in 300-600ms clumps
            // and the sender's TCP books the gaps as loss (S2c: 38 spurious
            // cuts/30s, rtt_p50 through the tunnel 625ms). ACKs are tiny
            // (52B) and loss-tolerant (cumulative) — wire cost is noise
            // next to a single retransmit storm.
            if pay == 0 {
                return Class::Interactive;
            }
            Class::Bulk // all stream data
        }
        _ => Class::Bulk,
    }
}

pub mod testpkt {
    /// Build a minimal IPv4 packet for tests and the sim flows.
    pub fn ipv4(proto: u8, src: [u8; 4], dst: [u8; 4], l4: &[u8]) -> Vec<u8> {
        let total = 20 + l4.len();
        let mut p = vec![0u8; total];
        p[0] = 0x45;
        p[2] = (total >> 8) as u8;
        p[3] = total as u8;
        p[8] = 64;
        p[9] = proto;
        p[12..16].copy_from_slice(&src);
        p[16..20].copy_from_slice(&dst);
        p[20..].copy_from_slice(l4);
        p
    }

    pub fn udp(sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
        let mut l4 = vec![0u8; 8 + payload.len()];
        l4[0..2].copy_from_slice(&sport.to_be_bytes());
        l4[2..4].copy_from_slice(&dport.to_be_bytes());
        let len = (8 + payload.len()) as u16;
        l4[4..6].copy_from_slice(&len.to_be_bytes());
        l4[8..].copy_from_slice(payload);
        l4
    }

    pub fn tcp(sport: u16, dport: u16, flags: u8, payload: &[u8]) -> Vec<u8> {
        let mut l4 = vec![0u8; 20 + payload.len()];
        l4[0..2].copy_from_slice(&sport.to_be_bytes());
        l4[2..4].copy_from_slice(&dport.to_be_bytes());
        l4[12] = 5 << 4;
        l4[13] = flags;
        l4[20..].copy_from_slice(payload);
        l4
    }

    /// Pure ACK as real stacks send it: no payload, cumulative ack in the
    /// ack field, `seq` in the sequence field, TS option (TSval = `tsval`).
    pub fn tcp_pure_ack(sport: u16, dport: u16, seq: u32, ack: u32, tsval: u32) -> Vec<u8> {
        tcp_pure_ack_sack(sport, dport, seq, ack, tsval, &[], u16::MAX)
    }

    /// Pure ACK with up to 3 SACK blocks ([left, right) pairs) and a
    /// receive window (`win` in units of 128 bytes, i.e. window scale 7).
    pub fn tcp_pure_ack_sack(sport: u16, dport: u16, seq: u32, ack: u32, tsval: u32, blocks: &[(u32, u32)], win: u16) -> Vec<u8> {
        let nb = blocks.len().min(3);
        let opt = 12 + if nb > 0 { 4 + 8 * nb } else { 0 };
        let mut l4 = vec![0u8; 20 + opt];
        l4[0..2].copy_from_slice(&sport.to_be_bytes());
        l4[2..4].copy_from_slice(&dport.to_be_bytes());
        l4[4..8].copy_from_slice(&seq.to_be_bytes());
        l4[8..12].copy_from_slice(&ack.to_be_bytes());
        l4[12] = (((20 + opt) / 4) as u8) << 4;
        l4[13] = 0x10;
        l4[14..16].copy_from_slice(&win.to_be_bytes());
        l4[20] = 1;
        l4[21] = 1;
        l4[22] = 8;
        l4[23] = 10;
        l4[24..28].copy_from_slice(&tsval.to_be_bytes());
        if nb > 0 {
            l4[32] = 1;
            l4[33] = 1;
            l4[34] = 5;
            l4[35] = (2 + 8 * nb) as u8;
            for (i, (a, b)) in blocks.iter().take(nb).enumerate() {
                let o = 36 + 8 * i;
                l4[o..o + 4].copy_from_slice(&a.to_be_bytes());
                l4[o + 4..o + 8].copy_from_slice(&b.to_be_bytes());
            }
        }
        l4
    }

    pub fn icmp_echo(seq: u16, payload: &[u8]) -> Vec<u8> {
        let mut l4 = vec![0u8; 8 + payload.len()];
        l4[0] = 8; // echo request
        l4[6..8].copy_from_slice(&seq.to_be_bytes());
        l4[8..].copy_from_slice(payload);
        l4
    }
}

/// A packet the receiver may hand over past holes known to be lost
/// (udp_lost_pass): UDP whose application orders, or need not order, for
/// itself (QUIC, RTP / SRTP, SRT). Not a tunnel carrying TCP: a packet a
/// round trip late is a loss to the TCP inside, and its rate halves (and
/// past IPsec's or OpenVPN's replay window the late packet is dropped).
/// Tunnels: IPsec IKE / NAT-T (500, 4500), L2TP (1701), OpenVPN (1194),
/// WireGuard (51820, Tailscale 41641, or its header: type 1-4 then three
/// zero bytes), ZeroTier (9993), DTLS records (content type 20-26 then a
/// 0xfe version byte: DTLS VPNs; also WebRTC's handshake and data channel).
/// A split packet's head (engine SPLIT_TAIL) is shorter than its header
/// says and goes only with its tail: false here, `head` true in
/// flow_passes_lost_holes.
pub fn passes_lost_holes(p: &[u8]) -> bool {
    flow_passes_lost_holes(p, false)
}

/// passes_lost_holes for the packet's flow; `head`: also for the head of a
/// split packet (its IP and UDP headers whole, the rest cut short).
pub fn flow_passes_lost_holes(p: &[u8], head: bool) -> bool {
    let (proto, l4) = match p.first().map(|b| b >> 4) {
        Some(4) if p.len() >= 20 => {
            let ihl = ((p[0] & 0x0f) as usize) * 4;
            // a fragment's ports are not where they would be
            if ihl < 20 || p.len() < ihl || u16::from_be_bytes([p[6], p[7]]) & 0x3fff != 0 || (!head && u16::from_be_bytes([p[2], p[3]]) as usize > p.len()) {
                return false;
            }
            (p[9], &p[ihl..])
        }
        Some(6) if p.len() >= 40 && (head || 40 + u16::from_be_bytes([p[4], p[5]]) as usize <= p.len()) => (p[6], &p[40..]),
        _ => return false,
    };
    if proto != 17 || l4.len() < 8 {
        return false;
    }
    let (sp, dp) = (u16::from_be_bytes([l4[0], l4[1]]), u16::from_be_bytes([l4[2], l4[3]]));
    const TUNNEL_PORTS: [u16; 7] = [500, 4500, 1701, 1194, 51820, 41641, 9993];
    if TUNNEL_PORTS.contains(&sp) || TUNNEL_PORTS.contains(&dp) {
        return false;
    }
    let pay = &l4[8..];
    let wireguard = pay.len() >= 4 && (1..=4).contains(&pay[0]) && pay[1..4] == [0, 0, 0];
    let dtls = pay.len() >= 3 && (20..=26).contains(&pay[0]) && pay[1] == 0xfe;
    !wireguard && !dtls
}

#[cfg(test)]
mod tests {
    use super::testpkt::*;
    use super::*;

    #[test]
    fn udp_passes_lost_holes_but_tunnels_and_tcp_do_not() {
        let q = |sp: u16, dp: u16, pay: &[u8]| ipv4(17, S, D, &udp(sp, dp, pay));
        // QUIC short header, RTP (V=2), SRT data, a game
        assert!(passes_lost_holes(&q(50000, 443, &[0x43; 1200])));
        assert!(passes_lost_holes(&q(50000, 5004, &[0x80, 0x60, 0, 1, 0, 0, 0, 0])));
        assert!(passes_lost_holes(&q(50000, 9000, &[0x00, 0, 0, 7, 0, 0, 0, 0])));
        assert!(passes_lost_holes(&q(50000, 27015, &[9; 900])));
        // tunnels by port
        for port in [500u16, 4500, 1701, 1194, 51820, 41641, 9993] {
            assert!(!passes_lost_holes(&q(50000, port, &[0x45; 900])), "dport {port}");
            assert!(!passes_lost_holes(&q(port, 50000, &[0x45; 900])), "sport {port}");
        }
        // WireGuard on another port (transport data: type 4, three zero bytes)
        let mut wg = vec![4, 0, 0, 0];
        wg.resize(900, 7);
        assert!(!passes_lost_holes(&q(50000, 61000, &wg)));
        // DTLS application data (a DTLS VPN on 443)
        let mut dtls = vec![23, 0xfe, 0xfd];
        dtls.resize(900, 1);
        assert!(!passes_lost_holes(&q(50000, 443, &dtls)));
        // TCP, ICMP, ESP, a fragment, garbage
        assert!(!passes_lost_holes(&ipv4(6, S, D, &tcp(40000, 443, 0x10, &[0u8; 900]))));
        assert!(!passes_lost_holes(&ipv4(1, S, D, &icmp_echo(1, &[0; 56]))));
        assert!(!passes_lost_holes(&ipv4(50, S, D, &[0u8; 100])));
        let mut f = q(50000, 443, &[0x43; 1200]);
        f[6] = 0x20;
        assert!(!passes_lost_holes(&f));
        // the head of a split packet (shorter than its header says) waits
        // as its tail must, or the two would reach the tun apart
        let big = q(50000, 443, &[0x43; 1440]);
        assert!(passes_lost_holes(&big));
        assert!(!passes_lost_holes(&big[..734]));
        assert!(flow_passes_lost_holes(&big[..734], true), "with its tail");
        for l in 0..30 {
            let _ = passes_lost_holes(&q(50000, 443, &[0x43; 1200])[..l]);
        }
    }

    #[test]
    fn pure_ack_rides_direct() {
        let ack = testpkt::ipv4(6, [10, 99, 0, 2], [203, 0, 113, 34], &testpkt::tcp_pure_ack(5000, 45000, 1, 2, 3));
        assert_eq!(classify(&ack, 1200), Class::Interactive);
        let data = testpkt::ipv4(6, [10, 99, 0, 2], [203, 0, 113, 34], &testpkt::tcp(45000, 5000, 0x10, &[0u8; 1200]));
        assert_eq!(classify(&data, 1400), Class::Bulk);
    }

    const S: [u8; 4] = [10, 99, 0, 2];
    const D: [u8; 4] = [8, 8, 8, 8];

    #[test]
    fn interactive_kinds() {
        // ICMP
        assert_eq!(classify(&ipv4(1, S, D, &icmp_echo(1, &[0; 56])), 1200), Class::Interactive);
        // DNS UDP
        assert_eq!(classify(&ipv4(17, S, D, &udp(40000, 53, &[0; 30])), 1200), Class::Interactive);
        // TCP SYN
        assert_eq!(classify(&ipv4(6, S, D, &tcp(40000, 443, 0x02, &[])), 1200), Class::Interactive);
        // small unknown UDP (game/RTC)
        assert_eq!(classify(&ipv4(17, S, D, &udp(40000, 27015, &[0; 100])), 1200), Class::Interactive);
        // QUIC small
        assert_eq!(classify(&ipv4(17, S, D, &udp(40000, 443, &[0; 200])), 1200), Class::Interactive);
        // ssh keystroke
        assert_eq!(classify(&ipv4(6, S, D, &tcp(40000, 22, 0x18, &[0; 40])), 1200), Class::Interactive);
    }

    #[test]
    fn bulk_kinds() {
        // TCP data
        assert_eq!(classify(&ipv4(6, S, D, &tcp(40000, 443, 0x10, &[0; 1000])), 1200), Class::Bulk);
        // pure ACK
        // pure ACK now rides DIRECT (block-packed acks inherit the bulk
        // queue's delay and wreck the reverse ack clock at 300ms)
        assert_eq!(classify(&ipv4(6, S, D, &tcp(40000, 443, 0x10, &[])), 1200), Class::Interactive);
        // big UDP (video)
        assert_eq!(classify(&ipv4(17, S, D, &udp(40000, 9999, &[0; 1100])), 1200), Class::Bulk);
        // QUIC stream data
        assert_eq!(classify(&ipv4(17, S, D, &udp(40000, 443, &[0; 1100])), 1200), Class::Bulk);
        // over direct_max
        assert_eq!(classify(&ipv4(1, S, D, &icmp_echo(1, &[0; 1400])), 1200), Class::Bulk);
        // garbage stays bulk, never panics
        assert_eq!(classify(&[0xff, 1, 2], 1200), Class::Bulk);
        assert_eq!(classify(&[], 1200), Class::Bulk);
    }

    #[test]
    fn dscp_override() {
        let mut p = ipv4(17, S, D, &udp(1000, 2000, &[0; 900]));
        p[1] = 46 << 2; // EF
        assert_eq!(classify(&p, 1200), Class::Interactive);
    }
}

/// Cheap IPv4/IPv6 flow hash (src/dst addr + L4 ports when parseable).
/// Used by multi-carrier paced-DIRECT to pin each flow to one link:
/// per-packet striping across links with 30-50ms RTT skew reorders TCP
/// into dupack storms (the block plane exists to hide that; pd must not
/// recreate it). FNV-1a over the tuple bytes.
pub fn flow_hash(pkt: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    let mut eat = |b: &[u8]| {
        for &x in b {
            h ^= x as u64;
            h = h.wrapping_mul(0x100000001b3);
        }
    };
    if pkt.is_empty() {
        return h;
    }
    match pkt[0] >> 4 {
        4 if pkt.len() >= 20 => {
            eat(&pkt[12..20]); // src+dst
            let ihl = ((pkt[0] & 0x0f) as usize) * 4;
            let frag_off = u16::from_be_bytes([pkt[6], pkt[7]]) & 0x1fff;
            if frag_off == 0 && pkt.len() >= ihl + 4 {
                eat(&[pkt[9]]); // proto
                eat(&pkt[ihl..ihl + 4]); // ports
            }
        }
        6 if pkt.len() >= 40 => {
            eat(&pkt[8..40]);
            if pkt.len() >= 44 {
                eat(&[pkt[6]]);
                eat(&pkt[40..44]);
            }
        }
        _ => eat(pkt.get(..20.min(pkt.len())).unwrap_or(&[])),
    }
    h
}
