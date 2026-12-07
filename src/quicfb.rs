// QUIC fallback to the TCP offload (client only, quic_fallback=1).
//
// A browser's QUIC connection cannot be offloaded: it is encrypted end to
// end and its congestion control spans the whole lossy long haul, so through
// the tunnel it rides the packet path, where losses can hold what follows.
// Browsers fall back to TCP by themselves when QUIC does not get through, so
// a QUIC client Initial to UDP 443 of a destination whose TCP this gateway
// offloads is answered at once with ICMP port unreachable (the browser fails
// QUIC without waiting out a handshake timeout) and dropped.
//
// Only while the offload can take that TCP: its rules installed, the
// destination in tcp_offload_dst and not excluded, 443 not a skip port, and
// fewer than 15/16 of tcp_offload_max connections open. An application
// without a TCP fallback must not be cut off. A refusal begins an attempt
// (per client and address, ATTEMPT_US long) unless TCP raced just ahead of
// it; offloaded TCP from that client to that address answers the attempt;
// Initials still coming FALLBACK_WAIT_US into an unanswered attempt let that
// client's QUIC to that address pass for ALLOW_US. TCP from before the
// attempt is no evidence: another application may use it (e.g., a QUIC-only
// client connecting to a server that a browser loaded a page from seconds
// earlier would otherwise stay refused). Erring this way costs at most the
// speed QUIC had without the fallback; erring the other way cuts an
// application off.

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::Mutex;

use crate::cfg::{Cidr, Config, Role};
use crate::stats::Stats;

/// a client still sending Initials this long into an attempt no TCP
/// answered has no TCP fallback
const FALLBACK_WAIT_US: u64 = 3_000_000;
/// TCP this long before a refusal answers it (a browser may race TCP a
/// little ahead of QUIC)
const TCP_SLACK_US: u64 = 500_000;
/// an attempt ends this long after it began (a browser that fell back over
/// a connection it already had tries QUIC again only minutes later)
const ATTEMPT_US: u64 = 10_000_000;
/// how long such a destination's QUIC then passes
const ALLOW_US: u64 = 600_000_000;
/// (client, address) pairs remembered; beyond it the idle ones are forgotten
const MAX_DESTS: usize = 4096;
/// a pair idle this long can go when room is needed
const FORGET_US: u64 = 600_000_000;
/// ICMP replies per second at most (the Initial is dropped either way)
const ICMP_PER_S: u32 = 200;

const QUIC_V1: u32 = 0x0000_0001;
const QUIC_V2: u32 = 0x6b33_43cf; // RFC 9369
const QUIC_DRAFT29: u32 = 0xff00_001d;

/// The (source, destination) of an IPv4 UDP datagram to port 443 that is a
/// QUIC client Initial: long header with the fixed bit, a known version with its Initial
/// packet type (RFC 9000 17.2.2; RFC 9369 for v2), and at least 1200 bytes
/// of UDP payload (RFC 9000 14.1: a client pads Initial datagrams so).
pub fn quic_initial(p: &[u8]) -> Option<Pair> {
    if p.len() < 20 || p[0] >> 4 != 4 || p[9] != 17 {
        return None;
    }
    let ihl = ((p[0] & 0x0f) as usize) * 4;
    // fragments carry no (or only part of the) UDP payload
    if ihl < 20 || u16::from_be_bytes([p[6], p[7]]) & 0x3fff != 0 {
        return None;
    }
    let tot = (u16::from_be_bytes([p[2], p[3]]) as usize).min(p.len());
    if tot < ihl + 8 + 1200 || u16::from_be_bytes([p[ihl + 2], p[ihl + 3]]) != 443 {
        return None;
    }
    let q = &p[ihl + 8..tot];
    if q[0] & 0xc0 != 0xc0 {
        return None;
    }
    let ty = (q[0] >> 4) & 3;
    let initial = match u32::from_be_bytes([q[1], q[2], q[3], q[4]]) {
        QUIC_V1 | QUIC_DRAFT29 => ty == 0,
        QUIC_V2 => ty == 1,
        _ => false,
    };
    initial.then(|| (Ipv4Addr::new(p[12], p[13], p[14], p[15]), Ipv4Addr::new(p[16], p[17], p[18], p[19])))
}

/// Internet checksum (RFC 1071).
fn csum(b: &[u8]) -> u16 {
    let mut s: u32 = 0;
    for c in b.chunks(2) {
        s += u32::from(c[0]) << 8 | u32::from(*c.get(1).unwrap_or(&0));
    }
    while s >> 16 != 0 {
        s = (s & 0xffff) + (s >> 16);
    }
    !(s as u16)
}

/// ICMP destination unreachable, port unreachable, for the IPv4 packet
/// `orig`: from its destination back to its source (as the host itself would
/// answer), quoting as much of it as keeps the reply within 576 bytes
/// (RFC 1812 4.3.2.3). A connected UDP socket then fails with ECONNREFUSED.
pub fn icmp_port_unreachable(orig: &[u8]) -> Vec<u8> {
    let quote = orig.len().min(576 - 28);
    let tot = 28 + quote;
    let mut r = Vec::with_capacity(tot);
    r.extend_from_slice(&[0x45, 0, (tot >> 8) as u8, tot as u8, 0, 0, 0, 0, 64, 1, 0, 0]);
    r.extend_from_slice(&orig[16..20]);
    r.extend_from_slice(&orig[12..16]);
    let c = csum(&r[..20]);
    r[10..12].copy_from_slice(&c.to_be_bytes());
    r.extend_from_slice(&[3, 3, 0, 0, 0, 0, 0, 0]);
    r.extend_from_slice(&orig[..quote]);
    let c = csum(&r[20..]);
    r[22..24].copy_from_slice(&c.to_be_bytes());
    r
}

#[derive(Default, Clone, Copy)]
struct Dest {
    attempt_us: u64, // first refusal of an attempt no TCP answered yet; 0 = none
    last_us: u64,    // last Initial or TCP
    tcp_us: u64,     // last offloaded TCP connection; 0 = none
    allow_until_us: u64,
}

/// A client and the address it sends to.
type Pair = (Ipv4Addr, Ipv4Addr);

struct Icmp {
    sec: u64,
    n: u32,
}

pub struct QuicFallback {
    dst: Vec<Cidr>,
    exclude: Vec<Cidr>,
    skip443: bool,
    cap: u64, // offloaded connections above which QUIC is left alone
    dests: Mutex<HashMap<Pair, Dest>>,
    icmp: Mutex<Icmp>,
}

impl QuicFallback {
    /// Some on a client with the TCP offload and quic_fallback on.
    pub fn new(c: &Config) -> Option<QuicFallback> {
        (c.role == Role::Client && c.tcp_offload && c.quic_fallback).then(|| QuicFallback {
            dst: c.tcp_offload_dst.clone(),
            exclude: c.tcp_offload_exclude.clone(),
            skip443: c.tcp_offload_skip_ports.contains(&443),
            cap: (c.tcp_offload_max as u64) * 15 / 16,
            dests: Mutex::new(HashMap::new()),
            icmp: Mutex::new(Icmp { sec: 0, n: 0 }),
        })
    }

    /// Would the offload take TCP to `ip` port 443 right now?
    fn in_scope(&self, ip: Ipv4Addr, st: &Stats) -> bool {
        !self.skip443
            && Stats::get(&st.tcpo_rules) == 1
            && Stats::get(&st.tcpo_active) < self.cap
            && self.dst.iter().any(|c| c.contains(ip))
            && !self.exclude.iter().any(|c| c.contains(ip))
    }

    /// The offload accepted a TCP connection from `src` to `dst`.
    pub fn note_tcp(&self, src: Ipv4Addr, dst: Ipv4Addr, now: u64) {
        let mut m = self.dests.lock().unwrap();
        Self::make_room(&mut m, now);
        let d = m.entry((src, dst)).or_default();
        d.tcp_us = now;
        d.last_us = now;
        d.attempt_us = 0;
    }

    /// A QUIC Initial from `src` to `dst`: true = refuse it (answer ICMP,
    /// drop).
    pub fn refuse(&self, src: Ipv4Addr, dst: Ipv4Addr, now: u64, st: &Stats) -> bool {
        if !self.in_scope(dst, st) {
            return false;
        }
        let mut m = self.dests.lock().unwrap();
        Self::make_room(&mut m, now);
        let d = m.entry((src, dst)).or_default();
        d.last_us = now;
        if d.allow_until_us > now {
            return false;
        }
        if d.attempt_us != 0 && now - d.attempt_us > ATTEMPT_US {
            d.attempt_us = 0;
        }
        if d.attempt_us == 0 {
            if !(d.tcp_us != 0 && d.tcp_us + TCP_SLACK_US >= now) {
                d.attempt_us = now;
            }
        } else if now - d.attempt_us >= FALLBACK_WAIT_US {
            d.allow_until_us = now + ALLOW_US;
            d.attempt_us = 0;
            Stats::bump(&st.tcpo_quic_allowed);
            return false;
        }
        Stats::bump(&st.tcpo_quic_refused);
        true
    }

    /// The ICMP answer to a refused Initial, unless over ICMP_PER_S.
    pub fn reply(&self, orig: &[u8], now: u64) -> Option<Vec<u8>> {
        let mut r = self.icmp.lock().unwrap();
        let sec = now / 1_000_000;
        if r.sec != sec {
            *r = Icmp { sec, n: 0 };
        }
        r.n += 1;
        (r.n <= ICMP_PER_S).then(|| icmp_port_unreachable(orig))
    }

    fn make_room(m: &mut HashMap<Pair, Dest>, now: u64) {
        if m.len() < MAX_DESTS {
            return;
        }
        m.retain(|_, d| now.saturating_sub(d.last_us) < FORGET_US || d.allow_until_us > now);
        if m.len() >= MAX_DESTS {
            m.clear();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// IPv4 UDP 10.0.1.2:50000 -> dst:dport with `pay` as the payload.
    fn udp(dst: [u8; 4], dport: u16, pay: &[u8]) -> Vec<u8> {
        let tot = 28 + pay.len();
        let mut p = vec![0x45, 0, (tot >> 8) as u8, tot as u8, 0x12, 0x34, 0x40, 0, 64, 17, 0, 0, 10, 0, 1, 2];
        p.extend_from_slice(&dst);
        let c = csum(&p);
        p[10..12].copy_from_slice(&c.to_be_bytes());
        let ul = 8 + pay.len();
        p.extend_from_slice(&[0xc3, 0x50, (dport >> 8) as u8, dport as u8, (ul >> 8) as u8, ul as u8, 0, 0]);
        p.extend_from_slice(pay);
        p
    }

    /// A QUIC long-header packet of `ver` and type bits `ty`, padded to `len`.
    fn quic(ver: u32, ty: u8, len: usize) -> Vec<u8> {
        let mut q = vec![0xc0 | ty << 4 | 0x03];
        q.extend_from_slice(&ver.to_be_bytes());
        q.extend_from_slice(&[8, 1, 2, 3, 4, 5, 6, 7, 8, 0]);
        q.resize(len, 0);
        q
    }

    const D: [u8; 4] = [203, 0, 113, 46];
    const C: Ipv4Addr = Ipv4Addr::new(10, 0, 1, 2);
    const C2: Ipv4Addr = Ipv4Addr::new(10, 0, 1, 3);

    #[test]
    fn recognises_only_client_initials_to_443() {
        let ip = Some((C, Ipv4Addr::from(D)));
        assert_eq!(quic_initial(&udp(D, 443, &quic(QUIC_V1, 0, 1200))), ip);
        assert_eq!(quic_initial(&udp(D, 443, &quic(QUIC_V1, 0, 1350))), ip);
        assert_eq!(quic_initial(&udp(D, 443, &quic(QUIC_DRAFT29, 0, 1250))), ip);
        assert_eq!(quic_initial(&udp(D, 443, &quic(QUIC_V2, 1, 1250))), ip);
        // v2's Initial is type 1; its type 0 is Retry
        assert_eq!(quic_initial(&udp(D, 443, &quic(QUIC_V2, 0, 1250))), None);
        // v1 0-RTT, Handshake, Retry
        for ty in 1..4 {
            assert_eq!(quic_initial(&udp(D, 443, &quic(QUIC_V1, ty, 1250))), None);
        }
        // an unpadded datagram is not a client Initial
        assert_eq!(quic_initial(&udp(D, 443, &quic(QUIC_V1, 0, 1199))), None);
        // another port, version negotiation, an unknown version
        assert_eq!(quic_initial(&udp(D, 8443, &quic(QUIC_V1, 0, 1250))), None);
        assert_eq!(quic_initial(&udp(D, 443, &quic(0, 0, 1250))), None);
        assert_eq!(quic_initial(&udp(D, 443, &quic(0x1a2a_3a4a, 0, 1250))), None);
        // a short header (1-RTT) packet
        let mut s = quic(QUIC_V1, 0, 1250);
        s[0] = 0x43;
        assert_eq!(quic_initial(&udp(D, 443, &s)), None);
        // a DTLS record on 443 (content type 23, version fe fd)
        let mut dtls = vec![23, 0xfe, 0xfd];
        dtls.resize(1250, 0);
        assert_eq!(quic_initial(&udp(D, 443, &dtls)), None);
        // a fragment, and TCP
        let mut f = udp(D, 443, &quic(QUIC_V1, 0, 1250));
        f[6] = 0x20; // more fragments
        assert_eq!(quic_initial(&f), None);
        let mut t = udp(D, 443, &quic(QUIC_V1, 0, 1250));
        t[9] = 6;
        assert_eq!(quic_initial(&t), None);
        // truncations never panic
        let full = udp(D, 443, &quic(QUIC_V1, 0, 1250));
        for l in 0..full.len() {
            let _ = quic_initial(&full[..l]);
        }
    }

    #[test]
    fn the_icmp_reply_is_a_valid_port_unreachable_from_the_destination() {
        let orig = udp(D, 443, &quic(QUIC_V1, 0, 1250));
        let r = icmp_port_unreachable(&orig);
        assert_eq!(r.len(), 576);
        assert_eq!(u16::from_be_bytes([r[2], r[3]]) as usize, r.len());
        assert_eq!((r[0], r[9]), (0x45, 1));
        assert_eq!(csum(&r[..20]), 0, "IP header checksum");
        assert_eq!(&r[12..16], &D); // from the destination
        assert_eq!(&r[16..20], &[10, 0, 1, 2]); // to the sender
        assert_eq!((r[20], r[21]), (3, 3)); // destination / port unreachable
        assert_eq!(csum(&r[20..]), 0, "ICMP checksum");
        assert_eq!(&r[28..], &orig[..548]); // the original, from its IP header on

        // a short original is quoted whole
        let small = udp(D, 443, &[1, 2, 3]);
        let r = icmp_port_unreachable(&small);
        assert_eq!(r.len(), 28 + small.len());
        assert_eq!(csum(&r[20..]), 0);
    }

    #[test]
    fn checksum_matches_the_rfc_1071_example() {
        // RFC 1071 section 3: 00 01 f2 03 f4 f5 f6 f7 sums to ddf2
        assert_eq!(csum(&[0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7]), !0xddf2);
    }

    fn cfg() -> Config {
        let mut c = Config::default();
        c.role = Role::Client;
        c.tcp_offload = true;
        c.tcp_offload_dst = Cidr::parse_list("0.0.0.0/0").unwrap();
        c.tcp_offload_exclude = Cidr::parse_list("198.51.100.0/24").unwrap();
        c
    }

    fn live() -> Stats {
        let st = Stats::default();
        Stats::set(&st.tcpo_rules, 1);
        st
    }

    const S: u64 = 1_000_000;

    #[test]
    fn refuses_only_what_the_offload_would_take() {
        let ip = Ipv4Addr::from(D);
        let st = live();
        let fb = QuicFallback::new(&cfg()).unwrap();
        assert!(fb.refuse(C, ip, 10 * S, &st));
        assert_eq!(Stats::get(&st.tcpo_quic_refused), 1);
        // excluded destination
        assert!(!fb.refuse(C, Ipv4Addr::new(198, 51, 100, 1), 10 * S, &st));
        // rules down, or the offload near its cap
        Stats::set(&st.tcpo_rules, 0);
        assert!(!fb.refuse(C, ip, 10 * S, &st));
        Stats::set(&st.tcpo_rules, 1);
        Stats::set(&st.tcpo_active, 480);
        assert!(!fb.refuse(C, ip, 10 * S, &st));
        Stats::set(&st.tcpo_active, 479);
        assert!(fb.refuse(C, ip, 10 * S, &st));
        // destinations outside tcp_offload_dst
        let mut c = cfg();
        c.tcp_offload_dst = Cidr::parse_list("10.90.0.1/32").unwrap();
        let fb = QuicFallback::new(&c).unwrap();
        assert!(!fb.refuse(C, ip, 10 * S, &st));
        assert!(fb.refuse(C, Ipv4Addr::new(10, 90, 0, 1), 10 * S, &st));
        // 443 left on the tunnel, the switch off, a server, no offload
        let mut c = cfg();
        c.tcp_offload_skip_ports.push(443);
        assert!(!QuicFallback::new(&c).unwrap().refuse(C, ip, 10 * S, &st));
        let mut c = cfg();
        c.quic_fallback = false;
        assert!(QuicFallback::new(&c).is_none());
        let mut c = cfg();
        c.role = Role::Server;
        assert!(QuicFallback::new(&c).is_none());
        let mut c = cfg();
        c.tcp_offload = false;
        assert!(QuicFallback::new(&c).is_none());
    }

    #[test]
    fn a_browser_that_falls_back_keeps_being_refused() {
        let ip = Ipv4Addr::from(D);
        let st = live();
        let fb = QuicFallback::new(&cfg()).unwrap();
        // Initial refused, the browser opens TCP 20 ms later and keeps
        // retrying QUIC now and then: always refused
        assert!(fb.refuse(C, ip, 100 * S, &st));
        fb.note_tcp(C, ip, 100 * S + 20_000);
        for t in [101, 103, 110, 140, 400, 700] {
            assert!(fb.refuse(C, ip, t * S, &st), "t={t}");
            fb.note_tcp(C, ip, t * S + 20_000);
        }
        // TCP raced just ahead of the Initial answers it too (the Initial
        // retransmitted within the race is refused)
        let fb = QuicFallback::new(&cfg()).unwrap();
        fb.note_tcp(C, ip, 100 * S - 300_000);
        assert!(fb.refuse(C, ip, 100 * S, &st));
        assert!(fb.refuse(C, ip, 100 * S + 150_000, &st));
        // a refusal with an existing connection to fall back on (no new TCP)
        // and the next attempt minutes later: refused each time
        for t in [400, 401, 700, 1000] {
            assert!(fb.refuse(C, ip, t * S, &st), "t={t}");
        }
        assert_eq!(Stats::get(&st.tcpo_quic_allowed), 0);
    }

    #[test]
    fn an_app_without_a_tcp_fallback_gets_its_quic_through() {
        let ip = Ipv4Addr::from(D);
        let st = live();
        let fb = QuicFallback::new(&cfg()).unwrap();
        // it retries its Initial at 0, 1, 2 s: refused; at 3 s it passes
        assert!(fb.refuse(C, ip, 100 * S, &st));
        assert!(fb.refuse(C, ip, 101 * S, &st));
        assert!(fb.refuse(C, ip, 102 * S, &st));
        assert!(!fb.refuse(C, ip, 103 * S, &st));
        assert_eq!(Stats::get(&st.tcpo_quic_allowed), 1);
        // and keeps passing for ALLOW_US; another client is still refused
        assert!(!fb.refuse(C, ip, 500 * S, &st));
        assert!(fb.refuse(C2, ip, 500 * S, &st));
        // afterwards it is tried again
        assert!(fb.refuse(C, ip, 704 * S, &st));
        // TCP from the same client to the same address before the attempt
        // is no evidence, nor an attempt of the browser's 43 s before (the
        // lab: a page load 3 s earlier, a favicon's QUIC refused at 10 s)
        let fb = QuicFallback::new(&cfg()).unwrap();
        fb.note_tcp(C, ip, 900 * S);
        assert!(fb.refuse(C, ip, 1000 * S, &st));
        assert!(!fb.refuse(C, ip, 1004 * S, &st));
        let fb = QuicFallback::new(&cfg()).unwrap();
        assert!(fb.refuse(C, ip, 10 * S, &st));
        fb.note_tcp(C, ip, 50 * S);
        assert!(fb.refuse(C, ip, 53 * S + 500_000, &st));
        assert!(!fb.refuse(C, ip, 58 * S, &st));
        let fb = QuicFallback::new(&cfg()).unwrap();
        fb.note_tcp(C, ip, 1000 * S - 1_500_000);
        assert!(fb.refuse(C, ip, 1000 * S, &st));
        assert!(!fb.refuse(C, ip, 1004 * S, &st));
        // nor is TCP from another client or to another address
        let fb = QuicFallback::new(&cfg()).unwrap();
        assert!(fb.refuse(C, ip, 2000 * S, &st));
        fb.note_tcp(C2, ip, 2000 * S + 10_000);
        fb.note_tcp(C, Ipv4Addr::new(142, 250, 72, 47), 2000 * S + 10_000);
        assert!(!fb.refuse(C, ip, 2004 * S, &st));
    }

    #[test]
    fn attempts_far_apart_never_add_up_to_an_allowance() {
        let ip = Ipv4Addr::from(D);
        let st = live();
        let fb = QuicFallback::new(&cfg()).unwrap();
        // a browser reusing an old connection retries QUIC every 5 minutes
        // (its broken-QUIC backoff), one Initial burst each; so does one
        // whose retries come 11 s apart
        for k in 0..10 {
            let t = (100 + 300 * k) * S;
            assert!(fb.refuse(C, ip, t, &st), "k={k}");
            assert!(fb.refuse(C, ip, t + 30_000, &st), "k={k}");
        }
        let fb = QuicFallback::new(&cfg()).unwrap();
        for k in 0..10 {
            assert!(fb.refuse(C, ip, (5000 + 11 * k) * S, &st), "k={k}");
        }
        assert_eq!(Stats::get(&st.tcpo_quic_allowed), 0);
    }

    #[test]
    fn icmp_replies_are_rate_limited_and_memory_is_bounded() {
        let fb = QuicFallback::new(&cfg()).unwrap();
        let orig = udp(D, 443, &quic(QUIC_V1, 0, 1250));
        let n = (0..300).filter(|i| fb.reply(&orig, 5 * S + i * 1000).is_some()).count();
        assert_eq!(n, ICMP_PER_S as usize);
        assert!(fb.reply(&orig, 6 * S).is_some());

        let st = live();
        for i in 0..(MAX_DESTS as u32 + 100) {
            fb.refuse(C, Ipv4Addr::from(i << 8), 10 * S + i as u64, &st);
        }
        assert!(fb.dests.lock().unwrap().len() <= MAX_DESTS);
    }
}
