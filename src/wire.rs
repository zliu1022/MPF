// MPF wire protocol v3. Every datagram:
//
//   [0]      ver<<4 | type
//   [1]      flags: bit7 reserved (future encryption), bits4-6 link id,
//            bits0-3 type-specific flags
//   [2..4]   epoch (LE, sender's session epoch)
//   [4..]    type-specific body
//   [-8..]   SipHash-2-4 MAC over all preceding bytes
//
// All integers little-endian. The link id rides in every frame so the server
// learns (and re-learns after NAT rebinding) each client link's address from
// any authenticated datagram.

use crate::siphash::siphash24;

pub const WIRE_VER: u8 = 3;
pub const MAC_LEN: usize = 8;
pub const HDR_LEN: usize = 4;
pub const MAX_LINKS: usize = 8;

pub const T_HELLO: u8 = 0;
pub const T_HELLO_ACK: u8 = 1;
pub const T_PROBE: u8 = 2;
pub const T_PROBE_ACK: u8 = 3;
pub const T_DATA: u8 = 4;
pub const T_DIRECT: u8 = 5;
pub const T_ACK: u8 = 6;
pub const T_REPAIR: u8 = 7;

/// DATA flag: this is an ARQ retransmission of an earlier DATA.
pub const F_DATA_RETX: u8 = 0x01;
/// DIRECT/ACK flag: duplicate copy on the secondary link.
pub const F_DUP: u8 = 0x01;
/// ACK flag: every link entry also carries that link's newest DATA seq and
/// its age (sent only to a peer whose HELLO named FEAT_LINK_HI).
pub const F_ACK_LINK_HI: u8 = 0x02;

/// ACK flag: a second SACK bitmap follows the link entries, at a base the
/// receiver moves over the seqs above the first bitmap.
pub const F_ACK_SACK2: u8 = 0x04;

/// ACK flag: every link entry also carries the ACK sender's own send loss
/// on that link (u16 permille: what the receiver of the ACK loses there,
/// for its stats; sent only to a peer whose HELLO named FEAT_LOSS).
pub const F_ACK_LOSS: u8 = 0x08;

/// HELLO feature bit: this end parses ACKs with F_ACK_LINK_HI.
pub const FEAT_LINK_HI: u32 = 0x1;
/// HELLO feature bit: this end parses ACKs with F_ACK_SACK2.
pub const FEAT_SACK2: u32 = 0x2;
/// HELLO feature bit: this end joins a packet sent as two halves (a head
/// with the IP header, then a tail that starts with 0x01).
pub const FEAT_SPLIT: u32 = 0x4;
/// HELLO feature bit: this end parses ACKs with F_ACK_LOSS.
pub const FEAT_LOSS: u32 = 0x8;

/// DATA `gofs` value for packets outside any FEC group (oversize).
pub const GOFS_NONE: u8 = 0xff;

pub const PROTO_ID: u16 = 0x0300; // protocol revision advertised in HELLO

/// Wire bytes a DATA frame adds around the IP packet (hdr + seq + gofs + MAC).
pub const DATA_OVERHEAD: usize = HDR_LEN + 5 + MAC_LEN;
/// Wire bytes a REPAIR frame adds around its symbol.
pub const REPAIR_OVERHEAD: usize = HDR_LEN + 9 + MAC_LEN;
/// Wire bytes a DIRECT frame adds around its payload (hdr + seq + MAC).
pub const DIRECT_OVERHEAD: usize = HDR_LEN + 4 + MAC_LEN;

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Hello {
    pub peer_epoch: u16, // the epoch we believe the peer has (0 = unknown)
    pub proto: u16,
    pub feat: u32,
    pub ts: u64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct LinkRx {
    pub id: u8,
    pub pkts: u64,
    pub bytes: u64,
    /// F_ACK_LINK_HI: newest first-transmission DATA seq received on this
    /// link and how long ago it arrived (`hi_age_us` NO_HI = none yet)
    pub hi: u32,
    pub hi_age_us: u32,
    /// F_ACK_LOSS: the ACK sender's send loss on this link, permille
    pub tx_loss_pm: u16,
}

/// Receiver feedback. `cum` = lowest seq not yet received; bit i of `sack`
/// = seq cum+1+i received; `hi` = highest seq received, `hi_age_us` = how
/// long ago it arrived (`NO_HI` = no DATA received yet; `hi` is then
/// meaningless); `rx_ts` = receiver clock at build; `delivered` =
/// unique DATA payload bytes received (incl. FEC-recovered); per-link
/// cumulative DATA+REPAIR packets/bytes received (with `link_hi`, each
/// link's own newest seq too: the newest overall is nearly always on the
/// faster link, and the slower one went without RTT samples while its
/// queue grew to seconds; bench S6v).
pub const NO_HI: u32 = u32::MAX;

#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct Ack {
    pub cum: u32,
    pub sack: u64,
    pub hi: u32,
    pub hi_age_us: u32,
    pub rx_ts: u64,
    pub delivered: u64,
    pub n: usize,
    pub links: [LinkRx; MAX_LINKS],
    pub link_hi: bool,
    /// F_ACK_LOSS: the link entries carry `tx_loss_pm`
    pub loss: bool,
    /// F_ACK_SACK2: bit i of `sack2` = seq `sack2_base` + i received. The
    /// first bitmap covers only the 64 seqs above cum, a few percent of a
    /// long fat path's flight: losses past it stayed hidden from ARQ until
    /// cum crawled up to them, ~64 seqs a round trip, and the receiver gave
    /// most of them up on high-loss links (bench S6u).
    pub sack2: Option<(u32, u64)>,
}

#[derive(Debug)]
pub enum Msg<'a> {
    Hello(Hello),
    HelloAck(Hello),
    Probe { seq: u32, ts: u64 },
    ProbeAck { seq: u32, ts: u64 },
    Data { seq: u32, gofs: u8, payload: &'a [u8] },
    Direct { seq: u32, payload: &'a [u8] },
    Ack(Ack),
    Repair { first: u32, k: u8, t: u16, esi: u16, payload: &'a [u8] },
}

#[derive(Debug)]
pub struct Parsed<'a> {
    pub epoch: u16,
    pub link: u8,
    pub flags: u8, // type-specific bits0-3
    pub msg: Msg<'a>,
}

fn put_hdr(out: &mut Vec<u8>, ty: u8, link: u8, flags: u8, epoch: u16) {
    out.clear();
    out.push((WIRE_VER << 4) | ty);
    out.push(((link & 0x07) << 4) | (flags & 0x0f));
    out.extend_from_slice(&epoch.to_le_bytes());
}

fn seal(out: &mut Vec<u8>, key: &[u8; 16]) {
    let mac = siphash24(key, out);
    out.extend_from_slice(&mac.to_le_bytes());
}

pub fn build_hello(out: &mut Vec<u8>, key: &[u8; 16], epoch: u16, link: u8, h: &Hello, ack: bool) {
    put_hdr(out, if ack { T_HELLO_ACK } else { T_HELLO }, link, 0, epoch);
    out.extend_from_slice(&h.peer_epoch.to_le_bytes());
    out.extend_from_slice(&h.proto.to_le_bytes());
    out.extend_from_slice(&h.feat.to_le_bytes());
    out.extend_from_slice(&h.ts.to_le_bytes());
    seal(out, key);
}

pub fn build_probe(out: &mut Vec<u8>, key: &[u8; 16], epoch: u16, link: u8, seq: u32, ts: u64, ack: bool) {
    put_hdr(out, if ack { T_PROBE_ACK } else { T_PROBE }, link, 0, epoch);
    out.extend_from_slice(&seq.to_le_bytes());
    out.extend_from_slice(&ts.to_le_bytes());
    seal(out, key);
}

pub fn build_data(out: &mut Vec<u8>, key: &[u8; 16], epoch: u16, link: u8, flags: u8, seq: u32, gofs: u8, payload: &[u8]) {
    put_hdr(out, T_DATA, link, flags, epoch);
    out.extend_from_slice(&seq.to_le_bytes());
    out.push(gofs);
    out.extend_from_slice(payload);
    seal(out, key);
}

pub fn build_direct(out: &mut Vec<u8>, key: &[u8; 16], epoch: u16, link: u8, flags: u8, seq: u32, payload: &[u8]) {
    put_hdr(out, T_DIRECT, link, flags, epoch);
    out.extend_from_slice(&seq.to_le_bytes());
    out.extend_from_slice(payload);
    seal(out, key);
}

pub fn build_ack(out: &mut Vec<u8>, key: &[u8; 16], epoch: u16, link: u8, flags: u8, a: &Ack) {
    let flags = flags | if a.link_hi { F_ACK_LINK_HI } else { 0 } | if a.sack2.is_some() { F_ACK_SACK2 } else { 0 } | if a.loss { F_ACK_LOSS } else { 0 };
    put_hdr(out, T_ACK, link, flags, epoch);
    out.extend_from_slice(&a.cum.to_le_bytes());
    out.extend_from_slice(&a.sack.to_le_bytes());
    out.extend_from_slice(&a.hi.to_le_bytes());
    out.extend_from_slice(&a.hi_age_us.to_le_bytes());
    out.extend_from_slice(&a.rx_ts.to_le_bytes());
    out.extend_from_slice(&a.delivered.to_le_bytes());
    out.push(a.n as u8);
    for l in &a.links[..a.n] {
        out.push(l.id);
        out.extend_from_slice(&l.pkts.to_le_bytes());
        out.extend_from_slice(&l.bytes.to_le_bytes());
        if a.link_hi {
            out.extend_from_slice(&l.hi.to_le_bytes());
            out.extend_from_slice(&l.hi_age_us.to_le_bytes());
        }
        if a.loss {
            out.extend_from_slice(&l.tx_loss_pm.to_le_bytes());
        }
    }
    if let Some((base, bits)) = a.sack2 {
        out.extend_from_slice(&base.to_le_bytes());
        out.extend_from_slice(&bits.to_le_bytes());
    }
    seal(out, key);
}

#[allow(clippy::too_many_arguments)]
pub fn build_repair(out: &mut Vec<u8>, key: &[u8; 16], epoch: u16, link: u8, first: u32, k: u8, t: u16, esi: u16, sym: &[u8]) {
    put_hdr(out, T_REPAIR, link, 0, epoch);
    out.extend_from_slice(&first.to_le_bytes());
    out.push(k);
    out.extend_from_slice(&t.to_le_bytes());
    out.extend_from_slice(&esi.to_le_bytes());
    out.extend_from_slice(sym);
    seal(out, key);
}

fn rd_u16(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes(b[off..off + 2].try_into().unwrap())
}
fn rd_u32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(b[off..off + 4].try_into().unwrap())
}
fn rd_u64(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(b[off..off + 8].try_into().unwrap())
}

const ACK_FIXED: usize = 4 + 8 + 4 + 4 + 8 + 8 + 1;
const ACK_PER_LINK: usize = 1 + 8 + 8;
const ACK_LINK_HI: usize = 4 + 4;
const ACK_SACK2: usize = 4 + 8;

/// Parse + authenticate one datagram. Returns None on any malformed,
/// wrong-version, or MAC-failed input (caller counts drops).
pub fn parse<'a>(key: &[u8; 16], buf: &'a [u8]) -> Option<Parsed<'a>> {
    if buf.len() < HDR_LEN + MAC_LEN {
        return None;
    }
    if buf[0] >> 4 != WIRE_VER {
        return None;
    }
    let body_end = buf.len() - MAC_LEN;
    let mac = rd_u64(buf, body_end);
    if siphash24(key, &buf[..body_end]) != mac {
        return None;
    }
    let ty = buf[0] & 0x0f;
    let link = (buf[1] >> 4) & 0x07;
    let flags = buf[1] & 0x0f;
    let epoch = rd_u16(buf, 2);
    let b = &buf[HDR_LEN..body_end];

    let msg = match ty {
        T_HELLO | T_HELLO_ACK => {
            if b.len() != 16 {
                return None;
            }
            let h = Hello { peer_epoch: rd_u16(b, 0), proto: rd_u16(b, 2), feat: rd_u32(b, 4), ts: rd_u64(b, 8) };
            if ty == T_HELLO {
                Msg::Hello(h)
            } else {
                Msg::HelloAck(h)
            }
        }
        T_PROBE | T_PROBE_ACK => {
            if b.len() != 12 {
                return None;
            }
            let (seq, ts) = (rd_u32(b, 0), rd_u64(b, 4));
            if ty == T_PROBE {
                Msg::Probe { seq, ts }
            } else {
                Msg::ProbeAck { seq, ts }
            }
        }
        T_DATA => {
            if b.len() < 5 {
                return None;
            }
            Msg::Data { seq: rd_u32(b, 0), gofs: b[4], payload: &b[5..] }
        }
        T_DIRECT => {
            if b.len() < 4 {
                return None;
            }
            Msg::Direct { seq: rd_u32(b, 0), payload: &b[4..] }
        }
        T_ACK => {
            if b.len() < ACK_FIXED {
                return None;
            }
            let n = b[ACK_FIXED - 1] as usize;
            let link_hi = flags & F_ACK_LINK_HI != 0;
            let loss = flags & F_ACK_LOSS != 0;
            let per = ACK_PER_LINK + if link_hi { ACK_LINK_HI } else { 0 } + if loss { 2 } else { 0 };
            let s2 = flags & F_ACK_SACK2 != 0;
            if n > MAX_LINKS || b.len() != ACK_FIXED + per * n + if s2 { ACK_SACK2 } else { 0 } {
                return None;
            }
            let mut a = Ack {
                cum: rd_u32(b, 0),
                sack: rd_u64(b, 4),
                hi: rd_u32(b, 12),
                hi_age_us: rd_u32(b, 16),
                rx_ts: rd_u64(b, 20),
                delivered: rd_u64(b, 28),
                n,
                link_hi,
                loss,
                ..Default::default()
            };
            for i in 0..n {
                let o = ACK_FIXED + per * i;
                a.links[i] = LinkRx { id: b[o], pkts: rd_u64(b, o + 1), bytes: rd_u64(b, o + 9), ..Default::default() };
                if link_hi {
                    a.links[i].hi = rd_u32(b, o + 17);
                    a.links[i].hi_age_us = rd_u32(b, o + 21);
                }
                if loss {
                    a.links[i].tx_loss_pm = rd_u16(b, o + ACK_PER_LINK + if link_hi { ACK_LINK_HI } else { 0 });
                }
            }
            if s2 {
                let o = ACK_FIXED + per * n;
                a.sack2 = Some((rd_u32(b, o), rd_u64(b, o + 4)));
            }
            Msg::Ack(a)
        }
        T_REPAIR => {
            if b.len() < 9 {
                return None;
            }
            let t = rd_u16(b, 5);
            if b.len() != 9 + t as usize || b[4] == 0 {
                return None;
            }
            Msg::Repair { first: rd_u32(b, 0), k: b[4], t, esi: rd_u16(b, 7), payload: &b[9..] }
        }
        _ => return None,
    };
    Some(Parsed { epoch, link, flags, msg })
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: [u8; 16] = *b"0123456789abcdef";

    #[test]
    fn roundtrip_all_types() {
        let mut buf = Vec::new();

        let h = Hello { peer_epoch: 7, proto: PROTO_ID, feat: 3, ts: 42 };
        build_hello(&mut buf, &KEY, 100, 2, &h, false);
        match parse(&KEY, &buf).unwrap() {
            Parsed { epoch: 100, link: 2, msg: Msg::Hello(g), .. } => assert_eq!(g, h),
            o => panic!("{o:?}"),
        }
        build_hello(&mut buf, &KEY, 100, 2, &h, true);
        assert!(matches!(parse(&KEY, &buf).unwrap().msg, Msg::HelloAck(_)));

        build_probe(&mut buf, &KEY, 5, 1, 99, 123456, false);
        match parse(&KEY, &buf).unwrap() {
            Parsed { link: 1, msg: Msg::Probe { seq: 99, ts: 123456 }, .. } => {}
            o => panic!("{o:?}"),
        }
        build_probe(&mut buf, &KEY, 5, 1, 99, 123456, true);
        assert!(matches!(parse(&KEY, &buf).unwrap().msg, Msg::ProbeAck { seq: 99, ts: 123456 }));

        let payload = [0xAAu8; 1300];
        build_data(&mut buf, &KEY, 5, 7, F_DATA_RETX, 12345, 30, &payload);
        assert_eq!(buf.len(), payload.len() + DATA_OVERHEAD);
        match parse(&KEY, &buf).unwrap() {
            Parsed { link: 7, flags: F_DATA_RETX, msg: Msg::Data { seq: 12345, gofs: 30, payload: p }, .. } => {
                assert_eq!(p, &payload)
            }
            o => panic!("{o:?}"),
        }

        build_direct(&mut buf, &KEY, 5, 0, F_DUP, 424242, b"ip packet bytes");
        assert_eq!(buf.len(), 15 + DIRECT_OVERHEAD);
        match parse(&KEY, &buf).unwrap() {
            Parsed { flags: F_DUP, msg: Msg::Direct { seq: 424242, payload: b"ip packet bytes" }, .. } => {}
            o => panic!("{o:?}"),
        }

        let mut a = Ack { cum: 10, sack: 0b1011, hi: 14, hi_age_us: 300, rx_ts: 9_000_000, delivered: 77, n: 2, ..Default::default() };
        a.links[0] = LinkRx { id: 0, pkts: 11, bytes: 12_000, ..Default::default() };
        a.links[1] = LinkRx { id: 3, pkts: 5, bytes: 6_000, ..Default::default() };
        build_ack(&mut buf, &KEY, 5, 3, 0, &a);
        match parse(&KEY, &buf).unwrap().msg {
            Msg::Ack(g) => assert_eq!(g, a),
            o => panic!("{o:?}"),
        }
        a.link_hi = true;
        a.links[0].hi = 13;
        a.links[0].hi_age_us = 2_000;
        a.links[1].hi = 14;
        a.links[1].hi_age_us = NO_HI;
        build_ack(&mut buf, &KEY, 5, 3, F_DUP, &a);
        match parse(&KEY, &buf).unwrap() {
            Parsed { flags, msg: Msg::Ack(g), .. } => {
                assert_eq!(flags, F_DUP | F_ACK_LINK_HI);
                assert_eq!(g, a)
            }
            o => panic!("{o:?}"),
        }
        a.sack2 = Some((900, 0xF0F0_0000_FFFF_0001));
        build_ack(&mut buf, &KEY, 5, 3, 0, &a);
        match parse(&KEY, &buf).unwrap() {
            Parsed { flags, msg: Msg::Ack(g), .. } => {
                assert_eq!(flags, F_ACK_LINK_HI | F_ACK_SACK2);
                assert_eq!(g, a)
            }
            o => panic!("{o:?}"),
        }
        a.link_hi = false;
        build_ack(&mut buf, &KEY, 5, 3, 0, &a);
        match parse(&KEY, &buf).unwrap().msg {
            Msg::Ack(g) => assert_eq!(g.sack2, a.sack2),
            o => panic!("{o:?}"),
        }
        // F_ACK_LOSS: each link entry carries the sender's send loss, with
        // and without the per-link newest
        for hi in [false, true] {
            a.link_hi = hi;
            a.loss = true;
            // per-link newest only travels with F_ACK_LINK_HI
            (a.links[0].hi, a.links[0].hi_age_us) = if hi { (13, 2_000) } else { (0, 0) };
            (a.links[1].hi, a.links[1].hi_age_us) = if hi { (14, NO_HI) } else { (0, 0) };
            a.links[0].tx_loss_pm = 153;
            a.links[1].tx_loss_pm = 1000;
            build_ack(&mut buf, &KEY, 5, 3, 0, &a);
            match parse(&KEY, &buf).unwrap() {
                Parsed { flags, msg: Msg::Ack(g), .. } => {
                    assert_eq!(flags & F_ACK_LOSS, F_ACK_LOSS);
                    assert_eq!(g, a)
                }
                o => panic!("{o:?}"),
            }
        }
        a.loss = false;
        a.links[0].tx_loss_pm = 0;
        a.links[1].tx_loss_pm = 0;

        let sym = [0x55u8; 1360];
        build_repair(&mut buf, &KEY, 5, 0, 1000, 32, 1360, 40, &sym);
        assert_eq!(buf.len(), sym.len() + REPAIR_OVERHEAD);
        match parse(&KEY, &buf).unwrap().msg {
            Msg::Repair { first: 1000, k: 32, t: 1360, esi: 40, payload } => assert_eq!(payload, &sym),
            o => panic!("{o:?}"),
        }
    }

    #[test]
    fn rejects_tamper_and_wrong_key() {
        let mut buf = Vec::new();
        build_direct(&mut buf, &KEY, 5, 0, 0, 1, b"x");
        assert!(parse(&KEY, &buf).is_some());

        let mut bad = buf.clone();
        bad[6] ^= 1;
        assert!(parse(&KEY, &bad).is_none());

        let k2 = *b"deadbeefdeadbeef";
        assert!(parse(&k2, &buf).is_none());

        // truncations must never panic
        for l in 0..buf.len() {
            let _ = parse(&KEY, &buf[..l]);
        }
        // repair with a length that disagrees with t is rejected
        build_repair(&mut buf, &KEY, 5, 0, 1, 4, 16, 4, &[0u8; 15]);
        assert!(parse(&KEY, &buf).is_none());
    }
}
