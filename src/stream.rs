// TCP offload, stream mode (tcp_offload_mode=stream). The long haul of an
// offloaded connection is no longer a kernel TCP connection but a reliable
// byte stream of our own: each connection is a stream whose bytes travel as
// stream records in ordinary DATA frames (payload byte 0 = 0x00, which no
// IPv4/IPv6 packet has). The per-link controllers set the rate and FEC/ARQ
// repair the loss; nothing here backs off on loss.
//
//   client  the offload accept loop hands over each intercepted connection
//           (Streams::open): OPEN -> OPEN_OK | OPEN_FAIL, then DATA/ACK both
//           ways, FIN for a half-close, RST for a reset. ACK records ride
//           DIRECT frames (unpaced, no ARQ) as pure TCP ACKs do; every
//           other record rides a DATA frame.
//   server  OPEN -> connect the original destination (the destination ACL
//           as in kernel mode) -> OPEN_OK | OPEN_FAIL.
//   both    one I/O thread owns every stream: the local sockets are
//           non-blocking in poll(2) (a server's connects too), records from
//           the engine's delivery thread arrive through a channel, and the
//           thread runs the OPEN/FIN/RST and fallback-retransmit timers. No
//           engine thread ever blocks on a socket.
//
// Flow control: per stream, the receiver's window (`win_end` in its ACKs:
// it holds at most one window beyond what it has written to its socket);
// per tunnel, the engine's stream queue (a socket is read only while the
// queue has room, so a full tunnel pushes back into the sender's TCP
// window); per process, tcp_offload_mem over every stream buffer.
//
// The codec, the two stream halves and the I/O core are portable: unit tests
// and the bench (S2s) run them on the Mac over loopback sockets.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddrV4, TcpStream};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::mpsc::{channel, sync_channel, Receiver, Sender, SyncSender};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use crate::cfg::{Config, Role};
use crate::engine::{Shared, StreamSink};
use crate::offload::{peer_fin_not_reset, set_linger0, Acl, ST_DENY, ST_FULL, ST_OK, ST_REFUSED, ST_UNREACH};
use crate::stats::Stats;
use crate::util::mono_us;
use crate::{log_debug, log_info, log_warn};

// --------------------------------------------------------------- records ---

pub const MARKER: u8 = 0x00;
pub const T_OPEN: u8 = 1;
pub const T_OPEN_OK: u8 = 2;
pub const T_OPEN_FAIL: u8 = 3;
pub const T_DATA: u8 = 4;
pub const T_ACK: u8 = 5;
pub const T_FIN: u8 = 6;
pub const T_RST: u8 = 7;

/// marker + type + stream id
pub const REC_HDR: usize = 6;
/// A DATA record ahead of its bytes: REC_HDR + offset.
pub const DATA_HDR: usize = REC_HDR + 8;

// RST reasons
pub const RST_ACK: u8 = 0; // acknowledges the peer's RST; never answered
pub const RST_LOCAL: u8 = 1; // the local socket failed or was reset
pub const RST_TIMEOUT: u8 = 2; // OPEN unanswered: the client gave up
pub const RST_UNKNOWN: u8 = 3; // no such stream here
pub const RST_EXIT: u8 = 4; // the process is going down
pub const RST_PROTO: u8 = 5; // a record broke the protocol

/// One stream record (big endian): marker[1]=0 type[1] stream[4], then
///   OPEN       dst ip[4] port[2], src ip[4] port[2] (logging only), win[4]
///   OPEN_OK    status[1] (0), win[4]
///   OPEN_FAIL  status[1] (kernel-mode codes 1..5), win[4] (0)
///   DATA       offset[8] bytes...
///   ACK        cum[8] win_end[8]
///   FIN        offset[8] (the stream's total length)
///   RST        reason[1]
/// `cum` counts the bytes written to the local socket; once the peer's FIN
/// has been passed on (shutdown(SHUT_WR)) it is the FIN offset + 1, which
/// is how a FIN is acknowledged. `win_end` = the highest offset (exclusive)
/// the receiver accepts; it never decreases.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Rec<'a> {
    Open { id: u32, dst: SocketAddrV4, src: SocketAddrV4, win: u32 },
    OpenOk { id: u32, win: u32 },
    OpenFail { id: u32, status: u8 },
    Data { id: u32, off: u64, data: &'a [u8] },
    /// `sack`: up to SACK_MAX (start, end) pairs, u64 big-endian, of
    /// ranges held past `cum`; empty without a hole
    Ack { id: u32, cum: u64, win_end: u64, sack: &'a [u8] },
    Fin { id: u32, off: u64 },
    Rst { id: u32, reason: u8 },
}

impl<'a> Rec<'a> {
    pub fn id(&self) -> u32 {
        match *self {
            Rec::Open { id, .. }
            | Rec::OpenOk { id, .. }
            | Rec::OpenFail { id, .. }
            | Rec::Data { id, .. }
            | Rec::Ack { id, .. }
            | Rec::Fin { id, .. }
            | Rec::Rst { id, .. } => id,
        }
    }

    /// Data records queue behind the control records.
    pub fn is_ctrl(&self) -> bool {
        !matches!(self, Rec::Data { .. })
    }

    pub fn encode(&self) -> Vec<u8> {
        let (ty, n) = match self {
            Rec::Open { .. } => (T_OPEN, 16),
            Rec::OpenOk { .. } => (T_OPEN_OK, 5),
            Rec::OpenFail { .. } => (T_OPEN_FAIL, 5),
            Rec::Data { data, .. } => (T_DATA, 8 + data.len()),
            Rec::Ack { sack, .. } => (T_ACK, 16 + sack.len()),
            Rec::Fin { .. } => (T_FIN, 8),
            Rec::Rst { .. } => (T_RST, 1),
        };
        let mut b = Vec::with_capacity(REC_HDR + n);
        b.push(MARKER);
        b.push(ty);
        b.extend_from_slice(&self.id().to_be_bytes());
        let v4 = |b: &mut Vec<u8>, a: &SocketAddrV4| {
            b.extend_from_slice(&a.ip().octets());
            b.extend_from_slice(&a.port().to_be_bytes());
        };
        match self {
            Rec::Open { dst, src, win, .. } => {
                v4(&mut b, dst);
                v4(&mut b, src);
                b.extend_from_slice(&win.to_be_bytes());
            }
            Rec::OpenOk { win, .. } => {
                b.push(ST_OK);
                b.extend_from_slice(&win.to_be_bytes());
            }
            Rec::OpenFail { status, .. } => {
                b.push(*status);
                b.extend_from_slice(&0u32.to_be_bytes());
            }
            Rec::Data { off, data, .. } => {
                b.extend_from_slice(&off.to_be_bytes());
                b.extend_from_slice(data);
            }
            Rec::Ack { cum, win_end, sack, .. } => {
                b.extend_from_slice(&cum.to_be_bytes());
                b.extend_from_slice(&win_end.to_be_bytes());
                b.extend_from_slice(sack);
            }
            Rec::Fin { off, .. } => b.extend_from_slice(&off.to_be_bytes()),
            Rec::Rst { reason, .. } => b.push(*reason),
        }
        b
    }

    /// None for anything malformed: wrong marker, unknown type, a length
    /// that does not match the type, an empty DATA record, an OPEN_OK that
    /// does not say OK.
    pub fn decode(b: &'a [u8]) -> Option<Rec<'a>> {
        if b.len() < REC_HDR || b[0] != MARKER {
            return None;
        }
        let id = u32::from_be_bytes(b[2..6].try_into().unwrap());
        let x = &b[REC_HDR..];
        let u32at = |o: usize| u32::from_be_bytes(x[o..o + 4].try_into().unwrap());
        let u64at = |o: usize| u64::from_be_bytes(x[o..o + 8].try_into().unwrap());
        let v4 = |o: usize| SocketAddrV4::new(Ipv4Addr::new(x[o], x[o + 1], x[o + 2], x[o + 3]), u16::from_be_bytes([x[o + 4], x[o + 5]]));
        Some(match (b[1], x.len()) {
            (T_OPEN, 16) => Rec::Open { id, dst: v4(0), src: v4(6), win: u32at(12) },
            (T_OPEN_OK, 5) if x[0] == ST_OK => Rec::OpenOk { id, win: u32at(1) },
            (T_OPEN_FAIL, 5) if x[0] != ST_OK => Rec::OpenFail { id, status: x[0] },
            (T_DATA, n) if n > 8 => Rec::Data { id, off: u64at(0), data: &x[8..] },
            (T_ACK, n) if n >= 16 && (n - 16) % 16 == 0 && n - 16 <= 16 * SACK_MAX => Rec::Ack { id, cum: u64at(0), win_end: u64at(8), sack: &x[16..] },
            (T_FIN, 8) => Rec::Fin { id, off: u64at(0) },
            (T_RST, 1) => Rec::Rst { id, reason: x[0] },
            _ => return None,
        })
    }
}

// ------------------------------------------------------- stream halves ---

const ACK_BYTES: u64 = 32 << 10; // ACK after this much written in order ...
const ACK_US: u64 = 20_000; // ... or this long after the last, if anything changed
const RTO_MAX_US: u64 = 8_000_000;
const RETX_MAX: usize = 64 << 10; // one fallback retransmission, from cum
const DUP_ACKS: u32 = 5; // duplicate ACKs (~100 ms of a hole) that start a fast retransmission
// ranges an ACK reports past a hole at `cum`: the sender re-sends the gaps
// between them, so this bounds the holes recovered per round trip. A
// startup overshoot into a policer drops every other record (bench S2x:
// ~1500 holes per direction); at 16 the streams sat at ~8 Mbps for 6 s, at
// 64 (1 KiB of ranges, one frame) they were back after 1 s
pub const SACK_MAX: usize = 64;
const SACK_RETX_MAX: usize = 512 << 10; // bytes one ACK's holes may re-send

/// SACK pairs as an ACK record carries them.
pub fn sack_bytes(r: &[(u64, u64)]) -> Vec<u8> {
    r.iter().flat_map(|&(a, b)| a.to_be_bytes().into_iter().chain(b.to_be_bytes())).collect()
}

pub fn sack_pairs(b: &[u8]) -> Vec<(u64, u64)> {
    b.chunks_exact(16).map(|c| (u64::from_be_bytes(c[..8].try_into().unwrap()), u64::from_be_bytes(c[8..].try_into().unwrap()))).collect()
}
const DUP_ANSWER_US: u64 = 100_000; // duplicate records draw an ACK at most this often
const READ_RECS: usize = 12; // records' worth per stream and pass while filling the queue
/// Client: what a stream may send before OPEN_OK tells the server's window
/// (the request's first bytes go with the OPEN so short connections do not
/// wait an extra RTT for OPEN_OK before their TLS ClientHello leaves).
const EARLY_WIN: u64 = 64 << 10;
const CLOSED_TTL_US: u64 = 60_000_000; // a finished stream's id is remembered this long
const CLOSED_MAX: usize = 65536;

/// The sending half: bytes read from the local socket, kept until the peer
/// has written them out (its `cum`), and the peer's window.
struct TxSide {
    next: u64,         // offset of the next byte read from the socket
    una: u64,          // the peer's cum, capped at `next`
    win_end: u64,      // the peer accepts offsets below this
    buf: VecDeque<u8>, // [una, next)
    fin: Option<u64>,  // our total length, once the socket read EOF
    fin_acked: bool,
    rto: u64,          // current fallback timeout; 0 = the base
    progress_us: u64,  // cum last moved (or the first byte after idle went out)
    dups: u32,         // ACKs since then that moved nothing while bytes were outstanding
    fast_una: u64,     // `una` of the last fast or fallback retransmission (u64::MAX: none)
    sack_sent: BTreeMap<u64, (u64, u64)>, // hole start -> (end, when re-sent) by SACK recovery
}

impl TxSide {
    fn new(win_end: u64) -> TxSide {
        TxSide { next: 0, una: 0, win_end, buf: VecDeque::new(), fin: None, fin_acked: false, rto: 0, progress_us: 0, dups: 0, fast_una: u64::MAX, sack_sent: BTreeMap::new() }
    }

    /// Bytes or the FIN still unacknowledged.
    fn outstanding(&self) -> bool {
        self.una < self.next || (self.fin.is_some() && !self.fin_acked)
    }

    /// How much the socket may still be read for: the peer's window less
    /// what is in flight. 0 once the socket hit EOF.
    fn room(&self) -> u64 {
        if self.fin.is_some() {
            0
        } else {
            self.win_end.saturating_sub(self.next)
        }
    }

    /// Bytes just read, to leave the queue at `out` (now + the queue's
    /// drain time); returns their offset.
    fn push(&mut self, data: &[u8], out: u64) -> u64 {
        if !self.outstanding() {
            self.progress_us = out; // the timer starts with the first byte after idle
        }
        let off = self.next;
        self.buf.extend(data);
        self.next += data.len() as u64;
        off
    }

    /// The socket read EOF; returns the FIN offset.
    fn set_fin(&mut self, out: u64) -> u64 {
        if !self.outstanding() {
            self.progress_us = out;
        }
        self.fin = Some(self.next);
        self.next
    }

    /// Apply the peer's ACK; true if it moved `cum` or acknowledged the FIN.
    /// One that moves nothing - not `cum`, not the window - while bytes are
    /// outstanding is a duplicate: the receiver holds bytes past a hole.
    fn on_ack(&mut self, cum: u64, win_end: u64, now: u64) -> bool {
        if cum == self.una && win_end <= self.win_end && self.una < self.next {
            self.dups += 1;
        }
        self.win_end = self.win_end.max(win_end);
        let mut moved = false;
        let c = cum.min(self.next);
        if c > self.una {
            self.buf.drain(..(c - self.una) as usize);
            self.una = c;
            moved = true;
            if self.buf.capacity() > 4 * self.buf.len().max(64 << 10) {
                self.buf.shrink_to(2 * self.buf.len().max(64 << 10));
            }
        }
        if let Some(f) = self.fin {
            if cum > f && !self.fin_acked {
                self.fin_acked = true;
                moved = true;
            }
        }
        if moved {
            self.rto = 0;
            self.progress_us = now;
            self.dups = 0;
        }
        moved
    }

    /// Fast retransmission: DUP_ACKS duplicate ACKs say the receiver holds
    /// bytes past a hole at `cum` - records the data plane gave up on (its
    /// retention overflowed, or the receiver stopped waiting). Up to `max`
    /// bytes from `cum` go again at once, once per `cum`; the fallback timer
    /// stays armed behind it.
    fn fast(&mut self, max: usize) -> Option<(u64, Vec<u8>)> {
        if self.dups < DUP_ACKS || self.fast_una == self.una || self.una >= self.next {
            return None;
        }
        self.fast_una = self.una;
        self.dups = 0;
        let n = self.buf.len().min(max);
        Some((self.una, self.buf.range(..n).copied().collect()))
    }

    /// SACK recovery: the receiver holds `blocks` past `cum`, so every gap
    /// below the last block is lost (the data plane gave up on it) and goes
    /// again now, each at most once per `guard` us, up to `max` bytes.
    /// Dup-ACK fast retransmission re-sent 12 records once per `cum` and the
    /// fallback 64 KB per doubling timeout: a large startup overshoot losing
    /// hundreds of records could otherwise stall streams.
    fn sack_holes(&mut self, blocks: &[(u64, u64)], now: u64, guard: u64, max: usize) -> Vec<(u64, Vec<u8>)> {
        let una = self.una;
        self.sack_sent = self.sack_sent.split_off(&una);
        let mut out = Vec::new();
        let mut budget = max;
        let mut cur = una;
        for &(a, b) in blocks {
            let (a, b) = (a.clamp(una, self.next), b.clamp(una, self.next));
            if a > cur && budget > 0 {
                let recent = self.sack_sent.range(..a).rev().take_while(|(_, &(e, _))| e > cur).any(|(_, &(_, t))| now < t + guard);
                if !recent {
                    let n = ((a - cur) as usize).min(budget);
                    let o = (cur - una) as usize;
                    out.push((cur, self.buf.range(o..o + n).copied().collect()));
                    self.sack_sent.insert(cur, (cur + n as u64, now));
                    budget -= n;
                }
            }
            cur = cur.max(b);
        }
        if !out.is_empty() {
            self.fast_una = una; // the duplicates of these holes are no news
            self.dups = 0;
        }
        out
    }

    /// The fallback timer: `cum` has not moved for the timeout while bytes or
    /// the FIN are unacknowledged. Then up to RETX_MAX bytes from `cum` go
    /// again (plus the FIN if they reach it) and the timeout doubles, up to
    /// RTO_MAX_US. Returns (offset, bytes, with the FIN).
    fn retx(&mut self, now: u64, base: u64) -> Option<(u64, Vec<u8>, bool)> {
        let rto = if self.rto == 0 { base } else { self.rto };
        if !self.outstanding() || now < self.progress_us + rto {
            return None;
        }
        self.rto = (2 * rto).min(RTO_MAX_US.max(base));
        self.progress_us = now;
        self.fast_una = self.una; // its duplicates are no news
        self.dups = 0;
        let n = self.buf.len().min(RETX_MAX);
        let data: Vec<u8> = self.buf.range(..n).copied().collect();
        let fin = self.fin.is_some_and(|f| !self.fin_acked && self.una + n as u64 == f);
        Some((self.una, data, fin))
    }
}

#[derive(Debug, PartialEq, Eq)]
enum RxVerdict {
    New(usize),  // bytes that were new
    Dup,         // nothing new: answer with an ACK at once
    OutOfWindow, // past what we advertised: the peer is broken, drop it
    PastFin,     // bytes past the FIN offset (or a FIN below received bytes)
}

/// The receiving half: records reordered by offset and held until the
/// local socket takes them. Holds at most one window beyond `cum`.
struct RxSide {
    cum: u64,                     // bytes written to the local socket
    segs: BTreeMap<u64, Vec<u8>>, // received, not yet written; disjoint, all >= cum
    held: usize,
    hi: u64,          // highest offset received (exclusive)
    adv_end: u64,     // highest win_end advertised (never decreases)
    fin: Option<u64>, // the peer's total length
}

impl RxSide {
    fn new(win: u64) -> RxSide {
        RxSide { cum: 0, segs: BTreeMap::new(), held: 0, hi: 0, adv_end: win, fin: None }
    }

    fn on_data(&mut self, off: u64, data: &[u8]) -> RxVerdict {
        let Some(end) = off.checked_add(data.len() as u64) else {
            return RxVerdict::OutOfWindow;
        };
        if end > self.adv_end {
            return RxVerdict::OutOfWindow;
        }
        if self.fin.is_some_and(|f| end > f) {
            return RxVerdict::PastFin;
        }
        let mut new = 0;
        let mut o = off.max(self.cum);
        while o < end {
            // skip what a held segment already covers
            if let Some((&s, v)) = self.segs.range(..=o).next_back() {
                if s + v.len() as u64 > o {
                    o = s + v.len() as u64;
                    continue;
                }
            }
            let next = self.segs.range(o..).next().map_or(u64::MAX, |(&s, _)| s);
            let e = end.min(next);
            self.segs.insert(o, data[(o - off) as usize..(e - off) as usize].to_vec());
            new += (e - o) as usize;
            o = e;
        }
        self.hi = self.hi.max(end);
        if new == 0 {
            return RxVerdict::Dup;
        }
        self.held += new;
        RxVerdict::New(new)
    }

    /// The peer's FIN at `off`: false if it contradicts what we have.
    fn on_fin(&mut self, off: u64) -> bool {
        match self.fin {
            Some(f) => f == off,
            None if off < self.hi || off > self.adv_end => false,
            None => {
                self.fin = Some(off);
                true
            }
        }
    }

    /// The bytes that can be written now (at `cum`).
    fn front(&self) -> Option<&[u8]> {
        self.segs.first_key_value().filter(|(&s, _)| s == self.cum).map(|(_, v)| v.as_slice())
    }

    /// `n` bytes of `front()` were written.
    fn consumed(&mut self, n: usize) {
        let Some(mut e) = self.segs.first_entry() else {
            return;
        };
        let v = e.get_mut();
        if n >= v.len() {
            e.remove();
        } else {
            let rest = v.split_off(n);
            e.remove();
            self.segs.insert(self.cum + n as u64, rest);
        }
        self.cum += n as u64;
        self.held -= n;
    }

    /// Up to `max` ranges held past `cum` (adjacent segments merged): the
    /// SACK of an ACK.
    fn sack(&self, max: usize) -> Vec<(u64, u64)> {
        let mut out: Vec<(u64, u64)> = Vec::new();
        for (&a, v) in &self.segs {
            let b = a + v.len() as u64;
            if let Some(l) = out.last_mut().filter(|l| l.1 == a) {
                l.1 = b;
            } else if out.len() == max {
                break;
            } else {
                out.push((a, b));
            }
        }
        out
    }

    /// Bytes held past a hole at `cum` (what duplicate ACKs report).
    fn hole(&self) -> bool {
        self.held > 0 && self.front().is_none()
    }

    /// Everything up to the FIN is written.
    fn all_written(&self) -> bool {
        self.fin == Some(self.cum)
    }

    /// Our window end, grown to `cum + avail` (never shrinks).
    fn advertise(&mut self, avail: u64) -> u64 {
        self.adv_end = self.adv_end.max(self.cum + avail);
        self.adv_end
    }

    /// `cum` as ACKed: + 1 once the FIN has been passed on.
    fn ack_cum(&self, shut: bool) -> u64 {
        if shut {
            self.cum + 1
        } else {
            self.cum
        }
    }
}

// ----------------------------------------------------------- the wire ---

/// Where the stream layer's records go: the engine (impl below) or a test
/// harness.
pub trait Wire: Send + Sync {
    /// Queue a record for the peer; never dropped.
    fn push(&self, rec: Vec<u8>, ctrl: bool);
    /// Queue re-sent data records ahead of the new ones, in order.
    fn push_front(&self, recs: Vec<Vec<u8>>) {
        for r in recs {
            self.push(r, false);
        }
    }
    /// Send an ACK record: unreliable and unpaced, like a pure TCP ACK.
    fn push_ack(&self, rec: Vec<u8>) {
        self.push(rec, true);
    }
    /// Bytes of data records the queue can still take (when short, the
    /// stream layer is woken once it has drained).
    fn space(&self) -> usize;
    /// Largest alive-path RTT, for the fallback timer and the SACK re-send guard.
    fn rtt_us(&self) -> u64;
    /// How long a record queued now waits before it is sent.
    fn queue_us(&self) -> u64 {
        0
    }
    fn stats(&self) -> &Stats;
}

impl Wire for Shared {
    fn push(&self, rec: Vec<u8>, ctrl: bool) {
        self.stream_push(rec, ctrl)
    }
    fn push_front(&self, recs: Vec<Vec<u8>>) {
        self.stream_push_front(recs)
    }
    fn push_ack(&self, rec: Vec<u8>) {
        self.stream_push_direct(&rec)
    }
    fn space(&self) -> usize {
        self.stream_space()
    }
    fn rtt_us(&self) -> u64 {
        self.max_srtt_us()
    }
    fn queue_us(&self) -> u64 {
        self.stream_q_delay_us()
    }
    fn stats(&self) -> &Stats {
        &self.stats
    }
}

// ---------------------------------------------------------- the layer ---

#[derive(Clone)]
pub struct StreamCfg {
    pub role: Role,
    pub win: u32,          // our receive window per stream
    pub mem: usize,        // every stream buffer together
    pub local_buf: usize,  // local sockets' SO_SNDBUF/SO_RCVBUF
    pub connect_ms: u64,   // server: destination connect timeout
    pub max: usize,        // streams at once
    pub acl: Acl,          // server: destination policy
    pub rec_data: usize,   // data bytes per DATA record
    /// OPEN and RST go again 1, 2 and 4 units after the first send and are
    /// given up after 8; the fallback timer never goes below one unit.
    pub unit_us: u64,
}

impl StreamCfg {
    pub fn from_config(c: &Config, acl: Acl, max: usize) -> StreamCfg {
        StreamCfg {
            role: c.role,
            win: c.tcp_offload_win,
            mem: c.tcp_offload_mem,
            local_buf: c.tcp_offload_local_buf,
            connect_ms: c.tcp_offload_connect_ms,
            max,
            acl,
            rec_data: c.inner_max() - DATA_HDR,
            unit_us: 1_000_000,
        }
    }
}

enum Cmd {
    Open { sock: TcpStream, src: SocketAddrV4, dst: SocketAddrV4 },
    Rec(Vec<u8>),
    Reset,
    ResetAll(SyncSender<usize>),
}

/// State shared between the I/O thread and its callers.
struct Hub {
    tx: Mutex<Sender<Cmd>>,
    wake_w: OwnedFd,
    wake_pending: AtomicBool,
    stop: AtomicBool,
    exiting: AtomicBool,
    /// live local sockets by stream id: on exit each gets SO_LINGER 0 even
    /// if the I/O thread is gone, so no endpoint sees a clean EOF
    reg: Mutex<HashMap<u32, Arc<TcpStream>>>,
}

impl Hub {
    fn send(&self, c: Cmd) {
        let _ = self.tx.lock().unwrap().send(c);
        self.wake();
    }

    fn wake(&self) {
        if !self.wake_pending.swap(true, Relaxed) {
            let b = [1u8];
            unsafe { libc::write(self.wake_w.as_raw_fd(), b.as_ptr() as *const libc::c_void, 1) };
        }
    }
}

/// The stream layer of one end. `Streams::start` runs its I/O thread; the
/// engine reaches it through `StreamSink`, the offload accept loop through
/// `open`.
pub struct Streams {
    hub: Arc<Hub>,
    thread: Mutex<Option<JoinHandle<()>>>,
}

impl Streams {
    pub fn start(wire: Arc<dyn Wire>, cfg: StreamCfg) -> io::Result<Arc<Streams>> {
        let (r, w) = wake_pipe()?;
        let (tx, rx) = channel();
        let hub = Arc::new(Hub {
            tx: Mutex::new(tx),
            wake_w: w,
            wake_pending: AtomicBool::new(false),
            stop: AtomicBool::new(false),
            exiting: AtomicBool::new(false),
            reg: Mutex::new(HashMap::new()),
        });
        let h2 = hub.clone();
        let t = std::thread::Builder::new().name("tcpo_stream".into()).spawn(move || io_loop(h2, rx, r, wire, cfg))?;
        Ok(Arc::new(Streams { hub, thread: Mutex::new(Some(t)) }))
    }

    /// Start the layer on an engine and attach it as the engine's sink.
    pub fn attach(sh: &Arc<Shared>, cfg: StreamCfg) -> io::Result<Arc<Streams>> {
        let s = Streams::start(sh.clone(), cfg)?;
        let sink: Arc<dyn StreamSink> = s.clone();
        if !sh.set_stream_sink(Arc::downgrade(&sink)) {
            s.stop();
            return Err(io::Error::new(io::ErrorKind::AlreadyExists, "a stream layer is already attached"));
        }
        Ok(s)
    }

    /// Client: carry an accepted connection to `dst` (its original
    /// destination). Refused (reset) when full or over tcp_offload_mem.
    pub fn open(&self, sock: TcpStream, src: SocketAddrV4, dst: SocketAddrV4) {
        self.hub.send(Cmd::Open { sock, src, dst });
    }

    /// Process exit: reset every stream - the local sockets close with RST
    /// and the peer gets a RST record for each - and take no new ones.
    /// Returns how many streams were live. The records still have to cross
    /// the tunnel: the caller keeps the engine running a little longer.
    pub fn reset_all(&self) -> usize {
        self.hub.exiting.store(true, Relaxed);
        // first, whatever the I/O thread's state: no socket may end in a FIN
        let n = {
            let reg = self.hub.reg.lock().unwrap();
            for s in reg.values() {
                set_linger0(s);
            }
            reg.len()
        };
        let (tx, rx) = sync_channel(1);
        self.hub.send(Cmd::ResetAll(tx));
        rx.recv_timeout(Duration::from_millis(500)).unwrap_or(n)
    }

    /// Stop the I/O thread (bench, tests). Streams still live are dropped.
    pub fn stop(&self) {
        self.hub.stop.store(true, Relaxed);
        self.hub.wake();
        if let Some(t) = self.thread.lock().unwrap().take() {
            let _ = t.join();
        }
    }
}

impl StreamSink for Streams {
    fn on_record(&self, rec: Vec<u8>) {
        self.hub.send(Cmd::Rec(rec));
    }
    fn on_space(&self) {
        self.hub.wake();
    }
    fn on_reset(&self) {
        self.hub.send(Cmd::Reset);
    }
}

fn wake_pipe() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut fds = [0 as libc::c_int; 2];
    if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let (r, w) = unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) };
    for fd in [fds[0], fds[1]] {
        unsafe {
            libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
            let fl = libc::fcntl(fd, libc::F_GETFL);
            libc::fcntl(fd, libc::F_SETFL, fl | libc::O_NONBLOCK);
        }
    }
    Ok((r, w))
}

// ------------------------------------------------------------- the core ---

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum St {
    Opening,    // client: OPEN sent, no answer yet
    Connecting, // server: connecting the destination
    Open,
    Resetting, // RST sent and the socket reset; waiting for RST_ACK
}

#[derive(Default)]
struct AckState {
    us: u64,
    cum: u64,
    end: u64,
    bytes: u64,  // written since the last ACK
    now: bool,   // send one at once (the FIN passed on, a repeated FIN)
    fresh: bool, // new bytes arrived since the last ACK
    dup: bool,   // a duplicate record arrived that no ACK has answered yet
    dup_us: u64, // the last ACK that answered a duplicate
}

struct Stream {
    id: u32,
    st: St,
    sock: Option<Arc<TcpStream>>,
    src: SocketAddrV4,
    dst: SocketAddrV4,
    since_us: u64, // the current state's start (OPEN / connect / RST timers)
    ctl_n: usize,  // OPEN or RST resends so far
    rst_reason: u8,
    tx: TxSide,
    rx: RxSide,
    eof: bool,        // the socket's read side reached EOF
    shut: bool,       // shutdown(SHUT_WR) passed the peer's FIN on
    hup: bool,        // POLLHUP while we were not reading
    want_write: bool, // the socket refused bytes (EAGAIN): poll POLLOUT
    counted: bool,    // in tcpo_active
    ack: AckState,
    end: Option<Closed>, // set: the stream leaves the table
}

/// A finished stream's id, remembered for CLOSED_TTL_US so late or repeated
/// records get a sensible answer.
#[derive(Clone, Copy, Default)]
struct Closed {
    fin_ack: Option<u64>, // clean close: the ACK that acknowledged the peer's FIN
    open_fail: u8,        // server: the OPEN_FAIL status it was refused with
    reset: bool,
    last_rst_us: u64, // RST_UNKNOWN answers to stray records, at most 1/s
}

enum Got {
    Bytes(usize),
    Stop, // drained, EOF, no room, or the stream ended
}

struct Core {
    cfg: StreamCfg,
    wire: Arc<dyn Wire>,
    hub: Arc<Hub>,
    streams: HashMap<u32, Stream>,
    closed: HashMap<u32, Closed>,
    closed_q: VecDeque<(u64, u32)>, // (expiry, id)
    next_id: u32,
    // server: the newest stream id an OPEN came for (records of a newer one
    // overtook their OPEN: dropped, not reset)
    newest_open: Option<u32>,
    now: u64,
    mem_used: usize,
    rr: usize,
    last_timers_us: u64,
    scratch: Vec<u8>,
}

fn io_loop(hub: Arc<Hub>, rx: Receiver<Cmd>, wake_r: OwnedFd, wire: Arc<dyn Wire>, cfg: StreamCfg) {
    crate::util::boost_thread();
    let mut c = Core {
        cfg,
        wire,
        hub: hub.clone(),
        streams: HashMap::new(),
        closed: HashMap::new(),
        closed_q: VecDeque::new(),
        next_id: 1,
        newest_open: None,
        now: mono_us(),
        mem_used: 0,
        rr: 0,
        last_timers_us: 0,
        scratch: vec![0u8; 64 << 10],
    };
    let mut fds: Vec<libc::pollfd> = Vec::new();
    let mut ids: Vec<u32> = Vec::new();
    let mut ready: Vec<u32> = Vec::new();
    while !hub.stop.load(Relaxed) {
        let timeout = c.build_poll(&mut fds, &mut ids, wake_r.as_raw_fd());
        let r = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, timeout) };
        c.now = mono_us();
        if r < 0 {
            let e = io::Error::last_os_error();
            if e.kind() != io::ErrorKind::Interrupted {
                log_warn!("tcp offload stream: poll: {e}");
                std::thread::sleep(Duration::from_millis(10));
            }
            continue;
        }
        if fds[0].revents != 0 {
            let mut b = [0u8; 256];
            while unsafe { libc::read(wake_r.as_raw_fd(), b.as_mut_ptr() as *mut libc::c_void, b.len()) } > 0 {}
            hub.wake_pending.store(false, Relaxed);
        }
        while let Ok(cmd) = rx.try_recv() {
            c.on_cmd(cmd);
        }
        ready.clear();
        for (k, p) in fds[1..].iter().enumerate() {
            if p.revents != 0 {
                c.on_poll(ids[k], p.revents, &mut ready);
            }
        }
        c.fill(&mut ready);
        c.timers();
        c.publish();
    }
}

impl Core {
    fn st(&self) -> &Stats {
        self.wire.stats()
    }

    /// ACK records go unpaced and unreliable (DIRECT, like pure TCP ACKs);
    /// every other record queues for the pacer.
    fn send(&self, r: Rec) {
        match r {
            Rec::Ack { .. } => self.wire.push_ack(r.encode()),
            _ => self.wire.push(r.encode(), r.is_ctrl()),
        }
    }

    /// max(2 x the smallest link RTT, 1 s) as the task sets it, plus what
    /// the stream queue holds right now: bytes that have not left yet are
    /// not late (Startup paces at a fraction of a Mbps while 256 KB wait).
    fn base_rto(&self) -> u64 {
        (2 * self.wire.rtt_us()).max(self.cfg.unit_us) + self.wire.queue_us()
    }

    /// The wake pipe first, then every socket that may have something to
    /// say; returns the poll timeout (ms).
    fn build_poll(&mut self, fds: &mut Vec<libc::pollfd>, ids: &mut Vec<u32>, wake: RawFd) -> libc::c_int {
        fds.clear();
        ids.clear();
        fds.push(libc::pollfd { fd: wake, events: libc::POLLIN, revents: 0 });
        let can_read = self.mem_used < self.cfg.mem && self.streams.values().any(|s| s.wants_read()) && self.wire.space() >= self.cfg.rec_data;
        for s in self.streams.values() {
            let Some(sock) = &s.sock else { continue };
            let mut ev = 0;
            match s.st {
                St::Connecting => ev = libc::POLLOUT,
                St::Opening | St::Open => {
                    if can_read && s.wants_read() {
                        ev |= libc::POLLIN;
                    }
                    if s.want_write {
                        ev |= libc::POLLOUT;
                    }
                    // nothing asked: still watch for a reset (POLLERR), unless
                    // both directions are done here or POLLHUP is pending
                    if ev == 0 && (s.hup || (s.eof && s.shut)) {
                        continue;
                    }
                }
                St::Resetting => continue,
            }
            fds.push(libc::pollfd { fd: sock.as_raw_fd(), events: ev, revents: 0 });
            ids.push(s.id);
        }
        if self.streams.is_empty() {
            200
        } else {
            10
        }
    }

    fn on_cmd(&mut self, cmd: Cmd) {
        match cmd {
            Cmd::Open { sock, src, dst } => self.open_client(sock, src, dst),
            Cmd::Rec(b) => self.on_rec(&b),
            Cmd::Reset => {
                let n = self.drop_all(None);
                self.closed.clear();
                self.closed_q.clear();
                if n > 0 {
                    log_info!("tcp offload stream: session changed, {n} streams reset");
                }
            }
            Cmd::ResetAll(reply) => {
                let n = self.drop_all(Some(RST_EXIT));
                let _ = reply.try_send(n);
            }
        }
    }

    /// Reset every stream locally (RST on each socket); with `rst`, also tell
    /// the peer. Returns how many had a socket.
    fn drop_all(&mut self, rst: Option<u8>) -> usize {
        let mut n = 0;
        for (_, mut s) in std::mem::take(&mut self.streams) {
            if let Some(sock) = s.sock.take() {
                set_linger0(&sock);
                n += 1;
                Stats::bump(&self.st().tcpo_reset);
            }
            if let (Some(reason), St::Opening | St::Open | St::Connecting) = (rst, s.st) {
                self.send(Rec::Rst { id: s.id, reason });
            }
            if s.counted {
                Stats::sub(&self.st().tcpo_active, 1);
            }
        }
        self.hub.reg.lock().unwrap().clear();
        n
    }

    // ---- opening

    fn new_stream(&self, id: u32, st: St, sock: Option<Arc<TcpStream>>, src: SocketAddrV4, dst: SocketAddrV4, peer_win: u64) -> Stream {
        Stream {
            id,
            st,
            sock,
            src,
            dst,
            since_us: self.now,
            ctl_n: 0,
            rst_reason: 0,
            tx: TxSide::new(peer_win),
            rx: RxSide::new(self.cfg.win as u64),
            eof: false,
            shut: false,
            hup: false,
            want_write: false,
            counted: false,
            ack: AckState { us: self.now, cum: 0, end: self.cfg.win as u64, ..Default::default() },
            end: None,
        }
    }

    /// Room for one more stream (tcp_offload_max, tcp_offload_mem).
    fn full(&self) -> bool {
        self.hub.exiting.load(Relaxed) || self.streams.len() >= self.cfg.max || self.mem_used >= self.cfg.mem
    }

    fn open_client(&mut self, sock: TcpStream, src: SocketAddrV4, dst: SocketAddrV4) {
        if self.cfg.role != Role::Client || self.full() {
            Stats::bump(&self.st().tcpo_refused);
            log_debug!("tcp offload stream: {src} -> {dst}: full ({} streams, {} B buffered), refused", self.streams.len(), self.mem_used);
            set_linger0(&sock);
            return;
        }
        if let Err(e) = sock.set_nonblocking(true) {
            log_debug!("tcp offload stream: {src} -> {dst}: {e}");
            Stats::bump(&self.st().tcpo_open_fail);
            set_linger0(&sock);
            return;
        }
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1).max(1);
        let sock = Arc::new(sock);
        self.hub.reg.lock().unwrap().insert(id, sock.clone());
        // the peer's window is unknown until OPEN_OK: until then up to
        // EARLY_WIN goes with the OPEN
        let s = self.new_stream(id, St::Opening, Some(sock), src, dst, EARLY_WIN.min(self.cfg.win as u64));
        self.send(Rec::Open { id, dst, src, win: self.cfg.win });
        log_debug!("tcp offload stream {id}: {src} -> {dst} opening");
        self.streams.insert(id, s);
    }

    /// Server: a new OPEN.
    fn accept_open(&mut self, id: u32, dst: SocketAddrV4, src: SocketAddrV4, win: u32) {
        let st = self.st();
        Stats::bump(&st.tcpo_accept);
        let status = if self.cfg.acl.denied(*dst.ip()) {
            log_debug!("tcp offload stream {id}: {src} -> {dst} denied by policy");
            Stats::bump(&st.tcpo_open_fail);
            ST_DENY
        } else if self.full() {
            log_debug!("tcp offload stream {id}: {src} -> {dst}: full, refused");
            Stats::bump(&st.tcpo_refused);
            ST_FULL
        } else {
            match connect_nb(dst, self.cfg.local_buf) {
                Ok((sock, done)) => {
                    let sock = Arc::new(sock);
                    self.hub.reg.lock().unwrap().insert(id, sock.clone());
                    let mut s = self.new_stream(id, St::Connecting, Some(sock), src, dst, win as u64);
                    if done {
                        self.connected(&mut s);
                    }
                    self.put_back(s);
                    return;
                }
                Err(e) => {
                    log_debug!("tcp offload stream {id}: {src} -> {dst}: {e}");
                    Stats::bump(&st.tcpo_open_fail);
                    if e.kind() == io::ErrorKind::ConnectionRefused {
                        ST_REFUSED
                    } else {
                        ST_UNREACH
                    }
                }
            }
        };
        self.send(Rec::OpenFail { id, status });
        self.remember(id, Closed { open_fail: status, ..Default::default() });
    }

    /// Server: the destination connect finished (or failed).
    fn connected(&mut self, s: &mut Stream) {
        let Some(sock) = s.sock.clone() else { return };
        let err = match sock.take_error() {
            Ok(None) => sock.peer_addr().err(),
            Ok(Some(e)) | Err(e) => Some(e),
        };
        if let Some(e) = err {
            let status = if e.kind() == io::ErrorKind::ConnectionRefused { ST_REFUSED } else { ST_UNREACH };
            log_debug!("tcp offload stream {}: {} -> {}: {e}", s.id, s.src, s.dst);
            Stats::bump(&self.st().tcpo_open_fail);
            self.send(Rec::OpenFail { id: s.id, status });
            self.close_sock(s, false);
            s.end = Some(Closed { open_fail: status, ..Default::default() });
            return;
        }
        s.st = St::Open;
        s.counted = true;
        Stats::bump(&self.st().tcpo_open_ok);
        Stats::bump(&self.st().tcpo_active);
        self.send(Rec::OpenOk { id: s.id, win: self.cfg.win });
        log_debug!("tcp offload stream {}: {} -> {} open", s.id, s.src, s.dst);
        // what came with the OPEN
        self.flush(s);
    }

    // ---- records

    fn on_rec(&mut self, b: &[u8]) {
        let Some(r) = Rec::decode(b) else {
            Stats::bump(&self.st().tcpo_stream_drop);
            return;
        };
        let id = r.id();
        if let Some(mut s) = self.streams.remove(&id) {
            self.rec_live(&mut s, r);
            self.put_back(s);
        } else if self.closed.contains_key(&id) {
            self.rec_closed(id, r);
        } else {
            self.rec_unknown(r);
        }
    }

    fn rec_live(&mut self, s: &mut Stream, r: Rec) {
        let now = self.now;
        match r {
            Rec::Open { .. } => {
                // a repeated OPEN: OPEN_OK went missing (still connecting: wait)
                if self.cfg.role == Role::Server && s.st == St::Open {
                    self.send(Rec::OpenOk { id: s.id, win: self.cfg.win });
                }
            }
            Rec::OpenOk { win, .. } => {
                if s.st == St::Opening {
                    s.st = St::Open;
                    s.counted = true;
                    s.tx.win_end = s.tx.win_end.max(win as u64);
                    Stats::bump(&self.st().tcpo_open_ok);
                    Stats::bump(&self.st().tcpo_active);
                    log_debug!("tcp offload stream {}: {} -> {} open", s.id, s.src, s.dst);
                }
            }
            Rec::OpenFail { status, .. } => {
                if s.st == St::Opening {
                    log_debug!("tcp offload stream {}: {} -> {}: server status {status}", s.id, s.src, s.dst);
                    Stats::bump(&self.st().tcpo_open_fail);
                    self.close_sock(s, true);
                    s.end = Some(Closed { reset: true, ..Default::default() });
                }
            }
            Rec::Data { off, data, .. } => {
                if s.st == St::Resetting {
                    return;
                }
                match s.rx.on_data(off, data) {
                    RxVerdict::New(n) => {
                        Stats::add(&self.st().tcpo_stream_rx_bytes, n as u64);
                        s.ack.fresh = true;
                    }
                    // answered at most every DUP_ANSWER_US: ACKs ride DIRECT
                    // without ARQ, so a lost one must be answerable again,
                    // but a burst of duplicates must not read as a hole
                    RxVerdict::Dup => s.ack.dup = self.now >= s.ack.dup_us + DUP_ANSWER_US,
                    RxVerdict::OutOfWindow => {
                        Stats::bump(&self.st().tcpo_stream_drop);
                        log_debug!("tcp offload stream {}: DATA {off}+{} past our window {}", s.id, data.len(), s.rx.adv_end);
                        return;
                    }
                    RxVerdict::PastFin => {
                        Stats::bump(&self.st().tcpo_stream_drop);
                        self.abort(s, RST_PROTO);
                        return;
                    }
                }
                self.flush(s);
                self.maybe_ack(s);
            }
            Rec::Ack { cum, win_end, sack, .. } => {
                if s.st != St::Resetting {
                    s.tx.on_ack(cum, win_end, now);
                    let blocks = sack_pairs(sack);
                    if !blocks.is_empty() {
                        // a hole re-sent comes back in the SACK after a round
                        // trip and an ACK interval or two
                        let guard = self.wire.rtt_us() * 3 / 2 + 2 * ACK_US + 20_000;
                        let holes = s.tx.sack_holes(&blocks, now, guard, SACK_RETX_MAX);
                        if !holes.is_empty() {
                            log_debug!(
                                "tcp offload stream {}: SACK re-send of {} holes, {} B (una {}, guard {} ms)",
                                s.id,
                                holes.len(),
                                holes.iter().map(|h| h.1.len()).sum::<usize>(),
                                s.tx.una,
                                guard / 1000
                            );
                        }
                        for (off, data) in holes {
                            self.resend(s.id, off, &data);
                        }
                    } else if let Some((off, data)) = s.tx.fast(READ_RECS * self.cfg.rec_data) {
                        log_debug!("tcp offload stream {}: fast retransmission from {off} ({} B outstanding)", s.id, s.tx.next - off);
                        self.resend(s.id, off, &data);
                    }
                    self.check_done(s);
                }
            }
            Rec::Fin { off, .. } => {
                if s.st == St::Resetting {
                    return;
                }
                if !s.rx.on_fin(off) {
                    Stats::bump(&self.st().tcpo_stream_drop);
                    self.abort(s, RST_PROTO);
                    return;
                }
                s.ack.now = true; // a repeated FIN: our ACK of it was lost
                self.flush(s);
                self.maybe_ack(s);
                self.check_done(s);
            }
            Rec::Rst { reason, .. } => {
                if reason != RST_ACK {
                    self.send(Rec::Rst { id: s.id, reason: RST_ACK });
                }
                if s.st != St::Resetting {
                    log_debug!("tcp offload stream {}: {} -> {} reset by the peer ({reason})", s.id, s.src, s.dst);
                    if s.st == St::Opening {
                        Stats::bump(&self.st().tcpo_open_fail);
                    } else {
                        Stats::bump(&self.st().tcpo_reset);
                    }
                    self.close_sock(s, true);
                }
                s.end = Some(Closed { reset: true, ..Default::default() });
            }
        }
    }

    fn rec_closed(&mut self, id: u32, r: Rec) {
        let now = self.now;
        let c = self.closed[&id];
        match r {
            Rec::Open { .. } if c.open_fail != 0 => self.send(Rec::OpenFail { id, status: c.open_fail }),
            Rec::Fin { off, .. } if c.fin_ack == Some(off + 1) => self.send(Rec::Ack { id, cum: off + 1, win_end: off + 1, sack: &[] }),
            Rec::Rst { reason, .. } => {
                if reason != RST_ACK {
                    self.send(Rec::Rst { id, reason: RST_ACK });
                }
            }
            _ if c.reset && now >= c.last_rst_us + 1_000_000 => {
                self.send(Rec::Rst { id, reason: RST_UNKNOWN });
                if let Some(c) = self.closed.get_mut(&id) {
                    c.last_rst_us = now;
                }
            }
            _ => {}
        }
    }

    fn rec_unknown(&mut self, r: Rec) {
        let id = r.id();
        match r {
            Rec::Open { dst, src, win, .. } if self.cfg.role == Role::Server => {
                if self.newest_open.map_or(true, |n| (id.wrapping_sub(n) as i32) > 0) {
                    self.newest_open = Some(id);
                }
                self.accept_open(id, dst, src, win)
            }
            // early bytes that overtook their OPEN (it was lost or is late):
            // they come again once the stream is open
            Rec::Data { .. } | Rec::Fin { .. } if self.cfg.role == Role::Server && self.newest_open.map_or(true, |n| (id.wrapping_sub(n) as i32) > 0) => {
                Stats::bump(&self.st().tcpo_stream_drop);
            }
            Rec::Rst { reason, .. } => {
                if reason != RST_ACK {
                    self.send(Rec::Rst { id, reason: RST_ACK });
                }
            }
            _ => {
                // the peer holds a stream we do not: have it reset, once
                self.send(Rec::Rst { id, reason: if matches!(r, Rec::Open { .. }) { RST_PROTO } else { RST_UNKNOWN } });
                self.remember(id, Closed { reset: true, last_rst_us: self.now, ..Default::default() });
            }
        }
    }

    // ---- sockets

    fn on_poll(&mut self, id: u32, rev: libc::c_short, ready: &mut Vec<u32>) {
        let Some(mut s) = self.streams.remove(&id) else { return };
        if s.st == St::Connecting {
            self.connected(&mut s);
        } else if rev & (libc::POLLERR | libc::POLLNVAL) != 0 {
            let e = s.sock.as_ref().and_then(|x| x.take_error().ok().flatten());
            log_debug!("tcp offload stream {}: {} -> {}: socket error {e:?}", s.id, s.src, s.dst);
            self.abort(&mut s, RST_LOCAL);
        } else {
            // POLLHUP stays set and is reported whatever we ask: remember it,
            // so the socket is polled again only with POLLIN or POLLOUT asked
            // (not when the queue is full and nothing is - poll would return
            // at once, round after round)
            if rev & libc::POLLHUP != 0 {
                s.hup = true;
            }
            if rev & (libc::POLLIN | libc::POLLHUP) != 0 && s.wants_read() {
                ready.push(id);
            }
            if rev & libc::POLLOUT != 0 {
                self.flush(&mut s);
                self.maybe_ack(&mut s);
                self.check_done(&mut s);
            }
        }
        self.put_back(s);
    }

    /// Read the readable sockets into records while the queue has room,
    /// READ_RECS records' worth per stream and pass, starting at a rotating
    /// stream. Reads ask for whole records: a short one only when that is
    /// all the socket holds.
    fn fill(&mut self, ready: &mut Vec<u32>) {
        if ready.is_empty() {
            return;
        }
        let mut space = self.wire.space() as i64;
        let mut mem = self.cfg.mem as i64 - self.mem_used as i64;
        let k = self.rr % ready.len();
        ready.rotate_left(k);
        self.rr = self.rr.wrapping_add(1);
        while !ready.is_empty() && space >= self.cfg.rec_data as i64 && mem > 0 {
            let mut i = 0;
            while i < ready.len() && space >= self.cfg.rec_data as i64 && mem > 0 {
                let Some(mut s) = self.streams.remove(&ready[i]) else {
                    ready.swap_remove(i);
                    continue;
                };
                let rec = self.cfg.rec_data;
                let budget = ((READ_RECS * rec) as i64).min(space).min(mem).max(0) as usize;
                let budget = if budget >= rec { budget / rec * rec } else { budget };
                match self.read_once(&mut s, budget) {
                    Got::Bytes(n) => {
                        let recs = n.div_ceil(self.cfg.rec_data);
                        space -= (n + recs * DATA_HDR) as i64;
                        mem -= n as i64;
                        i += 1;
                    }
                    Got::Stop => {
                        ready.swap_remove(i);
                    }
                }
                self.put_back(s);
            }
        }
    }

    fn read_once(&mut self, s: &mut Stream, budget: usize) -> Got {
        let room = s.tx.room().min(budget as u64) as usize;
        let Some(sock) = s.sock.clone() else { return Got::Stop };
        if room == 0 || !s.wants_read() {
            return Got::Stop;
        }
        let n = loop {
            match (&*sock).read(&mut self.scratch[..room]) {
                Ok(n) => break n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Got::Stop,
                Err(e) => {
                    log_debug!("tcp offload stream {}: {} -> {}: read: {e}", s.id, s.src, s.dst);
                    self.abort(s, RST_LOCAL);
                    return Got::Stop;
                }
            }
        };
        if n == 0 {
            // EOF: a FIN is passed on; a reset whose error was already taken
            // (TCP state CLOSE) aborts instead (as in kernel offload mode). After our
            // own FIN a clean close sits in TIME_WAIT, which Linux reports
            // as CLOSE too - and this thread, the socket's only user, never
            // takes an error without aborting - so then it is a FIN.
            if !s.shut && !peer_fin_not_reset(&sock) {
                self.abort(s, RST_LOCAL);
                return Got::Stop;
            }
            s.eof = true;
            let off = s.tx.set_fin(self.now + self.wire.queue_us());
            self.send(Rec::Fin { id: s.id, off });
            return Got::Stop;
        }
        let out = self.now + self.wire.queue_us();
        let off = s.tx.push(&self.scratch[..n], out);
        for (k, d) in self.scratch[..n].chunks(self.cfg.rec_data).enumerate() {
            let r = Rec::Data { id: s.id, off: off + (k * self.cfg.rec_data) as u64, data: d };
            self.wire.push(r.encode(), false);
        }
        let st = self.wire.stats();
        Stats::add(&st.tcpo_stream_tx_bytes, n as u64);
        Stats::add(if self.cfg.role == Role::Client { &st.tcpo_up_bytes } else { &st.tcpo_down_bytes }, n as u64);
        Got::Bytes(n)
    }

    /// Write what is in order to the socket; pass the peer's FIN on once
    /// everything before it is written.
    fn flush(&mut self, s: &mut Stream) {
        if !matches!(s.st, St::Opening | St::Open) {
            return;
        }
        let Some(sock) = s.sock.clone() else { return };
        let mut wrote = 0;
        s.want_write = false;
        while let Some(b) = s.rx.front() {
            match (&*sock).write(b) {
                Ok(0) => break,
                Ok(n) => {
                    s.rx.consumed(n);
                    wrote += n;
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    s.want_write = true;
                    break;
                }
                Err(e) => {
                    log_debug!("tcp offload stream {}: {} -> {}: write: {e}", s.id, s.src, s.dst);
                    self.abort(s, RST_LOCAL);
                    return;
                }
            }
        }
        if wrote > 0 {
            let st = self.wire.stats();
            Stats::add(if self.cfg.role == Role::Client { &st.tcpo_down_bytes } else { &st.tcpo_up_bytes }, wrote as u64);
            s.ack.bytes += wrote as u64;
        }
        if !s.shut && s.rx.all_written() {
            let _ = sock.shutdown(Shutdown::Write);
            s.shut = true;
            s.ack.now = true;
        }
    }

    /// ACK after ACK_BYTES written, or ACK_US after the last one if `cum`
    /// or the window moved, if new bytes arrived past a hole at `cum` (a
    /// duplicate ACK: DUP_ACKS of them ask for a fast retransmission) or if
    /// a duplicate record arrived (at most every DUP_ANSWER_US, at once
    /// unless an ACK just went out); at once for the FIN. Bytes that merely
    /// wait for a full socket send nothing. ACKs ride DIRECT: a lost one is
    /// made good by the next, or by the answer to a re-sent duplicate.
    fn maybe_ack(&mut self, s: &mut Stream) {
        if !matches!(s.st, St::Opening | St::Open) {
            return;
        }
        let avail = if self.mem_used < self.cfg.mem { self.cfg.win as u64 } else { 0 };
        let end = s.rx.advertise(avail);
        let cum = s.rx.ack_cum(s.shut);
        let changed = cum != s.ack.cum || end != s.ack.end;
        let dup = (s.ack.fresh && s.rx.hole()) || s.ack.dup;
        // a hole that stays open is reported again every round trip even
        // when nothing new arrives: a lost SACK would otherwise wait for the
        // sender's fallback timer
        let stuck = s.rx.hole() && self.now >= s.ack.us + self.wire.rtt_us().max(100_000);
        if s.ack.now || stuck || ((changed || dup) && (s.ack.bytes >= ACK_BYTES || self.now >= s.ack.us + ACK_US)) {
            // as many ranges as one record of rec_data fits (wire_max 576: 33)
            let max = SACK_MAX.min((self.cfg.rec_data + DATA_HDR - REC_HDR - 16) / 16);
            let sack = if s.rx.hole() { sack_bytes(&s.rx.sack(max)) } else { Vec::new() };
            self.send(Rec::Ack { id: s.id, cum, win_end: end, sack: &sack });
            let dup_us = if s.ack.dup { self.now } else { s.ack.dup_us };
            s.ack = AckState { us: self.now, cum, end, dup_us, ..Default::default() };
        }
    }

    /// Both directions over and acknowledged: the stream closes cleanly.
    fn check_done(&mut self, s: &mut Stream) {
        if s.st == St::Open && s.end.is_none() && s.tx.fin_acked && s.shut {
            let fin = s.rx.fin.unwrap_or(0);
            log_debug!("tcp offload stream {}: {} -> {} closed", s.id, s.src, s.dst);
            self.close_sock(s, false);
            s.end = Some(Closed { fin_ack: Some(fin + 1), ..Default::default() });
        }
    }

    /// Our end failed: reset the socket, tell the peer (RST, resent until it
    /// answers or 8 units pass).
    fn abort(&mut self, s: &mut Stream, reason: u8) {
        if s.st == St::Resetting {
            return;
        }
        if s.st == St::Opening {
            Stats::bump(&self.st().tcpo_open_fail);
        } else {
            Stats::bump(&self.st().tcpo_reset);
        }
        self.close_sock(s, true);
        self.send(Rec::Rst { id: s.id, reason });
        s.st = St::Resetting;
        s.since_us = self.now;
        s.ctl_n = 0;
        s.rst_reason = reason;
        s.tx = TxSide::new(0);
        s.rx = RxSide::new(0);
    }

    /// Close the local socket: with `rst`, by RST (SO_LINGER 0). Leaves
    /// tcpo_active.
    fn close_sock(&mut self, s: &mut Stream, rst: bool) {
        if let Some(sock) = s.sock.take() {
            if rst {
                set_linger0(&sock);
            }
            self.hub.reg.lock().unwrap().remove(&s.id);
        }
        if s.counted {
            s.counted = false;
            Stats::sub(&self.st().tcpo_active, 1);
        }
    }

    fn put_back(&mut self, mut s: Stream) {
        match s.end.take() {
            None => {
                self.streams.insert(s.id, s);
            }
            Some(c) => {
                self.close_sock(&mut s, c.reset);
                self.remember(s.id, c);
            }
        }
    }

    fn remember(&mut self, id: u32, c: Closed) {
        if self.closed.insert(id, c).is_none() {
            self.closed_q.push_back((self.now + CLOSED_TTL_US, id));
        }
        while self.closed_q.len() > CLOSED_MAX {
            if let Some((_, old)) = self.closed_q.pop_front() {
                self.closed.remove(&old);
            }
        }
    }

    // ---- timers

    fn timers(&mut self) {
        if self.now < self.last_timers_us + 2_000 {
            return;
        }
        self.last_timers_us = self.now;
        let base = self.base_rto();
        let u = self.cfg.unit_us;
        let ids: Vec<u32> = self.streams.keys().copied().collect();
        for id in ids {
            let Some(mut s) = self.streams.remove(&id) else { continue };
            let age = self.now.saturating_sub(s.since_us);
            // OPEN / RST: again 1, 2 and 4 units after the first, given up at 8
            let resend = s.ctl_n < 3 && age >= u << s.ctl_n;
            match s.st {
                St::Opening if age >= 8 * u => {
                    log_debug!("tcp offload stream {}: {} -> {}: no answer to OPEN", s.id, s.src, s.dst);
                    self.send(Rec::Rst { id, reason: RST_TIMEOUT });
                    Stats::bump(&self.st().tcpo_open_fail);
                    s.end = Some(Closed { reset: true, ..Default::default() });
                }
                St::Opening if resend => {
                    s.ctl_n += 1;
                    Stats::bump(&self.st().tcpo_stream_retx);
                    self.send(Rec::Open { id, dst: s.dst, src: s.src, win: self.cfg.win });
                }
                St::Connecting if age >= self.cfg.connect_ms * 1000 => {
                    log_debug!("tcp offload stream {}: {} -> {}: connect timed out", s.id, s.src, s.dst);
                    Stats::bump(&self.st().tcpo_open_fail);
                    self.send(Rec::OpenFail { id, status: ST_UNREACH });
                    s.end = Some(Closed { open_fail: ST_UNREACH, ..Default::default() });
                }
                St::Resetting if age >= 8 * u => s.end = Some(Closed { reset: true, ..Default::default() }),
                St::Resetting if resend => {
                    s.ctl_n += 1;
                    Stats::bump(&self.st().tcpo_stream_retx);
                    self.send(Rec::Rst { id, reason: s.rst_reason });
                }
                St::Open => {
                    if let Some((off, data, fin)) = s.tx.retx(self.now, base) {
                        log_debug!("tcp offload stream {id}: fallback retransmission from {off}, {} B (next timeout {} ms)", data.len(), s.tx.rto / 1000);
                        self.resend(id, off, &data);
                        if fin || (data.is_empty() && s.tx.fin.is_some()) {
                            self.send(Rec::Fin { id, off: s.tx.fin.unwrap_or(off) });
                            Stats::bump(&self.st().tcpo_stream_retx);
                        }
                    }
                }
                _ => {}
            }
            if s.end.is_none() {
                self.maybe_ack(&mut s);
            }
            self.put_back(s);
        }
        while let Some(&(t, id)) = self.closed_q.front() {
            if t > self.now {
                break;
            }
            self.closed_q.pop_front();
            self.closed.remove(&id);
        }
    }

    /// Re-send stream bytes from `off`: ahead of the new data, counted.
    fn resend(&self, id: u32, off: u64, data: &[u8]) {
        let recs: Vec<Vec<u8>> = data
            .chunks(self.cfg.rec_data)
            .enumerate()
            .map(|(k, d)| Rec::Data { id, off: off + (k * self.cfg.rec_data) as u64, data: d }.encode())
            .collect();
        Stats::add(&self.st().tcpo_stream_retx, recs.len() as u64);
        self.wire.push_front(recs);
    }

    fn publish(&mut self) {
        self.mem_used = self.streams.values().map(|s| s.tx.buf.len() + s.rx.held).sum();
    }
}

impl Stream {
    /// May the socket be read now? (Open, not at EOF, window left.)
    fn wants_read(&self) -> bool {
        matches!(self.st, St::Opening | St::Open) && !self.eof && self.sock.is_some() && self.tx.room() > 0
    }
}

// --------------------------------------------------------------- sockets ---

/// Non-blocking connect to `dst` with the local buffers set first (the
/// window scale is fixed by the SYN). Returns the socket and whether the
/// connect already completed.
fn connect_nb(dst: SocketAddrV4, bufs: usize) -> io::Result<(TcpStream, bool)> {
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let s = unsafe { TcpStream::from_raw_fd(fd) };
    unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) };
    s.set_nonblocking(true)?;
    set_local_bufs(fd, bufs);
    let _ = s.set_nodelay(true);
    set_keepalive(fd);
    let mut sa: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    sa.sin_family = libc::AF_INET as libc::sa_family_t;
    sa.sin_port = dst.port().to_be();
    sa.sin_addr = libc::in_addr { s_addr: u32::from(*dst.ip()).to_be() };
    #[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd"))]
    {
        sa.sin_len = std::mem::size_of::<libc::sockaddr_in>() as u8;
    }
    let len = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
    if unsafe { libc::connect(fd, &sa as *const _ as *const libc::sockaddr, len) } == 0 {
        return Ok((s, true));
    }
    let e = io::Error::last_os_error();
    if e.raw_os_error() == Some(libc::EINPROGRESS) {
        Ok((s, false))
    } else {
        Err(e)
    }
}

fn setsockopt_int(fd: RawFd, level: libc::c_int, opt: libc::c_int, v: libc::c_int) -> bool {
    unsafe {
        libc::setsockopt(fd, level, opt, &v as *const _ as *const libc::c_void, std::mem::size_of::<libc::c_int>() as libc::socklen_t) == 0
    }
}

/// SO_SNDBUF/SO_RCVBUF for a local socket (Linux: the FORCE variants first,
/// past net.core.[rw]mem_max).
pub fn set_local_bufs(fd: RawFd, n: usize) {
    let n = n.min(i32::MAX as usize) as libc::c_int;
    #[cfg(target_os = "linux")]
    for (force, plain) in [(libc::SO_SNDBUFFORCE, libc::SO_SNDBUF), (libc::SO_RCVBUFFORCE, libc::SO_RCVBUF)] {
        if !setsockopt_int(fd, libc::SOL_SOCKET, force, n) {
            setsockopt_int(fd, libc::SOL_SOCKET, plain, n);
        }
    }
    #[cfg(not(target_os = "linux"))]
    for opt in [libc::SO_SNDBUF, libc::SO_RCVBUF] {
        setsockopt_int(fd, libc::SOL_SOCKET, opt, n);
    }
}

/// Keepalive as kernel mode sets it on its endpoints (idle 60 s, 10 s x 6).
fn set_keepalive(fd: RawFd) {
    setsockopt_int(fd, libc::SOL_SOCKET, libc::SO_KEEPALIVE, 1);
    #[cfg(target_os = "linux")]
    {
        setsockopt_int(fd, libc::IPPROTO_TCP, libc::TCP_KEEPIDLE, 60);
        setsockopt_int(fd, libc::IPPROTO_TCP, libc::TCP_KEEPINTVL, 10);
        setsockopt_int(fd, libc::IPPROTO_TCP, libc::TCP_KEEPCNT, 6);
    }
}

// ----------------------------------------------------------------- tests ---

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cfg::Cidr;
    use crate::util::Rng;
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicU64, AtomicUsize};
    use std::sync::{OnceLock, Weak};
    use std::thread;
    use std::time::Instant;

    fn a(s: &str) -> SocketAddrV4 {
        s.parse().unwrap()
    }

    #[test]
    fn record_codec_roundtrip_and_layout() {
        let data = [9u8, 8, 7];
        let recs = [
            Rec::Open { id: 7, dst: a("10.90.0.1:9495"), src: a("192.168.1.20:51000"), win: 4 << 20 },
            Rec::OpenOk { id: 7, win: 65536 },
            Rec::OpenFail { id: 7, status: ST_DENY },
            Rec::Data { id: 0xdead_beef, off: 1 << 40, data: &data },
            Rec::Ack { id: 1, cum: 123, win_end: 456, sack: &[] },
            Rec::Ack { id: 1, cum: 123, win_end: 9999, sack: &sack_bytes(&[(200, 300), (400, 401)]) },
            Rec::Fin { id: 2, off: 99 },
            Rec::Rst { id: 3, reason: RST_LOCAL },
        ];
        for r in &recs {
            let b = r.encode();
            assert_eq!(b[0], 0, "marker");
            assert_eq!(&b[2..6], &r.id().to_be_bytes());
            assert_eq!(Rec::decode(&b).as_ref(), Some(r));
            // truncated or padded: rejected (a DATA record may lose its tail)
            assert!(Rec::decode(&b[..b.len() - 1]).is_none() || matches!(r, Rec::Data { .. }));
            let mut long = b.clone();
            long.push(0);
            assert!(Rec::decode(&long).is_none() || matches!(r, Rec::Data { .. }));
            let mut m = b.clone();
            m[0] = 0x45;
            assert!(Rec::decode(&m).is_none(), "an IPv4 first byte is no record");
        }
        // the exact big-endian layout of the variable parts
        let b = recs[0].encode();
        assert_eq!(b.len(), 22);
        assert_eq!(b[1], T_OPEN);
        assert_eq!(&b[6..12], &[10, 90, 0, 1, 0x25, 0x17]);
        assert_eq!(&b[12..18], &[192, 168, 1, 20, 0xc7, 0x38]);
        assert_eq!(&b[18..22], &(4u32 << 20).to_be_bytes());
        let b = recs[3].encode();
        assert_eq!(b.len(), DATA_HDR + 3);
        assert_eq!(&b[6..14], &(1u64 << 40).to_be_bytes());
        assert_eq!(&b[14..], &data);
        assert_eq!(recs[4].encode().len(), 22);
        assert_eq!(recs[5].encode().len(), 22 + 32);
        assert_eq!(&recs[5].encode()[22..30], &200u64.to_be_bytes());
        assert_eq!(recs[6].encode().len(), 14);
        assert_eq!(recs[7].encode().len(), 7);
        // more than SACK_MAX ranges, or a partial pair: rejected
        let many: Vec<(u64, u64)> = (0..=SACK_MAX as u64).map(|k| (10 * k + 1, 10 * k + 2)).collect();
        assert!(Rec::decode(&Rec::Ack { id: 1, cum: 0, win_end: 9, sack: &sack_bytes(&many) }.encode()).is_none());
        assert_eq!(sack_pairs(&sack_bytes(&many[..3])), many[..3].to_vec());
        assert_eq!(recs[1].encode()[6], ST_OK);
        // an empty DATA record, an unknown type, an OPEN_OK that is not OK
        assert!(Rec::decode(&[0, T_DATA, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0]).is_none());
        assert!(Rec::decode(&[0, 9, 0, 0, 0, 1, 0]).is_none());
        assert!(Rec::decode(&[0, T_OPEN_OK, 0, 0, 0, 1, 3, 0, 0, 0, 0]).is_none());
        assert!(Rec::decode(&[0, T_OPEN_FAIL, 0, 0, 0, 1, 0, 0, 0, 0, 0]).is_none());
        assert!(Rec::decode(&[0, T_RST, 0]).is_none());
        assert!(recs.iter().filter(|r| !r.is_ctrl()).count() == 1);
    }

    #[test]
    fn sack_reports_held_ranges_and_recovers_every_hole_once_per_guard() {
        let mut rx = RxSide::new(1 << 20);
        for off in [1000u64, 1100, 3000, 5000] {
            rx.on_data(off, &[1; 100]);
        }
        assert!(rx.hole());
        // adjacent segments merge; the limit cuts the list
        assert_eq!(rx.sack(16), vec![(1000, 1200), (3000, 3100), (5000, 5100)]);
        assert_eq!(rx.sack(2), vec![(1000, 1200), (3000, 3100)]);

        let mut tx = TxSide::new(1 << 20);
        tx.push(&vec![7u8; 6000], 0);
        let sack = rx.sack(16);
        let h = tx.sack_holes(&sack, 10, 500, 1 << 20);
        // every gap below the last block, nothing past it
        let r: Vec<(u64, usize)> = h.iter().map(|(o, d)| (*o, d.len())).collect();
        assert_eq!(r, vec![(0, 1000), (1200, 1800), (3100, 1900)]);
        // not again within the guard, again after it
        assert!(tx.sack_holes(&sack, 400, 500, 1 << 20).is_empty());
        assert_eq!(tx.sack_holes(&sack, 600, 500, 1 << 20).len(), 3);
        // the budget caps one call; cum moving past a hole drops it
        tx.on_ack(1200, 1 << 20, 700);
        let h = tx.sack_holes(&[(3000, 3100), (5000, 5100)], 2000, 500, 1000);
        let r: Vec<(u64, usize)> = h.iter().map(|(o, d)| (*o, d.len())).collect();
        assert_eq!(r, vec![(1200, 1000)]);
        assert!(tx.sack_sent.keys().all(|&k| k >= 1200));
    }

    #[test]
    fn rx_reorders_dedups_and_bounds_the_window() {
        let mut rx = RxSide::new(10_000);
        assert_eq!(rx.on_data(100, &[1; 100]), RxVerdict::New(100));
        assert!(rx.front().is_none(), "a hole at 0");
        assert_eq!(rx.on_data(0, &[0; 100]), RxVerdict::New(100));
        assert_eq!(rx.front().unwrap().len(), 100);
        // duplicates: whole, inside a segment, across two segments
        assert_eq!(rx.on_data(0, &[0; 100]), RxVerdict::Dup);
        assert_eq!(rx.on_data(150, &[1; 10]), RxVerdict::Dup);
        assert_eq!(rx.on_data(50, &[0; 100]), RxVerdict::Dup);
        // a partial overlap keeps only the new part
        assert_eq!(rx.on_data(150, &[1; 100]), RxVerdict::New(50));
        assert_eq!(rx.held, 250);
        // write in pieces; bytes come out in offset order
        let mut out = Vec::new();
        while let Some(b) = rx.front() {
            let n = b.len().min(70);
            out.extend_from_slice(&b[..n]);
            rx.consumed(n);
        }
        assert_eq!(out.len(), 250);
        assert!(out[..100].iter().all(|&x| x == 0) && out[100..].iter().all(|&x| x == 1));
        assert_eq!((rx.cum, rx.held), (250, 0));
        // below cum: duplicate
        assert_eq!(rx.on_data(0, &[0; 10]), RxVerdict::Dup);
        // past the advertised window: refused, nothing kept
        assert_eq!(rx.on_data(9_990, &[2; 20]), RxVerdict::OutOfWindow);
        assert_eq!(rx.on_data(u64::MAX - 1, &[2; 20]), RxVerdict::OutOfWindow);
        assert_eq!(rx.held, 0);
        // the window grows with cum and never shrinks
        assert_eq!(rx.advertise(10_000), 10_250);
        assert_eq!(rx.advertise(0), 10_250);
        assert_eq!(rx.on_data(10_240, &[3; 10]), RxVerdict::New(10));
        // FIN: data past it, or a FIN below received bytes, contradict
        let mut rx = RxSide::new(1000);
        assert_eq!(rx.on_data(0, &[5; 300]), RxVerdict::New(300));
        assert!(!rx.on_fin(200), "FIN below received data");
        assert!(rx.on_fin(400));
        assert!(rx.on_fin(400), "repeated FIN");
        assert!(!rx.on_fin(401));
        assert_eq!(rx.on_data(390, &[5; 20]), RxVerdict::PastFin);
        rx.consumed(300);
        assert!(!rx.all_written());
        assert_eq!(rx.on_data(300, &[5; 100]), RxVerdict::New(100));
        rx.consumed(100);
        assert!(rx.all_written());
        assert_eq!((rx.ack_cum(false), rx.ack_cum(true)), (400, 401));
    }

    #[test]
    fn tx_window_zero_reads_nothing() {
        let mut tx = TxSide::new(0);
        assert_eq!(tx.room(), 0, "no window: the socket is not read");
        tx.on_ack(0, 3000, 1);
        assert_eq!(tx.room(), 3000);
        assert_eq!(tx.push(&[1; 1000], 2), 0);
        assert_eq!(tx.push(&[2; 2000], 3), 1000);
        assert_eq!(tx.room(), 0, "window used up");
        // an older, smaller window end changes nothing
        tx.on_ack(0, 2000, 4);
        assert_eq!(tx.room(), 0);
        assert!(tx.on_ack(1500, 4500, 5));
        assert_eq!((tx.una, tx.buf.len(), tx.room()), (1500, 1500, 1500));
        // a bogus cum past what was sent is capped
        tx.on_ack(9999, 4500, 6);
        assert_eq!((tx.una, tx.buf.len()), (3000, 0));
        assert_eq!(tx.set_fin(7), 3000);
        assert_eq!(tx.room(), 0, "after EOF nothing more is read");
        assert!(tx.outstanding());
        assert!(tx.on_ack(3001, 4500, 8));
        assert!(tx.fin_acked && !tx.outstanding());
    }

    #[test]
    fn tx_fallback_timer_backs_off() {
        let base = 1_000_000;
        let mut tx = TxSide::new(1 << 20);
        tx.push(&vec![7u8; 100_000], 0);
        assert!(tx.retx(999_999, base).is_none(), "not before the timeout");
        let (off, d, fin) = tx.retx(1_000_000, base).unwrap();
        assert_eq!((off, d.len(), fin), (0, RETX_MAX, false));
        // doubles: 2 s, 4 s, 8 s, then stays at 8 s
        assert!(tx.retx(2_999_999, base).is_none());
        assert!(tx.retx(3_000_000, base).is_some());
        assert!(tx.retx(6_999_999, base).is_none());
        assert!(tx.retx(7_000_000, base).is_some());
        assert!(tx.retx(15_000_000, base).is_some());
        assert!(tx.retx(22_999_999, base).is_none());
        assert!(tx.retx(23_000_000, base).is_some());
        // progress resets it to the base and moves the start
        assert!(tx.on_ack(60_000, 1 << 20, 24_000_000));
        assert!(tx.retx(24_999_999, base).is_none());
        let (off, d, _) = tx.retx(25_000_000, base).unwrap();
        assert_eq!((off, d.len()), (60_000, 40_000));
        // all data acknowledged, the FIN not: the FIN alone goes again
        tx.set_fin(25_000_001);
        tx.on_ack(100_000, 1 << 20, 26_000_000);
        let (off, d, fin) = tx.retx(27_000_000, base).unwrap();
        assert_eq!((off, d.len(), fin), (100_000, 0, true));
        tx.on_ack(100_001, 1 << 20, 27_500_000);
        assert!(tx.retx(40_000_000, base).is_none(), "nothing outstanding");
        // after an idle spell the timer starts with the next byte
        tx = TxSide::new(1 << 20);
        tx.push(&[1; 10], 50_000_000);
        assert!(tx.retx(50_500_000, base).is_none());
    }

    #[test]
    fn duplicate_acks_trigger_one_fast_retransmission() {
        let w = (1u64 << 20) + 5000;
        let mut tx = TxSide::new(1 << 20);
        tx.push(&vec![1u8; 50_000], 0);
        tx.on_ack(10_000, 1 << 20, 1);
        assert!(tx.fast(16_000).is_none());
        // a window update is not a duplicate; DUP_ACKS plain repeats are
        tx.on_ack(10_000, w, 2);
        for t in 0..DUP_ACKS - 1 {
            tx.on_ack(10_000, w, 3 + t as u64);
        }
        assert!(tx.fast(16_000).is_none(), "one short");
        tx.on_ack(10_000, w, 10);
        let (off, d) = tx.fast(16_000).unwrap();
        assert_eq!((off, d.len()), (10_000, 16_000));
        assert!(d.iter().all(|&b| b == 1));
        // once per cum: more duplicates for the same hole change nothing
        for t in 11..30 {
            tx.on_ack(10_000, w, t);
        }
        assert!(tx.fast(16_000).is_none());
        // the next hole gets its own
        tx.on_ack(30_000, w, 31);
        for t in 0..DUP_ACKS {
            tx.on_ack(30_000, w, 32 + t as u64);
        }
        assert_eq!(tx.fast(16_000).map(|x| x.0), Some(30_000));
        // after a fallback retransmission its duplicates start none
        tx.on_ack(40_000, w, 40);
        assert!(tx.retx(40 + 1_000_000, 1_000_000).is_some());
        for t in 0..2 * DUP_ACKS {
            tx.on_ack(40_000, w, 1_000_100 + t as u64);
        }
        assert!(tx.fast(16_000).is_none());
        // nothing outstanding: no duplicates at all
        tx.on_ack(50_000, w, 2_000_000);
        for t in 0..2 * DUP_ACKS {
            tx.on_ack(50_000, w, 2_000_001 + t as u64);
        }
        assert_eq!(tx.dups, 0);
    }

    // ---- two stream layers joined by an in-process wire, over loopback

    /// Records go straight to the peer layer, in order; `drop` may lose
    /// some (what the data plane can lose: a record its ARQ gave up on).
    struct TestWire {
        peer: OnceLock<Weak<Streams>>,
        stats: Stats,
        n: AtomicU64,
        drop: Box<dyn Fn(&Rec, u64) -> bool + Send + Sync>,
        space: AtomicUsize,
    }

    impl Wire for TestWire {
        fn push(&self, rec: Vec<u8>, _ctrl: bool) {
            let n = self.n.fetch_add(1, Relaxed);
            if (self.drop)(&Rec::decode(&rec).unwrap(), n) {
                return;
            }
            if let Some(p) = self.peer.get().and_then(Weak::upgrade) {
                p.on_record(rec);
            }
        }
        fn space(&self) -> usize {
            self.space.load(Relaxed)
        }
        fn rtt_us(&self) -> u64 {
            10_000
        }
        fn stats(&self) -> &Stats {
            &self.stats
        }
    }

    fn cfg(role: Role) -> StreamCfg {
        StreamCfg {
            role,
            win: 256 << 10,
            mem: 32 << 20,
            local_buf: 64 << 10,
            connect_ms: 2000,
            max: 64,
            acl: Acl { allow: vec![Cidr::parse("127.0.0.0/8").unwrap()], ..Default::default() },
            rec_data: 1360,
            unit_us: 1_000_000,
        }
    }

    type Drop = Box<dyn Fn(&Rec, u64) -> bool + Send + Sync>;

    struct Rig {
        c: Arc<Streams>,
        s: Arc<Streams>,
        cw: Arc<TestWire>,
        sw: Arc<TestWire>,
    }

    impl Rig {
        fn new(ccfg: StreamCfg, scfg: StreamCfg, cdrop: Drop, sdrop: Drop) -> Rig {
            let mk = |d: Drop| {
                Arc::new(TestWire { peer: OnceLock::new(), stats: Stats::default(), n: AtomicU64::new(0), drop: d, space: AtomicUsize::new(1 << 30) })
            };
            let (cw, sw) = (mk(cdrop), mk(sdrop));
            let c = Streams::start(cw.clone(), ccfg).unwrap();
            let s = Streams::start(sw.clone(), scfg).unwrap();
            let _ = cw.peer.set(Arc::downgrade(&s));
            let _ = sw.peer.set(Arc::downgrade(&c));
            Rig { c, s, cw, sw }
        }

        fn plain() -> Rig {
            Rig::new(cfg(Role::Client), cfg(Role::Server), Box::new(|_, _| false), Box::new(|_, _| false))
        }

        /// One offloaded connection: (the LAN host's end, the destination's
        /// end).
        fn connect(&self, dst: &TcpListener) -> (TcpStream, TcpStream) {
            let lan = TcpListener::bind("127.0.0.1:0").unwrap();
            let host = TcpStream::connect(lan.local_addr().unwrap()).unwrap();
            let (acc, from) = lan.accept().unwrap();
            let std::net::SocketAddr::V4(src) = from else { panic!() };
            let std::net::SocketAddr::V4(d) = dst.local_addr().unwrap() else { panic!() };
            self.c.open(acc, src, d);
            let (far, _) = dst.accept().unwrap();
            (host, far)
        }

        fn stop(self) {
            self.c.stop();
            self.s.stop();
        }
    }

    fn random(n: usize, seed: u64) -> Vec<u8> {
        let mut r = Rng::new(seed);
        (0..n).map(|_| r.next_u64() as u8).collect()
    }

    fn sender(s: &TcpStream, data: Vec<u8>) -> thread::JoinHandle<()> {
        let s = s.try_clone().unwrap();
        thread::spawn(move || {
            (&s).write_all(&data).unwrap();
            s.shutdown(Shutdown::Write).unwrap();
        })
    }

    fn receiver(s: &TcpStream) -> thread::JoinHandle<Vec<u8>> {
        let s = s.try_clone().unwrap();
        thread::spawn(move || {
            let mut v = Vec::new();
            (&s).read_to_end(&mut v).unwrap();
            v
        })
    }

    fn wait_for(what: &str, by: Duration, f: impl Fn() -> bool) {
        let t0 = Instant::now();
        while !f() {
            assert!(t0.elapsed() < by, "{what}: not within {by:?}");
            thread::sleep(Duration::from_millis(10));
        }
    }

    /// Read `s` until it fails; it must fail with a reset (not EOF) by `by`.
    fn expect_reset(s: &TcpStream, by: Instant) {
        let _ = s.set_read_timeout(Some(Duration::from_millis(50)));
        let mut buf = vec![0u8; 1 << 16];
        loop {
            assert!(Instant::now() < by, "no reset in time");
            match (&*s).read(&mut buf) {
                Ok(0) => panic!("EOF instead of a reset"),
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::ConnectionReset => return,
                Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) => {}
                Err(e) => panic!("{e}"),
            }
        }
    }

    #[test]
    fn streams_carry_bytes_both_ways_and_close_cleanly() {
        let r = Rig::plain();
        let dst = TcpListener::bind("127.0.0.1:0").unwrap();
        let (host, far) = r.connect(&dst);
        let (up, down) = (random(4 << 20, 1), random(4 << 20, 2));
        let (w1, w2) = (sender(&host, up.clone()), sender(&far, down.clone()));
        let (r1, r2) = (receiver(&far), receiver(&host));
        assert!(r1.join().unwrap() == up, "upload differs");
        assert!(r2.join().unwrap() == down, "download differs");
        w1.join().unwrap();
        w2.join().unwrap();
        for w in [&r.cw, &r.sw] {
            wait_for("both ends closed", Duration::from_secs(3), || Stats::get(&w.stats.tcpo_active) == 0 && Stats::get(&w.stats.tcpo_open_ok) == 1);
            assert_eq!(Stats::get(&w.stats.tcpo_reset), 0);
            assert_eq!(Stats::get(&w.stats.tcpo_stream_tx_bytes), 4 << 20);
            assert_eq!(Stats::get(&w.stats.tcpo_stream_rx_bytes), 4 << 20);
            assert_eq!(Stats::get(&w.stats.tcpo_stream_retx), 0);
            assert_eq!(Stats::get(&w.stats.tcpo_stream_drop), 0);
        }
        assert_eq!(Stats::get(&r.cw.stats.tcpo_up_bytes), 4 << 20);
        assert_eq!(Stats::get(&r.cw.stats.tcpo_down_bytes), 4 << 20);
        assert!(r.c.hub.reg.lock().unwrap().is_empty() && r.s.hub.reg.lock().unwrap().is_empty());
        r.stop();
    }

    #[test]
    fn fallback_retransmit_recovers_lost_records() {
        // every 100th DATA record either way, the first FIN each way and a
        // fifth of the ACKs (DIRECT, no ARQ) are lost: only the stream
        // layer's own timers and answers can bring them back
        let fins = Arc::new(AtomicU64::new(0));
        let lossy = |fins: Arc<AtomicU64>| -> Drop {
            Box::new(move |r: &Rec, n: u64| match r {
                Rec::Data { .. } => n % 100 == 7,
                Rec::Fin { .. } => fins.fetch_add(1, Relaxed) < 2,
                Rec::Ack { .. } => n % 5 == 3,
                _ => false,
            })
        };
        let mut c = cfg(Role::Client);
        c.unit_us = 100_000;
        let mut sc = cfg(Role::Server);
        sc.unit_us = 100_000;
        let r = Rig::new(c, sc, lossy(fins.clone()), lossy(fins.clone()));
        let dst = TcpListener::bind("127.0.0.1:0").unwrap();
        let (host, far) = r.connect(&dst);
        let (up, down) = (random(1 << 20, 3), random(1 << 20, 4));
        let (w1, w2) = (sender(&host, up.clone()), sender(&far, down.clone()));
        let (r1, r2) = (receiver(&far), receiver(&host));
        assert!(r1.join().unwrap() == up, "upload differs");
        assert!(r2.join().unwrap() == down, "download differs");
        w1.join().unwrap();
        w2.join().unwrap();
        for w in [&r.cw, &r.sw] {
            wait_for("closed", Duration::from_secs(10), || Stats::get(&w.stats.tcpo_active) == 0);
            assert!(Stats::get(&w.stats.tcpo_stream_retx) > 0);
            assert_eq!(Stats::get(&w.stats.tcpo_reset), 0);
        }
        r.stop();
    }

    #[test]
    fn half_close_keeps_the_other_direction() {
        let r = Rig::plain();
        let dst = TcpListener::bind("127.0.0.1:0").unwrap();
        let (host, far) = r.connect(&dst);
        let (up, down) = (random(1 << 20, 5), random(2 << 20, 6));
        let w1 = sender(&host, up.clone());
        let mut got = Vec::new();
        (&far).read_to_end(&mut got).unwrap();
        assert!(got == up, "upload differs");
        w1.join().unwrap();
        // the LAN host has half-closed; the destination still sends
        let w2 = sender(&far, down.clone());
        let mut got = Vec::new();
        (&host).read_to_end(&mut got).unwrap();
        assert!(got == down, "download after the half-close differs");
        w2.join().unwrap();
        wait_for("closed", Duration::from_secs(3), || Stats::get(&r.cw.stats.tcpo_active) == 0 && Stats::get(&r.sw.stats.tcpo_active) == 0);
        r.stop();
    }

    #[test]
    fn a_reset_reaches_the_other_end_within_1s() {
        for from_host in [true, false] {
            let r = Rig::plain();
            let dst = TcpListener::bind("127.0.0.1:0").unwrap();
            let (host, far) = r.connect(&dst);
            (&host).write_all(b"ping").unwrap();
            (&far).read_exact(&mut [0u8; 4]).unwrap();
            // keep both directions busy so a writer can drain the reset error first
            let (gone, other) = if from_host { (host, far) } else { (far, host) };
            let o2 = other.try_clone().unwrap();
            let pump = thread::spawn(move || while (&o2).write_all(&[0u8; 4096]).is_ok() {});
            thread::sleep(Duration::from_millis(100));
            let t0 = Instant::now();
            set_linger0(&gone);
            drop(gone);
            expect_reset(&other, t0 + Duration::from_secs(1));
            drop(other);
            let _ = pump.join();
            for w in [&r.cw, &r.sw] {
                wait_for("reset counted, nothing active", Duration::from_secs(2), || {
                    Stats::get(&w.stats.tcpo_reset) == 1 && Stats::get(&w.stats.tcpo_active) == 0
                });
            }
            r.stop();
        }
    }

    #[test]
    fn open_to_a_closed_port_resets_the_lan_side() {
        let r = Rig::plain();
        // a port nobody listens on
        let closed = TcpListener::bind("127.0.0.1:0").unwrap();
        let std::net::SocketAddr::V4(d) = closed.local_addr().unwrap() else { panic!() };
        drop(closed);
        let lan = TcpListener::bind("127.0.0.1:0").unwrap();
        let host = TcpStream::connect(lan.local_addr().unwrap()).unwrap();
        let (acc, _) = lan.accept().unwrap();
        let t0 = Instant::now();
        r.c.open(acc, a("127.0.0.1:1"), d);
        expect_reset(&host, t0 + Duration::from_secs(1));
        wait_for("open_fail", Duration::from_secs(1), || Stats::get(&r.cw.stats.tcpo_open_fail) == 1 && Stats::get(&r.sw.stats.tcpo_open_fail) == 1);
        // a policy-denied destination answers the same way
        let mut sc = cfg(Role::Server);
        sc.acl = Acl::default(); // 127/8 denied again
        let r2 = Rig::new(cfg(Role::Client), sc, Box::new(|_, _| false), Box::new(|_, _| false));
        let dst = TcpListener::bind("127.0.0.1:0").unwrap();
        let std::net::SocketAddr::V4(d) = dst.local_addr().unwrap() else { panic!() };
        let host = TcpStream::connect(lan.local_addr().unwrap()).unwrap();
        let (acc, _) = lan.accept().unwrap();
        r2.c.open(acc, a("127.0.0.1:1"), d);
        expect_reset(&host, Instant::now() + Duration::from_secs(1));
        dst.set_nonblocking(true).unwrap();
        assert!(dst.accept().is_err(), "the denied destination was connected");
        r.stop();
        r2.stop();
    }

    #[test]
    fn the_first_bytes_go_with_the_open() {
        // the first OPEN_OK is lost (it comes again only when the OPEN is
        // resent, a unit later): the request must not wait an extra RTT for
        // OPEN_OK before its first bytes leave.
        let oks = Arc::new(AtomicU64::new(0));
        let o2 = oks.clone();
        let mut c = cfg(Role::Client);
        c.unit_us = 300_000;
        let r = Rig::new(
            c,
            cfg(Role::Server),
            Box::new(|_, _| false),
            Box::new(move |rec, _| matches!(rec, Rec::OpenOk { .. }) && o2.fetch_add(1, Relaxed) == 0),
        );
        let dst = TcpListener::bind("127.0.0.1:0").unwrap();
        let t0 = Instant::now();
        let (host, far) = r.connect(&dst);
        (&host).write_all(b"GET / HTTP/1.1").unwrap();
        far.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let mut b = [0u8; 14];
        (&far).read_exact(&mut b).unwrap();
        assert_eq!(&b, b"GET / HTTP/1.1");
        assert!(t0.elapsed() < Duration::from_millis(150), "the request waited for OPEN_OK: {:?}", t0.elapsed());
        r.stop();
    }

    #[test]
    fn bytes_ahead_of_their_open_are_not_reset() {
        // the first OPEN is lost and the early DATA reaches the server first:
        // the server must not reset a stream it has not seen yet; the OPEN
        // comes again a unit later and the DATA after it
        let opens = Arc::new(AtomicU64::new(0));
        let o2 = opens.clone();
        let mut c = cfg(Role::Client);
        c.unit_us = 100_000;
        let r = Rig::new(
            c,
            cfg(Role::Server),
            Box::new(move |rec, _| matches!(rec, Rec::Open { .. }) && o2.fetch_add(1, Relaxed) == 0),
            Box::new(|_, _| false),
        );
        let dst = TcpListener::bind("127.0.0.1:0").unwrap();
        let lan = TcpListener::bind("127.0.0.1:0").unwrap();
        let host = TcpStream::connect(lan.local_addr().unwrap()).unwrap();
        (&host).write_all(b"hello").unwrap();
        let (acc, from) = lan.accept().unwrap();
        let std::net::SocketAddr::V4(src) = from else { panic!() };
        let std::net::SocketAddr::V4(d) = dst.local_addr().unwrap() else { panic!() };
        r.c.open(acc, src, d);
        let (far, _) = dst.accept().unwrap();
        far.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut b = [0u8; 5];
        (&far).read_exact(&mut b).unwrap();
        assert_eq!(&b, b"hello");
        assert_eq!(Stats::get(&r.cw.stats.tcpo_reset) + Stats::get(&r.cw.stats.tcpo_open_fail), 0, "the stream was reset");
        r.stop();
    }

    #[test]
    fn an_unanswered_open_times_out() {
        // nothing reaches the server: OPEN goes 4 times, then the LAN side is
        // reset after 8 units (0.8 s here)
        let opens = Arc::new(AtomicU64::new(0));
        let o2 = opens.clone();
        let mut c = cfg(Role::Client);
        c.unit_us = 100_000;
        let r = Rig::new(
            c,
            cfg(Role::Server),
            Box::new(move |rec, _| {
                if matches!(rec, Rec::Open { .. }) {
                    o2.fetch_add(1, Relaxed);
                }
                true
            }),
            Box::new(|_, _| false),
        );
        let lan = TcpListener::bind("127.0.0.1:0").unwrap();
        let host = TcpStream::connect(lan.local_addr().unwrap()).unwrap();
        let (acc, _) = lan.accept().unwrap();
        let t0 = Instant::now();
        r.c.open(acc, a("127.0.0.1:1"), a("127.0.0.1:2"));
        expect_reset(&host, t0 + Duration::from_secs(2));
        assert!(t0.elapsed() >= Duration::from_millis(750), "gave up early: {:?}", t0.elapsed());
        assert_eq!(opens.load(Relaxed), 4);
        assert_eq!(Stats::get(&r.cw.stats.tcpo_open_fail), 1);
        r.stop();
    }

    #[test]
    fn memory_cap_refuses_new_connections_and_stops_reading() {
        // the peer never sees DATA, so nothing is acknowledged: the client's
        // retained bytes reach tcp_offload_mem and stay there
        let mut cc = cfg(Role::Client);
        cc.mem = 100_000;
        cc.unit_us = 10_000_000; // no fallback resend during the test
        let r = Rig::new(cc, cfg(Role::Server), Box::new(|rec, _| matches!(rec, Rec::Data { .. })), Box::new(|_, _| false));
        let dst = TcpListener::bind("127.0.0.1:0").unwrap();
        let (host, _far) = r.connect(&dst);
        wait_for("opened", Duration::from_secs(1), || Stats::get(&r.cw.stats.tcpo_open_ok) == 1);
        let h2 = host.try_clone().unwrap();
        let _w = thread::spawn(move || while (&h2).write_all(&[0u8; 65536]).is_ok() {});
        wait_for("buffers full", Duration::from_secs(2), || Stats::get(&r.cw.stats.tcpo_stream_tx_bytes) >= 100_000);
        thread::sleep(Duration::from_millis(200));
        let sent = Stats::get(&r.cw.stats.tcpo_stream_tx_bytes);
        assert!(sent <= 100_000, "read past the cap: {sent}");
        // a second connection is refused at once
        let lan = TcpListener::bind("127.0.0.1:0").unwrap();
        let h = TcpStream::connect(lan.local_addr().unwrap()).unwrap();
        let (acc, _) = lan.accept().unwrap();
        r.c.open(acc, a("127.0.0.1:1"), a("127.0.0.1:2"));
        expect_reset(&h, Instant::now() + Duration::from_secs(1));
        assert_eq!(Stats::get(&r.cw.stats.tcpo_refused), 1);
        assert_eq!(Stats::get(&r.cw.stats.tcpo_open_ok), 1);
        r.stop();
    }

    #[test]
    fn a_full_queue_and_a_closed_window_stop_reading() {
        // the destination never reads: the server's buffer fills to the
        // window, then the client's reads stop - nothing is dropped
        let mut sc = cfg(Role::Server);
        sc.win = 128 << 10;
        let r = Rig::new(cfg(Role::Client), sc, Box::new(|_, _| false), Box::new(|_, _| false));
        let dst = TcpListener::bind("127.0.0.1:0").unwrap();
        let (host, _far) = r.connect(&dst);
        let h2 = host.try_clone().unwrap();
        let _w = thread::spawn(move || while (&h2).write_all(&[0u8; 65536]).is_ok() {});
        thread::sleep(Duration::from_millis(500));
        let a1 = Stats::get(&r.cw.stats.tcpo_stream_tx_bytes);
        thread::sleep(Duration::from_millis(300));
        let a2 = Stats::get(&r.cw.stats.tcpo_stream_tx_bytes);
        assert_eq!(a1, a2, "still sending into a closed window");
        assert_eq!(Stats::get(&r.sw.stats.tcpo_stream_drop), 0);
        // what the server holds is within its window
        let held = Stats::get(&r.sw.stats.tcpo_stream_rx_bytes) - Stats::get(&r.sw.stats.tcpo_up_bytes);
        assert!(held <= 128 << 10, "held {held}");
        // no queue space: nothing more is read either
        r.cw.space.store(0, Relaxed);
        let dst2 = TcpListener::bind("127.0.0.1:0").unwrap();
        let (host2, mut far2) = r.connect(&dst2);
        (&host2).write_all(b"x").unwrap();
        thread::sleep(Duration::from_millis(300));
        far2.set_nonblocking(true).unwrap();
        assert!(far2.read(&mut [0u8; 8]).is_err(), "read with no queue space");
        r.cw.space.store(1 << 30, Relaxed);
        r.c.on_space();
        far2.set_nonblocking(false).unwrap();
        let mut b = [0u8; 1];
        far2.read_exact(&mut b).unwrap();
        assert_eq!(&b, b"x");
        r.stop();
    }

    #[test]
    fn exit_resets_every_stream_and_session_reset_too() {
        let r = Rig::plain();
        let dst = TcpListener::bind("127.0.0.1:0").unwrap();
        let (host, far) = r.connect(&dst);
        (&host).write_all(b"hello").unwrap();
        (&far).read_exact(&mut [0u8; 5]).unwrap();
        assert_eq!(r.c.reset_all(), 1);
        let by = Instant::now() + Duration::from_secs(1);
        expect_reset(&host, by);
        expect_reset(&far, by);
        // no new streams after that
        let lan = TcpListener::bind("127.0.0.1:0").unwrap();
        let h = TcpStream::connect(lan.local_addr().unwrap()).unwrap();
        let (acc, _) = lan.accept().unwrap();
        r.c.open(acc, a("127.0.0.1:1"), a("127.0.0.1:2"));
        expect_reset(&h, Instant::now() + Duration::from_secs(1));
        r.stop();
        // a session change: local sockets reset, no records needed
        let r = Rig::plain();
        let (host, far) = r.connect(&dst);
        (&host).write_all(b"hello").unwrap();
        (&far).read_exact(&mut [0u8; 5]).unwrap();
        r.c.on_reset();
        expect_reset(&host, Instant::now() + Duration::from_secs(1));
        r.stop();
    }
}
