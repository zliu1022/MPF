// Traffic generators + host agent. Each side of the tunnel gets a HostAgent
// that plays "the LAN client" (client side) or "the internet" (server side):
// it answers echo-type requests and feeds collectors. Flows inject packets
// into the engine's sim-TUN and read results from the agent's collectors.
//
// Packet conventions (all IPv4, crafted with classify::testpkt):
//   ping  : ICMP echo req/reply, payload [seq u32][ts u64] pad->56
//   dns   : UDP dport 53 (query) / sport 53 (reply), payload [seq][ts]
//   cbr   : UDP dport 9 one-way sink, payload [seq][ts] pad->N
//   aimd  : "TCP" dport 5000+i data 1200B payload [seq u32][ts u64]...
//           pure ack (no payload, like a real stack) from sport 5000+i:
//           ack field = cum, seq field = latest, TS option TSval = latest_ts
//
// AIMD is a deliberately small CUBIC-like loop (slow start, CUBIC growth,
// SACK scoreboard with RACK-style reorder window, RFC6298 RTO) so bulk
// behaves like a real client stack against loss/reorder/latency. It must
// never be harsher than Linux: without SACK a burst of drops took one RTO
// per 4 packets to repair (otherwise S2c can see multi-second stalls).

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::mpsc::SyncSender;
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use crate::classify::testpkt;
use crate::tunio::SimHost;
use crate::util::{mono_us, Hist};

pub const CLIENT_IP: [u8; 4] = [10, 99, 0, 2];
pub const NET_IP: [u8; 4] = [93, 184, 216, 34];

fn rd32(b: &[u8]) -> u32 {
    u32::from_le_bytes(b[0..4].try_into().unwrap())
}
fn rd64(b: &[u8]) -> u64 {
    u64::from_le_bytes(b[0..8].try_into().unwrap())
}

// ------------------------------------------------------------ collectors ---

#[derive(Default)]
pub struct PingCol {
    pub sent: u64,
    pub recv: u64,
    pub rtt: Option<Hist>,
    pub last_rx_us: u64,
    pub max_gap_us: u64,
}

#[derive(Default)]
pub struct DnsCol {
    pub sent: u64,
    pub recv: u64,
    pub rtt: Option<Hist>,
}

#[derive(Default)]
pub struct CbrCol {
    pub recv: u64,
    pub bytes: u64,
    pub max_seq: u32,
    pub owd: Option<Hist>,
    pub last_rx_us: u64,
    pub max_gap_us: u64,
    pub first_rx_us: u64,
}

/// Disjoint [start, end) ranges of u32 sequence numbers.
#[derive(Default)]
pub struct Ranges {
    m: BTreeMap<u32, u32>,
    count: u64,
}

impl Ranges {
    pub fn insert(&mut self, a: u32, b: u32) {
        if a >= b {
            return;
        }
        let (mut a, mut b) = (a, b);
        if let Some((&s, &e)) = self.m.range(..=a).next_back() {
            if e >= a {
                a = s;
                b = b.max(e);
                self.m.remove(&s);
                self.count -= (e - s) as u64;
            }
        }
        while let Some((s, e)) = self.m.range(a..).next().map(|(&s, &e)| (s, e)) {
            if s > b {
                break;
            }
            b = b.max(e);
            self.m.remove(&s);
            self.count -= (e - s) as u64;
        }
        self.m.insert(a, b);
        self.count += (b - a) as u64;
    }
    pub fn contains(&self, x: u32) -> bool {
        self.m.range(..=x).next_back().map_or(false, |(_, &e)| x < e)
    }
    pub fn range_of(&self, x: u32) -> Option<(u32, u32)> {
        self.m.range(..=x).next_back().filter(|(_, &e)| x < e).map(|(&s, &e)| (s, e))
    }
    /// Drop everything below `x`.
    pub fn prune_below(&mut self, x: u32) {
        while let Some((s, e)) = self.m.iter().next().map(|(&s, &e)| (s, e)) {
            if s >= x {
                break;
            }
            self.m.remove(&s);
            self.count -= (e - s) as u64;
            if e > x {
                self.m.insert(x, e);
                self.count += (e - x) as u64;
                break;
            }
        }
    }
    /// Remove and return the range starting exactly at `x`.
    pub fn take_at(&mut self, x: u32) -> Option<u32> {
        let e = self.m.remove(&x)?;
        self.count -= (e - x) as u64;
        Some(e)
    }
    pub fn max_end(&self) -> Option<u32> {
        self.m.iter().next_back().map(|(_, &e)| e)
    }
    pub fn count(&self) -> u64 {
        self.count
    }
    pub fn len(&self) -> usize {
        self.m.len()
    }
    pub fn iter(&self) -> impl Iterator<Item = (u32, u32)> + '_ {
        self.m.iter().map(|(&s, &e)| (s, e))
    }
}

/// Receive window as Linux autotunes it (DRS, tcp_rcv_space_adjust): the
/// advertised window starts small and is reset each receiver-RTT to twice
/// what the application read in the last one.
const RWND_INIT: u64 = 64 * 1024;
const RWND_MAX: u64 = 3 << 20;

struct AimdRx {
    cum: u32, // highest contiguous seq received
    ooo: Ranges,
    bytes: u64,
    first_rx_us: u64,
    last_rx_us: u64,
    ack_pending: u32,
    rwnd: u64,
    drs_t0: u64,
    drs_b0: u64,
    rcv_rtt: f64,
}

#[derive(Default, Clone)]
pub struct AimdAckState {
    pub cum: u32,
    pub latest: u32,
    pub latest_ts: u64,
    pub acks: u64,
    pub blocks: Vec<(u32, u32)>, // SACK blocks not yet consumed by the sender
    pub rwnd: u64,               // receiver's advertised window, bytes (0 = none yet)
}

pub struct AgentState {
    pub ping: Mutex<PingCol>,
    pub dns: Mutex<DnsCol>,
    pub cbr: Mutex<CbrCol>,
    aimd_rx: Mutex<HashMap<u16, AimdRx>>,
    pub aimd_ack: Mutex<HashMap<u16, AimdAckState>>,
}

impl AgentState {
    fn new() -> Self {
        AgentState {
            ping: Mutex::new(PingCol { rtt: Some(Hist::new()), ..Default::default() }),
            dns: Mutex::new(DnsCol { rtt: Some(Hist::new()), ..Default::default() }),
            cbr: Mutex::new(CbrCol { owd: Some(Hist::new()), ..Default::default() }),
            aimd_rx: Mutex::new(HashMap::new()),
            aimd_ack: Mutex::new(HashMap::new()),
        }
    }
    /// (delivered_bytes, duration_us) per aimd stream port.
    pub fn aimd_delivered(&self) -> Vec<(u16, u64, u64)> {
        self.aimd_rx
            .lock()
            .unwrap()
            .iter()
            .map(|(p, r)| (*p, r.bytes, r.last_rx_us.saturating_sub(r.first_rx_us)))
            .collect()
    }
}

pub struct HostAgent {
    pub state: Arc<AgentState>,
    pub inject: SyncSender<Vec<u8>>,
    thread: Option<JoinHandle<()>>,
    running: Arc<AtomicBool>,
}

impl HostAgent {
    /// `is_net_side`: true for the server-side agent (answers as NET_IP).
    pub fn spawn(host: SimHost, is_net_side: bool) -> HostAgent {
        let state = Arc::new(AgentState::new());
        let running = Arc::new(AtomicBool::new(true));
        let inject = host.inject.clone();
        let st = state.clone();
        let run = running.clone();
        let inj = host.inject.clone();
        let thread = std::thread::spawn(move || {
            crate::util::boost_thread();
            let out = host.out.lock().unwrap();
            while run.load(Relaxed) {
                let pkt = match out.recv_timeout(Duration::from_millis(50)) {
                    Ok(p) => p,
                    Err(std::sync::mpsc::RecvTimeoutError::Timeout) => continue,
                    Err(_) => break,
                };
                dispatch(&st, &inj, &pkt, is_net_side);
            }
        });
        HostAgent { state, inject, thread: Some(thread), running }
    }

    pub fn stop(mut self) -> Arc<AgentState> {
        self.running.store(false, Relaxed);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
        self.state
    }
}

fn dispatch(st: &AgentState, inject: &SyncSender<Vec<u8>>, pkt: &[u8], is_net: bool) {
    if pkt.len() < 20 || pkt[0] >> 4 != 4 {
        return;
    }
    let ihl = ((pkt[0] & 0x0f) as usize) * 4;
    if pkt.len() < ihl + 8 {
        return;
    }
    let proto = pkt[9];
    let mut src = [0u8; 4];
    let mut dst = [0u8; 4];
    src.copy_from_slice(&pkt[12..16]);
    dst.copy_from_slice(&pkt[16..20]);
    let l4 = &pkt[ihl..];
    let now = mono_us();

    match proto {
        1 => {
            // ICMP echo
            if l4.len() < 8 + 12 {
                return;
            }
            let ty = l4[0];
            let pay = &l4[8..];
            if ty == 8 {
                // request -> reply; on the net side also record the c2s
                // one-way delay (same-process clock) for direction split
                if is_net && pay.len() >= 12 {
                    let ts = rd64(&pay[4..]);
                    let mut p = st.ping.lock().unwrap();
                    if let Some(h) = p.rtt.as_mut() {
                        h.add(now.saturating_sub(ts));
                    }
                }
                let mut reply = l4.to_vec();
                reply[0] = 0;
                let _ = inject.try_send(testpkt::ipv4(1, dst, src, &reply));
            } else if ty == 0 {
                let mut p = st.ping.lock().unwrap();
                p.recv += 1;
                let ts = rd64(&pay[4..]);
                if let Some(h) = p.rtt.as_mut() {
                    h.add(now.saturating_sub(ts));
                }
                if p.last_rx_us != 0 {
                    p.max_gap_us = p.max_gap_us.max(now - p.last_rx_us);
                }
                p.last_rx_us = now;
            }
        }
        17 => {
            if l4.len() < 8 {
                return;
            }
            let sport = u16::from_be_bytes([l4[0], l4[1]]);
            let dport = u16::from_be_bytes([l4[2], l4[3]]);
            let pay = &l4[8..];
            if dport == 53 && is_net && pay.len() >= 12 {
                // dns query -> reply (pad to ~140B answer)
                let mut ans = pay[..12].to_vec();
                ans.resize(140, 0xAB);
                let _ = inject.try_send(testpkt::ipv4(17, dst, src, &testpkt::udp(53, sport, &ans)));
            } else if sport == 53 && pay.len() >= 12 {
                let mut d = st.dns.lock().unwrap();
                d.recv += 1;
                let ts = rd64(&pay[4..]);
                if let Some(h) = d.rtt.as_mut() {
                    h.add(now.saturating_sub(ts));
                }
            } else if dport == 9 && pay.len() >= 12 {
                let mut c = st.cbr.lock().unwrap();
                c.recv += 1;
                c.bytes += pay.len() as u64;
                let seq = rd32(pay);
                let ts = rd64(&pay[4..]);
                if std::env::var_os("MPF_CBR_TRACE").is_some() {
                    eprintln!("[cbr] seq={seq} owd={}ms", now.saturating_sub(ts) / 1000);
                }
                c.max_seq = c.max_seq.max(seq);
                if let Some(h) = c.owd.as_mut() {
                    h.add(now.saturating_sub(ts));
                }
                if c.first_rx_us == 0 {
                    c.first_rx_us = now;
                }
                if c.last_rx_us != 0 {
                    c.max_gap_us = c.max_gap_us.max(now - c.last_rx_us);
                }
                c.last_rx_us = now;
            }
        }
        6 => {
            if l4.len() < 20 {
                return;
            }
            let sport = u16::from_be_bytes([l4[0], l4[1]]);
            let dport = u16::from_be_bytes([l4[2], l4[3]]);
            let doff = ((l4[12] >> 4) as usize) * 4;
            if l4.len() < doff {
                return;
            }
            let pay = &l4[doff..];
            if (5000..5100).contains(&dport) && pay.len() >= 100 {
                // aimd data (sport is dport+40000; acks go back on that port
                // pair so the two directions can't be confused) -> ack
                let seq = rd32(pay);
                let ts = rd64(&pay[4..]);
                let mut map = st.aimd_rx.lock().unwrap();
                let r = map.entry(dport).or_insert_with(|| AimdRx {
                    cum: 0,
                    ooo: Ranges::default(),
                    bytes: 0,
                    first_rx_us: now,
                    last_rx_us: now,
                    ack_pending: 0,
                    rwnd: RWND_INIT,
                    drs_t0: now,
                    drs_b0: 0,
                    rcv_rtt: 0.0,
                });
                if seq == r.cum + 1 {
                    r.cum = seq;
                    r.bytes += pay.len() as u64;
                    if let Some(e) = r.ooo.take_at(r.cum + 1) {
                        r.bytes += (e - (r.cum + 1)) as u64 * pay.len() as u64;
                        r.cum = e - 1;
                    }
                } else if seq > r.cum + 1 && r.ooo.len() < 4096 {
                    r.ooo.insert(seq, seq + 1);
                }
                r.last_rx_us = now;
                // receiver RTT from the data's one-way delay (symmetric path)
                let s_rtt = 2.0 * now.saturating_sub(ts) as f64;
                r.rcv_rtt = if r.rcv_rtt == 0.0 { s_rtt } else { 0.875 * r.rcv_rtt + 0.125 * s_rtt };
                if now >= r.drs_t0 + r.rcv_rtt as u64 {
                    let copied = r.bytes - r.drs_b0;
                    r.rwnd = r.rwnd.max(2 * copied).min(RWND_MAX);
                    r.drs_t0 = now;
                    r.drs_b0 = r.bytes;
                }
                let win = (r.rwnd / 128).min(u16::MAX as u64) as u16;
                let cum = r.cum;
                // SACK: the block holding this segment first, then the
                // highest others (RFC 2018)
                let mut blocks: Vec<(u32, u32)> = Vec::with_capacity(3);
                if let Some(b) = r.ooo.range_of(seq) {
                    blocks.push(b);
                }
                for b in r.ooo.iter().collect::<Vec<_>>().into_iter().rev() {
                    if blocks.len() >= 3 {
                        break;
                    }
                    if !blocks.contains(&b) {
                        blocks.push(b);
                    }
                }
                // delayed ack (like real stacks): every 2nd in-order packet,
                // immediately on any gap/reorder signal
                r.ack_pending += 1;
                let ack_now = seq != cum || r.ack_pending >= 2;
                if !ack_now {
                    drop(map);
                    return;
                }
                r.ack_pending = 0;
                drop(map);
                let ack = testpkt::tcp_pure_ack_sack(dport, sport, seq, cum, ts as u32, &blocks, win);
                let _ = inject.try_send(testpkt::ipv4(6, dst, src, &ack));
            } else if (5000..5100).contains(&sport) && pay.is_empty() && l4[13] & 0x10 != 0 {
                // pure ack for our aimd sender
                let latest = u32::from_be_bytes([l4[4], l4[5], l4[6], l4[7]]);
                let cum = u32::from_be_bytes([l4[8], l4[9], l4[10], l4[11]]);
                let rwnd = u16::from_be_bytes([l4[14], l4[15]]) as u64 * 128;
                let mut tsval = None;
                let mut sacks: Vec<(u32, u32)> = Vec::new();
                let mut i = 20;
                while i + 1 < doff {
                    let len = (l4[i + 1] as usize).max(2);
                    match l4[i] {
                        0 => break,
                        1 => {
                            i += 1;
                            continue;
                        }
                        8 if len == 10 && i + 10 <= doff => {
                            tsval = Some(u32::from_be_bytes([l4[i + 2], l4[i + 3], l4[i + 4], l4[i + 5]]));
                        }
                        5 if i + len <= doff => {
                            let mut o = i + 2;
                            while o + 8 <= i + len {
                                let a = u32::from_be_bytes([l4[o], l4[o + 1], l4[o + 2], l4[o + 3]]);
                                let b = u32::from_be_bytes([l4[o + 4], l4[o + 5], l4[o + 6], l4[o + 7]]);
                                sacks.push((a, b));
                                o += 8;
                            }
                        }
                        _ => {}
                    }
                    i += len;
                }
                let mut map = st.aimd_ack.lock().unwrap();
                let a = map.entry(sport).or_default();
                a.rwnd = rwnd;
                if a.blocks.len() < 1024 {
                    a.blocks.extend_from_slice(&sacks);
                }
                if cum >= a.cum {
                    a.cum = cum;
                }
                if latest >= a.latest {
                    a.latest = latest;
                    if let Some(tv) = tsval {
                        a.latest_ts = now.saturating_sub((now as u32).wrapping_sub(tv) as u64);
                    }
                }
                a.acks += 1;
            }
        }
        _ => {}
    }
}

// ----------------------------------------------------------------- flows ---

/// Fire-and-forget periodic injector (ping / dns / cbr).
pub struct Injector {
    thread: Option<JoinHandle<()>>,
    running: Arc<AtomicBool>,
}

impl Injector {
    pub fn stop(mut self) {
        self.running.store(false, Relaxed);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

fn spawn_paced(interval_us: u64, mut f: impl FnMut(u64) + Send + 'static) -> Injector {
    let running = Arc::new(AtomicBool::new(true));
    let run = running.clone();
    let thread = std::thread::spawn(move || {
        let mut next = mono_us();
        let mut i = 0u64;
        while run.load(Relaxed) {
            let now = mono_us();
            if now >= next {
                f(i);
                i += 1;
                next += interval_us;
                if now > next + interval_us * 4 {
                    next = now + interval_us; // fell behind: don't burst
                }
            } else {
                std::thread::sleep(Duration::from_micros((next - now).min(2000)));
            }
        }
    });
    Injector { thread: Some(thread), running }
}

pub fn ping_flow(agent: &HostAgent, interval_ms: u64) -> Injector {
    let inject = agent.inject.clone();
    let sent = Arc::downgrade(&agent.state);
    spawn_paced(interval_ms * 1000, move |i| {
        let mut pay = vec![0u8; 48];
        pay[..4].copy_from_slice(&(i as u32).to_le_bytes());
        pay[4..12].copy_from_slice(&mono_us().to_le_bytes());
        let _ = inject.try_send(testpkt::ipv4(1, CLIENT_IP, NET_IP, &testpkt::icmp_echo(i as u16, &pay)));
        if let Some(st) = sent.upgrade() {
            st.ping.lock().unwrap().sent += 1;
        }
    })
}

pub fn dns_flow(agent: &HostAgent, interval_ms: u64) -> Injector {
    let inject = agent.inject.clone();
    let sent = Arc::downgrade(&agent.state);
    spawn_paced(interval_ms * 1000, move |i| {
        let mut pay = vec![0u8; 28];
        pay[..4].copy_from_slice(&(i as u32).to_le_bytes());
        pay[4..12].copy_from_slice(&mono_us().to_le_bytes());
        let sport = 40000 + (i % 1000) as u16;
        let _ = inject.try_send(testpkt::ipv4(17, CLIENT_IP, NET_IP, &testpkt::udp(sport, 53, &pay)));
        if let Some(st) = sent.upgrade() {
            st.dns.lock().unwrap().sent += 1;
        }
    })
}

/// Constant-bitrate UDP towards the sink (dport 9) — `from`/`to` select
/// direction (inject on the sending side's agent).
pub fn cbr_flow(sender: &HostAgent, mbps: f64, pkt_payload: usize, from: [u8; 4], to: [u8; 4], sport: u16) -> Injector {
    let inject = sender.inject.clone();
    let interval_us = ((pkt_payload + 28) as f64 * 8.0 / mbps).max(20.0) as u64;
    spawn_paced(interval_us, move |i| {
        let mut pay = vec![0xCDu8; pkt_payload];
        pay[..4].copy_from_slice(&((i + 1) as u32).to_le_bytes());
        pay[4..12].copy_from_slice(&mono_us().to_le_bytes());
        let _ = inject.try_send(testpkt::ipv4(17, from, to, &testpkt::udp(sport, 9, &pay)));
    })
}

// ------------------------------------------------------------------ aimd ---

pub struct AimdReport {
    pub port: u16,
    pub sent_pkts: u64,
    pub retx: u64,
    pub loss_events: u64,
    pub final_cwnd: f64,
    pub rtt_ms_p50: f64,
}

/// Reno-ish bulk stream: returns a handle; call join() after the run.
pub struct AimdFlow {
    thread: Option<JoinHandle<AimdReport>>,
}

impl AimdFlow {
    pub fn join(mut self) -> AimdReport {
        self.thread.take().unwrap().join().unwrap()
    }
}

/// Sender socket buffer, in packets. `max > init` enables macOS-style
/// send-buffer autosizing (tcp_output: +8 KB per output while the peer's
/// window covers 4/5 of the buffer, the flow is not in recovery and the
/// send window covers the unsent part), as XNU does up to autosndbufmax.
#[derive(Clone, Copy)]
pub struct SendBuf {
    pub init_pkts: f64,
    pub max_pkts: f64,
}

impl SendBuf {
    pub const UNLIMITED: SendBuf = SendBuf { init_pkts: f64::MAX, max_pkts: f64::MAX };
}

pub fn aimd_flow(
    sender: &HostAgent,
    port: u16,
    duration_us: u64,
    from: [u8; 4],
    to: [u8; 4],
    init_rtt_ms: f64,
    sndbuf_cfg: SendBuf,
) -> AimdFlow {
    let inject = sender.inject.clone();
    let state = sender.state.clone();
    let thread = std::thread::spawn(move || {
        let start = mono_us();
        let end = start + duration_us;
        let mut seq = 0u32;
        let mut cwnd = 8.0f64;
        let mut ssthresh = f64::MAX;
        // CUBIC state (real clients run CUBIC, not Reno)
        let mut wmax = 0.0f64;
        let mut epoch_start = 0u64;
        let mut last_grow = start;
        let mut rtt_us = init_rtt_ms * 1000.0;
        let mut rttvar_us = rtt_us / 2.0; // RFC6298 init
        let mut rtt_hist = Hist::new();
        let mut sent_pkts = 0u64;
        let mut retx = 0u64;
        let mut loss_events = 0u64;
        let mut last_cum = 0u32;
        let mut cum_stall_since = start;
        let mut rto_backoff = 1.0f64; // RFC6298 5.5: doubles per RTO without progress
        let mut recover_until_seq = 0u32;
        let mut prev_latest = 0u32;
        let payload_len = 1200usize;
        let mut sacked = Ranges::default();
        let mut retx_at: HashMap<u32, u64> = HashMap::new();
        let mut last_scan = 0u64;
        let mut lost_pending = 0u64; // holes judged lost, not yet retransmitted
        let trace = std::env::var_os("MPF_TCP_TRACE").is_some();
        let mut sndbuf = sndbuf_cfg.init_pkts;
        let mut rwnd_pkts = f64::MAX;
        let mut next_trace = start;

        let build = |sq: u32| {
            let mut pay = vec![0u8; payload_len];
            pay[..4].copy_from_slice(&sq.to_le_bytes());
            pay[4..12].copy_from_slice(&mono_us().to_le_bytes());
            testpkt::ipv4(6, from, to, &testpkt::tcp(port + 40000, port, 0x10, &pay))
        };

        loop {
            let now = mono_us();
            if now >= end {
                break;
            }
            let (ack, blocks) = {
                let mut m = state.aimd_ack.lock().unwrap();
                let a = m.entry(port).or_default();
                let b = std::mem::take(&mut a.blocks);
                (a.clone(), b)
            };
            // rtt sample — only when the ack actually advanced, otherwise we
            // would re-sample a stale echo and inflate rtt without bound
            if ack.latest > prev_latest && ack.latest_ts != 0 {
                prev_latest = ack.latest;
                let s = now.saturating_sub(ack.latest_ts) as f64;
                if s < 10_000_000.0 {
                    rttvar_us = 0.75 * rttvar_us + 0.25 * (s - rtt_us).abs(); // RFC6298
                    rtt_us += 0.15 * (s - rtt_us);
                    rtt_hist.add(s as u64);
                }
            }
            if ack.rwnd > 0 {
                rwnd_pkts = ack.rwnd as f64 / payload_len as f64;
            }
            // ack progress
            if ack.cum > last_cum {
                // macOS autosndbuf: grow while the peer window and our send
                // window would let a bigger buffer drain
                if sndbuf_cfg.max_pkts > sndbuf {
                    let inflight = seq.wrapping_sub(ack.cum) as f64;
                    let unsent = (sndbuf - inflight).max(0.0);
                    let in_recovery = ack.cum < recover_until_seq;
                    if rwnd_pkts * 5.0 / 4.0 >= sndbuf && !in_recovery && cwnd.min(rwnd_pkts) >= unsent {
                        sndbuf = (sndbuf + 8192.0 / payload_len as f64).min(sndbuf_cfg.max_pkts);
                    }
                }
                let newly = (ack.cum - last_cum) as f64;
                last_cum = ack.cum;
                cum_stall_since = now;
                rto_backoff = 1.0;
                if cwnd < ssthresh {
                    cwnd += newly; // slow start
                } else {
                    // CUBIC growth toward/past wmax
                    if epoch_start == 0 {
                        epoch_start = now;
                        wmax = wmax.max(cwnd);
                    }
                    let t = (now - epoch_start) as f64 / 1e6;
                    let k = (wmax * 0.3 / 0.4).cbrt();
                    let target = 0.4 * (t - k).powi(3) + wmax;
                    let dt = (now - last_grow) as f64 / rtt_us.max(1000.0);
                    if target > cwnd {
                        cwnd += (target - cwnd).min(cwnd * 0.5) * dt.min(1.0);
                    } else {
                        cwnd += newly / cwnd; // reno fallback near wmax
                    }
                }
                last_grow = now;
                cwnd = cwnd.min(4096.0);
                sacked.prune_below(last_cum + 1);
                if retx_at.len() > 4096 {
                    retx_at.retain(|&s, _| s > last_cum);
                }
            }
            for (a, b) in blocks {
                sacked.insert(a.max(last_cum + 1), b.min(seq + 1));
            }
            // loss detection: SACK scoreboard + RACK-style reorder window
            let stall = now.saturating_sub(cum_stall_since) as f64;
            let gap = sacked.count() > 0 || ack.latest > last_cum + 3;
            // RFC6298: RTO = srtt + 4*rttvar (Linux floor 200ms). The old
            // 1.3x-rtt timeout was harsher than any real endpoint: at 300ms
            // RTT it fired at 390ms while Linux first-window RTO is ~900ms —
            // every flow ate a spurious cut at birth and never slow-started.
            // Linux: rttvar is floored at tcp_rto_min, so RTO >= srtt + 200 ms
            let rto = (rtt_us + (4.0 * rttvar_us).max(200_000.0)) * rto_backoff;
            let timeout = stall > rto;
            let reo_wnd = (rtt_us / 4.0).max(2_000.0);
            if (gap && stall > reo_wnd || timeout) && seq > last_cum && now >= last_scan + 2_000 {
                last_scan = now;
                if last_cum + 1 > recover_until_seq {
                    if std::env::var_os("MPF_TCP_TRACE").is_some() {
                        eprintln!("[tcp{}] t={}ms cut: stall={}ms gap={} rtt={}ms cwnd={:.0}",
                            port, (now - start) / 1000, (stall / 1000.0) as u64, gap, (rtt_us / 1000.0) as u64, cwnd);
                    }
                    // once per window: CUBIC beta 0.7
                    wmax = cwnd;
                    ssthresh = (cwnd * 0.7).max(4.0);
                    cwnd = ssthresh;
                    epoch_start = 0;
                    recover_until_seq = seq;
                    loss_events += 1;
                }
                // retransmit holes below the highest SACKed segment (or the
                // head on RTO), each at most once per RTT
                let top = if sacked.count() > 0 { sacked.max_end().unwrap_or(last_cum + 2) } else { last_cum + 2 };
                // RFC 6675 pipe: outstanding - SACKed - lost + retransmitted
                let holes_total = ((top - last_cum - 1) as u64).saturating_sub(sacked.count());
                let mut recent = retx_at.iter().filter(|(&q, &t)| q > last_cum && q < top && ((now - t) as f64) < rtt_us).count() as u64;
                let out = seq.wrapping_sub(last_cum) as u64;
                // RTO: everything outstanding is presumed lost (RFC 6675 / Linux
                // marks the whole window), so the head always goes out again.
                // Counting it as in the pipe left a flow whose first window was
                // lost with out > cwnd forever (bench S6f)
                let mut pipe = if timeout { 0 } else { out.saturating_sub(sacked.count()).saturating_sub(holes_total) + recent };
                let mut sent_now = 0;
                let mut scanned = 0;
                let mut s0 = last_cum + 1;
                'scan: for (a, b) in sacked.iter().chain(std::iter::once((top, top))) {
                    let mut x = s0;
                    while x < a.min(top) {
                        scanned += 1;
                        if sent_now >= 64 || scanned > 8192 || pipe as f64 >= cwnd {
                            break 'scan;
                        }
                        let was_recent = retx_at.get(&x).map_or(false, |&t| ((now - t) as f64) < rtt_us);
                        if !was_recent {
                            let _ = inject.try_send(build(x));
                            retx_at.insert(x, now);
                            retx += 1;
                            sent_now += 1;
                            pipe += 1;
                            recent += 1;
                        }
                        x += 1;
                    }
                    s0 = b.max(s0);
                    if s0 >= top {
                        break;
                    }
                }
                lost_pending = holes_total.saturating_sub(recent);
                if timeout {
                    cum_stall_since = now; // RTO: give the head an RTT to land
                    rto_backoff = (rto_backoff * 2.0).min(64.0);
                }
            }
            if sacked.count() == 0 {
                lost_pending = 0;
            }
            if trace && now >= next_trace {
                next_trace = now + 500_000;
                eprintln!(
                    "[tcp{}] t={:.1}s sndbuf={:.0}KB rwnd={:.0}KB cwnd={:.0} ssth={:.0} out={} sacked={} ranges={} rtt={:.0}ms rto={:.0}ms stall={:.0}ms retx={} cuts={}",
                    port,
                    (now - start) as f64 / 1e6,
                    if sndbuf == f64::MAX { -1.0 } else { sndbuf * payload_len as f64 / 1024.0 },
                    if rwnd_pkts == f64::MAX { -1.0 } else { rwnd_pkts * payload_len as f64 / 1024.0 },
                    cwnd,
                    if ssthresh == f64::MAX { -1.0 } else { ssthresh },
                    seq.wrapping_sub(last_cum),
                    sacked.count(),
                    sacked.len(),
                    rtt_us / 1000.0,
                    rto / 1000.0,
                    stall / 1000.0,
                    retx,
                    loss_events
                );
            }
            // send window. Budget models LAN serialization: a real PC can't
            // deliver giant zero-gap bursts into the router, and unbounded
            // injection bursts would put fake head-of-line latency on
            // interactive packets sharing the sim TUN queue.
            let mut budget = 8;
            // pipe = outstanding minus SACKed (RFC 6675)
            while ((seq.wrapping_sub(last_cum)) as f64 - sacked.count() as f64 - lost_pending as f64) < cwnd
                && (seq.wrapping_sub(last_cum) as f64) < sndbuf.min(rwnd_pkts)
                && budget > 0
                && mono_us() < end
            {
                seq += 1;
                budget -= 1;
                if inject.try_send(build(seq)).is_err() {
                    seq -= 1; // engine queue full: back off
                    break;
                }
                sent_pkts += 1;
            }
            std::thread::sleep(Duration::from_micros(100));
        }
        AimdReport {
            port,
            sent_pkts,
            retx,
            loss_events,
            final_cwnd: cwnd,
            rtt_ms_p50: rtt_hist.quantile_us(0.5) as f64 / 1000.0,
        }
    });
    AimdFlow { thread: Some(thread) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ranges_merge_and_prune() {
        let mut r = Ranges::default();
        r.insert(10, 12);
        r.insert(14, 15);
        r.insert(12, 14);
        assert_eq!(r.iter().collect::<Vec<_>>(), vec![(10, 15)]);
        assert_eq!(r.count(), 5);
        r.insert(20, 25);
        assert!(r.contains(22) && !r.contains(15));
        assert_eq!(r.range_of(24), Some((20, 25)));
        r.prune_below(12);
        assert_eq!(r.iter().collect::<Vec<_>>(), vec![(12, 15), (20, 25)]);
        assert_eq!(r.count(), 8);
        assert_eq!(r.take_at(12), Some(15));
        assert_eq!(r.count(), 5);
    }
}
