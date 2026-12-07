// Data-plane engine (docs/data-plane-spec.md §1-§5). Threads:
//   tun_rx   TUN -> MSS clamp -> classify -> DIRECT now | bulk ingress FIFO
//   pacer    the sender: per-link controllers, absolute-time pacing,
//            retention window, FEC grouping, ARQ. Consumes ACKs, RTT
//            samples and encoded repairs from one event channel.
//   fec_enc  closed group -> REPAIR symbols
//   rx_*     socket -> authenticate -> session / probe / DIRECT / DATA /
//            REPAIR / ACK
//   fec_dec  group + repairs -> recovered packets
//   deliver  in-order bulk packets -> TUN (single writer); stream records
//            (payload byte 0 = 0x00) -> the stream layer instead
//   timer    ACK generator, hole hold / give-up, probes, hello, gauges
// The ingress FIFO is the only place bulk packets may be dropped. Stream
// records (TCP offload, stream mode: src/stream.rs) wait in their own
// queue, which never drops; the pacer takes new data from the two queues
// in turn.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering::Relaxed};
use std::sync::mpsc::{channel, sync_channel, Receiver, RecvTimeoutError, Sender, SyncSender};
use std::sync::{Arc, Condvar, Mutex, OnceLock, RwLock, Weak};
use std::thread::JoinHandle;
use std::time::Duration;

use raptorq::{EncodingPacket, ObjectTransmissionInformation, PayloadId, SourceBlockDecoder, SourceBlockEncoder};

use crate::cfg::{Config, LinkCfg, Role};
use crate::classify::{classify, flow_passes_lost_holes, passes_lost_holes, Class};
use crate::ctrl::Ctrl;
use crate::quicfb::{quic_initial, QuicFallback};
use crate::stats::Stats;
use crate::tunio::PacketIf;
use crate::util::{mono_us, os_random};
use crate::wire::{self, Ack, Hello, LinkRx, Msg, MAX_LINKS};
use crate::{log_debug, log_info, log_warn};

const RX_WIN: u64 = 1 << 15; // seqs tracked above cum
const PENDING_MAX_BYTES: usize = 16 << 20;
const FIFO_MIN: usize = 3 << 19; // 1.5 MiB
const FIFO_MAX: usize = 8 << 20;
const BURST_US: u64 = 2_000; // pacing may catch up this much after a late wakeup
/// The tunnel's own queue: once the bulk FIFO's head has waited FIFO_WAIT_US
/// and a link's path shows room (Ctrl::path_has_room), that link's pacing
/// and cwnd let the FIFO drain within FIFO_DRAIN_US. A flow the tunnel
/// cannot take over (a VPN, QUIC) runs its own congestion control end to
/// end; paced at a low estimate its slow-start bursts waited in the FIFO,
/// its RTT rose, and CUBIC's HyStart ended slow start early: the estimate,
/// fed only by that flow, stayed low with it.
const FIFO_WAIT_US: u64 = 2_000;
/// A fresh link's Startup paces at least this times the rate the bulk FIFO
/// fills at while a queue waits there and its path has room (TxState::follow).
/// The estimate a sample came from was the delivery of a round earlier: a
/// sender behind the tunnel that doubles its rate each round arrives at
/// twice the estimate, which Startup's own gain only just matches, and the
/// queue that grew with every burst ended its slow start early (lab, QUIC
/// download through the tunnel, picoquic BBR with HyStart at 290 ms: the
/// RTT it saw 300 -> 381-415 ms at ~10 Mbps, out of startup there; 5.3
/// Mbps estimate while 10.6 arrived). Not TCP's arrivals: a slow start
/// sends in bursts the FIFO drain carries. Nor while TCP shares the FIFO
/// (within two min_rtt, at least 500 ms): following the video beside four
/// TCP downloads let them start faster and run nearer the line after, and
/// the CoDel drops that then kept them in check took the video too (bench
/// S10d: 2.6-13% of an 8 Mbps video lost against 0.3-2%; with TCP offload
/// TCP takes the stream queue, the FIFO holds TCP not offloaded). A VPN's
/// packets are followed: its TCP is paced inside, and following it doubled
/// the download in a WireGuard tunnel (lab 2.5% loss, 1420 MTU: 14.8-18.4
/// Mbps against 7.6-8.7).
const FOLLOW_GAIN: f64 = 1.25;
/// ... at most this times its own pacing: the lag is a round of doubling
/// (a factor of 2 over Startup's own gain); a link that would need more is
/// a slow one beside a fast one already full, and its buffer would take
/// what the others leave.
const FOLLOW_MAX: f64 = 2.0;
/// First byte of a split packet's tail. A packet over inner_max (a QUIC
/// endpoint's path-MTU probe found 1440 or 1452 through the tun's 1500,
/// a VPN's 1420-byte inner MTU) went alone outside any FEC group, so each
/// line loss of one waited a round trip for ARQ (lab, QUIC download at
/// 2.5% loss: 2,000-2,400 such packets a second, no REPAIR, 26.7 Mbps
/// against TCP offload's 33). It goes as two halves instead, each a DATA in
/// a group: the head (the first half, its IP header saying the whole
/// length) and the tail (this byte, then the rest; 0x00 starts a stream
/// record, an IP packet 0x4_ / 0x6_). The receiver joins a tail to the head
/// just before it whose length it completes and drops a half left alone.
const SPLIT_TAIL: u8 = 0x01;
const FIFO_DRAIN_US: u64 = 10_000;
const RETX_MAX: u8 = 8;
const SACK2_SCAN: usize = 1024;
const STREAMQ_MIN: usize = 256 << 10; // stream queue cap floor (the cap is 1 x BDP)
const DRR_QUANTUM: i64 = 16 << 10; // bytes per turn: tun FIFO vs stream queue

// ------------------------------------------------------------------ links ---

/// One underlay link. A client link sends from one fixed source port
/// (spec §5). Optionally (`flows_per_link` > 1) it spreads its frames
/// round-robin over several sockets, i.e. several 5-tuples, for a path that
/// caps each UDP flow; the server learns every client flow address of the
/// link and spreads the return traffic over them the same way. Default 1
/// (higher values multiply idle probes and failed sends on down links, so
/// only raise it on links that actively police per UDP 5-tuple).
pub struct Link {
    pub id: u8,
    pub name: String,
    socks: RwLock<Vec<Arc<UdpSocket>>>, // client: one per flow; server: the listen socket
    sock_gen: AtomicU32,                 // bumped when a client link re-binds (its rx thread reloads)
    peer: Mutex<Option<SocketAddr>>,     // client: the server; server: latest client flow
    flows: Mutex<Vec<(SocketAddr, u64)>>, // server: client flow addresses, last heard (us)
    rr: AtomicUsize,
    fixed_peer: bool,
    // sim only: client sockets are connected to the peer (on macOS an
    // unconnected loopback sendto costs ~90 us against ~3 us connected,
    // which throttled the bench). Not on devices: a connected socket keeps
    // the source address chosen at connect time across an address change.
    connected: bool,
    srtt_us: AtomicU64, // from probes
    last_rx_us: AtomicU64,
    // client: last reply to our own PROBE or HELLO on this link. Frames that
    // merely arrive prove only the downstream half.
    last_proof_us: AtomicU64,
    err_streak: AtomicU32, // consecutive failed sends (not EAGAIN)
    last_rebind_us: AtomicU64,
    rebind_gap_us: AtomicU64, // doubles while re-binds bring no answer
    half_open: AtomicBool,
    src_ip: AtomicU32, // client: IPv4 source the sockets are bound to (0 = any)
    ifindex: AtomicU32, // client: index of the interface the sockets are pinned to (0 = missing)
    probe_sent_us: AtomicU64, // client: when our latest probe went out
    reprobes: AtomicU32,      // client: probes resent since the last answer
    peer_rx_pkts: AtomicU64, // client: frames the server last reported receiving on this link
    probe_seq: AtomicU32,
    next_probe_us: AtomicU64,
    // every authenticated frame received / sent on this link (this session)
    rx_pkts: AtomicU64,
    rx_bytes: AtomicU64,
    tx_pkts: AtomicU64,
    tx_bytes: AtomicU64,
    // what the pacer estimates this link loses on its way to the peer, in
    // parts per million (DIRECT copies: direct_copies)
    loss_ppm: AtomicU32,
    // the peer's send loss on this link as its ACKs report it (F_ACK_LOSS),
    // permille; u32::MAX = none yet. The client's links[].down_loss_pm
    peer_loss_pm: AtomicU32,
    // bench only: the client's sends on this link fail with EPERM (simulating
    // an outbound firewall drop rule)
    pub sim_send_fail: AtomicBool,
}

impl Link {
    fn peer(&self) -> Option<SocketAddr> {
        *self.peer.lock().unwrap()
    }
    fn sock(&self, n: usize) -> Arc<UdpSocket> {
        let s = self.socks.read().unwrap();
        s[n % s.len()].clone()
    }
    fn sock_list(&self) -> Vec<Arc<UdpSocket>> {
        self.socks.read().unwrap().clone()
    }
    fn srtt(&self) -> u64 {
        match self.srtt_us.load(Relaxed) {
            0 => 1_000_000,
            v => v,
        }
    }
}

/// 4 MB each way. The receive side past net.core.rmem_max where we may
/// (Linux, root): the plain option is capped there (208 KB by default, ~48 ms
/// at 70 Mbps after kernel doubling), which can trigger UdpRcvbufErrors under
/// bursty load and look like path loss.
/// The send side stays capped: no send drops were seen, and a deeper local
/// queue only adds delay.
fn set_socket_bufs(s: &UdpSocket) {
    use std::os::fd::AsRawFd;
    let fd = s.as_raw_fd();
    let sz: libc::c_int = 4 << 20;
    let set = |opt: libc::c_int| unsafe {
        libc::setsockopt(fd, libc::SOL_SOCKET, opt, &sz as *const _ as *const libc::c_void, std::mem::size_of::<libc::c_int>() as libc::socklen_t) == 0
    };
    #[cfg(target_os = "linux")]
    let forced = set(libc::SO_RCVBUFFORCE);
    #[cfg(not(target_os = "linux"))]
    let forced = false;
    if !forced {
        set(libc::SO_RCVBUF);
    }
    set(libc::SO_SNDBUF);
}

/// Returns false if the socket could not be pinned to the interface.
fn bind_to_device(sock: &UdpSocket, name: &str, warn: bool) -> bool {
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        let nb = name.as_bytes();
        let r = unsafe {
            libc::setsockopt(
                sock.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_BINDTODEVICE,
                nb.as_ptr() as *const libc::c_void,
                nb.len() as libc::socklen_t,
            )
        };
        if r != 0 {
            if warn {
                log_warn!("SO_BINDTODEVICE({name}) failed: {}", io::Error::last_os_error());
            }
            return false;
        }
        true
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (sock, name, warn);
        true
    }
}

fn open_links(cfg: &Config) -> io::Result<Vec<Arc<Link>>> {
    let mk = |id: usize, name: String, socks: Vec<Arc<UdpSocket>>, peer: Option<SocketAddr>, fixed: bool, connected: bool| {
        Arc::new(Link {
            id: id as u8,
            name,
            socks: RwLock::new(socks),
            sock_gen: AtomicU32::new(0),
            fixed_peer: fixed,
            connected,
            peer: Mutex::new(peer),
            flows: Mutex::new(Vec::new()),
            rr: AtomicUsize::new(0),
            srtt_us: AtomicU64::new(0),
            last_rx_us: AtomicU64::new(0),
            last_proof_us: AtomicU64::new(0),
            err_streak: AtomicU32::new(0),
            last_rebind_us: AtomicU64::new(0),
            rebind_gap_us: AtomicU64::new(REBIND_MIN_US),
            half_open: AtomicBool::new(false),
            src_ip: AtomicU32::new(0),
            ifindex: AtomicU32::new(0),
            probe_sent_us: AtomicU64::new(0),
            reprobes: AtomicU32::new(0),
            peer_rx_pkts: AtomicU64::new(0),
            sim_send_fail: AtomicBool::new(false),
            probe_seq: AtomicU32::new(0),
            next_probe_us: AtomicU64::new(0),
            rx_pkts: AtomicU64::new(0),
            rx_bytes: AtomicU64::new(0),
            tx_pkts: AtomicU64::new(0),
            tx_bytes: AtomicU64::new(0),
            loss_ppm: AtomicU32::new(0),
            peer_loss_pm: AtomicU32::new(u32::MAX),
        })
    };
    let mut links = Vec::new();
    match cfg.role {
        Role::Client => {
            for (i, lc) in cfg.links.iter().enumerate() {
                let peer = lc.peer.or(cfg.peer).expect("validated");
                let (socks, usable) = client_socks(cfg, i, lc, peer, true)?;
                if usable {
                    log_info!(
                        "link {} ({}) bound {} (+{} flows) -> {}",
                        i,
                        lc.name,
                        socks[0].local_addr()?,
                        socks.len() - 1,
                        peer
                    );
                } else {
                    log_warn!("link {} ({}) disabled: interface not available (re-bind retried)", i, lc.name);
                }
                let src = bound_v4(&socks[0]);
                let l = mk(i, lc.name.clone(), socks, if usable { Some(peer) } else { None }, true, cfg.sim);
                l.src_ip.store(src, Relaxed);
                l.ifindex.store(iface_index(&lc.name), Relaxed);
                links.push(l);
            }
        }
        Role::Server => {
            let sock = UdpSocket::bind(cfg.listen)?;
            set_socket_bufs(&sock);
            sock.set_read_timeout(Some(Duration::from_millis(100)))?;
            log_info!("server listening on {}", sock.local_addr()?);
            let sock = Arc::new(sock);
            for i in 0..MAX_LINKS {
                links.push(mk(i, format!("l{i}"), vec![sock.clone()], None, false, false));
            }
        }
    }
    Ok(links)
}

/// Client: the sockets of link `i`, one per flow. `false` = the interface
/// could not be pinned (the link stays unused until a re-bind succeeds).
fn client_socks(cfg: &Config, i: usize, lc: &LinkCfg, peer: SocketAddr, warn: bool) -> io::Result<(Vec<Arc<UdpSocket>>, bool)> {
    let mut usable = true;
    let mut socks = Vec::new();
    for j in 0..cfg.flows_per_link {
        let sock = if cfg.sim {
            let s = UdpSocket::bind("127.0.0.1:0")?;
            s.connect(peer)?;
            s
        } else {
            // the interface's own address as the source: per-source policy
            // routing then selects this interface's gateway regardless of
            // default-route failover (binding by interface alone can lose
            // its upstream when the default route moves).
            let ip = lc.src.or_else(|| iface_ipv4(&lc.name).map(IpAddr::V4)).unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
            // fixed source ports per link: the wire 5-tuples survive
            // restarts (9490+i first, then 9500+16i+j), and re-binds too: the
            // new socket shares the port with the old one until the rx thread
            // drops it (spec §5; a plain bind falls back to a random port
            // while the old socket is still open).
            let port = if j == 0 { 9490 + i as u16 } else { 9500 + 16 * i as u16 + j as u16 };
            let s = match bind_reuse(SocketAddr::new(ip, port)) {
                Ok(s) => s,
                Err(_) => UdpSocket::bind(SocketAddr::new(ip, 0))?,
            };
            // an unpinned socket would follow the default route onto
            // some other interface: leave such a link unused
            if !bind_to_device(&s, &lc.name, warn) && lc.src.is_none() {
                usable = false;
            }
            s
        };
        set_socket_bufs(&sock);
        sock.set_nonblocking(true)?;
        socks.push(Arc::new(sock));
    }
    Ok((socks, usable))
}

/// The interface's first IPv4 address (None: no such interface, or no
/// IPv4 address on it).
fn iface_ipv4(name: &str) -> Option<Ipv4Addr> {
    let mut found = None;
    unsafe {
        let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
        if libc::getifaddrs(&mut head) != 0 {
            return None;
        }
        let mut p = head;
        while !p.is_null() {
            let a = &*p;
            if !a.ifa_addr.is_null()
                && (*a.ifa_addr).sa_family as libc::c_int == libc::AF_INET
                && std::ffi::CStr::from_ptr(a.ifa_name).to_bytes() == name.as_bytes()
            {
                let sin = &*(a.ifa_addr as *const libc::sockaddr_in);
                found = Some(Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr)));
                break;
            }
            p = a.ifa_next;
        }
        libc::freeifaddrs(head);
    }
    found
}

/// The interface's index (0: no such interface).
fn iface_index(name: &str) -> u32 {
    match std::ffi::CString::new(name) {
        Ok(c) => unsafe { libc::if_nametoindex(c.as_ptr()) },
        Err(_) => 0,
    }
}

/// UDP socket bound with SO_REUSEADDR and SO_REUSEPORT set first (IPv4;
/// anything else binds plainly).
fn bind_reuse(addr: SocketAddr) -> io::Result<UdpSocket> {
    use std::os::fd::FromRawFd;
    let SocketAddr::V4(v4) = addr else { return UdpSocket::bind(addr) };
    unsafe {
        let fd = libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0);
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let s = UdpSocket::from_raw_fd(fd);
        let one: libc::c_int = 1;
        for opt in [libc::SO_REUSEADDR, libc::SO_REUSEPORT] {
            libc::setsockopt(fd, libc::SOL_SOCKET, opt, &one as *const _ as *const libc::c_void, std::mem::size_of::<libc::c_int>() as libc::socklen_t);
        }
        let mut sa: libc::sockaddr_in = std::mem::zeroed();
        sa.sin_family = libc::AF_INET as libc::sa_family_t;
        sa.sin_port = v4.port().to_be();
        sa.sin_addr.s_addr = u32::from(*v4.ip()).to_be();
        if libc::bind(fd, &sa as *const _ as *const libc::sockaddr, std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t) != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(s)
    }
}

/// IPv4 address a socket is bound to, as u32 (0 = unspecified or IPv6).
fn bound_v4(s: &UdpSocket) -> u32 {
    match s.local_addr() {
        Ok(SocketAddr::V4(a)) => u32::from(*a.ip()),
        _ => 0,
    }
}

/// A client link re-binds at most this often; the gap doubles up to
/// REBIND_MAX_US while re-binds bring no answer from the server.
const REBIND_MIN_US: u64 = 10_000_000;
const REBIND_MAX_US: u64 = 300_000_000;

// ------------------------------------------------------------- receiver ---

struct GroupRx {
    k: usize,
    t: usize,
    src: Vec<Option<Vec<u8>>>,
    nsrc: usize,
    rep: Vec<(u16, Vec<u8>)>,
    busy: bool,
    done: bool,
    born_us: u64,
}

impl GroupRx {
    fn new(now: u64) -> GroupRx {
        GroupRx { k: 0, t: 0, src: Vec::new(), nsrc: 0, rep: Vec::new(), busy: false, done: false, born_us: now }
    }
}

struct DecJob {
    gen: u32,
    first: u64,
    k: usize,
    t: usize,
    src: Vec<(usize, Vec<u8>)>,
    rep: Vec<(u16, Vec<u8>)>,
}

struct RxState {
    recv: VecDeque<bool>, // index i -> seq cum+i received
    recv_t: VecDeque<u64>, // arrival (us) of each seq in `recv`, 0 = missing
    cum: u64,
    cum_stuck_us: u64,
    hi: u64,
    hi_us: u64,
    any: bool,
    // per link: newest first-transmission seq received there and when
    link_hi: [Option<(u64, u64)>; MAX_LINKS],
    // where the next ACK's second SACK bitmap starts looking for a hole
    sack2_next: u64,
    // udp_lost_pass: (from, first missing seq at or above it) of the last
    // scan, and where the pending entries were last released up to
    lost_scan: (u64, u64),
    lost_cursor: u64,
    deliver_next: u64,
    pending: BTreeMap<u64, (u64, Vec<u8>)>, // seq -> (arrival us, packet)
    pending_bytes: usize,
    abandoned: BTreeSet<u64>,
    delivered: u64,
    since_ack: u32,
    dirty: bool,
    last_ack_us: u64,
    groups: BTreeMap<u64, GroupRx>,
    // DIRECT de-duplication: highest seq seen + bitmap of the 1024 below it
    dmax: u32,
    dseen: [u64; 16],
    dany: bool,
    // a split packet's head waiting for its tail, the next seq (SPLIT_TAIL)
    join: Join,
}

impl RxState {
    fn new() -> RxState {
        RxState {
            recv: VecDeque::new(),
            recv_t: VecDeque::new(),
            cum: 0,
            cum_stuck_us: 0,
            hi: 0,
            hi_us: 0,
            any: false,
            link_hi: [None; MAX_LINKS],
            sack2_next: 0,
            lost_scan: (0, 0),
            lost_cursor: 0,
            deliver_next: 0,
            pending: BTreeMap::new(),
            pending_bytes: 0,
            abandoned: BTreeSet::new(),
            delivered: 0,
            since_ack: 0,
            dirty: false,
            last_ack_us: 0,
            groups: BTreeMap::new(),
            dmax: 0,
            dseen: [0; 16],
            dany: false,
            join: Join::default(),
        }
    }

    /// Extend a wire u32 seq to the session's 64-bit space around `cum`.
    fn ext(&self, s: u32) -> Option<u64> {
        let d = s.wrapping_sub(self.cum as u32) as i32 as i64;
        let e = self.cum as i64 + d;
        if e < 0 {
            None
        } else {
            Some(e as u64)
        }
    }

    fn is_received(&self, s: u64) -> bool {
        if s < self.cum {
            return !self.abandoned.contains(&s);
        }
        self.recv.get((s - self.cum) as usize).copied().unwrap_or(false)
    }

    fn has_hole(&self) -> bool {
        self.any && self.hi >= self.cum
    }

    /// Pop received seqs off the front; `cum_stuck_us` = when the current
    /// blocking hole at cum appeared.
    fn advance_cum(&mut self, now: u64) {
        let before = self.cum;
        while self.recv.front() == Some(&true) {
            self.recv.pop_front();
            self.recv_t.pop_front();
            self.cum += 1;
        }
        if self.cum != before {
            self.cum_stuck_us = now;
        }
    }

    fn abandon_front(&mut self, st: &Stats) {
        self.recv.pop_front();
        self.recv_t.pop_front();
        self.abandoned.insert(self.cum);
        if self.abandoned.len() > 8192 {
            let first = *self.abandoned.iter().next().unwrap();
            self.abandoned.remove(&first);
        }
        self.cum += 1;
        Stats::bump(&st.giveup);
    }

    /// The second SACK bitmap: 64 seqs from the next hole above the first
    /// bitmap (cum+1..=cum+64), moving on each ACK and wrapping at hi, so
    /// every hole in flight is reported within a few ACKs.
    /// At most SACK2_SCAN seqs are looked at per ACK (a flight of 10,000
    /// over a modem's 3 s queue made every ACK walk all of it twice).
    fn sack2_window(&mut self) -> Option<(u32, u64)> {
        let (first, end) = (65usize, self.recv.len());
        if end <= first {
            return None;
        }
        let mut from = (self.sack2_next.saturating_sub(self.cum) as usize).max(first);
        if from >= end {
            from = first;
        }
        let to = (from + SACK2_SCAN).min(end);
        let Some(i) = (from..to).find(|&i| !self.recv[i]) else {
            // nothing missing there: carry on from that point next time
            self.sack2_next = self.cum + to as u64;
            return None;
        };
        let mut bits = 0u64;
        for k in 0..64 {
            if self.recv.get(i + k).copied().unwrap_or(false) {
                bits |= 1 << k;
            }
        }
        self.sack2_next = self.cum + (i + 64) as u64;
        Some(((self.cum + i as u64) as u32, bits))
    }

    /// Record arrival of seq `s`; false if it is a duplicate.
    fn mark(&mut self, s: u64, now: u64, st: &Stats) -> bool {
        if s < self.cum {
            return self.abandoned.remove(&s);
        }
        while s - self.cum >= RX_WIN {
            if self.recv.is_empty() {
                self.recv.push_back(false);
                self.recv_t.push_back(0);
            }
            self.abandon_front(st);
            self.advance_cum(now);
        }
        let had_hole = self.has_hole();
        let i = (s - self.cum) as usize;
        if self.recv.len() <= i {
            self.recv.resize(i + 1, false);
            self.recv_t.resize(i + 1, 0);
        }
        if self.recv[i] {
            return false;
        }
        self.recv[i] = true;
        self.recv_t[i] = now;
        if !self.any || s >= self.hi {
            self.hi = s;
            self.hi_us = now;
            self.any = true;
        }
        self.advance_cum(now);
        if !had_hole && self.has_hole() {
            self.cum_stuck_us = now;
        }
        true
    }

    /// Queue an accepted packet for in-order delivery.
    fn accept(&mut self, s: u64, pkt: Vec<u8>, now: u64, out: &SyncSender<Vec<u8>>, st: &Stats) {
        if s < self.deliver_next {
            Stats::bump(&st.late_deliver);
            // a half's other half went on without it
            if is_half(&pkt) {
                Stats::bump(&st.split_drop);
            } else {
                push_out(out, pkt, st);
            }
            return;
        }
        if s == self.deliver_next {
            if let Some(p) = self.join.push(s, pkt, st) {
                push_out(out, p, st);
            }
            self.deliver_next += 1;
            self.drain(out, st);
        } else {
            self.pending_bytes += pkt.len();
            self.pending.insert(s, (now, pkt));
        }
        if self.pending_bytes > PENDING_MAX_BYTES {
            self.skip_hole(out, st, now);
        }
    }

    fn drain(&mut self, out: &SyncSender<Vec<u8>>, st: &Stats) {
        while let Some((_, p)) = self.pending.remove(&self.deliver_next) {
            self.pending_bytes -= p.len();
            // empty: handed over already, past a lost hole
            if !p.is_empty() {
                if let Some(p) = self.join.push(self.deliver_next, p, st) {
                    push_out(out, p, st);
                }
            }
            self.deliver_next += 1;
        }
    }

    /// udp_lost_pass: hand over the UDP packets (classify::passes_lost_holes)
    /// waiting only behind holes every link heard within `active_us` has
    /// passed - lost, not late on a slower link: each link delivers in the
    /// order it sent, so a hole below the newest seq of the slowest such
    /// link was lost wherever it was sent. An empty placeholder keeps the
    /// seq for the in-order cursor; TCP and tunnels wait as before (otherwise
    /// every lost packet holds subsequent datagrams behind it for repair).
    ///
    /// A packet goes once it has waited `wait_us` (cfg pass_wait_ms) since it
    /// arrived: a lost hole's FEC group completes and its REPAIR arrives
    /// within ~20 ms, and a packet handed over before that went out of order
    /// ahead of one FEC was about to repair - a QUIC endpoint takes a packet
    /// overtaken by three for lost and its BBR backs off (lab, picoquic
    /// download at 2.5% loss: up to 351 such hand-overs a second, the rate
    /// 30 -> 20 Mbps). A split packet (SPLIT_TAIL) goes whole: its head and
    /// tail both here and both waited, joined.
    fn release_past_lost(&mut self, now: u64, active_us: u64, wait_us: u64, out: &SyncSender<Vec<u8>>, st: &Stats) {
        let Some(m) = self.link_hi.iter().flatten().filter(|&&(_, t)| now.saturating_sub(t) <= active_us).map(|&(s, _)| s).min() else {
            return;
        };
        // the first hole at or above m may still be on a slower link; what
        // the last scan passed from a lower start has all arrived
        let from = m.max(self.cum);
        let mut bound = if from >= self.lost_scan.0 { from.max(self.lost_scan.1) } else { from };
        let end = self.cum + self.recv.len() as u64;
        while bound < end && self.recv[(bound - self.cum) as usize] {
            bound += 1;
        }
        self.lost_scan = (from, bound);
        let start = self.lost_cursor.max(self.deliver_next);
        if start >= bound {
            return;
        }
        // the first seq that may still go later (it waits for its time or
        // for its other half); the scan resumes there
        let mut resume = bound;
        let mut ready: Vec<(u64, bool)> = Vec::new();
        let mut it = self.pending.range(start..bound).peekable();
        while let Some((&k, (t, p))) = it.next() {
            if p.is_empty() {
                continue;
            }
            let ripe = now >= t.saturating_add(wait_us);
            if p.first() == Some(&SPLIT_TAIL) {
                continue; // goes with its head
            }
            if is_half(p) {
                if !flow_passes_lost_holes(p, true) {
                    continue;
                }
                match it.peek() {
                    Some(&(&k1, (t1, p1))) if k1 == k + 1 && p1.first() == Some(&SPLIT_TAIL) && ripe && now >= t1.saturating_add(wait_us) => ready.push((k, true)),
                    _ => resume = resume.min(k),
                }
                continue;
            }
            if !passes_lost_holes(p) {
                continue;
            }
            if ripe {
                ready.push((k, false));
            } else {
                resume = resume.min(k);
            }
        }
        for (k, pair) in ready {
            let Some((_, p)) = self.pending.get_mut(&k) else {
                continue;
            };
            let mut p = std::mem::take(p);
            self.pending_bytes -= p.len();
            if pair {
                let Some((_, t)) = self.pending.get_mut(&(k + 1)) else {
                    continue;
                };
                let t = std::mem::take(t);
                self.pending_bytes -= t.len();
                if ip_len(&p) == Some(p.len() + t.len() - 1) {
                    p.extend_from_slice(&t[1..]);
                    Stats::bump(&st.split_rx);
                } else {
                    Stats::add(&st.split_drop, 2);
                    continue;
                }
            }
            Stats::bump(&st.early_deliver);
            push_out(out, p, st);
        }
        self.lost_cursor = resume;
    }

    fn skip_hole(&mut self, out: &SyncSender<Vec<u8>>, st: &Stats, now: u64) {
        let _ = now;
        if let Some(&next) = self.pending.keys().next() {
            Stats::add(&st.hole_skip, next - self.deliver_next);
            self.deliver_next = next;
            self.drain(out, st);
        }
    }

    /// The hole blocking delivery has been visible for `hold`: the packet
    /// waiting right behind it arrived that long ago. Each hole waits at
    /// most `hold` from when it became visible, not `hold` after the hole
    /// before it was skipped (otherwise a loss burst leaving hundreds of holes
    /// skips them one RTT apart and stalls TCP retransmits).
    fn hole_due(&self, now: u64, hold: u64) -> bool {
        self.pending.first_key_value().is_some_and(|(_, (t, _))| now >= t + hold)
    }

    /// The hole at cum may be given up: the first packet received after it
    /// arrived `giveup` ago (with none after it, the hole's own age counts).
    /// Every due hole goes in one pass, as with `hole_due`: one per give-up
    /// interval left a burst's few hundred holes standing for minutes, and
    /// while cum stood still the 64-seq SACK window hid every newer loss from
    /// ARQ (bench S2b).
    fn giveup_due(&self, now: u64, giveup: u64) -> bool {
        if !self.has_hole() {
            return false;
        }
        match self.recv.iter().position(|&r| r) {
            Some(q) => now >= self.recv_t[q] + giveup,
            None => now >= self.cum_stuck_us + giveup,
        }
    }

    fn dedup_direct(&mut self, s: u32) -> bool {
        if !self.dany {
            self.dany = true;
            self.dmax = s;
            self.dseen = [0; 16];
            self.dseen[0] = 1;
            return true;
        }
        let d = s.wrapping_sub(self.dmax) as i32;
        if d > 0 {
            if d >= 1024 {
                self.dseen = [0; 16];
            } else {
                for _ in 0..d {
                    // shift window left by one, bit 0 = dmax
                    let mut carry = 0u64;
                    for w in self.dseen.iter_mut() {
                        let nc = *w >> 63;
                        *w = (*w << 1) | carry;
                        carry = nc;
                    }
                }
            }
            self.dseen[0] |= 1;
            self.dmax = s;
            // bit 0 marks dmax itself; the previous dmax moved to bit d
            true
        } else {
            let back = (-d) as usize;
            if back >= 1024 {
                return false;
            }
            let (w, b) = (back / 64, back % 64);
            if self.dseen[w] >> b & 1 == 1 {
                false
            } else {
                self.dseen[w] |= 1 << b;
                true
            }
        }
    }
}

fn push_out(out: &SyncSender<Vec<u8>>, pkt: Vec<u8>, st: &Stats) {
    if out.try_send(pkt).is_err() {
        Stats::bump(&st.send_err);
    }
}

// --------------------------------------------------------------- sender ---

enum TxEv {
    Ack(u8, Ack, u64),
    Rtt(u8, u64),
    Repair(u32, Vec<RepairSym>),
    Wake,
}

struct RepairSym {
    first: u32,
    k: u8,
    t: u16,
    esi: u16,
    sym: Vec<u8>,
}

struct EncJob {
    gen: u32,
    first: u32,
    pkts: Vec<Vec<u8>>,
    r: usize,
}

struct Slot {
    pkt: Vec<u8>,
    ltx: u64, // frames sent on `link` up to and including this one
    gofs: u8,
    sent_us: u64,
    last_tx_us: u64,
    link: u8,
    retx_n: u8,
    hole_seen_us: u64,
    acked: bool,
    queued: bool,
}

struct TxState {
    gen: u32,
    // bytes/s the bulk FIFO needs to drain within FIFO_DRAIN_US (0 while its
    // head has waited less than FIFO_WAIT_US)
    fifo_need: f64,
    // the drain's pace and cwnd at most this times the link's own (cfg fifo_drain_pct)
    drain_gain: f64,
    // how long the bulk FIFO has held something (0 while empty)
    fifo_held_us: u64,
    fifo_empty_us: u64,
    // the bulk FIFO's arrivals: (t_us, cumulative bytes) samples, the rate
    // over the last quarter min_rtt (25-100 ms), and the factor Startup
    // links with room pace above their own to carry it (FOLLOW_GAIN)
    fifo_in_hist: VecDeque<(u64, u64)>,
    fifo_rate: f64,
    follow: f64,
    // the last new packet was a split packet's head: its tail goes next,
    // the seq after it (Join)
    tail_next: bool,
    next_seq: u64,
    base: u64,
    ret: VecDeque<Slot>,
    ret_bytes: usize,
    group_first: u64,
    group: Vec<Vec<u8>>,
    group_last_us: u64,
    group_t0_us: u64,
    // the open group closes short while nothing waits to be sent
    group_short: bool,
    // every packet of the open group goes past lost holes (udp_lost_pass):
    // a failed group costs only its own losses, not an RTT for all behind
    // it; and whether the last split head's flow does (its tail's, next)
    group_pass: bool,
    head_pass: bool,
    // groups closed with REPAIR: (first seq, close time); a hole in one is
    // not re-sent before its REPAIR had time to fill it (check_hole)
    fec_groups: VecDeque<(u64, u64)>,
    arq_fec_wait: bool, // cfg arq_fec_wait
    // the bulk queue's overflow count at the last group, the last 250 ms
    // slot it grew in, and how many slots in a row it grew
    qdrop: (u64, u64, u32),
    repairs: VecDeque<RepairSym>,
    retx_q: VecDeque<u64>,
    ctrls: Vec<Ctrl>,
    next_send: Vec<u64>,
    charged: Vec<u64>,  // link tx bytes already charged to next_send
    own_bytes: Vec<u64>, // bytes the pacer itself sent per link
    rx_mark: Vec<(u64, u64)>, // per link: (t_us, rx_bytes) of the last receive-rate sample
    rx_peak: Vec<f64>,        // per link: peak receive rate (bytes/s), halving every 30 s
    unpaced_hist: Vec<VecDeque<(u64, u64)>>, // (t_us, cumulative unpaced bytes)
    hi_sampled: u64,
    // per link: the next seq an ACK's per-link newest may sample (F_ACK_LINK_HI)
    link_sampled: [u64; MAX_LINKS],
    // per link: when we sent the newest frame the peer reports from it, and
    // whether the last ACK reported per link at all (RACK, RFC 8985: a link
    // delivers in order, so a frame sent well before one that arrived on the
    // same link is lost, not late)
    link_rack: [u64; MAX_LINKS],
    link_sent: [u64; MAX_LINKS], // when we last sent a new frame on the link
    // each link's loss over all its frames (DIRECT copies)
    frame_loss: Vec<FrameLoss>,
    rack_ok: bool,
    // receiver clock of the newest ACK processed
    last_ack_rx_ts: u64,
    last_ack_us: u64,
    acked_hi: u64,
    // new data: deficit round robin between the tun FIFO (0) and the stream
    // queue (1), DRR_QUANTUM bytes per turn
    drr_turn: usize,
    drr_deficit: [i64; 2],
}

impl TxState {
    fn new(gen: u32, nlinks: usize, mss: usize, lr: crate::ctrl::LossResp) -> TxState {
        TxState {
            gen,
            next_seq: 0,
            base: 0,
            ret: VecDeque::new(),
            ret_bytes: 0,
            group_first: 0,
            group: Vec::new(),
            group_last_us: 0,
            group_t0_us: 0,
            group_short: false,
            group_pass: true,
            head_pass: false,
            fec_groups: VecDeque::new(),
            arq_fec_wait: true,
            qdrop: (0, 0, 0),
            repairs: VecDeque::new(),
            retx_q: VecDeque::new(),
            ctrls: (0..nlinks)
                .map(|i| {
                    let mut c = Ctrl::new(mss, 0x5eed + i as u64);
                    c.lr = lr;
                    c
                })
                .collect(),
            next_send: vec![0; nlinks],
            fifo_need: 0.0,
            drain_gain: 8.0,
            fifo_held_us: 0,
            fifo_empty_us: 0,
            fifo_in_hist: VecDeque::new(),
            fifo_rate: 0.0,
            follow: 1.0,
            tail_next: false,
            charged: vec![0; nlinks],
            own_bytes: vec![0; nlinks],
            rx_mark: vec![(0, 0); nlinks],
            rx_peak: vec![0.0; nlinks],
            unpaced_hist: vec![VecDeque::new(); nlinks],
            hi_sampled: 0,
            link_sampled: [0; MAX_LINKS],
            link_rack: [0; MAX_LINKS],
            link_sent: [0; MAX_LINKS],
            frame_loss: (0..MAX_LINKS).map(|_| FrameLoss::default()).collect(),
            rack_ok: false,
            last_ack_rx_ts: 0,
            last_ack_us: 0,
            acked_hi: 0,
            drr_turn: 0,
            drr_deficit: [0; 2],
        }
    }

    fn ext(&self, s: u32) -> u64 {
        let d = s.wrapping_sub(self.base as u32) as i32 as i64;
        (self.base as i64 + d).max(0) as u64
    }

    fn slot(&mut self, s: u64) -> Option<&mut Slot> {
        if s < self.base {
            return None;
        }
        self.ret.get_mut((s - self.base) as usize)
    }

    /// Seq `s`, never re-sent, is in a FEC group of packets that all go past
    /// lost holes, still open or whose REPAIR may not have reached the
    /// receiver and its ACK come back yet (the group's close + srtt + two ACK
    /// periods): its repair may be on the way. Not for a group with packets
    /// that wait in order (TCP, a tunnel): when its REPAIR fails, all behind
    /// the hole wait the longer.
    /// Re-sent at once, most holes a group's REPAIR filled went twice (lab,
    /// picoquic at 2.5% loss: 2,619 re-sends, 2,612 FEC recoveries).
    fn fec_pending(&self, s: u64, now: u64, ack_period: u64) -> bool {
        let Some(sl) = (if s >= self.base { self.ret.get((s - self.base) as usize) } else { None }) else {
            return false;
        };
        if sl.retx_n > 0 || sl.gofs == wire::GOFS_NONE || (sl.gofs as u64) > s {
            return false;
        }
        let first = s - sl.gofs as u64;
        if !self.group.is_empty() && first == self.group_first {
            return self.group_pass;
        }
        let srtt = self.ctrls.get(sl.link as usize).map(|c| c.srtt()).unwrap_or(300_000);
        match self.fec_groups.binary_search_by_key(&first, |&(f, _)| f) {
            Ok(i) => now < self.fec_groups[i].1 + srtt + 2 * ack_period,
            Err(_) => false,
        }
    }

    /// RTT, one-way delay and loss-anchor samples from an ACK.
    fn take_samples(&mut self, a: &Ack, now: u64) {
        let hi = self.ext(a.hi);
        // RTT sample from the newest received seq (first transmission only).
        // A report sent before any DATA arrived names no seq, and one whose
        // hi_age exceeds our time since sending is not about that send: both
        // are skipped, never clamped (a near-zero sample from an idle report
        // racing the first DATA would otherwise pin min_rtt for 10 s).
        // With F_ACK_LINK_HI every link samples its own newest: the newest
        // overall is nearly always on the faster link, and a slower one
        // queueing for seconds went without samples (bench S6v: modem srtt
        // 0.3 -> 5.7 s, its controller never saw the queue)
        self.rack_ok = a.link_hi;
        if a.link_hi {
            for lr in &a.links[..a.n] {
                let l = lr.id as usize;
                if l >= self.ctrls.len() || lr.hi_age_us == wire::NO_HI {
                    continue;
                }
                let hi = self.ext(lr.hi);
                if hi >= self.base && hi < self.next_seq {
                    if let Some(sent) = self.slot(hi).filter(|sl| sl.link as usize == l).map(|sl| sl.sent_us) {
                        self.link_rack[l] = self.link_rack[l].max(sent);
                        self.ctrls[l].on_acked_sent(sent);
                    }
                }
                if hi < self.link_sampled[l] || hi < self.base || hi >= self.next_seq {
                    continue;
                }
                let sample = self.slot(hi).filter(|sl| sl.retx_n == 0 && sl.link as usize == l).map(|sl| (sl.sent_us, sl.ltx));
                if let Some((sent, ltx)) = sample {
                    let elapsed = now.saturating_sub(sent);
                    if elapsed <= lr.hi_age_us as u64 {
                        continue;
                    }
                    self.ctrls[l].on_rtt(now, elapsed - lr.hi_age_us as u64);
                    let arrived = a.rx_ts.wrapping_sub(lr.hi_age_us as u64);
                    self.ctrls[l].on_owd(now, arrived.wrapping_sub(sent) as i64);
                    self.ctrls[l].on_loss_anchor(ltx, lr.pkts);
                }
                self.link_sampled[l] = hi + 1;
            }
        } else if a.hi_age_us != wire::NO_HI && hi >= self.hi_sampled && hi >= self.base && hi < self.next_seq {
            let sample = self.slot(hi).filter(|sl| sl.retx_n == 0).map(|sl| (sl.link as usize, sl.sent_us, sl.ltx));
            match sample {
                Some((l, sent, ltx)) => {
                    let elapsed = now.saturating_sub(sent);
                    if elapsed > a.hi_age_us as u64 {
                        self.ctrls[l].on_rtt(now, elapsed - a.hi_age_us as u64);
                        let arrived = a.rx_ts.wrapping_sub(a.hi_age_us as u64);
                        self.ctrls[l].on_owd(now, arrived.wrapping_sub(sent) as i64);
                        if let Some(lr) = a.links[..a.n].iter().find(|x| x.id as usize == l) {
                            self.ctrls[l].on_loss_anchor(ltx, lr.pkts);
                        }
                        self.hi_sampled = hi + 1;
                    }
                }
                None => self.hi_sampled = hi + 1,
            }
        }
    }

    /// A seq an ACK shows missing below hi: re-sent once lost, not late.
    /// `once`: a hole the second bitmap shows, far above cum; one sighting
    /// is enough (the bitmap comes back to a seq only after a sweep of the
    /// flight, ~40 ms on a 36 Mbps x 290 ms path: waiting for it brought
    /// 2,700 of 2,760 re-sends after the receiver had skipped the hole, bench
    /// S6u). When the peer reports per link (F_ACK_LINK_HI) a hole is lost
    /// once a frame sent min_rtt/32 (>= 4 ms) after it arrived over the same
    /// link - a link delivers in order (RACK, RFC 8985); by srtt alone a
    /// frame on its way over a slower or swinging link was taken for lost
    /// (bench S6m: 17,000 frames a side went twice; an eighth of min_rtt as
    /// the window came too late for the receiver's hole hold, S6u skips 600
    /// -> 1,900). Without per-link reports, its own link must be overdue.
    fn check_hole(&mut self, s: u64, now: u64, ack_period: u64, once: bool) {
        let fec_pending = self.arq_fec_wait && self.fec_pending(s, now, ack_period);
        let (srtt, rttvar, rack) = {
            let l = self.slot(s).map(|x| x.link as usize).unwrap_or(0);
            let c = self.ctrls.get(l);
            let reo = c.map(|c| c.min_rtt() / 32).unwrap_or(0).max(4_000);
            let last_sent = self.link_sent.get(l).copied().unwrap_or(0);
            (c.map(|c| c.srtt()).unwrap_or(300_000), c.map(|c| c.rttvar_us).unwrap_or(0), self.rack_ok.then(|| (self.link_rack.get(l).copied().unwrap_or(0), reo, last_sent)))
        };
        let mut queue = false;
        if let Some(sl) = self.slot(s) {
            if !sl.acked && !sl.pkt.is_empty() {
                if sl.hole_seen_us == 0 {
                    sl.hole_seen_us = now;
                }
                if !sl.queued
                    && sl.retx_n < RETX_MAX
                    && (once || now >= sl.hole_seen_us + ack_period)
                    && !fec_pending
                    && if let (0, Some((delivered_sent, reo, last_sent))) = (sl.retx_n, rack) {
                        // ... or, when nothing was sent on its link after it (a
                        // tail loss: no later frame will tell), once overdue by
                        // an RTO's margin. While later frames are on their way
                        // it waits for them: a swinging modem's queue outgrows
                        // srtt (bench S6v: re-sent at 723 ms with srtt 547 + 4 x
                        // 37, arrived anyway)
                        delivered_sent >= sl.sent_us + reo
                            || (last_sent < sl.sent_us + reo && now >= sl.sent_us + srtt + (4 * rttvar).max(20_000) + ack_period)
                    } else if sl.retx_n == 0 {
                        // a hole is lost only once its own link is overdue:
                        // a frame on the slower of two links trails the
                        // later frames on the faster one by the delay
                        // difference, and was re-sent while still on its
                        // way (bench S6m, links with skewed RTTs).
                        now >= sl.sent_us + srtt + ack_period
                    } else {
                        now >= sl.last_tx_us + srtt * 5 / 4 + ack_period
                    }
                {
                    sl.queued = true;
                    queue = true;
                }
            }
        }
        if queue {
            self.retx_q.push_back(s);
        }
    }

    fn on_ack(&mut self, sh: &Shared, link: u8, a: &Ack, now: u64) {
        self.last_ack_us = now;
        for lr in &a.links[..a.n] {
            if let Some(c) = self.ctrls.get_mut(lr.id as usize) {
                c.on_report(now, a.rx_ts, lr.bytes, lr.pkts);
            }
            if let (Some(f), Some(l)) = (self.frame_loss.get_mut(lr.id as usize), sh.links.get(lr.id as usize)) {
                f.on_peer(now, l.srtt(), lr.pkts);
            }
        }
        let cum = self.ext(a.cum);
        let hi = self.ext(a.hi);
        self.take_samples(a, now);
        let _ = link;
        if cum > self.next_seq {
            return; // not from this session's numbering
        }
        // cumulative + selective
        while self.base < cum {
            match self.ret.pop_front() {
                Some(f) => {
                    self.ret_bytes -= f.pkt.len();
                    self.base += 1;
                }
                None => self.base = cum,
            }
        }
        if self.base > self.acked_hi {
            self.acked_hi = self.base;
        }
        for i in 0..64u64 {
            if a.sack >> i & 1 == 1 {
                let s = cum + 1 + i;
                if let Some(sl) = self.slot(s) {
                    if !sl.acked {
                        sl.acked = true;
                        let n = sl.pkt.len();
                        sl.pkt = Vec::new();
                        self.ret_bytes -= n;
                    }
                }
            }
        }
        // holes below hi that persist for one ACK period -> retransmit. An
        // ACK built before one already processed (its copy over the slower
        // link, 45 ms behind) shows frames missing that have arrived since:
        // judged against the per-link marks of the newer one, 12,000-16,000
        // frames a side went twice in bench S6m (sack2 + RACK, 642cb79)
        // (the duplicate of the same ACK, F_DUP, carries the same receiver
        // clock and is no fresher)
        let fresh = a.rx_ts > self.last_ack_rx_ts;
        if fresh {
            self.last_ack_rx_ts = a.rx_ts;
        }
        let ack_period = sh.cfg.ack_ms * 1000 + 2_000;
        let top = hi.min(cum + 65);
        let mut s = cum;
        while fresh && s < top {
            self.check_hole(s, now, ack_period, false);
            s += 1;
        }
        // ... and the holes the second bitmap shows further up
        if let Some((b, bits)) = a.sack2 {
            let base2 = self.ext(b);
            for i in 0..64u64 {
                let s = base2 + i;
                if s > hi {
                    break;
                }
                if bits >> i & 1 == 1 {
                    if let Some(sl) = self.slot(s) {
                        if !sl.acked {
                            sl.acked = true;
                            let n = sl.pkt.len();
                            sl.pkt = Vec::new();
                            self.ret_bytes -= n;
                        }
                    }
                } else if fresh && s >= top {
                    self.check_hole(s, now, ack_period, true);
                }
            }
        }
        if hi + 1 > self.acked_hi {
            self.acked_hi = hi + 1;
        }
    }

    /// Tail loss: nothing past `hi` has been reported for a guarded RTT.
    fn check_tail(&mut self, now: u64) {
        let start = self.acked_hi.max(self.base);
        if start >= self.next_seq {
            return;
        }
        let mut s = start;
        let mut n = 0;
        while s < self.next_seq && n < 4 {
            let srtt;
            let rttvar;
            {
                let l = self.slot(s).map(|x| x.link as usize).unwrap_or(0);
                let c = &self.ctrls[l.min(self.ctrls.len() - 1)];
                srtt = c.srtt();
                rttvar = c.rttvar_us;
            }
            let guard = srtt + (4 * rttvar).max(20_000) + 20_000;
            let mut queue = false;
            if let Some(sl) = self.slot(s) {
                if !(sl.acked || sl.pkt.is_empty() || sl.queued || sl.retx_n >= RETX_MAX) {
                    if now < sl.last_tx_us + guard {
                        break;
                    }
                    sl.queued = true;
                    queue = true;
                }
            }
            if queue {
                self.retx_q.push_back(s);
                n += 1;
            }
            s += 1;
        }
    }

    /// When the open group closes: after flush_ms without new DATA, or once
    /// its first DATA is group_age_ms old while nothing waits to be sent. A
    /// flow slower than the links fills 32 DATA slowly (a VPN's TCP in slow
    /// start: 60 packets per 300 ms RTT, 160 ms a group), and what follows a
    /// loss waits for the group's REPAIR that long: the delay ends the TCP's
    /// slow start (HyStart) at a fraction of the line. A backlog fills the
    /// group at link pace, and small groups would cost a full link more REPAIR;
    /// so does a flow that filled half the group by then: it fills the rest
    /// within as long again (bench S6f, one TCP each way at ~25 Mbps: groups
    /// of ~22 took as much REPAIR as 32, the download 26.6 -> 23.6 Mbps)
    fn group_close_us(&self, sh: &Shared, flush_us: u64, age_us: u64) -> u64 {
        let idle = self.group_last_us + flush_us;
        if age_us == 0 || 2 * self.group.len() >= sh.cfg.fec_group || sh.fifo_len() > 0 || sh.stream_len() > 0 {
            return idle;
        }
        idle.min(self.group_t0_us + age_us)
    }

    fn close_group(&mut self, sh: &Shared, enc: &SyncSender<EncJob>) {
        if self.group.is_empty() {
            return;
        }
        let pkts = std::mem::take(&mut self.group);
        let short = std::mem::take(&mut self.group_short);
        Stats::bump(&sh.stats.groups_tx);
        if !sh.cfg.fec_enabled {
            return;
        }
        // the link is full (the bulk queue overflowed within the last
        // second: the application offers more than the link carries, not
        // TCP held by CoDel): a REPAIR displaces a DATA frame, and what we
        // lose to our own overshoot a re-send recovers at one frame per
        // loss (lab eth0 32 Mbit, 60 Mbps UDP upload: 87-107 REPAIR/s took
        // 3% of the uplink, delivered 30.3 -> 31.1). REPAIR covers the
        // path's own loss only. Not in Startup: the queue then overflows
        // with the tunnel's own ramp lag (as CoDel waits for ProbeBW). The
        // failure target stays: groups left to ARQ hold the in-order
        // delivery ~1 RTT and release in bursts the receiving socket drops
        // (lab, 3% loss, spec formula only: the tunnel delivered 7% more,
        // iperf received 5-14% less)
        // Sustained: it overflowed in each of the last four 250 ms slots. An
        // application offering more than the link carries overflows it all
        // the time; TCP's bursts into it last under an RTT (bench S10l, 5%
        // loss, video next to 4 TCP: counting single bursts took a REPAIR
        // from the video's groups, its one-way p95 425 -> 475 ms)
        let now = self.group_last_us;
        let slot = now / 250_000 + 1;
        let d = sh.fifo_over.load(Relaxed);
        if d > self.qdrop.0 {
            let run = if slot == self.qdrop.1 { self.qdrop.2 } else if slot == self.qdrop.1 + 1 { self.qdrop.2 + 1 } else { 1 };
            self.qdrop = (d, slot, run);
        }
        let past_startup = self.ctrls.iter().enumerate().any(|(i, c)| c.mode == crate::ctrl::Mode::ProbeBw && sh.link_alive(&sh.links[i], now));
        let full = past_startup && self.qdrop.2 >= 4 && slot <= self.qdrop.1 + 1;
        // the prior before a link's first loss sample counts only for links
        // carrying DATA now: one kept alive by probes would hold it for long
        let prior = sh.cfg.loss_prior_pm as f64 / 1000.0;
        let carrying = |i: usize| sh.link_alive(&sh.links[i], now) && now.saturating_sub(self.link_sent[i]) < 1_000_000;
        let p = self.ctrls.iter().enumerate().map(|(i, c)| if full { c.own_loss() } else if carrying(i) { c.fec_loss(prior) } else { c.loss }).fold(0.0, f64::max);
        // a group of stream records only needs none on a mildly lossy path:
        // the streams recover their losses end to end and the local TCPs
        // never see them (on a mildly lossy path skipping REPAIR saves overhead).
        // On a heavily lossy path the holes they leave stall the streams.
        // no REPAIR still wins (download 59 against 54, upload 26.5 against 24)
        if (p * 100.0) < sh.cfg.stream_repair_pct as f64 && pkts.iter().all(|p| p.first() == Some(&0)) {
            return;
        }
        // a group closed short while nothing waited (group_close_us: the
        // traffic is slower than the links) has room for REPAIR beyond the
        // k/5 budget: capped, a group of 3 got 1 and failed 7x the target,
        // and each failure holds what follows for an RTT (bench S10w)
        // a group whose packets all go past lost holes (QUIC, RTP) gets the
        // spec's R only: past it, a failure costs its own losses, which the
        // application recovers or bears, not a round trip for all that
        // follows. Raised to the failure target as for TCP, the REPAIR took
        // 16% of the link at 2.5% loss where R is 9% (lab, picoquic download
        // through the tunnel at 2.5%: 24-28 Mbps against 35 without it)
        let r = if self.group_pass && sh.cfg.udp_lost_pass {
            repair_count_spec(pkts.len(), p)
        } else if short && !full {
            repair_count_room(pkts.len(), p)
        } else {
            repair_count(pkts.len(), p)
        };
        if r == 0 {
            return;
        }
        let job = EncJob { gen: self.gen, first: self.group_first as u32, pkts, r };
        if enc.try_send(job).is_ok() && self.group_pass && sh.cfg.udp_lost_pass {
            self.fec_groups.push_back((self.group_first, mono_us()));
            while self.fec_groups.len() > 1 && self.fec_groups[1].0 <= self.base {
                self.fec_groups.pop_front();
            }
        }
    }

    fn pick_link(&self, sh: &Shared, now: u64) -> Option<usize> {
        let mut best: Option<usize> = None;
        for (i, l) in sh.links.iter().enumerate() {
            if !sh.link_alive(l, now) || !self.cwnd_open(i, now) {
                continue;
            }
            if best.map_or(true, |b| self.next_send[i] < self.next_send[b]) {
                best = Some(i);
            }
        }
        best
    }

    /// Link `i` has room under its cwnd. The cap is for bulk: unpaced
    /// DIRECT/ACK/probe bytes of the last RTT are not bulk inflight (a
    /// download's ACK stream filled the cap and parked upstream messages
    /// for up to 2.5 s: S2d).
    fn cwnd_open(&self, i: usize, now: u64) -> bool {
        let c = &self.ctrls[i];
        c.inflight(now) - (self.unpaced_recent(i, now, c.srtt()) as f64) < self.cwnd_eff(i)
    }

    /// The cwnd, or room for the drain rate (drain_rate) a round and a half,
    /// at most drain_gain times the cwnd.
    fn cwnd_eff(&self, i: usize) -> f64 {
        let c = &self.ctrls[i];
        let d = self.drain_rate(i);
        if d > 0.0 {
            c.cwnd().max((d * c.srtt() as f64 / 1e6 * 1.5).min(self.drain_gain * c.cwnd()))
        } else {
            c.cwnd()
        }
    }

    /// The rate a link paces at: its controller's, or the drain rate when
    /// that is more.
    fn pace_eff(&self, i: usize) -> f64 {
        self.ctrls[i].pacing_rate().max(self.drain_rate(i))
    }

    /// What the FIFO's head asks of link `i` (FIFO_WAIT_US) when its path has
    /// room: the FIFO drained within FIFO_DRAIN_US, at most drain_gain (cfg
    /// fifo_drain_pct, 8x) times the link's pacing (0 = no drain).
    /// Unbounded, a burst went into the line at once, the queue it left ended
    /// Startup at 17.5 of 40 Mbps and ProbeBW crept from 19 while the FIFO
    /// overflowed (bench S6f, 1 run in 3: upload 16-20 against 28, 260-940
    /// FIFO drops against 56). A slow-start TCP behind the tunnel sends its
    /// cwnd in half a round, twice the last round's: four times the estimate
    /// once that follows it, more while a fresh session's estimate is still
    /// the handshake's; 2x and 4x held the VPN TCP at 5.9-6.4 Mbps, 8x let it
    /// reach 26-27 (lab WireGuard down, 0% loss; unbounded 30)
    /// Only for a burst: the FIFO was empty within the link's min_rtt (a
    /// slow-start TCP sends once a round and the FIFO empties between). An
    /// application offering more than the links carry never lets it empty,
    /// and draining that into the line filled its buffer (bench S10o, a 60
    /// Mbps UDP flood up a 40 Mbps link restarting from a hinted estimate:
    /// ping p95 450-475 -> 550-575 ms)
    fn drain_rate(&self, i: usize) -> f64 {
        let c = &self.ctrls[i];
        if self.fifo_need > 0.0 && c.path_has_room() {
            let follow = if self.follow > 1.0 { self.follow * c.pacing_rate() } else { 0.0 };
            if self.fifo_held_us <= c.min_rtt() {
                self.fifo_need.min(self.drain_gain * c.pacing_rate()).max(follow)
            } else {
                follow
            }
        } else {
            0.0
        }
    }

    /// The FIFO's non-TCP arrival rate (bytes/s) over the last quarter
    /// min_rtt, 25-100 ms, from the cumulative bytes pushed (`total`).
    fn note_arrivals(&mut self, now: u64, total: u64) {
        let h = &mut self.fifo_in_hist;
        if h.back().map_or(true, |&(t, _)| now >= t + 5_000) {
            h.push_back((now, total));
        }
        while h.len() > 2 && h[1].0 + 110_000 <= now {
            h.pop_front();
        }
        let rtt = self.ctrls.iter().map(|c| c.min_rtt()).min().unwrap_or(100_000);
        let w = (rtt / 4).clamp(25_000, 100_000);
        self.fifo_rate = match h.iter().find(|&&(t, _)| t + w >= now) {
            Some(&(t, b)) if now > t + 5_000 => total.saturating_sub(b) as f64 * 1e6 / (now - t) as f64,
            _ => 0.0,
        };
    }

    /// How far the links in Startup with room (Ctrl::path_has_room) pace
    /// above their own rate so all the links together take FOLLOW_GAIN
    /// times the FIFO's arrivals; each by the same factor (a slow link's
    /// share stays its share), at most FOLLOW_MAX, 1 while no queue waits
    /// or TCP came into the FIFO lately (`tcp_us`, FOLLOW_GAIN).
    fn follow_factor(&self, alive: impl Fn(usize) -> bool, now: u64, tcp_us: u64) -> f64 {
        let rtt = self.ctrls.iter().map(|c| c.min_rtt()).min().unwrap_or(100_000);
        if self.fifo_need <= 0.0 || self.fifo_rate <= 0.0 || (tcp_us > 0 && now < tcp_us + (2 * rtt).max(500_000)) {
            return 1.0;
        }
        let (mut room, mut other) = (0.0, 0.0);
        for (i, c) in self.ctrls.iter().enumerate() {
            if !alive(i) {
                continue;
            }
            if c.path_has_room() {
                room += c.pacing_rate();
            } else {
                other += c.pacing_rate();
            }
        }
        if room <= 0.0 {
            return 1.0;
        }
        ((FOLLOW_GAIN * self.fifo_rate - other) / room).clamp(1.0, FOLLOW_MAX.min(self.drain_gain))
    }

    /// Link `l` was due and had nothing it may send: all that is queued is
    /// re-sends, and they go on `r`, the fastest link. Send there as soon as
    /// its pacing and cwnd allow (Ok), else wait that long (Err, us; an ACK
    /// or new work wakes the loop earlier). Picking `l` again spun the
    /// pacer: its pacing clock does not move while it sends nothing, so it
    /// stayed the earliest link and the re-sends never went (lab 3 links,
    /// the end of each transfer: 160,000-270,000 empty turns a second on
    /// the server, a whole core on the router's armv7, holes left for the
    /// receiver to give up on).
    fn after_empty(&self, l: usize, r: Option<(usize, bool)>, now: u64) -> Result<usize, u64> {
        match r {
            Some((r, open)) if r != l && !self.retx_q.is_empty() => {
                if open && self.next_send[r] <= now {
                    Ok(r)
                } else if open {
                    Err((self.next_send[r] - now).clamp(20, 1_000))
                } else {
                    Err(1_000)
                }
            }
            _ => Err(1_000),
        }
    }

    /// The alive link with the smallest smoothed RTT (queue included).
    fn retx_link(&self, sh: &Shared, now: u64) -> Option<usize> {
        let alive = sh.links.iter().enumerate().filter(|(_, l)| sh.link_alive(l, now));
        alive.min_by_key(|&(i, _)| self.ctrls[i].srtt()).map(|(i, _)| i)
    }

    fn send_one(&mut self, sh: &Shared, l: usize, now: u64, buf: &mut Vec<u8>, enc: &SyncSender<EncJob>) -> bool {
        let epoch = sh.my_epoch();
        let key = &sh.cfg.key;
        // 1. ARQ retransmissions, on the link that brings them soonest: the
        // hole holds the receiver's delivery until it is filled, and one sent
        // into a slower link's deep queue would arrive after the hole is skipped.
        while self.retx_link(sh, now) == Some(l) {
            let Some(s) = self.retx_q.pop_front() else { break };
            if let Some(sl) = self.slot(s) {
                sl.queued = false;
                if sl.acked || sl.pkt.is_empty() {
                    continue;
                }
                wire::build_data(buf, key, epoch, l as u8, wire::F_DATA_RETX, s as u32, sl.gofs, &sl.pkt);
                if !self.transmit(sh, l, now, buf) {
                    self.requeue(s);
                    return true;
                }
                if let Some(sl) = self.slot(s) {
                    sl.retx_n += 1;
                    sl.last_tx_us = now;
                    sl.hole_seen_us = 0;
                }
                Stats::bump(&sh.stats.retx);
                return true;
            }
        }
        // 2. repair symbols
        if let Some(r) = self.repairs.pop_front() {
            wire::build_repair(buf, key, epoch, l as u8, r.first, r.k, r.t, r.esi, &r.sym);
            Stats::bump(&sh.stats.repair_tx);
            return self.transmit(sh, l, now, buf);
        }
        // 3. new data
        let Some(pkt) = self.next_new(sh, now) else {
            return false;
        };
        let s = self.next_seq;
        self.next_seq += 1;
        let gofs = if pkt.len() <= sh.cfg.inner_max() {
            if self.group.is_empty() {
                self.group_first = s;
                self.group_t0_us = now;
                self.group_pass = true;
            }
            self.group_pass &= goes_past_lost(&pkt, &mut self.head_pass);
            self.group.push(pkt.clone());
            self.group_last_us = now;
            (self.group.len() - 1) as u8
        } else {
            Stats::bump(&sh.stats.oversize_tx);
            wire::GOFS_NONE
        };
        wire::build_data(buf, key, epoch, l as u8, 0, s as u32, gofs, &pkt);
        self.ret_bytes += pkt.len();
        self.ret.push_back(Slot {
            pkt,
            ltx: 0,
            gofs,
            sent_us: now,
            last_tx_us: now,
            link: l as u8,
            retx_n: 0,
            hole_seen_us: 0,
            acked: false,
            queued: false,
        });
        Stats::bump(&sh.stats.data_tx);
        self.link_sent[l] = now;
        let ok = self.transmit(sh, l, now, buf);
        if let Some(last) = self.ret.back_mut() {
            last.ltx = sh.links[l].tx_pkts.load(Relaxed);
        }
        if !ok {
            self.requeue(s);
        }
        if self.group.len() >= sh.cfg.fec_group {
            self.close_group(sh, enc);
        }
        // retention bound: 2 x BDP (never below 2 MiB)
        let cap = (2.0 * self.ctrls.iter().map(|c| c.bdp()).sum::<f64>()).max(2.0 * 1048576.0) as usize;
        while self.ret_bytes > cap && self.ret.len() > 1 {
            let f = self.ret.pop_front().unwrap();
            self.ret_bytes -= f.pkt.len();
            self.base += 1;
        }
        ok
    }

    /// The next new packet: stream control records first (OPEN, ACK, FIN,
    /// RST ... are small and gate whole streams), then deficit round robin
    /// between the tun FIFO and the stream queue's data records, so neither
    /// starves the other. An empty queue forfeits its turn and its deficit.
    fn next_new(&mut self, sh: &Shared, now: u64) -> Option<Vec<u8>> {
        if std::mem::take(&mut self.tail_next) {
            if let Some(t) = sh.fifo_pop_tail() {
                return Some(t);
            }
        }
        if let Some(r) = sh.stream_pop(true) {
            return Some(r);
        }
        for _ in 0..3 {
            let q = self.drr_turn;
            if self.drr_deficit[q] <= 0 {
                self.drr_deficit[q] += DRR_QUANTUM;
            }
            let p = if q == 0 {
                let rtt = self.ctrls.iter().map(|c| c.min_rtt()).min().unwrap_or(300_000);
                let codel = self.ctrls.iter().enumerate().any(|(i, c)| c.mode == crate::ctrl::Mode::ProbeBw && sh.link_alive(&sh.links[i], now));
                sh.fifo_pop(now, rtt, codel)
            } else {
                sh.stream_pop(false)
            };
            match p {
                Some(p) => {
                    self.drr_deficit[q] -= p.len() as i64;
                    if self.drr_deficit[q] <= 0 {
                        self.drr_turn ^= 1;
                    }
                    self.tail_next = q == 0 && p.first() != Some(&SPLIT_TAIL) && is_half(&p);
                    return Some(p);
                }
                None => {
                    self.drr_deficit[q] = 0;
                    self.drr_turn ^= 1;
                }
            }
        }
        None
    }

    /// Send a frame on link `l`; false if the socket refused it.
    fn transmit(&mut self, sh: &Shared, l: usize, now: u64, buf: &[u8]) -> bool {
        let sent = sh.send_on(&sh.links[l], buf);
        if sent {
            self.own_bytes[l] += buf.len() as u64;
        } else {
            // a full socket buffer (EAGAIN) keeps the link: give it 1 ms to
            // drain rather than retry the frame there at once
            self.next_send[l] = self.next_send[l].max(now + 1_000);
        }
        self.charge(sh, l, now);
        sent
    }

    /// A DATA frame the socket refused goes out again first, on another link
    /// (the refusing one is out of `link_alive` until a send succeeds).
    /// Waiting for ARQ instead lost every frame scheduled on a link whose
    /// sends fail with EPERM: nothing was charged to it, so it kept the
    /// earliest send slot (bench S6f).
    fn requeue(&mut self, s: u64) {
        if let Some(sl) = self.slot(s) {
            if !sl.queued {
                sl.queued = true;
                self.retx_q.push_front(s);
            }
        }
    }

    /// Bytes sent on link `l` outside the pacer within the last `window` us.
    fn unpaced_recent(&self, l: usize, now: u64, window: u64) -> u64 {
        let h = &self.unpaced_hist[l];
        let Some(&(_, last)) = h.back() else {
            return 0;
        };
        let cut = now.saturating_sub(window);
        let base = match h.partition_point(|&(t, _)| t <= cut) {
            0 => h.front().map(|e| e.1).unwrap_or(0),
            i => h[i - 1].1,
        };
        last - base
    }

    /// Sync the controller with everything sent on link `l` (bulk and the
    /// unpaced DIRECT/ACK/probe frames) and charge it to the pacing clock, so
    /// bulk yields the share interactive traffic takes.
    /// The rate the peer has lately delivered to us on link `l`: a hint
    /// for the controller's restart in our direction (ctrl.rs rx_hint).
    fn note_rx(&mut self, sh: &Shared, l: usize, now: u64) {
        let b = sh.links[l].rx_bytes.load(Relaxed);
        let (t0, b0) = self.rx_mark[l];
        if t0 == 0 || b < b0 {
            self.rx_mark[l] = (now, b);
            return;
        }
        let dt = now - t0;
        if dt < 250_000 {
            return;
        }
        let rate = (b - b0) as f64 * 1e6 / dt as f64;
        self.rx_peak[l] = (self.rx_peak[l] * 0.5f64.powf(dt as f64 / 30e6)).max(rate);
        self.ctrls[l].rx_hint = self.rx_peak[l];
        self.rx_mark[l] = (now, b);
    }

    fn charge(&mut self, sh: &Shared, l: usize, now: u64) {
        let link = &sh.links[l];
        let tb = link.tx_bytes.load(Relaxed);
        let tp = link.tx_pkts.load(Relaxed);
        let unpaced = tb.saturating_sub(self.own_bytes[l]);
        let h = &mut self.unpaced_hist[l];
        match h.back_mut() {
            Some(e) if now < e.0 + 1000 => e.1 = unpaced,
            Some(e) if e.1 == unpaced => {}
            _ => h.push_back((now, unpaced)),
        }
        while h.len() > 2 && h[1].0 + 4_000_000 < now {
            h.pop_front();
        }
        let c = &mut self.ctrls[l];
        c.sync_tx(now, tb, tp);
        c.sync_bulk(now, self.own_bytes[l]);
        let delta = tb.saturating_sub(self.charged[l]);
        if delta > 0 {
            self.charged[l] = tb;
            let rate = self.pace_eff(l);
            let gap = (delta as f64 * 1e6 / rate) as u64;
            // Unpaced DIRECT/ACK traffic can outrun a low estimate; never let
            // that debt push bulk more than a couple of packets into the
            // future (a download's ACK stream at 2.5 Mbps against a fresh
            // 0.2 Mbps estimate parked upstream bulk for seconds: S2d).
            let cap = now + ((2 * sh.cfg.wire_max) as f64 * 1e6 / rate).max(20_000.0) as u64;
            self.next_send[l] = (self.next_send[l].max(now.saturating_sub(BURST_US)) + gap).min(cap);
        }
    }
}

/// A link's loss over all its frames (DATA, DIRECT, probes, ACKs): our send
/// count one round trip back against the peer's count of what arrived, over
/// at least a second. The DATA-based estimate needs DATA: a 172 B echo every
/// 20 ms alone on a 15%-loss link leaves the DATA loss estimate at 0 and
/// keeps DIRECT at two copies.
#[derive(Default)]
struct FrameLoss {
    tx: VecDeque<(u64, u64)>,       // (when, our send count), every 50 ms for 3 s
    obs: VecDeque<(u64, u64, u64)>, // (when, our send count a round trip before, the peer's count)
    p: f64,                         // EWMA of the windows
}

impl FrameLoss {
    fn note_tx(&mut self, now: u64, tx: u64) {
        if self.tx.back().map_or(true, |&(t, _)| now >= t + 50_000) {
            self.tx.push_back((now, tx));
        }
        while self.tx.front().map_or(false, |&(t, _)| now > t + 3_000_000) {
            self.tx.pop_front();
        }
    }

    fn on_peer(&mut self, now: u64, rtt: u64, rx: u64) {
        let Some(txr) = self.tx.iter().rev().find(|&&(t, _)| t + rtt <= now).map(|&(_, x)| x) else {
            return;
        };
        if let Some(&(t0, tx0, rx0)) = self.obs.front() {
            if rx < rx0 || txr < tx0 {
                self.obs.clear(); // a new session's counts
            } else if now >= t0 + 1_000_000 && txr >= tx0 + 50 {
                let s = (1.0 - (rx - rx0) as f64 / (txr - tx0) as f64).clamp(0.0, 1.0);
                self.p = if self.p == 0.0 { s } else { 0.75 * self.p + 0.25 * s };
                self.obs.clear();
            }
        }
        if self.obs.is_empty() {
            self.obs.push_back((now, txr, rx));
        }
    }
}

/// What a DIRECT frame may fail to arrive at, every copy lost: DIRECT has
/// neither FEC nor ARQ, the application meets what all copies lost.
const DIRECT_FAIL_TARGET: f64 = 1e-3;
const DIRECT_MAX_COPIES: usize = 4;

/// Copies of a DIRECT frame: the first on the best link (loss `p0`), the
/// next on the second best (`p1`; the best again when it is the only one),
/// alternating, until all of them lost is under DIRECT_FAIL_TARGET - at
/// least two. Two copies on a lone link losing 15% still lose ~2.3% of
/// frames, holding in-order interactive streams for retransmission.
fn direct_copies(p0: f64, p1: f64) -> usize {
    let mut n = 1;
    let mut all = p0;
    while n < 2 || (all > DIRECT_FAIL_TARGET && n < DIRECT_MAX_COPIES) {
        all *= if n % 2 == 1 { p1 } else { p0 };
        n += 1;
    }
    n
}

/// Group failure probability the repair count aims for. Every group FEC
/// cannot decode becomes a hole ARQ can only fill after ~1 RTT, i.e. a loss
/// TCP sees; at 300 ms RTT a CUBIC flow needs seconds to recover from each
/// (bench S2a).
const GROUP_FAIL_TARGET: f64 = 5e-4;

/// Repair symbols for a group of `k` at loss `p`: the spec formula
/// (G·p·1.5 + 1.3·sqrt(G·p·(1−p))), raised until P(group fails) <= target
/// under independent loss, capped at k/5 (overhead budget).
/// The spec's R = ceil(G·p·1.5 + 1.3·sqrt(G·p·(1−p))), 0 where a group
/// without REPAIR already meets the failure target (repair_count).
pub fn repair_count_spec(k: usize, p: f64) -> usize {
    if p <= 0.0 || k == 0 || binom_tail(k, p, 1) <= GROUP_FAIL_TARGET {
        return 0;
    }
    let g = k as f64;
    ((g * p * 1.5 + 1.3 * (g * p * (1.0 - p)).sqrt()).ceil() as usize).min(k)
}

pub fn repair_count(k: usize, p: f64) -> usize {
    if p <= 0.0 || k == 0 {
        return 0;
    }
    // so little loss that a group without REPAIR already meets the target:
    // the estimate decaying after the last loss never reaches 0, and the
    // formula's ceil kept 1 of 32 (3% of a full link) in REPAIR for minutes
    // (lab eth0 32 Mbit, 60 Mbps UDP upload: 87 REPAIR/s against 2,784
    // DATA/s with nothing lost on the line)
    if binom_tail(k, p, 1) <= GROUP_FAIL_TARGET {
        return 0;
    }
    let g = k as f64;
    let spec = (g * p * 1.5 + 1.3 * (g * p * (1.0 - p)).sqrt()).ceil() as usize;
    let cap = spec.max((k + 4) / 5);
    let mut r = spec;
    while r < cap && binom_tail(k + r, p, r + 1) > GROUP_FAIL_TARGET {
        r += 1;
    }
    r.min(k)
}

/// repair_count without the k/5 budget, raised until the group meets the
/// failure target (at most k: each DATA once more)
pub fn repair_count_room(k: usize, p: f64) -> usize {
    let mut r = repair_count(k, p);
    if r == 0 {
        return 0;
    }
    while r < k && binom_tail(k + r, p, r + 1) > GROUP_FAIL_TARGET {
        r += 1;
    }
    r
}

/// P(X >= m) for X ~ Binomial(n, p).
fn binom_tail(n: usize, p: f64, m: usize) -> f64 {
    if m > n {
        return 0.0;
    }
    let q = 1.0 - p;
    let mut pmf = q.powi(n as i32); // P(X = 0)
    let mut below = 0.0;
    for x in 0..m {
        below += pmf;
        pmf *= (n - x) as f64 / (x + 1) as f64 * p / q;
    }
    (1.0 - below).max(0.0)
}

pub fn fec_encode(pkts: &[Vec<u8>], r: usize) -> (usize, Vec<(u16, Vec<u8>)>) {
    let k = pkts.len();
    let maxl = pkts.iter().map(|p| p.len()).max().unwrap_or(0);
    let t = (maxl + 2 + 7) & !7;
    let mut data = vec![0u8; k * t];
    for (i, p) in pkts.iter().enumerate() {
        let o = i * t;
        data[o..o + 2].copy_from_slice(&(p.len() as u16).to_le_bytes());
        data[o + 2..o + 2 + p.len()].copy_from_slice(p);
    }
    let oti = ObjectTransmissionInformation::new((k * t) as u64, t as u16, 1, 1, 8);
    let enc = SourceBlockEncoder::new(0, &oti, &data);
    let out = enc
        .repair_packets(0, r as u32)
        .into_iter()
        .map(|p| {
            let (id, d) = p.split();
            (id.encoding_symbol_id() as u16, d)
        })
        .collect();
    (t, out)
}

/// Decode a group; returns the k recovered packets (index, bytes) that were
/// missing from `src`.
pub fn fec_decode(k: usize, t: usize, src: &[(usize, Vec<u8>)], rep: &[(u16, Vec<u8>)]) -> Option<Vec<(usize, Vec<u8>)>> {
    let oti = ObjectTransmissionInformation::new((k * t) as u64, t as u16, 1, 1, 8);
    let mut d = SourceBlockDecoder::new(0, &oti, (k * t) as u64);
    let mut have = vec![false; k];
    let mut pk = Vec::with_capacity(src.len() + rep.len());
    for (i, p) in src {
        if *i >= k || p.len() + 2 > t {
            return None;
        }
        have[*i] = true;
        let mut s = vec![0u8; t];
        s[..2].copy_from_slice(&(p.len() as u16).to_le_bytes());
        s[2..2 + p.len()].copy_from_slice(p);
        pk.push(EncodingPacket::new(PayloadId::new(0, *i as u32), s));
    }
    for (esi, s) in rep {
        if s.len() != t {
            return None;
        }
        pk.push(EncodingPacket::new(PayloadId::new(0, *esi as u32), s.clone()));
    }
    let data = d.decode(pk)?;
    let mut out = Vec::new();
    for (i, h) in have.iter().enumerate() {
        if *h {
            continue;
        }
        let o = i * t;
        let n = u16::from_le_bytes([data[o], data[o + 1]]) as usize;
        if n + 2 > t {
            return None;
        }
        out.push((i, data[o + 2..o + 2 + n].to_vec()));
    }
    Some(out)
}

// ---------------------------------------------------------------- shared ---

/// The flow an IP packet belongs to (FIFO drops): FNV-1a over the protocol,
/// the addresses and, for TCP / UDP, the ports; 0 for anything else.
fn flow_key(p: &[u8]) -> u64 {
    let (proto, addrs, l4) = match p.first().map(|b| b >> 4) {
        Some(4) if p.len() >= 20 => {
            let ihl = (p[0] & 0x0f) as usize * 4;
            let frag = u16::from_be_bytes([p[6], p[7]]) & 0x1fff != 0;
            (p[9], &p[12..20], if frag { p.len() } else { ihl })
        }
        Some(6) if p.len() >= 40 => (p[6], &p[8..40], 40),
        _ => return 0,
    };
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    let mut eat = |b: u8| h = (h ^ b as u64).wrapping_mul(0x100_0000_01b3);
    eat(proto);
    addrs.iter().for_each(|&b| eat(b));
    if (proto == 6 || proto == 17) && p.len() >= l4 + 4 {
        p[l4..l4 + 4].iter().for_each(|&b| eat(b));
    }
    h | 1
}

/// Bulk ingress FIFO: the only legal drop point. Hard cap ~2 x BDP
/// (head drop on overflow) plus a CoDel-style head drop scaled to the path RTT: a
/// standing queue above ~0.4 RTT for an RTT sheds single packets, so TCP
/// flows back off one at a time instead of after a burst of thousands of
/// tail drops (bench S2c).
/// A drop takes the oldest packet of the flow holding the most bytes, not
/// the head: a video beside a bulk download lost 2-7% of its frames to the
/// head drops the download's queue earned (bench S10d, 2 runs in 5).
struct Fifo {
    q: VecDeque<(u64, Vec<u8>, u64)>, // (enqueued, packet, flow_key)
    bytes: usize,
    flows: HashMap<u64, usize>, // bytes queued per flow
    fat: bool,                  // drops go to the fattest flow (cfg fifo_fat_drop)
    first_above: u64,
    dropping: bool,
    drop_next: u64,
    count: u32,
}

impl Fifo {
    fn new(fat: bool) -> Fifo {
        Fifo { q: VecDeque::new(), bytes: 0, flows: HashMap::new(), fat, first_above: 0, dropping: false, drop_next: 0, count: 0 }
    }

    fn clear(&mut self) {
        *self = Fifo::new(self.fat);
    }

    fn push(&mut self, now: u64, pkt: Vec<u8>) {
        // a split packet's tail rides with its head, pushed just before it
        let key = if pkt.first() == Some(&SPLIT_TAIL) { self.q.back().map_or(0, |e| e.2) } else { flow_key(&pkt) };
        self.bytes += pkt.len();
        *self.flows.entry(key).or_insert(0) += pkt.len();
        self.q.push_back((now, pkt, key));
    }

    fn took(&mut self, key: u64, len: usize) {
        self.bytes -= len;
        if let Some(b) = self.flows.get_mut(&key) {
            *b -= len;
            if *b == 0 {
                self.flows.remove(&key);
            }
        }
    }

    fn pop_raw(&mut self) -> Option<(u64, Vec<u8>)> {
        let (t, p, k) = self.q.pop_front()?;
        self.took(k, p.len());
        Some((t, p))
    }

    /// Drop one packet: the head when its flow holds the most bytes (or
    /// fat drops are off), else the fattest flow's oldest (with its split
    /// tail). True when the head went.
    fn drop_one(&mut self) -> bool {
        let head = match self.q.front() {
            Some(e) => e.2,
            None => return false,
        };
        let fattest = if self.fat { self.flows.iter().max_by_key(|e| *e.1).map_or(head, |e| *e.0) } else { head };
        let at = if fattest == head { None } else { self.q.iter().position(|e| e.2 == fattest && e.1.first() != Some(&SPLIT_TAIL)) };
        match at {
            Some(i) => {
                let (_, p, k) = self.q.remove(i).unwrap();
                self.took(k, p.len());
                if self.q.get(i).map_or(false, |e| e.2 == k && e.1.first() == Some(&SPLIT_TAIL)) {
                    let (_, p, k) = self.q.remove(i).unwrap();
                    self.took(k, p.len());
                }
                false
            }
            None => {
                self.pop_raw();
                true
            }
        }
    }

    /// RFC 8289 dequeue with `target`/`interval` in us; dropped packets are
    /// counted in `drops`.
    fn pop(&mut self, now: u64, target: u64, interval: u64, drops: &mut u64) -> Option<Vec<u8>> {
        let ok_to_drop = |f: &mut Fifo, enq: u64| -> bool {
            if now.saturating_sub(enq) < target || f.bytes < 1500 {
                f.first_above = 0;
                false
            } else if f.first_above == 0 {
                f.first_above = now + interval;
                false
            } else {
                now >= f.first_above
            }
        };
        let control = |t: u64, count: u32| t + (interval as f64 / (count.max(1) as f64).sqrt()) as u64;
        // the drop decisions look at the head's sojourn (RFC 8289); what
        // goes is drop_one's pick
        let enq = self.q.front()?.0;
        let drop_ok = ok_to_drop(self, enq);
        if self.dropping {
            if !drop_ok {
                self.dropping = false;
            } else {
                while now >= self.drop_next && self.dropping {
                    *drops += 1;
                    self.count += 1;
                    self.drop_one();
                    let Some(enq) = self.q.front().map(|e| e.0) else {
                        self.dropping = false;
                        return None;
                    };
                    if !ok_to_drop(self, enq) {
                        self.dropping = false;
                    } else {
                        self.drop_next = control(self.drop_next, self.count);
                    }
                }
            }
        } else if drop_ok {
            *drops += 1;
            self.drop_one();
            self.dropping = true;
            let delta = self.count.saturating_sub(2);
            self.count = if delta > 0 && now < self.drop_next + 16 * interval { delta } else { 1 };
            self.drop_next = control(now, self.count);
        }
        self.pop_raw().map(|e| e.1)
    }
}

/// The stream layer (TCP offload, stream mode: src/stream.rs) as the engine
/// sees it. Calls come from engine threads and must not block.
pub trait StreamSink: Send + Sync {
    /// A delivered payload whose first byte is 0x00 (a stream record), in
    /// delivery order (in order, then late ones after a skipped hole).
    fn on_record(&self, rec: Vec<u8>);
    /// The stream queue has room again after `stream_space` found it short.
    fn on_space(&self);
    /// The session changed generation: the peer has forgotten every stream.
    fn on_reset(&self);
}

/// Stream records waiting for the pacer. Never drops: the stream layer
/// reads its sockets only while `stream_space` reports room, so a full
/// queue pushes back into the senders' TCP windows. Control records go
/// before data records; the cap (1 x BDP, at least STREAMQ_MIN) counts data.
struct StreamQ {
    ctrl: VecDeque<Vec<u8>>,
    data: VecDeque<Vec<u8>>,
    ctrl_bytes: usize,
    data_bytes: usize,
}

impl StreamQ {
    fn new() -> StreamQ {
        StreamQ { ctrl: VecDeque::new(), data: VecDeque::new(), ctrl_bytes: 0, data_bytes: 0 }
    }
}

pub struct Shared {
    pub cfg: Config,
    pub stats: Stats,
    pub established: AtomicBool,
    // when the current session was established (us; status pages show its age)
    established_us: AtomicU64,
    /// the peer's HELLO feature bits (wire::FEAT_*)
    peer_feat: AtomicU32,
    running: AtomicBool,
    tun: Arc<dyn PacketIf>,
    pub links: Vec<Arc<Link>>,
    my_epoch: AtomicU32,
    peer_epoch: AtomicU32,
    gen: AtomicU32,
    sess: Mutex<()>,
    fifo: Mutex<Fifo>,
    fifo_cap: AtomicUsize,
    // packets the bulk queue dropped because it was full (not CoDel's)
    fifo_over: AtomicU64,
    // bytes of non-TCP packets ever pushed to the bulk FIFO
    // (TxState::note_arrivals), and when a TCP packet last was
    fifo_in: AtomicU64,
    fifo_tcp_us: AtomicU64,
    tx_ev: Sender<TxEv>,
    rx: Mutex<RxState>,
    ack_cv: Condvar,
    deliver_tx: SyncSender<Vec<u8>>,
    dec_tx: SyncSender<DecJob>,
    direct_seq: AtomicU32,
    last_active_us: AtomicU64,
    active_since_us: AtomicU64, // start of the current active (non-idle) stretch
    last_hello_us: AtomicU64,
    hello_gap_us: AtomicU64,
    next_addr_check_us: AtomicU64,
    gauges: Mutex<String>,
    /// a DATA, REPAIR or DIRECT frame received since the last ACK (ACKs
    /// themselves never count)
    rx_activity: AtomicBool,
    streamq: Mutex<StreamQ>,
    streamq_cap: AtomicUsize,
    streamq_rate: AtomicU64, // bytes/s the alive links are paced at (drain time of the queue)
    stream_wait: AtomicBool, // the stream layer found the queue short and waits for room
    stream_sink: OnceLock<Weak<dyn StreamSink>>,
    quic_fb: Option<QuicFallback>, // client with the TCP offload: QUIC Initials fall back to TCP
}

fn new_epoch() -> u32 {
    loop {
        let mut b = [0u8; 2];
        os_random(&mut b);
        let e = u16::from_le_bytes(b);
        if e != 0 {
            return e as u32;
        }
    }
}

impl Shared {
    /// The TCP offload accepted a connection from `src` to `dst`
    /// (src/quicfb.rs).
    pub fn note_offloaded_tcp(&self, src: Ipv4Addr, dst: Ipv4Addr) {
        if let Some(fb) = &self.quic_fb {
            fb.note_tcp(src, dst, mono_us());
        }
    }

    fn my_epoch(&self) -> u16 {
        self.my_epoch.load(Relaxed) as u16
    }

    fn running(&self) -> bool {
        self.running.load(Relaxed)
    }

    /// Send one frame on link `l`, rotating over its flows.
    fn send_on(&self, l: &Link, buf: &[u8]) -> bool {
        let n = l.rr.fetch_add(1, Relaxed);
        let (sock, p) = if l.fixed_peer {
            let Some(p) = l.peer() else {
                return false;
            };
            (l.sock(n), p)
        } else {
            let f = l.flows.lock().unwrap();
            if f.is_empty() {
                return false;
            }
            (l.sock(0), f[n % f.len()].0)
        };
        self.send_via(l, &sock, p, buf)
    }

    fn send_via(&self, l: &Link, sock: &UdpSocket, p: SocketAddr, buf: &[u8]) -> bool {
        let r = if self.cfg.sim && l.sim_send_fail.load(Relaxed) {
            Err(io::Error::from_raw_os_error(libc::EPERM))
        } else if l.connected {
            sock.send(buf)
        } else {
            sock.send_to(buf, p)
        };
        match r {
            Ok(_) => {
                Stats::bump(&self.stats.wire_tx_pkts);
                Stats::add(&self.stats.wire_tx_bytes, buf.len() as u64);
                l.tx_pkts.fetch_add(1, Relaxed);
                l.tx_bytes.fetch_add(buf.len() as u64, Relaxed);
                if l.err_streak.swap(0, Relaxed) >= 3 {
                    log_info!("link {} ({}) sends again", l.id, l.name);
                }
                true
            }
            Err(e) => {
                Stats::bump(&self.stats.send_err);
                if e.kind() != io::ErrorKind::WouldBlock {
                    match l.err_streak.fetch_add(1, Relaxed) {
                        // the link is out of service now; a probe at once
                        // tells whether the error lasts
                        0 => l.next_probe_us.store(0, Relaxed),
                        2 => log_warn!("link {} ({}) sends keep failing: {e}", l.id, l.name),
                        _ => {}
                    }
                }
                false
            }
        }
    }

    fn probe_interval(&self, now: u64) -> u64 {
        if now < self.last_active_us.load(Relaxed) + self.cfg.idle_after_ms * 1000 {
            self.cfg.probe_active_ms * 1000
        } else {
            self.cfg.probe_idle_ms * 1000
        }
    }

    /// Is evidence from time `t` (a frame, an answer) still fresh? Three
    /// probe intervals, 2 s at least. When the session wakes from idle the
    /// window shrinks from 24 s to 2 s at once, so evidence that was fresh
    /// under the idle cadence stays good for 2 s while the first fast probes
    /// go out (avoiding false loss of initial interactive packets right after wake).
    fn fresh(&self, t: u64, now: u64) -> bool {
        if t == 0 {
            return false;
        }
        if now < t + (3 * self.probe_interval(now)).max(2_000_000) {
            return true;
        }
        let since = self.active_since_us.load(Relaxed);
        now < since + 2_000_000 && since < t + 3 * self.cfg.probe_idle_ms * 1000
    }

    /// Has the server answered on this client link lately? Under load the
    /// answer queues behind data, so the window also grows with the link's
    /// probe RTT.
    fn proven(&self, l: &Link, now: u64) -> bool {
        let t = l.last_proof_us.load(Relaxed);
        self.fresh(t, now) || (t != 0 && now < t + (4 * l.srtt_us.load(Relaxed)).min(5_000_000))
    }

    fn link_alive(&self, l: &Link, now: u64) -> bool {
        if l.peer().is_none() {
            return false;
        }
        // the socket refused our last send (EPERM from a firewall rule,
        // ENETUNREACH, ENODEV): no data or ACK goes there until a probe gets
        // out again
        if l.err_streak.load(Relaxed) > 0 {
            return false;
        }
        if !self.fresh(l.last_rx_us.load(Relaxed), now) {
            return false;
        }
        if self.unheard_since_wake(l, now) {
            return false;
        }
        // client: frames that arrive prove only the downstream half; the
        // server must also have answered our own probe or HELLO (otherwise
        // an asymmetric upstream outage lets server probes keep a broken link
        // "alive" indefinitely).
        if l.fixed_peer && !self.proven(l, now) {
            // half-open: set aside only while another link is proven; with
            // none, switching it off just stops everything (e.g. a lone link
            // under heavy load where answers queue past the window).
            return !self.links.iter().any(|x| {
                !std::ptr::eq(x.as_ref(), l) && x.peer().is_some() && self.fresh(x.last_rx_us.load(Relaxed), now) && self.proven(x, now)
            });
        }
        true
    }

    /// Waking from idle, evidence from the idle cadence (up to 24 s old) is
    /// still taken for 2 s (`fresh`), but not for a link that has been silent
    /// since the wake while another one has been heard: a link that died
    /// during the idle stretch would otherwise carry a share of the first
    /// round's data and every ACK. Heard means a frame from the peer (the
    /// server's view) or an answer to our probe (the client's), from 1 s
    /// before the wake on: the frame that woke us arrived just before it.
    /// Until one link has been heard (the first round trip of the wake-up
    /// probes) only the link heard last is used.
    /// When blocked links re-bind during an idle stretch, server frames to
    /// the old ports are rejected; requiring fresh proof avoids sending bulk
    /// traffic into closed ports on wake (bench S6f).
    fn unheard_since_wake(&self, l: &Link, now: u64) -> bool {
        let since = self.active_since_us.load(Relaxed);
        if since == 0 || now >= since + 2_000_000 {
            return false;
        }
        let ev = |x: &Link| if x.fixed_peer { x.last_proof_us.load(Relaxed) } else { x.last_rx_us.load(Relaxed) };
        let heard = |t: u64| t != 0 && t + 1_000_000 >= since;
        let t = ev(l);
        if heard(t) {
            return false;
        }
        let others = self.links.iter().filter(|x| !std::ptr::eq(x.as_ref(), l) && x.peer().is_some() && x.err_streak.load(Relaxed) == 0);
        let mut latest = 0;
        for x in others {
            let tx = ev(x);
            if heard(tx) {
                return true;
            }
            latest = latest.max(tx);
        }
        t < latest
    }

    /// Up to two alive links, lowest probe RTT first.
    fn best_links(&self, now: u64) -> ([usize; 2], usize) {
        let mut out = [0usize; 2];
        let mut n = 0;
        let mut cand: Vec<(u64, usize)> =
            self.links.iter().enumerate().filter(|(_, l)| self.link_alive(l, now)).map(|(i, l)| (l.srtt(), i)).collect();
        cand.sort_unstable();
        for (_, i) in cand.into_iter().take(2) {
            out[n] = i;
            n += 1;
        }
        (out, n)
    }

    /// Bytes/s the bulk FIFO needs to drain within FIFO_DRAIN_US once its
    /// head has waited FIFO_WAIT_US (0 before).
    fn fifo_need(&self, now: u64) -> f64 {
        let f = self.fifo.lock().unwrap();
        match f.q.front() {
            Some(&(t, _, _)) if now.saturating_sub(t) >= FIFO_WAIT_US => f.bytes as f64 * 1e6 / FIFO_DRAIN_US as f64,
            _ => 0.0,
        }
    }

    /// `tcp`: a TCP packet (not offloaded: TCP of the packet path).
    fn fifo_push(&self, pkt: Vec<u8>, now: u64, tcp: bool) {
        let was_empty;
        {
            let mut f = self.fifo.lock().unwrap();
            // full: drop from the head (oldest) — the receiver sees the gap
            // right away instead of after the whole queue drains, so TCP
            // reacts one queue-delay sooner and overshoots far less
            let cap = self.fifo_cap.load(Relaxed);
            while f.bytes + pkt.len() > cap && !f.q.is_empty() {
                f.drop_one();
                Stats::bump(&self.stats.bulk_q_drop);
                self.fifo_over.fetch_add(1, Relaxed);
            }
            was_empty = f.q.is_empty();
            if tcp {
                self.fifo_tcp_us.store(now, Relaxed);
            } else {
                self.fifo_in.fetch_add(pkt.len() as u64, Relaxed);
            }
            f.push(now, pkt);
        }
        if was_empty {
            let _ = self.tx_ev.send(TxEv::Wake);
        }
    }

    /// `codel`: shed a standing queue only once the link is the bottleneck
    /// (controller past Startup). During Startup the queue is the tunnel's
    /// own ramp lag and dropping there cuts TCP at birth.
    /// The FIFO's head if it is a split packet's tail (its head just went).
    fn fifo_pop_tail(&self) -> Option<Vec<u8>> {
        let mut f = self.fifo.lock().unwrap();
        if f.q.front().map_or(false, |(_, p, _)| p.first() == Some(&SPLIT_TAIL)) {
            f.pop_raw().map(|(_, p)| p)
        } else {
            None
        }
    }

    fn fifo_pop(&self, now: u64, rtt: u64, codel: bool) -> Option<Vec<u8>> {
        let interval = rtt.clamp(100_000, 1_000_000);
        let target = if codel { (interval * 2 / 5).max(5_000) } else { u64::MAX / 4 };
        let mut drops = 0;
        let p = self.fifo.lock().unwrap().pop(now, target, interval, &mut drops);
        if drops > 0 {
            Stats::add(&self.stats.bulk_q_drop, drops);
        }
        p
    }

    fn fifo_len(&self) -> usize {
        self.fifo.lock().unwrap().q.len()
    }

    // ---- stream queue (TCP offload, stream mode)

    /// Attach the stream layer; only the first call takes effect.
    pub fn set_stream_sink(&self, s: Weak<dyn StreamSink>) -> bool {
        self.stream_sink.set(s).is_ok()
    }

    fn stream_sink(&self) -> Option<Arc<dyn StreamSink>> {
        self.stream_sink.get().and_then(Weak::upgrade)
    }

    /// Queue one stream record; never dropped. `ctrl` records go first.
    /// Traffic of ours to send (a tun packet, a stream record). Waking from
    /// idle: probe every link now instead of at the next idle-cadence slot,
    /// up to 8 s away.
    fn note_active(&self, now: u64) {
        if now >= self.last_active_us.swap(now, Relaxed) + self.cfg.idle_after_ms * 1000 {
            self.active_since_us.store(now, Relaxed);
            for l in &self.links {
                l.next_probe_us.store(0, Relaxed);
            }
        }
    }

    /// Stream records never touch the tun, so they count as activity here:
    /// without it a session carrying only offloaded TCP probed at the idle
    /// cadence and kept a link whose upstream died alive for 24 s (bench S2y).
    pub fn stream_push(&self, rec: Vec<u8>, ctrl: bool) {
        self.note_active(mono_us());
        let was_empty;
        {
            let mut q = self.streamq.lock().unwrap();
            was_empty = q.ctrl.is_empty() && q.data.is_empty();
            if ctrl {
                q.ctrl_bytes += rec.len();
                q.ctrl.push_back(rec);
            } else {
                q.data_bytes += rec.len();
                q.data.push_back(rec);
            }
            Stats::set(&self.stats.tcpo_stream_q_bytes, (q.ctrl_bytes + q.data_bytes) as u64);
        }
        if was_empty {
            let _ = self.tx_ev.send(TxEv::Wake);
        }
    }

    /// Re-sent data records (the stream layer's fallback) go ahead of the
    /// new ones, in order: a stream is stuck until they arrive.
    pub fn stream_push_front(&self, recs: Vec<Vec<u8>>) {
        if recs.is_empty() {
            return;
        }
        self.note_active(mono_us());
        let was_empty;
        {
            let mut q = self.streamq.lock().unwrap();
            was_empty = q.ctrl.is_empty() && q.data.is_empty();
            for r in recs.into_iter().rev() {
                q.data_bytes += r.len();
                q.data.push_front(r);
            }
            Stats::set(&self.stats.tcpo_stream_q_bytes, (q.ctrl_bytes + q.data_bytes) as u64);
        }
        if was_empty {
            let _ = self.tx_ev.send(TxEv::Wake);
        }
    }

    /// A stream ACK record rides DIRECT, like a pure TCP ACK (spec §1): it
    /// is small, cumulative and needs no ARQ, and as bulk it would keep the
    /// reverse link's controller busy with an ACK-rate estimate.
    pub fn stream_push_direct(&self, rec: &[u8]) {
        let now = mono_us();
        self.note_active(now);
        let mut buf = Vec::with_capacity(rec.len() + wire::DIRECT_OVERHEAD);
        self.send_direct(rec, now, &mut buf);
    }

    /// Bytes of data records the stream queue can still take. When that is
    /// less than one full record, the stream layer is woken (on_space) once
    /// the queue has drained to half its cap.
    pub fn stream_space(&self) -> usize {
        let cap = self.streamq_cap.load(Relaxed);
        // under the queue lock: a pop that crosses half the cap sees the flag
        let q = self.streamq.lock().unwrap();
        let f = cap.saturating_sub(q.data_bytes);
        if f < self.cfg.inner_max() {
            self.stream_wait.store(true, Relaxed);
        }
        f
    }

    fn stream_pop(&self, ctrl: bool) -> Option<Vec<u8>> {
        let (r, wake) = {
            let mut q = self.streamq.lock().unwrap();
            let r = if ctrl { q.ctrl.pop_front() } else { q.data.pop_front() };
            let r = r?;
            if ctrl {
                q.ctrl_bytes -= r.len();
            } else {
                q.data_bytes -= r.len();
            }
            Stats::set(&self.stats.tcpo_stream_q_bytes, (q.ctrl_bytes + q.data_bytes) as u64);
            let wake = !ctrl && q.data_bytes < self.streamq_cap.load(Relaxed) / 2 && self.stream_wait.swap(false, Relaxed);
            (r, wake)
        };
        if wake {
            if let Some(s) = self.stream_sink() {
                s.on_space();
            }
        }
        Some(r)
    }

    fn stream_len(&self) -> usize {
        let q = self.streamq.lock().unwrap();
        q.ctrl.len() + q.data.len()
    }

    /// A delivered stream record: to the stream layer, or dropped (and
    /// counted) when this end runs none.
    fn stream_rx(&self, rec: Vec<u8>) {
        match self.stream_sink() {
            Some(s) => s.on_record(rec),
            None => Stats::bump(&self.stats.tcpo_stream_drop),
        }
    }

    /// How long the stream queue's data takes to leave at the current
    /// pacing rate: a record pushed now waits this long before it is sent.
    pub fn stream_q_delay_us(&self) -> u64 {
        let bytes = self.streamq.lock().unwrap().data_bytes as f64;
        let rate = self.streamq_rate.load(Relaxed).max(1) as f64;
        (bytes * 1e6 / rate).min(60e6) as u64
    }

    /// Largest probe RTT over the alive links (1 s with none): the stream
    /// layer's fallback timer and SACK re-send guard. A record re-sent may
    /// cross the slowest link; with the smallest (a 200 ms modem beside a
    /// 290 ms eth0 carrying the load) the guard ran out before the re-sent
    /// holes could show in the SACK and caused duplicate retransmissions.
    pub fn max_srtt_us(&self) -> u64 {
        let now = mono_us();
        self.links.iter().filter(|l| self.link_alive(l, now)).map(|l| l.srtt()).max().unwrap_or(1_000_000)
    }

    /// Session generation change: both ends start from zero (incl. the
    /// server's learned address table).
    fn reset_session(&self, keep: Option<(usize, SocketAddr)>) {
        self.gen.fetch_add(1, Relaxed);
        self.my_epoch.store(new_epoch(), Relaxed);
        for l in &self.links {
            l.rx_pkts.store(0, Relaxed);
            l.rx_bytes.store(0, Relaxed);
            l.tx_pkts.store(0, Relaxed);
            l.tx_bytes.store(0, Relaxed);
            if !l.fixed_peer {
                *l.peer.lock().unwrap() = None;
                l.flows.lock().unwrap().clear();
                l.last_rx_us.store(0, Relaxed);
            }
        }
        if let Some((i, a)) = keep {
            *self.links[i].peer.lock().unwrap() = Some(a);
            self.links[i].flows.lock().unwrap().push((a, mono_us()));
        }
        {
            let mut f = self.fifo.lock().unwrap();
            f.clear();
        }
        *self.streamq.lock().unwrap() = StreamQ::new();
        Stats::set(&self.stats.tcpo_stream_q_bytes, 0);
        *self.rx.lock().unwrap() = RxState::new();
        Stats::bump(&self.stats.session_resets);
        // the peer's streams are gone with its session state
        if let Some(s) = self.stream_sink() {
            s.on_reset();
        }
    }

    fn send_direct(&self, pkt: &[u8], now: u64, buf: &mut Vec<u8>) {
        if self.best_links(now).1 == 0 {
            return;
        }
        let seq = self.direct_seq.fetch_add(1, Relaxed);
        let epoch = self.my_epoch();
        let key = &self.cfg.key;
        let sent = self.send_first(now, buf, &|b, l| wire::build_direct(b, key, epoch, l, 0, seq, pkt));
        if let Some((ids, n)) = sent {
            Stats::bump(&self.stats.direct_tx);
            // the copy goes on the second best link; with one link left, on the
            // same one, except for TCP (its ACKs are cumulative and come by the
            // thousand). DIRECT has no FEC or ARQ: a lone link's own loss would
            // otherwise go straight to interactive applications (e.g. VoIP).
            if !self.cfg.dup_direct || (n == 1 && is_tcp(pkt)) {
                return;
            }
            let loss = |i: usize| self.links[i].loss_ppm.load(Relaxed) as f64 / 1e6;
            let (p0, p1) = (loss(ids[0]), if n > 1 { loss(ids[1]) } else { loss(ids[0]) });
            for k in 1..direct_copies(p0, p1) {
                let l = if n > 1 && k % 2 == 1 { ids[1] } else { ids[0] };
                wire::build_direct(buf, key, epoch, l as u8, wire::F_DUP, seq, pkt);
                self.send_on(&self.links[l], buf);
                Stats::bump(&self.stats.direct_dup_tx);
            }
        }
    }

    // ---- receive dispatch

    fn on_datagram(&self, from: SocketAddr, sock_link: Option<usize>, buf: &[u8], tx: &mut Vec<u8>) {
        let now = mono_us();
        Stats::bump(&self.stats.wire_rx_pkts);
        Stats::add(&self.stats.wire_rx_bytes, buf.len() as u64);
        let Some(p) = wire::parse(&self.cfg.key, buf) else {
            Stats::bump(&self.stats.parse_drop);
            return;
        };
        let li = match sock_link {
            Some(i) => i,
            None => p.link as usize,
        };
        if li >= self.links.len() {
            Stats::bump(&self.stats.parse_drop);
            return;
        }
        let link = &self.links[li];
        match p.msg {
            Msg::Hello(h) => {
                if self.cfg.role == Role::Server {
                    self.server_hello(li, from, p.epoch, &h, tx, now);
                }
                return;
            }
            Msg::HelloAck(h) => {
                if self.cfg.role == Role::Client {
                    self.client_hello_ack(li, p.epoch, &h, now);
                }
                return;
            }
            Msg::Probe { seq, ts } => {
                Stats::bump(&self.stats.probe_rx);
                let known = self.peer_epoch.load(Relaxed) as u16 == p.epoch && p.epoch != 0;
                if known {
                    link.rx_pkts.fetch_add(1, Relaxed);
                    link.rx_bytes.fetch_add(buf.len() as u64, Relaxed);
                }
                if self.cfg.role == Role::Server {
                    // answer any authenticated probe so a restarted server is
                    // noticed by the client (it sees our new epoch)
                    if known {
                        self.learn(li, from);
                        link.last_rx_us.store(now, Relaxed);
                    }
                    wire::build_probe(tx, &self.cfg.key, self.my_epoch(), li as u8, seq, ts, true);
                    if link.sock(0).send_to(tx, from).is_err() {
                        Stats::bump(&self.stats.send_err);
                    } else {
                        Stats::bump(&self.stats.wire_tx_pkts);
                        Stats::add(&self.stats.wire_tx_bytes, tx.len() as u64);
                        if known {
                            link.tx_pkts.fetch_add(1, Relaxed);
                            link.tx_bytes.fetch_add(tx.len() as u64, Relaxed);
                        }
                    }
                } else if known {
                    link.last_rx_us.store(now, Relaxed);
                    wire::build_probe(tx, &self.cfg.key, self.my_epoch(), li as u8, seq, ts, true);
                    self.send_on(link, tx);
                }
                return;
            }
            Msg::ProbeAck { ts, .. } => {
                let pe = self.peer_epoch.load(Relaxed) as u16;
                if self.cfg.role == Role::Client && self.established.load(Relaxed) && p.epoch != pe {
                    let _g = self.sess.lock().unwrap();
                    if self.peer_epoch.load(Relaxed) as u16 == pe {
                        log_warn!("peer epoch changed ({pe} -> {}): server restarted, re-handshaking", p.epoch);
                        self.established.store(false, Relaxed);
                        self.peer_epoch.store(0, Relaxed);
                        self.reset_session(None);
                    }
                    return;
                }
                if p.epoch != pe || pe == 0 {
                    Stats::bump(&self.stats.epoch_drop);
                    return;
                }
                link.rx_pkts.fetch_add(1, Relaxed);
                link.rx_bytes.fetch_add(buf.len() as u64, Relaxed);
                let rtt = now.saturating_sub(ts).max(1);
                let old = link.srtt_us.load(Relaxed);
                link.srtt_us.store(if old == 0 { rtt } else { (7 * old + rtt) / 8 }, Relaxed);
                link.last_rx_us.store(now, Relaxed);
                link.last_proof_us.store(now, Relaxed);
                let _ = self.tx_ev.send(TxEv::Rtt(li as u8, rtt));
                return;
            }
            _ => {}
        }
        // session-bound frames
        let pe = self.peer_epoch.load(Relaxed) as u16;
        if pe == 0 || p.epoch != pe || !self.established.load(Relaxed) {
            Stats::bump(&self.stats.epoch_drop);
            return;
        }
        if self.cfg.role == Role::Server {
            self.learn(li, from);
        }
        link.last_rx_us.store(now, Relaxed);
        link.rx_pkts.fetch_add(1, Relaxed);
        link.rx_bytes.fetch_add(buf.len() as u64, Relaxed);
        // an ACK is never answered with an ACK: with two links of different
        // RTT each report spawned two more until both ends sent one every
        // 50 ms on every link forever, causing high idle wire traffic.
        if !matches!(p.msg, Msg::Ack(_)) {
            self.rx_activity.store(true, Relaxed);
        }
        match p.msg {
            Msg::Data { seq, gofs, payload } => {
                Stats::bump(&self.stats.data_rx);
                self.rx_data(li, seq, gofs, payload, now, p.flags & wire::F_DATA_RETX != 0);
            }
            Msg::Repair { first, k, t, esi, payload } => {
                Stats::bump(&self.stats.repair_rx);
                self.rx_repair(first, k as usize, t as usize, esi, payload, now);
            }
            Msg::Direct { seq, payload } => {
                Stats::bump(&self.stats.direct_rx);
                let fresh = self.rx.lock().unwrap().dedup_direct(seq);
                if fresh {
                    // a stream ACK record (byte 0 = 0x00) is for the stream layer
                    if payload.first() == Some(&0) {
                        self.stream_rx(payload.to_vec());
                    } else {
                        self.write_tun(payload);
                    }
                } else {
                    Stats::bump(&self.stats.direct_dup_drop);
                }
            }
            Msg::Ack(a) => {
                Stats::bump(&self.stats.ack_rx);
                if a.loss {
                    for lr in &a.links[..a.n] {
                        if let Some(x) = self.links.get(lr.id as usize) {
                            x.peer_loss_pm.store(lr.tx_loss_pm as u32, Relaxed);
                        }
                    }
                }
                // client: the server's count of frames it received on a link
                // moved, so that link's upstream works (an answer that keeps
                // coming under load, unlike a probe reply behind the queue)
                if self.cfg.role == Role::Client {
                    for lr in &a.links[..a.n] {
                        if let Some(x) = self.links.get(lr.id as usize) {
                            if x.peer_rx_pkts.swap(lr.pkts, Relaxed) != lr.pkts {
                                x.last_proof_us.store(now, Relaxed);
                            }
                        }
                    }
                }
                let _ = self.tx_ev.send(TxEv::Ack(li as u8, a, now));
            }
            _ => {}
        }
    }

    /// Server: remember a client flow address of link `li`; flows not heard
    /// from for a while (NAT rebinding, expiry) are dropped.
    fn learn(&self, li: usize, from: SocketAddr) {
        let l = &self.links[li];
        let now = mono_us();
        let stale = (2 * self.probe_interval(now)).max(2_000_000);
        {
            let mut f = l.flows.lock().unwrap();
            match f.iter_mut().find(|e| e.0 == from) {
                Some(e) => e.1 = now,
                None => {
                    if f.len() >= 16 {
                        let oldest = f.iter().enumerate().min_by_key(|(_, e)| e.1).map(|(i, _)| i).unwrap();
                        f.swap_remove(oldest);
                    }
                    if f.is_empty() {
                        log_info!("link {li} peer address {from}");
                    }
                    f.push((from, now));
                }
            }
            f.retain(|e| now <= e.1 + stale);
        }
        *l.peer.lock().unwrap() = Some(from);
    }

    fn server_hello(&self, li: usize, from: SocketAddr, epoch: u16, h: &Hello, tx: &mut Vec<u8>, now: u64) {
        Stats::bump(&self.stats.hello_rx);
        if epoch == 0 || h.proto != wire::PROTO_ID {
            return;
        }
        {
            let _g = self.sess.lock().unwrap();
            if self.peer_epoch.load(Relaxed) as u16 != epoch {
                self.reset_session(Some((li, from)));
                self.peer_epoch.store(epoch as u32, Relaxed);
                self.established.store(true, Relaxed);
                self.established_us.store(mono_us(), Relaxed);
                log_info!("session established (client epoch {epoch}, server epoch {})", self.my_epoch());
            }
        }
        self.learn(li, from);
        self.links[li].last_rx_us.store(now, Relaxed);
        self.peer_feat.store(h.feat, Relaxed);
        let ack = Hello { peer_epoch: epoch, proto: wire::PROTO_ID, feat: wire::FEAT_LINK_HI | wire::FEAT_SACK2 | wire::FEAT_SPLIT | wire::FEAT_LOSS, ts: h.ts };
        wire::build_hello(tx, &self.cfg.key, self.my_epoch(), li as u8, &ack, true);
        self.send_on(&self.links[li], tx);
        Stats::bump(&self.stats.hello_tx);
    }

    fn client_hello_ack(&self, li: usize, epoch: u16, h: &Hello, now: u64) {
        Stats::bump(&self.stats.hello_rx);
        if h.peer_epoch != self.my_epoch() || epoch == 0 {
            return;
        }
        let _g = self.sess.lock().unwrap();
        let pe = self.peer_epoch.load(Relaxed) as u16;
        if pe != 0 && pe != epoch {
            log_warn!("server epoch changed ({pe} -> {epoch}), re-handshaking");
            self.established.store(false, Relaxed);
            self.peer_epoch.store(0, Relaxed);
            self.reset_session(None);
            return;
        }
        self.peer_feat.store(h.feat, Relaxed);
        let link = &self.links[li];
        link.last_rx_us.store(now, Relaxed);
        link.last_proof_us.store(now, Relaxed);
        let rtt = now.saturating_sub(h.ts).max(1);
        if link.srtt_us.load(Relaxed) == 0 {
            link.srtt_us.store(rtt, Relaxed);
        }
        if pe == 0 {
            self.peer_epoch.store(epoch as u32, Relaxed);
            self.established.store(true, Relaxed);
            self.established_us.store(mono_us(), Relaxed);
            log_info!("session established (client epoch {}, server epoch {epoch}) via link {li} ({})", self.my_epoch(), link.name);
        }
    }

    fn rx_data(&self, li: usize, seq: u32, gofs: u8, payload: &[u8], now: u64, retx: bool) {
        let st = &self.stats;
        let mut rx = self.rx.lock().unwrap();
        let Some(s) = rx.ext(seq) else {
            Stats::bump(&st.data_dup_drop);
            return;
        };
        // ARQ turnaround as the receiver sees it: a retransmission that fills
        // the hole blocking delivery arrived this long after the packet
        // behind the hole did; one below deliver_next came after the hold
        // had already skipped its hole
        if retx {
            if s < rx.deliver_next {
                Stats::bump(&st.retx_late);
            } else if s == rx.deliver_next {
                if let Some((_, (t, _))) = rx.pending.first_key_value() {
                    let lat = now.saturating_sub(*t);
                    Stats::bump(&st.retx_fill_n);
                    Stats::add(&st.retx_fill_us, lat);
                    st.retx_fill_max_us.fetch_max(lat, Relaxed);
                }
            }
        }
        if !rx.mark(s, now, st) {
            Stats::bump(&st.data_dup_drop);
            return;
        }
        if !retx && li < MAX_LINKS && rx.link_hi[li].map_or(true, |(h, _)| s >= h) {
            rx.link_hi[li] = Some((s, now));
        }
        rx.delivered += payload.len() as u64;
        rx.since_ack += 1;
        rx.dirty = true;
        if gofs != wire::GOFS_NONE && self.cfg.fec_enabled && (gofs as usize) < 64 && s >= gofs as u64 {
            let first = s - gofs as u64;
            let g = rx.groups.entry(first).or_insert_with(|| GroupRx::new(now));
            if !g.done {
                let i = gofs as usize;
                if g.src.len() <= i {
                    g.src.resize(i + 1, None);
                }
                if g.src[i].is_none() {
                    g.src[i] = Some(payload.to_vec());
                    g.nsrc += 1;
                }
            }
            self.try_decode(&mut rx, first);
        }
        rx.accept(s, payload.to_vec(), now, &self.deliver_tx, st);
        if self.cfg.udp_lost_pass {
            rx.release_past_lost(now, self.hold_us(now), self.cfg.pass_wait_ms * 1000, &self.deliver_tx, st);
        }
        if rx.since_ack >= self.cfg.ack_every {
            self.ack_cv.notify_one();
        }
    }

    fn rx_repair(&self, first: u32, k: usize, t: usize, esi: u16, sym: &[u8], now: u64) {
        if !self.cfg.fec_enabled {
            return;
        }
        let mut rx = self.rx.lock().unwrap();
        let Some(f) = rx.ext(first) else {
            return;
        };
        if f + (k as u64) <= rx.cum {
            return; // whole group already received
        }
        let g = rx.groups.entry(f).or_insert_with(|| GroupRx::new(now));
        if g.done || (g.k != 0 && (g.k != k || g.t != t)) {
            return;
        }
        g.k = k;
        g.t = t;
        if g.rep.iter().all(|(e, _)| *e != esi) {
            g.rep.push((esi, sym.to_vec()));
        }
        self.try_decode(&mut rx, f);
    }

    fn try_decode(&self, rx: &mut RxState, first: u64) {
        let gen = self.gen.load(Relaxed);
        let missing: Vec<usize>;
        {
            let Some(g) = rx.groups.get(&first) else {
                return;
            };
            if g.k == 0 || g.done || g.busy {
                return;
            }
            missing = (0..g.k).filter(|i| !rx.is_received(first + *i as u64)).collect();
        }
        let g = rx.groups.get_mut(&first).unwrap();
        if missing.is_empty() {
            g.done = true;
            g.src = Vec::new();
            g.rep = Vec::new();
            return;
        }
        let have = g.src.iter().take(g.k).filter(|x| x.is_some()).count();
        if have + g.rep.len() < g.k {
            return;
        }
        let src: Vec<(usize, Vec<u8>)> =
            g.src.iter().take(g.k).enumerate().filter_map(|(i, p)| p.as_ref().map(|p| (i, p.clone()))).collect();
        let job = DecJob { gen, first, k: g.k, t: g.t, src, rep: g.rep.clone() };
        if self.dec_tx.try_send(job).is_ok() {
            g.busy = true;
        }
    }

    fn on_decoded(&self, job_gen: u32, first: u64, res: Option<Vec<(usize, Vec<u8>)>>) {
        if job_gen != self.gen.load(Relaxed) {
            return;
        }
        let st = &self.stats;
        let now = mono_us();
        let mut rx = self.rx.lock().unwrap();
        let Some(g) = rx.groups.get_mut(&first) else {
            return;
        };
        g.busy = false;
        match res {
            None => {
                Stats::bump(&st.fec_fail);
                // a later DATA/REPAIR retries
            }
            Some(pkts) => {
                g.done = true;
                g.src = Vec::new();
                g.rep = Vec::new();
                for (i, p) in pkts {
                    let s = first + i as u64;
                    if rx.mark(s, now, st) {
                        Stats::bump(&st.fec_recovered);
                        rx.delivered += p.len() as u64;
                        rx.dirty = true;
                        rx.accept(s, p, now, &self.deliver_tx, st);
                        if self.cfg.udp_lost_pass {
                            rx.release_past_lost(now, self.hold_us(now), self.cfg.pass_wait_ms * 1000, &self.deliver_tx, st);
                        }
                    }
                }
            }
        }
    }

    fn write_tun(&self, pkt: &[u8]) {
        if self.tun.send(pkt).is_ok() {
            Stats::bump(&self.stats.tun_tx_pkts);
            Stats::add(&self.stats.tun_tx_bytes, pkt.len() as u64);
        }
    }

    // ---- timer duties

    /// How long a hole may block delivery: the time ARQ needs to fill it.
    /// The sender learns of the hole from our ACK (one way back, plus up to
    /// an ACK interval before the ACK goes out), waits one ACK period for it
    /// to persist, then paces the retransmission over whichever alive link
    /// comes up first (one way forward). So: the longest alive link's RTT,
    /// not the shortest; two ACK intervals; one pacing gap. With the hold
    /// at the fastest link's RTT every hole was skipped 20-80 ms before its
    /// retransmission arrived (bench S6c), each skip was a reordering event
    /// for the TCP behind it, and one such event during slow start stalled
    /// throughput for the rest of the run.
    fn hold_us(&self, now: u64) -> u64 {
        let rtt = self.links.iter().filter(|l| self.link_alive(l, now)).map(|l| l.srtt()).max().unwrap_or(300_000);
        let hold = rtt.min(1_000_000) + 2 * self.cfg.ack_ms * 1000 + 20_000;
        if self.cfg.hold_ms > 0 {
            hold.min(self.cfg.hold_ms * 1000)
        } else {
            hold
        }
    }

    fn giveup_us(&self, now: u64) -> u64 {
        if self.cfg.giveup_ms > 0 {
            return self.cfg.giveup_ms * 1000;
        }
        let (ids, n) = self.best_links(now);
        let rtt = if n > 0 { self.links[ids[0]].srtt().min(1_000_000) } else { 300_000 };
        3 * rtt + 300_000
    }

    /// Build an ACK if one is due; also runs hole hold / give-up / group GC.
    fn rx_tick(&self, rx: &mut RxState, now: u64, buf: &mut Vec<u8>, hold: u64, giveup: u64) -> Option<Ack> {
        let st = &self.stats;
        // UDP waiting out pass_wait_ms behind a lost hole
        if self.cfg.udp_lost_pass {
            rx.release_past_lost(now, hold, self.cfg.pass_wait_ms * 1000, &self.deliver_tx, st);
        }
        // hole hold: deliver past a hole after <= 1 RTT
        while rx.hole_due(now, hold) {
            rx.skip_hole(&self.deliver_tx, st, now);
        }
        // give up on holes at cum (the sender gets cum past them)
        while rx.giveup_due(now, giveup) {
            if rx.recv.is_empty() {
                rx.recv.push_back(false);
                rx.recv_t.push_back(0);
            }
            rx.abandon_front(st);
            rx.advance_cum(now);
            rx.cum_stuck_us = now;
            rx.dirty = true;
        }
        // group GC
        while rx.groups.len() > self.cfg.decoder_groups {
            let f = *rx.groups.keys().next().unwrap();
            rx.groups.remove(&f);
        }
        loop {
            let oldest = rx.groups.iter().next().map(|(&f, g)| (f, g.born_us, g.busy));
            match oldest {
                Some((f, born, false)) if now > born + 2_000_000 => {
                    rx.groups.remove(&f);
                }
                _ => break,
            }
        }
        let _ = buf;
        let has_hole = rx.has_hole();
        let due = rx.since_ack >= self.cfg.ack_every || now >= rx.last_ack_us + self.cfg.ack_ms * 1000;
        // links carrying only DIRECT/ACK frames still report their counters
        // (every 50 ms) so the peer's controller sees what it delivers
        let idle_report = self.rx_activity.load(Relaxed) && now >= rx.last_ack_us + 50_000;
        if !(due && (rx.dirty || idle_report || (has_hole && now >= rx.last_ack_us + 2 * self.cfg.ack_ms * 1000))) {
            return None;
        }
        self.rx_activity.store(false, Relaxed);
        let mut sack = 0u64;
        for i in 0..64usize {
            if rx.recv.get(1 + i).copied().unwrap_or(false) {
                sack |= 1 << i;
            }
        }
        let mut a = Ack {
            cum: rx.cum as u32,
            sack,
            hi: if rx.any { rx.hi as u32 } else { (rx.cum as u32).wrapping_sub(1) },
            hi_age_us: if rx.any { now.saturating_sub(rx.hi_us).min(wire::NO_HI as u64 - 1) as u32 } else { wire::NO_HI },
            rx_ts: now,
            delivered: rx.delivered,
            link_hi: self.peer_feat.load(Relaxed) & wire::FEAT_LINK_HI != 0,
            loss: self.peer_feat.load(Relaxed) & wire::FEAT_LOSS != 0,
            sack2: if self.peer_feat.load(Relaxed) & wire::FEAT_SACK2 != 0 { rx.sack2_window() } else { None },
            ..Default::default()
        };
        for l in &self.links {
            if l.peer().is_none() || a.n >= MAX_LINKS {
                continue;
            }
            let (hi, hi_age_us) = match rx.link_hi.get(l.id as usize).copied().flatten() {
                Some((s, t)) => (s as u32, now.saturating_sub(t).min(wire::NO_HI as u64 - 1) as u32),
                None => (0, wire::NO_HI),
            };
            let tx_loss_pm = (l.loss_ppm.load(Relaxed) / 1000).min(1000) as u16;
            a.links[a.n] = LinkRx { id: l.id, pkts: l.rx_pkts.load(Relaxed), bytes: l.rx_bytes.load(Relaxed), hi, hi_age_us, tx_loss_pm };
            a.n += 1;
        }
        rx.since_ack = 0;
        rx.dirty = false;
        rx.last_ack_us = now;
        Some(a)
    }

    /// The best links for an unpaced frame, after its first copy has left
    /// on the first of them. A link that refuses the send leaves
    /// `link_alive` at once, so the next pick skips it (e.g. EPERM on a
    /// blocked interface).
    fn send_first(&self, now: u64, buf: &mut Vec<u8>, build: &dyn Fn(&mut Vec<u8>, u8)) -> Option<([usize; 2], usize)> {
        for _ in 0..self.links.len() {
            let (ids, n) = self.best_links(now);
            if n == 0 {
                return None;
            }
            build(buf, ids[0] as u8);
            if self.send_on(&self.links[ids[0]], buf) {
                return Some((ids, n));
            }
        }
        None
    }

    fn send_ack(&self, a: &Ack, now: u64, buf: &mut Vec<u8>) {
        let epoch = self.my_epoch();
        let key = &self.cfg.key;
        let sent = self.send_first(now, buf, &|b, l| wire::build_ack(b, key, epoch, l, 0, a));
        if let Some((ids, n)) = sent {
            Stats::bump(&self.stats.ack_tx);
            if n > 1 && self.cfg.dup_direct {
                wire::build_ack(buf, key, epoch, ids[1] as u8, wire::F_DUP, a);
                self.send_on(&self.links[ids[1]], buf);
                Stats::bump(&self.stats.ack_tx);
            }
        }
    }

    /// Client: re-bind a link whose sends keep failing, whose interface was
    /// missing, or whose server has stopped answering. A fresh socket finds a
    /// re-created interface and gets a new source port without restarting
    /// the daemon.
    fn maintain_links(&self, now: u64, est: bool) {
        // an interface's address changed (a modem re-attached): re-bind that
        // link at once, outside the back-off
        if !self.cfg.sim && now >= self.next_addr_check_us.load(Relaxed) {
            self.next_addr_check_us.store(now + 2_000_000, Relaxed);
            for (i, l) in self.links.iter().enumerate() {
                if self.cfg.links[i].src.is_some() {
                    continue;
                }
                let cur = iface_ipv4(&l.name).map(u32::from).unwrap_or(0);
                let was = l.src_ip.load(Relaxed);
                // ... or the interface came back with the same address under a
                // new index: the old sockets stay pinned to the dead one
                let (idx, idx_was) = (iface_index(&l.name), l.ifindex.load(Relaxed));
                if cur != was || idx != idx_was {
                    l.last_rebind_us.store(now, Relaxed);
                    let why = if cur != was {
                        format!("address {} -> {}", Ipv4Addr::from(was), Ipv4Addr::from(cur))
                    } else {
                        format!("interface index {idx_was} -> {idx}")
                    };
                    self.rebind(i, &why);
                    if idx == 0 {
                        l.ifindex.store(0, Relaxed);
                    }
                }
            }
        }
        for (i, l) in self.links.iter().enumerate() {
            let proof = l.last_proof_us.load(Relaxed);
            let proof_ok = self.proven(l, now);
            if proof_ok {
                l.rebind_gap_us.store(REBIND_MIN_US, Relaxed);
            }
            // downstream arrives, our probes go unanswered
            let half = est && l.peer().is_some() && self.fresh(l.last_rx_us.load(Relaxed), now) && !proof_ok;
            if half != l.half_open.swap(half, Relaxed) {
                if half {
                    Stats::bump(&self.stats.half_open);
                    log_warn!(
                        "link {i} ({}): the server's frames arrive but our probes go unanswered: upstream lost without an error (is there a route to the server via {}?)",
                        l.name,
                        l.name
                    );
                } else {
                    log_info!("link {i} ({}): the server answers again", l.name);
                }
            }
            let why = if l.peer().is_none() {
                "interface was not available"
            } else if l.err_streak.load(Relaxed) >= 3 {
                "sends keep failing"
            } else if est && !proof_ok && now >= proof + 30_000_000 {
                "no answer from the server for 30 s"
            } else {
                continue;
            };
            let gap = l.rebind_gap_us.load(Relaxed);
            if now < l.last_rebind_us.load(Relaxed) + gap {
                continue;
            }
            l.last_rebind_us.store(now, Relaxed);
            // a missing interface is caught by the 2 s index check when it
            // returns; only answers that stay away back the re-binds off
            if l.peer().is_some() {
                l.rebind_gap_us.store((2 * gap).min(REBIND_MAX_US), Relaxed);
            }
            self.rebind(i, why);
        }
    }

    fn rebind(&self, i: usize, why: &str) {
        let l = &self.links[i];
        let lc = &self.cfg.links[i];
        let peer = lc.peer.or(self.cfg.peer).expect("validated");
        match client_socks(&self.cfg, i, lc, peer, false) {
            Ok((socks, true)) => {
                let local = socks[0].local_addr().map(|a| a.to_string()).unwrap_or_default();
                l.src_ip.store(bound_v4(&socks[0]), Relaxed);
                l.ifindex.store(iface_index(&lc.name), Relaxed);
                *l.socks.write().unwrap() = socks;
                l.sock_gen.fetch_add(1, Relaxed);
                *l.peer.lock().unwrap() = Some(peer);
                l.err_streak.store(0, Relaxed);
                l.next_probe_us.store(0, Relaxed);
                Stats::bump(&self.stats.rebinds);
                log_info!("link {i} ({}) re-bound {local} ({why})", l.name);
            }
            Ok((_, false)) => {}
            Err(e) => log_warn!("link {i} ({}) re-bind: {e}", l.name),
        }
    }

    fn probes_and_hello(&self, now: u64, buf: &mut Vec<u8>) {
        let est = self.established.load(Relaxed);
        if self.cfg.role == Role::Client {
            self.maintain_links(now, est);
            // handshake: HELLO on every link until established, and again if
            // the server has gone silent on all links; the gap doubles up to
            // the idle probe interval while nobody answers
            let silent = est && self.links.iter().all(|l| !self.link_alive(l, now));
            let gap = self.hello_gap_us.load(Relaxed);
            if est && !silent {
                self.hello_gap_us.store(300_000, Relaxed);
            } else if now >= self.last_hello_us.load(Relaxed) + gap {
                self.last_hello_us.store(now, Relaxed);
                self.hello_gap_us.store((2 * gap).min((self.cfg.probe_idle_ms * 1000).max(300_000)), Relaxed);
                let pe = self.peer_epoch.load(Relaxed) as u16;
                let h = Hello { peer_epoch: pe, proto: wire::PROTO_ID, feat: wire::FEAT_LINK_HI | wire::FEAT_SACK2 | wire::FEAT_SPLIT | wire::FEAT_LOSS, ts: now };
                for l in &self.links {
                    wire::build_hello(buf, &self.cfg.key, self.my_epoch(), l.id, &h, false);
                    self.send_on(l, buf);
                    Stats::bump(&self.stats.hello_tx);
                }
            }
        }
        if !est {
            return;
        }
        let iv = self.probe_interval(now);
        for l in &self.links {
            if l.peer().is_none() {
                continue;
            }
            // client: an answer overdue, probe again at once (three times at
            // most) rather than wait out the idle interval; two or three
            // probes lost in a row on a lossy idle line could otherwise run
            // past the 24 s window and falsely judge the link half-open.
            if l.fixed_peer {
                let sent = l.probe_sent_us.load(Relaxed);
                if l.last_proof_us.load(Relaxed) >= sent {
                    l.reprobes.store(0, Relaxed);
                } else if now > sent + (2 * l.srtt()).max(1_000_000) && l.reprobes.load(Relaxed) < 3 {
                    l.reprobes.fetch_add(1, Relaxed);
                    l.next_probe_us.store(0, Relaxed);
                }
            }
            let due = l.next_probe_us.load(Relaxed);
            if now < due {
                continue;
            }
            l.next_probe_us.store(now + iv, Relaxed);
            if l.fixed_peer {
                l.probe_sent_us.store(now, Relaxed);
                // client: every flow, so each NAT mapping stays alive
                let p = l.peer().unwrap();
                for s in l.sock_list().iter() {
                    let seq = l.probe_seq.fetch_add(1, Relaxed);
                    wire::build_probe(buf, &self.cfg.key, self.my_epoch(), l.id, seq, now, false);
                    self.send_via(l, s, p, buf);
                    Stats::bump(&self.stats.probe_tx);
                }
            } else {
                let seq = l.probe_seq.fetch_add(1, Relaxed);
                wire::build_probe(buf, &self.cfg.key, self.my_epoch(), l.id, seq, now, false);
                self.send_on(l, buf);
                Stats::bump(&self.stats.probe_tx);
            }
        }
    }

    /// Server socket address (bench harness).
    pub fn local_addr(&self) -> Option<SocketAddr> {
        self.links.first().and_then(|l| l.sock(0).local_addr().ok())
    }

    pub fn gauges(&self) -> String {
        self.gauges.lock().unwrap().clone()
    }

    /// One JSON line: cumulative counters, this process's CPU time (a
    /// router's cores may be what limits a rate) + per-link gauges.
    pub fn stats_line(&self) -> String {
        let mut s = self.stats.json(self.cfg.tcp_offload);
        s.pop();
        let ru = crate::util::rusage_self();
        let est = self.established.load(Relaxed);
        let est_s = if est { mono_us().saturating_sub(self.established_us.load(Relaxed)) / 1_000_000 } else { 0 };
        // the client's server, when every link sends to the same one (a
        // status page shows it, connected or not; links[].peer otherwise)
        if let Some(p) = client_server(&self.cfg) {
            s.push_str(&format!(",\"server\":\"{p}\""));
        }
        s.push_str(&format!(
            ",\"ver\":\"{}\",\"git\":\"{}\",\"cpu_user_ms\":{},\"cpu_sys_ms\":{},\"established\":{},\"established_s\":{},\"links\":[{}]}}",
            env!("CARGO_PKG_VERSION"),
            option_env!("MPF_GIT").unwrap_or("unknown"),
            ru.user_us / 1000,
            ru.sys_us / 1000,
            est,
            est_s,
            self.gauges.lock().unwrap()
        ));
        s
    }
}

/// The client's server when every link sends to the same one.
fn client_server(cfg: &Config) -> Option<SocketAddr> {
    if cfg.role != Role::Client {
        return None;
    }
    let mut peers = cfg.links.iter().filter_map(|lc| lc.peer.or(cfg.peer));
    let p = peers.next()?;
    peers.all(|q| q == p).then_some(p)
}

// ---------------------------------------------------------------- engine ---

pub struct Engine {
    pub sh: Arc<Shared>,
    threads: Vec<JoinHandle<()>>,
}

impl Engine {
    pub fn start(cfg: Config, tun: Arc<dyn PacketIf>) -> io::Result<Engine> {
        let links = open_links(&cfg)?;
        let (tx_ev, tx_ev_rx) = channel::<TxEv>();
        let (deliver_tx, deliver_rx) = sync_channel::<Vec<u8>>(4096);
        let (dec_tx, dec_rx) = sync_channel::<DecJob>(256);
        let (enc_tx, enc_rx) = sync_channel::<EncJob>(256);
        let quic_fb = QuicFallback::new(&cfg);
        let fat_drop = cfg.fifo_fat_drop;
        let sh = Arc::new(Shared {
            cfg,
            stats: Stats::default(),
            established: AtomicBool::new(false),
            established_us: AtomicU64::new(0),
            peer_feat: AtomicU32::new(0),
            running: AtomicBool::new(true),
            tun,
            links,
            my_epoch: AtomicU32::new(new_epoch()),
            peer_epoch: AtomicU32::new(0),
            gen: AtomicU32::new(0),
            sess: Mutex::new(()),
            fifo: Mutex::new(Fifo::new(fat_drop)),
            fifo_cap: AtomicUsize::new(FIFO_MIN),
            fifo_over: AtomicU64::new(0),
            fifo_in: AtomicU64::new(0),
            fifo_tcp_us: AtomicU64::new(0),
            tx_ev,
            rx: Mutex::new(RxState::new()),
            ack_cv: Condvar::new(),
            deliver_tx,
            dec_tx,
            direct_seq: AtomicU32::new(0),
            last_active_us: AtomicU64::new(0),
            active_since_us: AtomicU64::new(0),
            last_hello_us: AtomicU64::new(0),
            hello_gap_us: AtomicU64::new(300_000),
            next_addr_check_us: AtomicU64::new(0),
            gauges: Mutex::new(String::new()),
            rx_activity: AtomicBool::new(false),
            streamq: Mutex::new(StreamQ::new()),
            streamq_cap: AtomicUsize::new(STREAMQ_MIN),
            streamq_rate: AtomicU64::new(0),
            stream_wait: AtomicBool::new(false),
            stream_sink: OnceLock::new(),
            quic_fb,
        });
        let mut threads = Vec::new();
        let spawn = |name: &str, f: Box<dyn FnOnce() + Send>| {
            std::thread::Builder::new().name(name.into()).spawn(f).expect("spawn")
        };

        // receive threads
        if sh.cfg.role == Role::Client {
            for i in 0..sh.links.len() {
                let s = sh.clone();
                threads.push(spawn(&format!("rx{i}"), Box::new(move || rx_loop(s, Some(i)))));
            }
        } else {
            let s = sh.clone();
            threads.push(spawn("rx", Box::new(move || rx_loop(s, None))));
        }
        {
            let s = sh.clone();
            threads.push(spawn("tun_rx", Box::new(move || tun_rx_loop(s))));
        }
        {
            let s = sh.clone();
            threads.push(spawn("pacer", Box::new(move || pacer_loop(s, tx_ev_rx, enc_tx))));
        }
        {
            let s = sh.clone();
            threads.push(spawn("fec_enc", Box::new(move || enc_loop(s, enc_rx))));
        }
        {
            let s = sh.clone();
            let dec_rx = Arc::new(Mutex::new(dec_rx));
            for i in 0..2 {
                let s = s.clone();
                let d = dec_rx.clone();
                threads.push(spawn(&format!("fec_dec{i}"), Box::new(move || dec_loop(s, d))));
            }
        }
        {
            let s = sh.clone();
            threads.push(spawn("deliver", Box::new(move || deliver_loop(s, deliver_rx))));
        }
        {
            let s = sh.clone();
            threads.push(spawn("timer", Box::new(move || timer_loop(s))));
        }
        Ok(Engine { sh, threads })
    }

    pub fn stop(mut self) {
        self.sh.running.store(false, Relaxed);
        self.sh.ack_cv.notify_all();
        let _ = self.sh.tx_ev.send(TxEv::Wake);
        for t in self.threads.drain(..) {
            let _ = t.join();
        }
    }
}

/// Receive on a link's sockets (client: all its flows; server: the listen
/// socket), waiting in poll(2) so one thread serves every flow.
fn rx_loop(sh: Arc<Shared>, link: Option<usize>) {
    use std::os::fd::AsRawFd;
    crate::util::boost_thread();
    let l = &sh.links[link.unwrap_or(0)];
    let mut gen = u32::MAX;
    let mut socks: Vec<Arc<UdpSocket>> = Vec::new();
    let mut fds: Vec<libc::pollfd> = Vec::new();
    let mut buf = vec![0u8; 65536];
    let mut tx = Vec::with_capacity(2048);
    while sh.running() {
        // a client link that re-bound has new sockets
        let g = l.sock_gen.load(Relaxed);
        if g != gen {
            gen = g;
            socks = l.sock_list();
            for s in &socks {
                let _ = s.set_nonblocking(true);
            }
            fds = socks.iter().map(|s| libc::pollfd { fd: s.as_raw_fd(), events: libc::POLLIN, revents: 0 }).collect();
        }
        let r = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, 100) };
        if r <= 0 {
            continue;
        }
        for (k, fd) in fds.iter_mut().enumerate() {
            if fd.revents == 0 {
                continue;
            }
            fd.revents = 0;
            loop {
                match socks[k].recv_from(&mut buf) {
                    Ok((n, from)) => {
                        if let Some(i) = link {
                            if sh.links[i].peer() != Some(from) {
                                continue;
                            }
                        }
                        sh.on_datagram(from, link, &buf[..n], &mut tx);
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(e) => {
                        log_debug!("recv: {e}");
                        break;
                    }
                }
            }
        }
    }
}

fn tun_rx_loop(sh: Arc<Shared>) {
    crate::util::boost_thread();
    let mut buf = vec![0u8; 65536];
    let mut tx = Vec::with_capacity(2048);
    let inner_max = sh.cfg.inner_max();
    while sh.running() {
        let n = match sh.tun.recv(&mut buf) {
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::TimedOut || e.kind() == io::ErrorKind::WouldBlock => continue,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => {
                log_warn!("tun recv: {e}");
                std::thread::sleep(Duration::from_millis(50));
                continue;
            }
        };
        if n == 0 {
            continue;
        }
        let now = mono_us();
        Stats::bump(&sh.stats.tun_rx_pkts);
        Stats::add(&sh.stats.tun_rx_bytes, n as u64);
        if !sh.established.load(Relaxed) {
            continue;
        }
        sh.note_active(now);
        let pkt = &mut buf[..n];
        if crate::mss::clamp(pkt, inner_max) {
            Stats::bump(&sh.stats.mss_clamped);
        }
        if let Some(fb) = &sh.quic_fb {
            if let Some((src, dst)) = quic_initial(pkt) {
                if fb.refuse(src, dst, now, &sh.stats) {
                    if let Some(r) = fb.reply(pkt, now) {
                        if let Err(e) = sh.tun.send(&r) {
                            log_debug!("tun send (quic fallback): {e}");
                        }
                    }
                    continue;
                }
            }
        }
        match classify(pkt, sh.cfg.direct_max) {
            Class::Interactive => sh.send_direct(pkt, now, &mut tx),
            Class::Bulk if pkt.len() > inner_max && pkt.len() < 2 * inner_max && sh.cfg.split_oversize && sh.peer_feat.load(Relaxed) & wire::FEAT_SPLIT != 0 => {
                let h = (pkt.len() + 1) / 2;
                let mut tail = Vec::with_capacity(pkt.len() - h + 1);
                tail.push(SPLIT_TAIL);
                tail.extend_from_slice(&pkt[h..]);
                Stats::bump(&sh.stats.split_tx);
                let tcp = is_tcp(pkt);
                sh.fifo_push(pkt[..h].to_vec(), now, tcp);
                sh.fifo_push(tail, now, tcp);
            }
            Class::Bulk => sh.fifo_push(pkt.to_vec(), now, is_tcp(pkt)),
        }
    }
}

/// An IPv4 or IPv6 packet carrying TCP.
fn is_tcp(pkt: &[u8]) -> bool {
    match pkt.first().map(|b| b >> 4) {
        Some(4) => pkt.get(9) == Some(&6),
        Some(6) => pkt.get(6) == Some(&6),
        _ => false,
    }
}

fn pacer_loop(sh: Arc<Shared>, ev: Receiver<TxEv>, enc: SyncSender<EncJob>) {
    crate::util::boost_thread();
    let mss = sh.cfg.wire_max;
    let mut st = TxState::new(sh.gen.load(Relaxed), sh.links.len(), mss, sh.cfg.loss_resp());
    st.arq_fec_wait = sh.cfg.arq_fec_wait;
    let mut buf = Vec::with_capacity(2048);
    let mut last_gauge = 0u64;
    let flush_us = sh.cfg.flush_ms * 1000;
    let age_us = sh.cfg.group_age_ms * 1000;
    loop {
        if !sh.running() {
            break;
        }
        let g = sh.gen.load(Relaxed);
        if g != st.gen {
            st = TxState::new(g, sh.links.len(), mss, sh.cfg.loss_resp());
            st.arq_fec_wait = sh.cfg.arq_fec_wait;
        }
        // events first (ACKs drive everything)
        while let Ok(e) = ev.try_recv() {
            handle_ev(&sh, &mut st, e);
        }
        let now = mono_us();
        st.fifo_need = if sh.cfg.fifo_drain { sh.fifo_need(now) } else { 0.0 };
        if sh.fifo_len() == 0 {
            st.fifo_empty_us = now;
        }
        st.fifo_held_us = now.saturating_sub(st.fifo_empty_us);
        st.drain_gain = if sh.cfg.fifo_drain_pct == 0 { f64::INFINITY } else { sh.cfg.fifo_drain_pct as f64 / 100.0 };
        st.note_arrivals(now, sh.fifo_in.load(Relaxed));
        st.follow = if sh.cfg.fifo_drain && sh.cfg.fifo_follow { st.follow_factor(|i| sh.link_alive(&sh.links[i], now), now, sh.fifo_tcp_us.load(Relaxed)) } else { 1.0 };
        for l in 0..sh.links.len() {
            st.frame_loss[l].note_tx(now, sh.links[l].tx_pkts.load(Relaxed));
            st.charge(&sh, l, now);
            st.note_rx(&sh, l, now);
            // a pacing clock set at a low estimate does not hold the drain back
            let d = st.drain_rate(l);
            if d > 0.0 {
                st.next_send[l] = st.next_send[l].min(now + (sh.cfg.wire_max as f64 * 1e6 / d) as u64);
            }
        }
        if !st.group.is_empty() && now >= st.group_close_us(&sh, flush_us, age_us) {
            st.group_short = sh.fifo_len() == 0 && sh.stream_len() == 0;
            st.close_group(&sh, &enc);
        }
        st.check_tail(now);
        if now >= last_gauge + 100_000 {
            last_gauge = now;
            publish_gauges(&sh, &st, now);
        }
        let has_work = !st.retx_q.is_empty() || !st.repairs.is_empty() || sh.fifo_len() > 0 || sh.stream_len() > 0;
        if !has_work {
            // nothing queued: whatever links could send now are app-limited
            for (i, l) in sh.links.iter().enumerate() {
                let c = &mut st.ctrls[i];
                if l.peer().is_some() && c.inflight(now) < c.cwnd() {
                    c.set_app_limited();
                }
            }
        }
        let wait_us = if !has_work {
            if st.group.is_empty() {
                50_000
            } else {
                st.group_close_us(&sh, flush_us, age_us).saturating_sub(now).max(100)
            }
        } else {
            match st.pick_link(&sh, now) {
                None => 1_000,
                Some(l) => {
                    if st.next_send[l] <= now {
                        if st.send_one(&sh, l, now, &mut buf, &enc) {
                            continue;
                        }
                        Stats::bump(&sh.stats.tx_empty);
                        let r = st.retx_link(&sh, now).map(|r| (r, st.cwnd_open(r, now)));
                        match st.after_empty(l, r, now) {
                            Ok(r) => {
                                st.send_one(&sh, r, now, &mut buf, &enc);
                                continue;
                            }
                            Err(w) => w,
                        }
                    } else {
                        st.next_send[l] - now
                    }
                }
            }
        };
        match ev.recv_timeout(Duration::from_micros(wait_us.max(20))) {
            Ok(e) => handle_ev(&sh, &mut st, e),
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => break,
        }
    }
}

fn handle_ev(sh: &Shared, st: &mut TxState, e: TxEv) {
    match e {
        TxEv::Ack(l, a, t) => st.on_ack(sh, l, &a, t),
        TxEv::Rtt(l, rtt) => {
            if let Some(c) = st.ctrls.get_mut(l as usize) {
                c.on_rtt(mono_us(), rtt);
            }
        }
        TxEv::Repair(gen, syms) => {
            if gen == st.gen {
                st.repairs.extend(syms);
            }
        }
        TxEv::Wake => {}
    }
}

fn publish_gauges(sh: &Shared, st: &TxState, now: u64) {
    let mut s = String::new();
    let mut bdp = 0.0;
    let mut rate = 0.0;
    for (i, l) in sh.links.iter().enumerate() {
        if l.peer().is_none() {
            continue;
        }
        let c = &st.ctrls[i];
        l.loss_ppm.store((c.loss.max(st.frame_loss[i].p).clamp(0.0, 1.0) * 1e6) as u32, Relaxed);
        if sh.link_alive(l, now) {
            bdp += c.bdp();
            rate += c.pacing_rate();
        }
        if !s.is_empty() {
            s.push(',');
        }
        s.push_str(&format!(
            "{{\"id\":{},\"name\":\"{}\",\"alive\":{},\"answer_age_ms\":{},\"probe_rtt_ms\":{:.1},\"mode\":\"{}\",\"srtt_ms\":{:.1},\"min_rtt_ms\":{:.1},\"bw_kbps\":{:.0},\"pacing_kbps\":{:.0},\"cwnd_kb\":{:.0},\"inflight_kb\":{:.0},\"loss_pm\":{:.1},\"lo_kbps\":{:.0},\"research\":{},\"lo_undo\":{},\"dq_path\":{},\"dq_kb\":{:.0},\"tx_pkts\":{},\"rx_pkts\":{},\"tx_bytes\":{},\"rx_bytes\":{},\"peer_rx_pkts\":{}{}}}",
            i,
            l.name,
            sh.link_alive(l, now),
            match l.last_proof_us.load(Relaxed) {
                0 => -1,
                t => (now.saturating_sub(t) / 1000) as i64,
            },
            l.srtt_us.load(Relaxed) as f64 / 1000.0,
            c.mode_str(),
            c.srtt() as f64 / 1000.0,
            c.min_rtt() as f64 / 1000.0,
            c.bw() * 8.0 / 1000.0,
            c.pacing_rate() * 8.0 / 1000.0,
            c.cwnd() / 1024.0,
            c.inflight(now) / 1024.0,
            c.loss * 1000.0,
            c.lo_cap() * 8.0 / 1000.0,
            c.restartups,
            c.lo_undos,
            c.dq_paths,
            c.dq_cap() / 1024.0,
            l.tx_pkts.load(Relaxed),
            l.rx_pkts.load(Relaxed),
            l.tx_bytes.load(Relaxed),
            l.rx_bytes.load(Relaxed),
            c.rx_pkts,
            // the client's downlink loss on this link, as the server's
            // sender measures it (-1 before its first ACK says)
            // ... and the server this link sends to
            if sh.cfg.role == Role::Client {
                let peer = l.peer().map_or(String::new(), |a| format!(",\"peer\":\"{a}\""));
                match l.peer_loss_pm.load(Relaxed) {
                    u32::MAX => format!(",\"down_loss_pm\":-1{peer}"),
                    v => format!(",\"down_loss_pm\":{v}{peer}"),
                }
            } else {
                String::new()
            },
        ));
    }
    *sh.gauges.lock().unwrap() = s;
    sh.fifo_cap.store(((2.0 * bdp) as usize).clamp(FIFO_MIN, FIFO_MAX), Relaxed);
    sh.streamq_cap.store((bdp as usize).max(STREAMQ_MIN), Relaxed);
    sh.streamq_rate.store(rate as u64, Relaxed);
}

fn enc_loop(sh: Arc<Shared>, jobs: Receiver<EncJob>) {
    while sh.running() {
        let j = match jobs.recv_timeout(Duration::from_millis(100)) {
            Ok(j) => j,
            Err(RecvTimeoutError::Timeout) => continue,
            Err(RecvTimeoutError::Disconnected) => break,
        };
        let k = j.pkts.len();
        let (t, reps) = fec_encode(&j.pkts, j.r);
        let syms = reps
            .into_iter()
            .map(|(esi, sym)| RepairSym { first: j.first, k: k as u8, t: t as u16, esi, sym })
            .collect();
        let _ = sh.tx_ev.send(TxEv::Repair(j.gen, syms));
    }
}

fn dec_loop(sh: Arc<Shared>, jobs: Arc<Mutex<Receiver<DecJob>>>) {
    while sh.running() {
        let j = {
            let rx = jobs.lock().unwrap();
            match rx.recv_timeout(Duration::from_millis(100)) {
                Ok(j) => j,
                Err(RecvTimeoutError::Timeout) => continue,
                Err(RecvTimeoutError::Disconnected) => break,
            }
        };
        let res = fec_decode(j.k, j.t, &j.src, &j.rep);
        sh.on_decoded(j.gen, j.first, res);
    }
}

fn deliver_loop(sh: Arc<Shared>, q: Receiver<Vec<u8>>) {
    crate::util::boost_thread();
    while sh.running() {
        match q.recv_timeout(Duration::from_millis(100)) {
            // an IP packet starts with 0x4_ / 0x6_: byte 0 = 0x00 is a
            // stream record, for the stream layer and never the tun
            Ok(p) if p.first() == Some(&0) => sh.stream_rx(p),
            Ok(p) => sh.write_tun(&p),
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => break,
        }
    }
}

/// The length an IP packet's header gives for the whole packet.
fn ip_len(p: &[u8]) -> Option<usize> {
    match p.first().map(|b| b >> 4) {
        Some(4) if p.len() >= 20 => Some(u16::from_be_bytes([p[2], p[3]]) as usize),
        Some(6) if p.len() >= 40 => Some(40 + u16::from_be_bytes([p[4], p[5]]) as usize),
        _ => None,
    }
}

/// The packet goes past lost holes (passes_lost_holes; a split packet's
/// tail as its head, whose answer `head_pass` keeps).
fn goes_past_lost(p: &[u8], head_pass: &mut bool) -> bool {
    if p.first() == Some(&SPLIT_TAIL) {
        *head_pass
    } else if is_half(p) {
        *head_pass = flow_passes_lost_holes(p, true);
        *head_pass
    } else {
        passes_lost_holes(p)
    }
}

/// A split packet's head (shorter than its IP header says) or tail.
fn is_half(p: &[u8]) -> bool {
    p.first() == Some(&SPLIT_TAIL) || ip_len(p).map_or(false, |n| n > p.len())
}

/// Joins split packets (SPLIT_TAIL) in the receiver's in-order delivery:
/// the sender gives a tail the seq after its head's. Packets handed over
/// out of order (DIRECT, UDP past a lost hole) never come here.
#[derive(Default)]
struct Join {
    head: Option<(u64, Vec<u8>)>,
}

impl Join {
    /// What seq `s`, delivered in order, hands over, if anything.
    fn push(&mut self, s: u64, p: Vec<u8>, st: &Stats) -> Option<Vec<u8>> {
        let head = self.head.take();
        if p.first() == Some(&SPLIT_TAIL) {
            return match head {
                Some((hs, mut h)) if hs + 1 == s && ip_len(&h) == Some(h.len() + p.len() - 1) => {
                    h.extend_from_slice(&p[1..]);
                    Stats::bump(&st.split_rx);
                    Some(h)
                }
                h => {
                    Stats::add(&st.split_drop, 1 + h.is_some() as u64);
                    None
                }
            };
        }
        if head.is_some() {
            Stats::bump(&st.split_drop);
        }
        if is_half(&p) {
            self.head = Some((s, p));
            None
        } else {
            Some(p)
        }
    }
}

fn timer_loop(sh: Arc<Shared>) {
    crate::util::boost_thread();
    let mut buf = Vec::with_capacity(2048);
    let tick = Duration::from_millis(sh.cfg.ack_ms.clamp(1, 10));
    while sh.running() {
        let now0 = mono_us();
        let hold = sh.hold_us(now0);
        let giveup = sh.giveup_us(now0);
        let ack = {
            let rx = sh.rx.lock().unwrap();
            let (mut rx, _) = sh.ack_cv.wait_timeout(rx, tick).unwrap();
            let now = mono_us();
            if sh.established.load(Relaxed) {
                sh.rx_tick(&mut rx, now, &mut buf, hold, giveup)
            } else {
                None
            }
        };
        let now = mono_us();
        if let Some(a) = ack {
            sh.send_ack(&a, now, &mut buf);
        }
        sh.probes_and_hello(now, &mut buf);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::util::Rng;

    #[test]
    fn frame_loss_counts_every_frame() {
        // 100 frames a second, 15% lost, 300 ms round trip; the peer reports
        // what arrived every 100 ms
        let mut f = FrameLoss::default();
        let (mut tx, mut rx, mut acc) = (0u64, 0u64, 0.0f64);
        for ms in (0..6_000u64).step_by(10) {
            let now = ms * 1000;
            tx += 1;
            f.note_tx(now, tx);
            // what arrives now was sent a round trip ago
            if ms >= 300 {
                acc += 0.85;
                rx = acc as u64;
            }
            if ms % 100 == 0 {
                f.on_peer(now, 300_000, rx);
            }
        }
        assert!((f.p - 0.15).abs() < 0.03, "{:.3}", f.p);
    }

    #[test]
    fn direct_copies_cover_a_lossy_link() {
        // a clean line keeps the two copies it always had
        assert_eq!(direct_copies(0.0, 0.0), 2);
        assert_eq!(direct_copies(0.01, 0.01), 2);
        // the device's eth0 alone, 15% lost on the way down: 2 copies lose
        // 2.3%, 4 copies 0.05%
        assert_eq!(direct_copies(0.15, 0.15), 4);
        assert!(0.15f64.powi(4) <= DIRECT_FAIL_TARGET);
        // 4% on both: 3 copies (0.0064%)
        assert_eq!(direct_copies(0.04, 0.04), 3);
        // a clean second link covers a lossy first one
        assert_eq!(direct_copies(0.3, 0.0), 2);
        // never more than DIRECT_MAX_COPIES, however bad
        assert_eq!(direct_copies(0.9, 0.9), DIRECT_MAX_COPIES);
    }

    #[test]
    fn groups_that_go_past_lost_holes_get_the_spec_r() {
        // 2.5% loss, 32 DATA: the spec's R is 3; raised to the failure
        // target for what waits behind a hole, 5
        assert_eq!(repair_count_spec(32, 0.025), 3);
        assert_eq!(repair_count(32, 0.025), 5);
        assert_eq!(repair_count_spec(32, 0.0), 0);
        assert_eq!(repair_count_spec(32, 1e-6), 0, "no loss to speak of");
        // QUIC (UDP 443) goes past; its split halves as their flow; a
        // WireGuard packet and TCP do not
        let udp = |dport: u16, n: usize| {
            let mut p = vec![0x45, 0, (n >> 8) as u8, n as u8, 0, 0, 0x40, 0, 64, 17];
            p.resize(20, 0);
            p.extend_from_slice(&[0xc3, 0x50, (dport >> 8) as u8, dport as u8, 0, 9, 0, 0]);
            p.resize(n, 0x43);
            p
        };
        let mut hp = false;
        assert!(goes_past_lost(&udp(443, 1200), &mut hp));
        assert!(goes_past_lost(&udp(443, 1468)[..734], &mut hp));
        assert!(goes_past_lost(&[SPLIT_TAIL, 1, 2], &mut hp), "the tail as its head");
        assert!(!goes_past_lost(&udp(51820, 1480)[..740], &mut hp));
        assert!(!goes_past_lost(&[SPLIT_TAIL, 1, 2], &mut hp), "a WireGuard packet's tail");
        let mut tcp = udp(443, 1200);
        tcp[9] = 6;
        assert!(!goes_past_lost(&tcp, &mut hp));
    }

    #[test]
    fn repair_count_spec_floor_and_tail_target() {
        assert_eq!(repair_count(32, 0.0), 0);
        // a decayed estimate: a bare group fails under 5e-4 of the time
        assert_eq!(repair_count(32, 1e-6), 0);
        assert_eq!(repair_count(32, 1e-4), 1);
        // spec formula alone gives 1 / 2; the failure target raises them
        assert_eq!(repair_count(32, 0.003), 2);
        assert_eq!(repair_count(32, 0.01), 3);
        assert!(binom_tail(35, 0.01, 4) <= GROUP_FAIL_TARGET);
        // heavy loss: never below the spec formula, cap k/5 otherwise
        assert!(repair_count(32, 0.2) >= 10);
        assert_eq!(repair_count(32, 0.05), 7); // spec 4, cap 7
        assert!(repair_count(4, 0.9) <= 4);
        // a short group with room meets the target: 3 DATA at 2.5% take 2, not 1
        assert_eq!(repair_count(3, 0.025), 1);
        assert_eq!(repair_count_room(3, 0.025), 2);
        assert!(binom_tail(5, 0.025, 3) <= GROUP_FAIL_TARGET);
        assert_eq!(repair_count_room(3, 1e-6), 0);
        assert!(repair_count_room(2, 0.5) <= 2);
        assert!((binom_tail(10, 0.5, 0) - 1.0).abs() < 1e-12);
        assert!((binom_tail(2, 0.5, 2) - 0.25).abs() < 1e-12);
    }

    #[test]
    fn fec_roundtrip_recovers_missing_packets() {
        let mut rng = Rng::new(7);
        let pkts: Vec<Vec<u8>> = (0..32)
            .map(|i| {
                let n = 40 + (rng.next_below(1300) as usize);
                (0..n).map(|j| (i * 31 + j) as u8).collect()
            })
            .collect();
        let (t, reps) = fec_encode(&pkts, 4);
        assert_eq!(reps.len(), 4);
        let lost = [3usize, 17, 30];
        let src: Vec<(usize, Vec<u8>)> =
            pkts.iter().enumerate().filter(|(i, _)| !lost.contains(i)).map(|(i, p)| (i, p.clone())).collect();
        let got = fec_decode(32, t, &src, &reps).expect("decode");
        assert_eq!(got.len(), 3);
        for (i, p) in got {
            assert_eq!(p, pkts[i], "packet {i}");
        }
    }

    #[test]
    fn a_split_packet_is_joined_and_a_lone_half_dropped() {
        // a 1468-byte IPv4 UDP packet (QUIC at 1440) split as the sender
        // does, its tail the seq after its head's
        let st = Stats::default();
        let pkt = |n: usize, tag: u8| {
            let mut p = vec![0x45, 0, (n >> 8) as u8, n as u8, 0, 0, 0x40, 0, 64, 17];
            p.resize(n, tag);
            p
        };
        let split = |p: &[u8]| {
            let h = (p.len() + 1) / 2;
            let mut t = vec![SPLIT_TAIL];
            t.extend_from_slice(&p[h..]);
            (p[..h].to_vec(), t)
        };
        let mut j = Join::default();
        let big = pkt(1468, 7);
        let (h, t) = split(&big);
        assert!(h.len() <= 1374 && t.len() <= 1374 && is_half(&h) && is_half(&t) && !is_half(&big));
        assert_eq!(j.push(10, h.clone(), &st), None);
        assert_eq!(j.push(11, t.clone(), &st), Some(big.clone()), "joined");
        // a whole packet passes as it is
        assert_eq!(j.push(12, pkt(1200, 1), &st), Some(pkt(1200, 1)));
        // the head lost: its tail goes nowhere
        assert_eq!(j.push(14, t.clone(), &st), None);
        // the tail lost: the head goes when the next seq comes
        assert_eq!(j.push(15, h.clone(), &st), None);
        assert_eq!(j.push(17, pkt(100, 2), &st), Some(pkt(100, 2)));
        // a tail that is not the seq after the head: both go, even when its
        // length fits (the next packet's tail, its own tail lost)
        assert_eq!(j.push(20, h.clone(), &st), None);
        assert_eq!(j.push(22, t.clone(), &st), None);
        assert_eq!((Stats::get(&st.split_rx), Stats::get(&st.split_drop)), (1, 4));
        // IPv6: the payload length plus the 40-byte header
        let mut v6 = vec![0x60, 0, 0, 0, ((1460 - 40) >> 8) as u8, (1460 - 40) as u8, 17, 64];
        v6.resize(1460, 9);
        let (h, t) = split(&v6);
        assert_eq!(j.push(30, h, &st), None);
        assert_eq!(j.push(31, t, &st), Some(v6));
    }

    #[test]
    fn startup_paces_above_what_arrives_while_a_queue_waits() {
        // a fresh link in Startup (290 ms path, nothing queued on it) whose
        // estimate is the last round's delivery while 10 Mbps arrives: its
        // pacing alone lets a queue grow in the FIFO; it paces 1.25x the
        // arrivals while the queue waits, its own rate while none does
        let mut st = TxState::new(0, 1, 1400, crate::ctrl::LossResp::default());
        for k in 0..8 {
            st.ctrls[0].on_rtt(k, 290_000);
        }
        assert!(st.ctrls[0].path_has_room());
        let own = st.ctrls[0].pacing_rate();
        let rate = 1.25e6; // bytes/s
        assert!(own < rate / 2.0, "the estimate trails: {own}");
        for ms in (0..=200u64).step_by(5) {
            st.note_arrivals(ms * 1000, (rate * ms as f64 / 1000.0) as u64);
        }
        assert!((st.fifo_rate - rate).abs() < 0.05 * rate, "{}", st.fifo_rate);
        st.fifo_held_us = 1_000_000; // not a burst: the FIFO has not emptied for a second
        st.drain_gain = 8.0;
        st.fifo_need = 0.0;
        st.follow = st.follow_factor(|_| true, 1_000_000, 0);
        assert_eq!(st.drain_rate(0), 0.0, "no queue waits: its own pacing");
        st.fifo_need = 1e5;
        st.follow = st.follow_factor(|_| true, 1_000_000, 0);
        let d = st.drain_rate(0);
        assert!((d - (FOLLOW_GAIN * rate).min(FOLLOW_MAX * own)).abs() < 0.06 * rate, "{d} for {own}");
        assert!(st.pace_eff(0) >= (FOLLOW_GAIN * rate).min(FOLLOW_MAX * own) * 0.95);
        // the link down: nothing to follow with
        st.follow = st.follow_factor(|_| false, 1_000_000, 0);
        assert_eq!(st.follow, 1.0);
        // TCP came into the FIFO 400 ms ago: its slow start has the drain
        assert_eq!(st.follow_factor(|_| true, 1_000_000, 600_000), 1.0);
        assert!(st.follow_factor(|_| true, 1_000_000, 400_000) > 1.0, "not since 600 ms");
    }

    #[test]
    fn re_sends_go_on_the_fastest_link_without_spinning_on_another() {
        // links 0 and 1 are both due; only a re-send is queued and it goes on
        // link 1 (the fastest): link 0, picked first, has nothing to send
        let mut st = TxState::new(0, 2, 1400, crate::ctrl::LossResp::default());
        st.next_send = vec![1_000, 2_000];
        st.retx_q.push_back(7);
        assert_eq!(st.after_empty(0, Some((1, true)), 5_000), Ok(1), "due and open: send there now");
        assert_eq!(st.after_empty(0, Some((1, true)), 1_500), Err(500), "wait for its pacing");
        assert_eq!(st.after_empty(0, Some((1, false)), 5_000), Err(1_000), "its cwnd is full: an ACK wakes us");
        assert_eq!(st.after_empty(1, Some((1, true)), 5_000), Err(1_000), "the fastest itself had nothing");
        st.retx_q.clear();
        assert_eq!(st.after_empty(0, Some((1, true)), 5_000), Err(1_000), "nothing queued at all");
    }

    #[test]
    fn each_link_samples_its_own_newest() {
        // eth0 (link 0) and a modem (link 1) take turns; the modem's queue
        // holds its frames for 2 s, so the newest seq received overall is
        // always one of eth0's (bench S6v: the modem went without samples,
        // its srtt 0.3 -> 5.7 s and its controller never saw the queue)
        let ack = |link_hi: bool| {
            let mut a = Ack { cum: 0, hi: 199, hi_age_us: 0, rx_ts: 2_300_000, n: 2, link_hi, ..Default::default() };
            a.links[0] = LinkRx { id: 0, pkts: 100, bytes: 140_000, hi: 199, hi_age_us: 0, ..Default::default() };
            a.links[1] = LinkRx { id: 1, pkts: 10, bytes: 14_000, hi: 20, hi_age_us: 0, ..Default::default() };
            a
        };
        for link_hi in [false, true] {
            let mut st = TxState::new(0, 2, 1400, crate::ctrl::LossResp::default());
            for s in 0..200u64 {
                let sent = 300_000 + s * 10_000;
                st.ret.push_back(Slot { pkt: vec![0; 1400], ltx: s / 2 + 1, gofs: 0, sent_us: sent, last_tx_us: sent, link: (s % 2 == 0) as u8, retx_n: 0, hole_seen_us: 0, acked: false, queued: false });
            }
            st.next_seq = 200;
            st.take_samples(&ack(link_hi), 2_300_000 + 290_000);
            // seq 199 (eth0) sent at 2.29 s: 300 ms; seq 20 (modem) at 0.5 s: 2.09 s
            assert_eq!(st.ctrls[0].srtt(), 300_000);
            if link_hi {
                assert_eq!(st.ctrls[1].srtt(), 2_090_000, "the modem's own newest is its sample");
            } else {
                assert_eq!(st.ctrls[1].srtt_us, 0, "without per-link newest the modem gets none");
            }
        }
    }

    #[test]
    fn a_hole_waits_for_its_groups_repair_before_it_is_re_sent() {
        // seqs 0-31 one FEC group of QUIC packets on link 0 (closed at 40 ms
        // with REPAIR; only such groups are recorded in fec_groups),
        // 32-39 the open group; srtt 100 ms. Seq 5 is missing behind later
        // frames: its REPAIR reaches the receiver and the ACK saying so
        // comes back by 40 + 100 + 2 x 12 ms; not re-sent before
        let mut st = TxState::new(0, 1, 1400, crate::ctrl::LossResp::default());
        for s in 0..40u64 {
            let gofs = if s < 32 { s as u8 } else { (s - 32) as u8 };
            st.ret.push_back(Slot { pkt: vec![0; 1400], ltx: s, gofs, sent_us: s * 1000, last_tx_us: s * 1000, link: 0, retx_n: 0, hole_seen_us: 0, acked: false, queued: false });
            st.link_sent[0] = s * 1000;
        }
        st.next_seq = 40;
        st.ctrls[0].on_rtt(1, 100_000);
        st.group_first = 32;
        st.group = vec![vec![0; 1400]; 8];
        st.fec_groups.push_back((0, 40_000));
        assert!(st.fec_pending(5, 150_000, 12_000));
        assert!(!st.fec_pending(5, 165_000, 12_000), "its REPAIR had its chance");
        assert!(st.fec_pending(35, 500_000, 12_000), "its group is still open");
        st.group_pass = false;
        assert!(!st.fec_pending(35, 500_000, 12_000), "an open group with TCP or a tunnel in it: at once");
        st.group_pass = true;
        st.slot(6).unwrap().retx_n = 1;
        assert!(!st.fec_pending(6, 150_000, 12_000), "re-sent once already: no more waiting");
        // a group without REPAIR (none recorded): at once
        st.fec_groups.clear();
        assert!(!st.fec_pending(5, 150_000, 12_000));
    }

    #[test]
    fn a_hole_is_lost_once_a_later_frame_of_its_link_arrived() {
        // seq s goes on link s % 2 at s ms; link 1 is slower. The peer has
        // all of link 0 up to seq 100 but link 1 only up to seq 51: link 1's
        // frames after that are on their way, not lost; seq 60 (link 0) is
        // missing behind later link-0 frames: lost (bench S6m: 17,000 frames
        // a side went twice when srtt alone decided)
        let mut st = TxState::new(0, 2, 1400, crate::ctrl::LossResp::default());
        for s in 0..120u64 {
            st.ret.push_back(Slot { pkt: vec![0; 1400], ltx: s, gofs: 0, sent_us: s * 1000, last_tx_us: s * 1000, link: (s % 2) as u8, retx_n: 0, hole_seen_us: 0, acked: false, queued: false });
            st.link_sent[(s % 2) as usize] = s * 1000;
        }
        st.next_seq = 120;
        for l in 0..2 {
            st.ctrls[l].on_rtt(1, 100_000);
        }
        let mut a = Ack { cum: 0, hi: 100, hi_age_us: 0, rx_ts: 1_000, n: 2, link_hi: true, ..Default::default() };
        a.links[0] = LinkRx { id: 0, pkts: 50, bytes: 70_000, hi: 100, hi_age_us: 0, ..Default::default() };
        a.links[1] = LinkRx { id: 1, pkts: 25, bytes: 35_000, hi: 51, hi_age_us: 0, ..Default::default() };
        // srtt alone (100 + 12 ms) would take seq 61 and 63 for lost by now
        let now = 200_000;
        st.take_samples(&a, now);
        for s in [60u64, 61, 63, 99] {
            st.check_hole(s, now, 12_000, true);
        }
        let queued: Vec<u64> = st.retx_q.iter().copied().collect();
        assert_eq!(queued, vec![60], "only the link-0 hole a later link-0 frame overtook");
    }

    #[test]
    fn the_second_sack_sweeps_every_hole_in_flight() {
        // 1,000 seqs in flight with a hole every 20 past the first 64: each
        // ACK's second bitmap starts at the next hole and the sweep wraps
        let st = Stats::default();
        let mut rx = RxState::new();
        for s in 0u64..1000 {
            if s == 0 || s % 20 != 0 {
                rx.mark(s, 10, &st);
            }
        }
        let mut seen = std::collections::BTreeSet::new();
        for _ in 0..30 {
            let (base, bits) = rx.sack2_window().expect("holes above the first bitmap");
            assert_eq!(bits & 1, 0, "the window starts at a hole");
            for i in 0..64u64 {
                let s = base as u64 + i;
                if s < 1000 && bits >> i & 1 == 0 {
                    seen.insert(s);
                }
            }
        }
        // cum = 20, the first bitmap covers 21..=84
        let want: std::collections::BTreeSet<u64> = (100..1000).step_by(20).collect();
        assert_eq!(seen, want, "every hole above cum+64 reported");
        // no hole past the first bitmap: nothing to send
        let mut rx = RxState::new();
        for s in 1u64..60 {
            rx.mark(s, 10, &st);
        }
        assert!(rx.sack2_window().is_none());
    }

    #[test]
    fn only_non_tcp_is_copied_on_a_lone_link() {
        let mut v4 = vec![0x45u8; 40];
        v4[9] = 17;
        assert!(!is_tcp(&v4), "UDP");
        v4[9] = 1;
        assert!(!is_tcp(&v4), "ICMP");
        v4[9] = 6;
        assert!(is_tcp(&v4));
        let mut v6 = vec![0x60u8; 60];
        v6[6] = 6;
        assert!(is_tcp(&v6));
        v6[6] = 17;
        assert!(!is_tcp(&v6));
        assert!(!is_tcp(&[]));
    }

    #[test]
    fn udp_goes_past_holes_every_link_has_passed() {
        let st = Stats::default();
        let (tx, out) = sync_channel(64);
        let mut rx = RxState::new();
        // UDP / TCP IPv4 packets tagged by their last byte
        let udp = |tag: u8| { let mut p = vec![0x45, 0, 0, 0, 0, 0, 0, 0, 64, 17]; p.resize(20, 0); p.extend_from_slice(&[0xc3, 0x50, 0x01, 0xbb, 0, 9, 0, 0]); p.push(tag); p };
        let tcp = |tag: u8| { let mut p = vec![0x45, 0, 0, 0, 0, 0, 0, 0, 64, 6]; p.resize(40, 0); p.push(tag); p };
        let tags = |out: &std::sync::mpsc::Receiver<Vec<u8>>| out.try_iter().map(|p| *p.last().unwrap()).collect::<Vec<_>>();
        let mut put = |rx: &mut RxState, s: u64, link: usize, p: Vec<u8>, now: u64| {
            assert!(rx.mark(s, now, &st));
            rx.link_hi[link] = Some((s, now));
            rx.accept(s, p, now, &tx, &st);
            rx.release_past_lost(now, 1_000_000, 0, &tx, &st);
        };
        // two links, even seqs on link 0, odd on link 1; seq 1 lost
        put(&mut rx, 0, 0, udp(0), 10);
        put(&mut rx, 2, 0, udp(2), 11);
        // link 1 has passed 1 (it delivered 3): 2 and 3 go, the TCP 4 waits
        put(&mut rx, 3, 1, udp(3), 12);
        put(&mut rx, 4, 0, tcp(4), 13);
        assert_eq!(tags(&out), vec![0, 2, 3]);
        // seq 5 missing; 6 on link 0, but link 1 has not got past 5: wait
        put(&mut rx, 6, 0, udp(6), 14);
        assert_eq!(tags(&out), Vec::<u8>::new(), "5 may still be on link 1");
        // link 1 delivers 7: 5 was lost; 6 and 7 go
        put(&mut rx, 7, 1, udp(7), 15);
        assert_eq!(tags(&out), vec![6, 7]);
        assert_eq!(Stats::get(&st.early_deliver), 4);
        // the repair of 1 comes: it goes, the TCP 4 behind it, nothing twice
        assert!(rx.mark(1, 40, &st));
        rx.accept(1, udp(1), 40, &tx, &st);
        assert_eq!(tags(&out), vec![1, 4]);
        // and 5's repair: the cursor runs past the placeholders
        assert!(rx.mark(5, 41, &st));
        rx.accept(5, udp(5), 41, &tx, &st);
        assert_eq!(tags(&out), vec![5]);
        assert_eq!(rx.deliver_next, 8);
        assert_eq!(rx.pending_bytes, 0);
        assert!(rx.pending.is_empty());
    }

    #[test]
    fn udp_waits_for_fec_before_going_past_a_lost_hole_and_a_split_packet_goes_whole() {
        // one link; seq 1 lost on the line. UDP behind it waits 30 ms for
        // the hole's REPAIR before it goes ahead (a QUIC endpoint takes a
        // packet overtaken by three for lost)
        let st = Stats::default();
        let (tx, out) = sync_channel(64);
        let mut rx = RxState::new();
        let udp = |n: usize, tag: u8| {
            let mut p = vec![0x45, 0, (n >> 8) as u8, n as u8, 0, 0, 0x40, 0, 64, 17];
            p.resize(20, 0);
            p.extend_from_slice(&[0xc3, 0x50, 0x11, 0x51, 0, 9, 0, 0]);
            p.resize(n, tag);
            p
        };
        let last = |out: &std::sync::mpsc::Receiver<Vec<u8>>| out.try_iter().map(|p| *p.last().unwrap()).collect::<Vec<_>>();
        let mut put = |rx: &mut RxState, s: u64, p: Vec<u8>, now: u64| {
            assert!(rx.mark(s, now, &st));
            rx.link_hi[0] = Some((s, now));
            rx.accept(s, p, now, &tx, &st);
            rx.release_past_lost(now, 1_000_000, 30_000, &tx, &st);
        };
        put(&mut rx, 0, udp(100, 0), 1_000);
        put(&mut rx, 2, udp(100, 2), 2_000);
        put(&mut rx, 3, udp(100, 3), 3_000);
        assert_eq!(last(&out), vec![0], "2 and 3 wait for 1's REPAIR");
        rx.release_past_lost(20_000, 1_000_000, 30_000, &tx, &st);
        assert_eq!(last(&out), Vec::<u8>::new());
        // the REPAIR came in time: in order, nothing went ahead
        put(&mut rx, 1, udp(100, 1), 25_000);
        assert_eq!(last(&out), vec![1, 2, 3]);
        assert_eq!(Stats::get(&st.early_deliver), 0);
        // seq 4 lost for good; behind it a split packet (5 head, 6 tail) and
        // a whole one (7): they go once they have waited, the pair joined
        let big = udp(1468, 9);
        let h = big[..734].to_vec();
        let mut t = vec![SPLIT_TAIL];
        t.extend_from_slice(&big[734..]);
        put(&mut rx, 5, h, 40_000);
        put(&mut rx, 6, t, 40_100);
        put(&mut rx, 7, udp(100, 7), 40_200);
        rx.release_past_lost(70_050, 1_000_000, 30_000, &tx, &st);
        assert_eq!(last(&out), Vec::<u8>::new(), "the tail has not waited its 30 ms");
        rx.release_past_lost(70_300, 1_000_000, 30_000, &tx, &st);
        let got: Vec<Vec<u8>> = out.try_iter().collect();
        assert_eq!(got.len(), 2);
        assert_eq!(got[0], big, "joined");
        assert_eq!(*got[1].last().unwrap(), 7);
        assert_eq!(Stats::get(&st.early_deliver), 2);
        // 4's re-send arrives late: it goes, and the cursor runs past the rest
        put(&mut rx, 4, udp(100, 4), 300_000);
        assert_eq!(last(&out), vec![4]);
        assert_eq!(rx.deliver_next, 8);
        assert!(rx.pending.is_empty() && rx.pending_bytes == 0);
        // a head whose tail is missing does not go alone
        put(&mut rx, 9, udp(1468, 9)[..734].to_vec(), 400_000);
        rx.release_past_lost(500_000, 1_000_000, 30_000, &tx, &st);
        assert_eq!(last(&out), Vec::<u8>::new());
    }

    #[test]
    fn a_silent_link_does_not_hold_udp_and_a_lone_link_waits_for_nothing() {
        let st = Stats::default();
        let (tx, out) = sync_channel(64);
        let mut rx = RxState::new();
        let udp = |tag: u8| { let mut p = vec![0x45, 0, 0, 0, 0, 0, 0, 0, 64, 17]; p.resize(20, 0); p.extend_from_slice(&[0xc3, 0x50, 0x01, 0xbb, 0, 9, 0, 0]); p.push(tag); p };
        // link 1 last heard long ago (seq 0); link 0 carries everything now
        rx.link_hi[1] = Some((0, 0));
        for (s, now) in [(0u64, 5_000_000u64), (2, 5_000_100), (3, 5_000_200)] {
            assert!(rx.mark(s, now, &st));
            rx.link_hi[0] = Some((s, now));
            rx.accept(s, udp(s as u8), now, &tx, &st);
            rx.release_past_lost(now, 1_000_000, 0, &tx, &st);
        }
        assert_eq!(out.try_iter().map(|p| *p.last().unwrap()).collect::<Vec<_>>(), vec![0, 2, 3]);
    }

    #[test]
    fn rx_state_orders_dedups_and_skips() {
        let st = Stats::default();
        let (tx, out) = sync_channel(64);
        let mut rx = RxState::new();
        // packets 0x40 + seq (byte 0 = 0x01 is a split packet's tail)
        for s in [0u64, 1, 3, 4] {
            assert!(rx.mark(s, 10, &st));
            rx.accept(s, vec![0x40 + s as u8], 10, &tx, &st);
        }
        assert!(!rx.mark(1, 11, &st), "duplicate");
        assert_eq!(rx.cum, 2);
        let got: Vec<u8> = out.try_iter().map(|p| p[0] - 0x40).collect();
        assert_eq!(got, vec![0, 1]);
        assert!(!rx.hole_due(14, 5), "hole held less than hold");
        assert!(rx.hole_due(15, 5), "hole held past hold");
        // hole hold expires -> deliver past the hole
        rx.skip_hole(&tx, &st, 20);
        let got: Vec<u8> = out.try_iter().map(|p| p[0] - 0x40).collect();
        assert_eq!(got, vec![3, 4]);
        // the late packet is still delivered
        assert!(rx.mark(2, 30, &st));
        rx.accept(2, vec![0x42], 30, &tx, &st);
        assert_eq!(out.try_iter().map(|p| p[0] - 0x40).collect::<Vec<_>>(), vec![2]);
        assert_eq!(rx.cum, 5);
    }

    #[test]
    fn holes_wait_from_arrival_not_in_series() {
        // a burst with a hole before every other packet: once the hold has
        // passed since the burst arrived, every hole goes in one pass
        let st = Stats::default();
        let (tx, out) = sync_channel(4096);
        let mut rx = RxState::new();
        for s in (1u64..200).step_by(2) {
            assert!(rx.mark(s, 1_000, &st));
            rx.accept(s, vec![0x41], 1_000, &tx, &st);
        }
        assert_eq!(out.try_iter().count(), 0);
        let mut passes = 0;
        while rx.hole_due(1_000 + 300_000, 300_000) {
            rx.skip_hole(&tx, &st, 1_300_000);
            passes += 1;
        }
        assert_eq!(out.try_iter().count(), 100, "all of the burst delivered at once");
        assert_eq!(passes, 100);
        assert!(!rx.hole_due(1_300_000, 300_000));
    }

    #[test]
    fn giveup_clears_a_burst_in_one_pass() {
        // a burst lost every other seq; once the give-up time has passed since
        // the packets behind the holes arrived, cum moves past all of them
        let st = Stats::default();
        let (tx, _out) = sync_channel(4096);
        let mut rx = RxState::new();
        for s in (1u64..200).step_by(2) {
            assert!(rx.mark(s, 1_000, &st));
            rx.accept(s, vec![1], 1_000, &tx, &st);
        }
        assert_eq!(rx.cum, 0);
        assert!(!rx.giveup_due(1_000 + 999_999, 1_000_000), "too early");
        let mut n = 0;
        while rx.giveup_due(1_001_000, 1_000_000) {
            rx.abandon_front(&st);
            rx.advance_cum(1_001_000);
            n += 1;
        }
        assert_eq!(n, 100);
        assert_eq!(rx.cum, 200, "cum past the whole burst");
        // a younger hole stays
        assert!(rx.mark(202, 1_001_000, &st));
        assert!(!rx.giveup_due(1_001_000, 1_000_000));
    }

    #[test]
    fn rebind_keeps_the_fixed_port() {
        let a = bind_reuse("127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = a.local_addr().unwrap();
        let b = bind_reuse(addr).expect("second bind on the same address and port while the first is open");
        assert_eq!(b.local_addr().unwrap(), addr);
    }

    #[test]
    fn iface_ipv4_finds_loopback() {
        let lo = if cfg!(target_os = "linux") { "lo" } else { "lo0" };
        assert_eq!(iface_ipv4(lo), Some(Ipv4Addr::LOCALHOST));
        assert_eq!(iface_ipv4("no-such-if9"), None);
    }

    #[test]
    fn direct_dedup_window() {
        let mut rx = RxState::new();
        assert!(rx.dedup_direct(100));
        assert!(!rx.dedup_direct(100));
        assert!(rx.dedup_direct(102));
        assert!(rx.dedup_direct(101));
        assert!(!rx.dedup_direct(101));
        assert!(!rx.dedup_direct(102));
        assert!(rx.dedup_direct(5000));
        assert!(!rx.dedup_direct(101), "far behind the window counts as stale");
    }

    #[test]
    fn the_client_names_its_server() {
        let mut c = Config::default();
        c.parse_text("role=client\npeer=203.0.113.10:9480\nlink=eth0\nlink=modem\n").unwrap();
        assert_eq!(client_server(&c).map(|a| a.to_string()), Some("203.0.113.10:9480".into()));
        c.links[1].peer = Some("198.51.100.10:9480".parse().unwrap());
        assert_eq!(client_server(&c), None, "links to different servers: links[].peer only");
        c.role = Role::Server;
        assert_eq!(client_server(&c), None);
    }

    #[test]
    fn fifo_drops_go_to_the_fattest_flow() {
        // a 3:1 bulk TCP flow and a UDP video in one standing queue: CoDel's
        // drops come out of the bulk flow; with head drops the video loses
        // its share (bench S10d)
        let ip = |proto: u8, sport: u16| {
            let mut p = vec![0u8; 1200];
            p[0] = 0x45;
            p[9] = proto;
            p[12..16].copy_from_slice(&[10, 0, 2, 2]);
            p[16..20].copy_from_slice(&[10, 0, 1, 2]);
            p[20..22].copy_from_slice(&sport.to_be_bytes());
            p[22..24].copy_from_slice(&5000u16.to_be_bytes());
            p
        };
        for fat in [true, false] {
            let mut f = Fifo::new(fat);
            let (mut drops, mut t, mut video_out, mut video_in) = (0u64, 1_000_000u64, 0, 0);
            for i in 0..8000u64 {
                let video = i % 4 == 0;
                video_in += video as u32;
                f.push(t, if video { ip(17, 7000) } else { ip(6, 443) });
                if t > 1_400_000 {
                    if let Some(p) = f.pop(t, 120_000, 300_000, &mut drops) {
                        video_out += (p[9] == 17) as u32;
                    }
                }
                t += 250;
            }
            while let Some(p) = f.pop_raw() {
                video_out += (p.1[9] == 17) as u32;
            }
            let lost = video_in - video_out;
            assert!(drops > 0, "fat {fat}: no drops");
            if fat {
                assert_eq!(lost, 0, "the video lost {lost} of {video_in} ({drops} drops)");
            } else {
                assert!(lost > 0, "head drops spared the video ({drops} drops)");
            }
        }
    }

    #[test]
    fn fifo_codel_sheds_standing_queue_only() {
        let mut f = Fifo::new(true);
        let mut drops = 0;
        // short queue: never drops
        for i in 0..100u64 {
            f.push(i * 1000, vec![0u8; 1200]);
        }
        let mut t = 100_000;
        while f.pop(t, 120_000, 300_000, &mut drops).is_some() {
            t += 250;
        }
        assert_eq!(drops, 0);
        // standing queue of 400 ms for seconds: drops start after one interval
        let mut t = 1_000_000u64;
        let mut popped = 0;
        for _ in 0..8000 {
            f.push(t, vec![0u8; 1200]);
            if t > 1_400_000 {
                if f.pop(t, 120_000, 300_000, &mut drops).is_some() {
                    popped += 1;
                }
            }
            t += 250;
        }
        assert!(drops > 0 && drops < popped / 10, "drops {drops} popped {popped}");
    }
}
