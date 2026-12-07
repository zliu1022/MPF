// Impaired-link relay: a userspace netem. Each simulated underlay link is a
// UDP relay 127.0.0.1 <-> 127.0.0.1 applying, per direction: bottleneck rate
// (serialization + bounded queue -> overload turns into drops, i.e. realistic
// bufferbloat/loss), propagation delay, jitter (can reorder), random loss and
// an optional per-flow policer (token bucket per client source address, the
// way a carrier may cap each UDP 5-tuple) and an optional policer on the
// whole direction (one deep bucket: bursts pass at line rate, the sustained
// excess is dropped). Like a NAT, every client source
// address gets its own server-facing socket. Links can be killed/revived
// (dead link swallows packets) and can "NAT-rebind" (every server-facing
// socket swaps to a new port).
//
// Every hot-path send goes out on a connected socket: on macOS an
// unconnected sendto costs ~90 us on loopback against ~3 us connected,
// which can saturate the server->client thread at ~5k pkt/s and park
// datagrams in its socket buffer for seconds. Each client flow therefore also gets a client-facing socket bound to the link
// port (SO_REUSEPORT) and connected to that client; the kernel hands it
// that client's datagrams and replies leave from the link port as before.

use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap};
use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use crate::util::{mono_us, Rng};

#[derive(Clone, Copy, Debug)]
pub struct ImpairParams {
    pub delay_ms: f64,
    pub jitter_ms: f64,
    pub loss_pm: u32,
    pub rate_kbps: f64, // 0 = unlimited
    pub queue_ms: f64,  // bottleneck queue depth in time-at-rate
    pub flow_kbps: f64, // per-flow policer (drop above), 0 = none
    pub police_kbps: f64, // policer on the whole direction, 0 = none ...
    pub police_kb: f64,   // ... and its bucket depth (KiB)
}

impl Default for ImpairParams {
    fn default() -> Self {
        ImpairParams { delay_ms: 10.0, jitter_ms: 0.3, loss_pm: 0, rate_kbps: 0.0, queue_ms: 100.0, flow_kbps: 0.0, police_kbps: 0.0, police_kb: 0.0 }
    }
}

#[derive(Default)]
pub struct LinkStatsCtr {
    pub fwd_pkts: AtomicU64,
    pub fwd_bytes: AtomicU64,
    pub drop_loss: AtomicU64,
    pub drop_queue: AtomicU64,
    pub drop_dead: AtomicU64,
    pub drop_police: AtomicU64,
    pub backlog_us_max: AtomicU64, // high-water since last take
}

/// Token bucket in bytes; depth = 50 ms at rate (at least two packets).
struct Bucket {
    tokens: f64,
    last_us: u64,
}

impl Bucket {
    fn allow(&mut self, now: u64, len: usize, kbps: f64) -> bool {
        let rate = kbps * 1000.0 / 8.0 / 1e6; // bytes per us
        self.allow_depth(now, len, kbps, (rate * 50_000.0).max(3000.0))
    }

    fn allow_depth(&mut self, now: u64, len: usize, kbps: f64, depth: f64) -> bool {
        if kbps <= 0.0 {
            return true;
        }
        let rate = kbps * 1000.0 / 8.0 / 1e6; // bytes per us
        if self.last_us == 0 {
            self.tokens = depth;
        } else {
            self.tokens = (self.tokens + (now - self.last_us) as f64 * rate).min(depth);
        }
        self.last_us = now;
        if self.tokens >= len as f64 {
            self.tokens -= len as f64;
            true
        } else {
            false
        }
    }
}

struct Flow {
    b: Mutex<Arc<UdpSocket>>, // server-facing, connected to the server; replaced on rebind
    cf: Option<UdpSocket>,    // client-facing on the link port, connected to the client
    police_c2s: Mutex<Bucket>,
    police_s2c: Mutex<Bucket>,
}

struct Inner {
    c2s: Mutex<ImpairParams>,
    s2c: Mutex<ImpairParams>,
    up: AtomicBool,
    running: AtomicBool,
    flows: Mutex<HashMap<SocketAddr, Arc<Flow>>>,
    server_addr: SocketAddr,
    client_facing: SocketAddr,
    // foreign traffic sharing the bottleneck (kbps, c2s / s2c): it queues and
    // is dropped like ours but is never forwarded
    cross_kbps: [AtomicU64; 2],
    pub ctr_c2s: LinkStatsCtr,
    pub ctr_s2c: LinkStatsCtr,
}

/// Marks foreign packets in the shaper.
const CROSS: SocketAddr = SocketAddr::V4(std::net::SocketAddrV4::new(std::net::Ipv4Addr::UNSPECIFIED, 0));

/// Offer foreign traffic for the time since `last`.
fn offer_cross(sh: &mut Shaper, credit: &mut f64, last: &mut u64, now: u64, kbps: u64, p: &ImpairParams, ctr: &LinkStatsCtr) {
    if kbps == 0 {
        *credit = 0.0;
    } else {
        *credit += now.saturating_sub(*last) as f64 * kbps as f64 / 8000.0;
        while *credit >= 1200.0 {
            *credit -= 1200.0;
            sh.offer(now, CROSS, vec![0u8; 1200], p, true, ctr);
        }
    }
    *last = now;
}

fn new_server_facing(server: SocketAddr) -> io::Result<UdpSocket> {
    let s = UdpSocket::bind("127.0.0.1:0")?;
    s.connect(server)?;
    s.set_nonblocking(true)?;
    set_bufs(&s);
    Ok(s)
}

/// UDP socket bound to `addr` with SO_REUSEADDR + SO_REUSEPORT set first.
fn bind_shared(addr: SocketAddr) -> io::Result<UdpSocket> {
    use std::os::fd::FromRawFd;
    let SocketAddr::V4(v4) = addr else { return Err(io::Error::from(io::ErrorKind::Unsupported)) };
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
        sa.sin_addr.s_addr = u32::from_ne_bytes(v4.ip().octets());
        #[cfg(target_os = "macos")]
        {
            sa.sin_len = std::mem::size_of::<libc::sockaddr_in>() as u8;
        }
        if libc::bind(fd, &sa as *const _ as *const libc::sockaddr, std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t) != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(s)
    }
}

fn new_client_facing(link: SocketAddr, client: SocketAddr) -> io::Result<UdpSocket> {
    let s = bind_shared(link)?;
    s.connect(client)?;
    s.set_nonblocking(true)?;
    set_bufs(&s);
    Ok(s)
}

impl Inner {
    fn flow(&self, client: SocketAddr) -> Option<Arc<Flow>> {
        let mut m = self.flows.lock().unwrap();
        if let Some(f) = m.get(&client) {
            return Some(f.clone());
        }
        let b = new_server_facing(self.server_addr).ok()?;
        let f = Arc::new(Flow {
            b: Mutex::new(Arc::new(b)),
            cf: new_client_facing(self.client_facing, client).ok(),
            police_c2s: Mutex::new(Bucket { tokens: 0.0, last_us: 0 }),
            police_s2c: Mutex::new(Bucket { tokens: 0.0, last_us: 0 }),
        });
        m.insert(client, f.clone());
        Some(f)
    }
}

#[derive(Clone)]
pub struct LinkCtl(Arc<Inner>);

impl LinkCtl {
    pub fn kill(&self) {
        self.0.up.store(false, Relaxed);
    }
    pub fn revive(&self) {
        self.0.up.store(true, Relaxed);
    }
    pub fn is_up(&self) -> bool {
        self.0.up.load(Relaxed)
    }
    pub fn set_c2s(&self, p: ImpairParams) {
        *self.0.c2s.lock().unwrap() = p;
    }
    pub fn c2s(&self) -> ImpairParams {
        *self.0.c2s.lock().unwrap()
    }
    pub fn s2c(&self) -> ImpairParams {
        *self.0.s2c.lock().unwrap()
    }
    pub fn set_s2c(&self, p: ImpairParams) {
        *self.0.s2c.lock().unwrap() = p;
    }
    /// Foreign load on the bottleneck in each direction (0 = none).
    pub fn set_cross(&self, c2s_kbps: u64, s2c_kbps: u64) {
        self.0.cross_kbps[0].store(c2s_kbps, Relaxed);
        self.0.cross_kbps[1].store(s2c_kbps, Relaxed);
    }
    /// Simulate a NAT rebinding: every flow towards the server suddenly
    /// comes from a brand-new source port; the old ports blackhole.
    pub fn rebind(&self) -> io::Result<()> {
        for f in self.0.flows.lock().unwrap().values() {
            *f.b.lock().unwrap() = Arc::new(new_server_facing(self.0.server_addr)?);
        }
        Ok(())
    }
    pub fn forwarded(&self) -> (u64, u64) {
        (self.0.ctr_c2s.fwd_pkts.load(Relaxed), self.0.ctr_s2c.fwd_pkts.load(Relaxed))
    }
    /// Bytes on the underlay both ways as an interface counts them (frame +
    /// 28 B IPv4/UDP header per packet).
    pub fn wire_bytes(&self) -> u64 {
        let c = &self.0;
        c.ctr_c2s.fwd_bytes.load(Relaxed) + c.ctr_s2c.fwd_bytes.load(Relaxed) + 28 * (c.ctr_c2s.fwd_pkts.load(Relaxed) + c.ctr_s2c.fwd_pkts.load(Relaxed))
    }
    /// (c2s, s2c) packets dropped by the per-flow policer.
    pub fn policed(&self) -> (u64, u64) {
        (self.0.ctr_c2s.drop_police.load(Relaxed), self.0.ctr_s2c.drop_police.load(Relaxed))
    }
    /// Per direction: forwarded, random loss, queue overflow, dead-link drops.
    pub fn drops(&self) -> [(u64, u64, u64, u64); 2] {
        let f = |c: &LinkStatsCtr| (c.fwd_pkts.load(Relaxed), c.drop_loss.load(Relaxed), c.drop_queue.load(Relaxed), c.drop_dead.load(Relaxed));
        [f(&self.0.ctr_c2s), f(&self.0.ctr_s2c)]
    }
    pub fn flows(&self) -> usize {
        self.0.flows.lock().unwrap().len()
    }
    /// (c2s, s2c) shaper backlog high-water in us since last call.
    pub fn take_backlog(&self) -> (u64, u64) {
        (
            self.0.ctr_c2s.backlog_us_max.swap(0, Relaxed),
            self.0.ctr_s2c.backlog_us_max.swap(0, Relaxed),
        )
    }
}

type Item = Reverse<(u64, u64, SocketAddr, Vec<u8>)>;

struct Shaper {
    rng: Rng,
    heap: BinaryHeap<Item>,
    tie: u64,
    last_departure: u64,
}

impl Shaper {
    fn new(seed: u64) -> Self {
        Shaper { rng: Rng::new(seed), heap: BinaryHeap::new(), tie: 0, last_departure: 0 }
    }

    /// `client`: the flow this packet belongs to (its client source address).
    fn offer(&mut self, now: u64, client: SocketAddr, pkt: Vec<u8>, p: &ImpairParams, up: bool, ctr: &LinkStatsCtr) {
        if !up {
            ctr.drop_dead.fetch_add(1, Relaxed);
            return;
        }
        if p.loss_pm > 0 && self.rng.next_below(1000) < p.loss_pm as u64 {
            ctr.drop_loss.fetch_add(1, Relaxed);
            return;
        }
        let departure = if p.rate_kbps > 0.0 {
            let tx_us = pkt.len() as f64 * 8000.0 / p.rate_kbps;
            let dep = (self.last_departure.max(now)) as f64 + tx_us;
            let backlog_us = dep - now as f64;
            if backlog_us > p.queue_ms * 1000.0 {
                ctr.drop_queue.fetch_add(1, Relaxed);
                return;
            }
            ctr.backlog_us_max.fetch_max(backlog_us as u64, Relaxed);
            self.last_departure = dep as u64;
            dep
        } else {
            now as f64
        };
        let jitter = if p.jitter_ms > 0.0 { self.rng.next_f64() * p.jitter_ms * 1000.0 } else { 0.0 };
        let release = departure + p.delay_ms * 1000.0 + jitter;
        self.tie += 1;
        self.heap.push(Reverse((release as u64, self.tie, client, pkt)));
    }

    fn next_release(&self) -> Option<u64> {
        self.heap.peek().map(|Reverse((t, _, _, _))| *t)
    }

    fn pop_due(&mut self, now: u64) -> Option<(SocketAddr, Vec<u8>)> {
        if let Some(Reverse((t, _, _, _))) = self.heap.peek() {
            if *t <= now {
                let Reverse((_, _, c, pkt)) = self.heap.pop().unwrap();
                return Some((c, pkt));
            }
        }
        None
    }
}

fn set_bufs(s: &UdpSocket) {
    use std::os::fd::AsRawFd;
    for opt in [libc::SO_RCVBUF, libc::SO_SNDBUF] {
        let sz: libc::c_int = 4 << 20;
        unsafe {
            libc::setsockopt(
                s.as_raw_fd(),
                libc::SOL_SOCKET,
                opt,
                &sz as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
    }
}

fn idle_sleep(sh: &Shaper) {
    let sleep_us = match sh.next_release() {
        Some(t) => t.saturating_sub(mono_us()).clamp(50, 200),
        None => 200,
    };
    std::thread::sleep(Duration::from_micros(sleep_us));
}

pub struct ImpairedLink {
    pub client_facing: SocketAddr,
    pub ctl: LinkCtl,
    threads: Vec<JoinHandle<()>>,
}

impl ImpairedLink {
    pub fn spawn(
        server_addr: SocketAddr,
        c2s: ImpairParams,
        s2c: ImpairParams,
        seed: u64,
    ) -> io::Result<ImpairedLink> {
        let a = bind_shared("127.0.0.1:0".parse().unwrap())?;
        a.set_nonblocking(true)?;
        set_bufs(&a);
        let client_facing = a.local_addr()?;

        let inner = Arc::new(Inner {
            c2s: Mutex::new(c2s),
            s2c: Mutex::new(s2c),
            up: AtomicBool::new(true),
            running: AtomicBool::new(true),
            flows: Mutex::new(HashMap::new()),
            server_addr,
            client_facing,
            cross_kbps: [AtomicU64::new(0), AtomicU64::new(0)],
            ctr_c2s: LinkStatsCtr::default(),
            ctr_s2c: LinkStatsCtr::default(),
        });
        let a = Arc::new(a);

        let mut threads = Vec::new();
        // client -> server
        {
            let inner = inner.clone();
            let a = a.clone();
            threads.push(std::thread::spawn(move || {
                crate::util::boost_thread();
                let mut sh = Shaper::new(seed.wrapping_mul(2) | 1);
                let mut buf = [0u8; 2048];
                let (mut credit, mut last) = (0.0, mono_us());
                let mut police = Bucket { tokens: 0.0, last_us: 0 };
                while inner.running.load(Relaxed) {
                    let now = mono_us();
                    let p = *inner.c2s.lock().unwrap();
                    offer_cross(&mut sh, &mut credit, &mut last, now, inner.cross_kbps[0].load(Relaxed), &p, &inner.ctr_c2s);
                    while let Some((client, pkt)) = sh.pop_due(now) {
                        if client == CROSS {
                            continue;
                        }
                        if let Some(f) = inner.flow(client) {
                            let b = f.b.lock().unwrap().clone();
                            let _ = b.send(&pkt);
                            inner.ctr_c2s.fwd_pkts.fetch_add(1, Relaxed);
                            inner.ctr_c2s.fwd_bytes.fetch_add(pkt.len() as u64, Relaxed);
                        }
                    }
                    // drain everything pending (nonblocking), then sleep
                    // precisely: new clients arrive on the link socket, known
                    // ones on their own connected socket
                    let flows: Vec<(SocketAddr, Arc<Flow>)> =
                        inner.flows.lock().unwrap().iter().map(|(c, f)| (*c, f.clone())).collect();
                    let mut got = 0;
                    for k in 0..=flows.len() {
                        let (sock, known) = match k {
                            0 => (&*a, None),
                            _ => match &flows[k - 1].1.cf {
                                Some(cf) => (cf, Some(flows[k - 1].0)),
                                None => continue,
                            },
                        };
                        while got < 512 {
                            match sock.recv_from(&mut buf) {
                                Ok((n, src)) => {
                                    got += 1;
                                    let src = known.unwrap_or(src);
                                    let p = *inner.c2s.lock().unwrap();
                                    let Some(f) = inner.flow(src) else { continue };
                                    let now = mono_us();
                                    if !f.police_c2s.lock().unwrap().allow(now, n, p.flow_kbps)
                                        || !police.allow_depth(now, n, p.police_kbps, p.police_kb * 1024.0)
                                    {
                                        inner.ctr_c2s.drop_police.fetch_add(1, Relaxed);
                                        continue;
                                    }
                                    sh.offer(now, src, buf[..n].to_vec(), &p, inner.up.load(Relaxed), &inner.ctr_c2s);
                                }
                                Err(_) => break,
                            }
                        }
                    }
                    if got == 0 {
                        idle_sleep(&sh);
                    }
                }
            }));
        }
        // server -> client
        {
            let inner = inner.clone();
            let a = a.clone();
            threads.push(std::thread::spawn(move || {
                crate::util::boost_thread();
                let mut sh = Shaper::new(seed.wrapping_mul(3) | 1);
                let mut buf = [0u8; 2048];
                let (mut credit, mut last) = (0.0, mono_us());
                let mut police = Bucket { tokens: 0.0, last_us: 0 };
                while inner.running.load(Relaxed) {
                    let now = mono_us();
                    let p = *inner.s2c.lock().unwrap();
                    offer_cross(&mut sh, &mut credit, &mut last, now, inner.cross_kbps[1].load(Relaxed), &p, &inner.ctr_s2c);
                    while let Some((client, pkt)) = sh.pop_due(now) {
                        if client == CROSS {
                            continue;
                        }
                        match inner.flows.lock().unwrap().get(&client).and_then(|f| f.cf.as_ref().map(|cf| cf.send(&pkt))) {
                            Some(_) => {}
                            None => {
                                let _ = a.send_to(&pkt, client);
                            }
                        }
                        inner.ctr_s2c.fwd_pkts.fetch_add(1, Relaxed);
                        inner.ctr_s2c.fwd_bytes.fetch_add(pkt.len() as u64, Relaxed);
                    }
                    let flows: Vec<(SocketAddr, Arc<Flow>)> =
                        inner.flows.lock().unwrap().iter().map(|(c, f)| (*c, f.clone())).collect();
                    let mut got = 0;
                    for (client, f) in &flows {
                        let b = f.b.lock().unwrap().clone();
                        while got < 512 {
                            match b.recv_from(&mut buf) {
                                Ok((n, _src)) => {
                                    got += 1;
                                    let p = *inner.s2c.lock().unwrap();
                                    let now = mono_us();
                                    if !f.police_s2c.lock().unwrap().allow(now, n, p.flow_kbps)
                                        || !police.allow_depth(now, n, p.police_kbps, p.police_kb * 1024.0)
                                    {
                                        inner.ctr_s2c.drop_police.fetch_add(1, Relaxed);
                                        continue;
                                    }
                                    sh.offer(now, *client, buf[..n].to_vec(), &p, inner.up.load(Relaxed), &inner.ctr_s2c);
                                }
                                Err(_) => break,
                            }
                        }
                    }
                    if got == 0 {
                        idle_sleep(&sh);
                    }
                }
            }));
        }

        Ok(ImpairedLink { client_facing, ctl: LinkCtl(inner), threads })
    }

    pub fn stop(mut self) {
        self.ctl.0.running.store(false, Relaxed);
        for t in self.threads.drain(..) {
            let _ = t.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relay_delays_and_drops() {
        let dst = UdpSocket::bind("127.0.0.1:0").unwrap();
        dst.set_read_timeout(Some(Duration::from_millis(400))).unwrap();
        let link = ImpairedLink::spawn(
            dst.local_addr().unwrap(),
            ImpairParams { delay_ms: 30.0, jitter_ms: 0.0, ..Default::default() },
            ImpairParams::default(),
            7,
        )
        .unwrap();
        let src = UdpSocket::bind("127.0.0.1:0").unwrap();
        let t0 = mono_us();
        src.send_to(b"hello", link.client_facing).unwrap();
        let mut buf = [0u8; 64];
        let (n, _) = dst.recv_from(&mut buf).unwrap();
        let dt = mono_us() - t0;
        assert_eq!(&buf[..n], b"hello");
        assert!((28_000..80_000).contains(&dt), "one-way delay {dt}us");

        link.ctl.kill();
        src.send_to(b"dead", link.client_facing).unwrap();
        assert!(dst.recv_from(&mut buf).is_err(), "dead link must drop");
        link.stop();
    }

    #[test]
    fn each_client_flow_gets_its_own_mapping_and_policer() {
        let dst = UdpSocket::bind("127.0.0.1:0").unwrap();
        dst.set_read_timeout(Some(Duration::from_millis(300))).unwrap();
        // 800 kbps per flow: a 50 ms bucket holds 5000 B, i.e. four 1200 B packets
        let p = ImpairParams { delay_ms: 1.0, jitter_ms: 0.0, flow_kbps: 800.0, ..Default::default() };
        let link = ImpairedLink::spawn(dst.local_addr().unwrap(), p, ImpairParams::default(), 9).unwrap();
        let s1 = UdpSocket::bind("127.0.0.1:0").unwrap();
        let s2 = UdpSocket::bind("127.0.0.1:0").unwrap();
        for _ in 0..10 {
            s1.send_to(&[1u8; 1200], link.client_facing).unwrap();
            s2.send_to(&[2u8; 1200], link.client_facing).unwrap();
        }
        let mut seen = HashMap::new();
        let mut buf = [0u8; 2048];
        while let Ok((_, src)) = dst.recv_from(&mut buf) {
            *seen.entry(src).or_insert(0) += 1;
        }
        assert_eq!(seen.len(), 2, "two NAT mappings");
        for (_, n) in &seen {
            assert!(*n >= 3 && *n <= 5, "policed per flow: {n}");
        }
        assert!(link.ctl.policed().0 >= 10);
        link.stop();
    }
}
