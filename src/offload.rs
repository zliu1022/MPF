// TCP offload (split TCP, RFC 3135 PEP). Each end terminates TCP locally:
// the LAN host's TCP talks only to the client router, the destination's
// TCP only to the server, and the long haul between the two mpf
// processes is one kernel TCP connection per offloaded connection, with
// buffers and options we choose. Its segments are ordinary IP packets on
// the tun, so they ride the tunnel (and its tun_*/wire_* counters) like any
// other traffic; the data plane is untouched.
//
//   client  iptables nat PREROUTING -i <lan> -p tcp -> MPF_TCPO ->
//           REDIRECT :tcp_offload_port. Accept, SO_ORIGINAL_DST, connect
//           tcp_offload_peer through the tun, send the 34-byte header,
//           wait for the 1-byte status, forward.
//   server  listen on the tun only, check the header, connect the original
//           destination, answer the status, forward.
//   both    two threads per pair, one per direction. EOF is passed on as
//           shutdown(SHUT_WR); a read/write error aborts both sides (RST).
//
// tcp_offload_mode=stream keeps the interception and the destination ACL
// but drops the long-haul TCP: the client hands each accepted connection to
// the stream layer (src/stream.rs), whose records ride the data plane, and
// the server runs the stream layer instead of a listener.
//
// The header codec, iptables command generation and the forwarding loop are
// portable and unit-tested on the Mac; sockets, SO_ORIGINAL_DST and iptables
// are Linux only.

use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddrV4, TcpStream};
use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::sync::Arc;
use std::time::Duration;

use crate::cfg::{Cidr, Config};
use crate::engine::Shared;
use crate::log_warn;
use crate::siphash::siphash24;
use crate::stats::Stats;

pub const HDR_LEN: usize = 34;
const MAGIC: [u8; 4] = *b"MPTO";
const HDR_VER: u8 = 1;
const AF_V4: u8 = 4;

// status byte, server -> client
pub const ST_OK: u8 = 0;
pub const ST_REFUSED: u8 = 1; // the destination refused
pub const ST_UNREACH: u8 = 2; // the destination timed out / is unreachable
pub const ST_BAD_HDR: u8 = 3; // header or MAC error
pub const ST_FULL: u8 = 4; // tcp_offload_max reached
pub const ST_DENY: u8 = 5; // the destination is refused by policy

const STACK: usize = 128 << 10; // per connection / direction thread
const FWD_BUF: usize = 32 << 10; // per direction
/// A writer blocked on a full send buffer wakes this often to notice an
/// aborted pair or a reset of its source (which nobody reads meanwhile).
const WRITE_POLL: Duration = Duration::from_millis(200);

pub const CHAIN: &str = "MPF_TCPO";

// --------------------------------------------------------------- header ---

/// Client -> server, once per connection, before any payload (big endian):
/// magic[4] ver af dst_port[2] dst_ip[4] src_ip[4] src_port[2] nonce[8]
/// tag[8], tag = SipHash-2-4(key, bytes 0..26).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Hdr {
    pub dst: SocketAddrV4, // original destination
    pub src: SocketAddrV4, // original source (logging only)
    pub nonce: [u8; 8],
}

impl Hdr {
    pub fn encode(&self, key: &[u8; 16]) -> [u8; HDR_LEN] {
        let mut b = [0u8; HDR_LEN];
        b[0..4].copy_from_slice(&MAGIC);
        b[4] = HDR_VER;
        b[5] = AF_V4;
        b[6..8].copy_from_slice(&self.dst.port().to_be_bytes());
        b[8..12].copy_from_slice(&self.dst.ip().octets());
        b[12..16].copy_from_slice(&self.src.ip().octets());
        b[16..18].copy_from_slice(&self.src.port().to_be_bytes());
        b[18..26].copy_from_slice(&self.nonce);
        let tag = siphash24(key, &b[..26]);
        b[26..34].copy_from_slice(&tag.to_be_bytes());
        b
    }

    pub fn decode(b: &[u8; HDR_LEN], key: &[u8; 16]) -> Result<Hdr, &'static str> {
        if b[0..4] != MAGIC {
            return Err("bad magic");
        }
        if b[4] != HDR_VER {
            return Err("bad version");
        }
        if b[5] != AF_V4 {
            return Err("bad address family");
        }
        if b[26..34] != siphash24(key, &b[..26]).to_be_bytes() {
            return Err("bad MAC");
        }
        let ip = |o: usize| Ipv4Addr::new(b[o], b[o + 1], b[o + 2], b[o + 3]);
        let mut nonce = [0u8; 8];
        nonce.copy_from_slice(&b[18..26]);
        Ok(Hdr {
            dst: SocketAddrV4::new(ip(8), u16::from_be_bytes([b[6], b[7]])),
            src: SocketAddrV4::new(ip(12), u16::from_be_bytes([b[16], b[17]])),
            nonce,
        })
    }
}

// --------------------------------------------------------- destination ACL ---

/// Server-side destination policy. The tunnel side could otherwise ask
/// the server to connect its own loopback or the cloud metadata address and
/// read instance credentials.
#[derive(Debug, Clone, Default)]
pub struct Acl {
    pub allow: Vec<Cidr>,      // explicit allow-list (config); overrides every deny
    pub tun: Vec<Ipv4Addr>,    // addresses on the tun interface — allowed
    pub local: Vec<Ipv4Addr>,  // the server's own non-tun addresses — denied
}

/// Reserved ranges a destination may never fall in: this host (0/8),
/// loopback (127/8), link-local incl. 169.254.169.254 (169.254/16),
/// multicast (224/4) and reserved (240/4).
const RESERVED: [(u32, u8); 5] = [
    (0x0000_0000, 8),   // 0.0.0.0/8
    (0x7f00_0000, 8),   // 127.0.0.0/8
    (0xa9fe_0000, 16),  // 169.254.0.0/16
    (0xe000_0000, 4),   // 224.0.0.0/4
    (0xf000_0000, 4),   // 240.0.0.0/4
];

impl Acl {
    /// True if the server must refuse to connect `ip`.
    pub fn denied(&self, ip: Ipv4Addr) -> bool {
        // an explicit allow-list entry overrides every deny below
        if self.allow.iter().any(|c| c.contains(ip)) {
            return false;
        }
        // a tun-interface address is the intended destination (e.g. 10.90.0.1)
        if self.tun.contains(&ip) {
            return false;
        }
        let v = u32::from(ip);
        if RESERVED.iter().any(|&(net, len)| v & mask(len) == net) {
            return true;
        }
        // any of the server's own (non-tun) addresses
        self.local.contains(&ip)
    }
}

fn mask(len: u8) -> u32 {
    if len == 0 { 0 } else { u32::MAX << (32 - len) }
}

// ------------------------------------------------------------- iptables ---

/// Filter-table chain that accepts the redirected SYNs ahead of a
/// syn_flood limit (OpenWrt fw3).
pub const IN_CHAIN: &str = "MPF_TCPO_IN";

/// The client's firewall rules. Every command is an iptables argument list
/// without the executable and without `-w` (the runner adds both).
#[derive(Debug, Clone)]
pub struct Rules {
    pub lan: String,
    pub dst: Vec<Cidr>,
    pub exclude: Vec<Cidr>,
    pub skip_ports: Vec<u16>, // interactive dst ports left on the tunnel
    pub port: u16,
    /// true: protect local destinations with `-m addrtype --dst-type LOCAL`;
    /// false: one RETURN per `local` address instead (OpenWrt without addrtype).
    pub addrtype: bool,
    /// The router's own IPv4 addresses, used only when `addrtype` is false.
    pub local: Vec<Ipv4Addr>,
}

fn args(a: &[&str]) -> Vec<String> {
    a.iter().map(|s| s.to_string()).collect()
}

impl Rules {
    pub fn from_cfg(c: &Config) -> Rules {
        Rules {
            lan: c.tcp_offload_lan.clone(),
            dst: c.tcp_offload_dst.clone(),
            exclude: c.tcp_offload_exclude.clone(),
            skip_ports: c.tcp_offload_skip_ports.clone(),
            port: c.tcp_offload_port,
            addrtype: c.tcp_offload_addrtype,
            local: Vec::new(),
        }
    }

    /// nat PREROUTING jump to our chain.
    fn nat_jump(&self, op: &str) -> Vec<String> {
        jump_cmd(op, "nat", "PREROUTING", &["-i", &self.lan, "-p", "tcp"], CHAIN)
    }

    /// filter INPUT jump to the accept chain.
    fn in_jump(&self, op: &str) -> Vec<String> {
        jump_cmd(op, "filter", "INPUT", &[], IN_CHAIN)
    }

    /// Full install given the current `-t nat -S PREROUTING` and
    /// `-t filter -S INPUT` listings: drop stale jumps (an unclean exit
    /// leaves them), rebuild both chains, then hook them in last so no
    /// packet meets a half-built chain.
    pub fn install_cmds(&self, nat_listing: &str, filter_listing: &str) -> Vec<Vec<String>> {
        let mut v = stale_jumps(nat_listing, "nat", "PREROUTING", CHAIN);
        v.extend(stale_jumps(filter_listing, "filter", "INPUT", IN_CHAIN));
        // nat REDIRECT chain
        v.push(args(&["-t", "nat", "-N", CHAIN]));
        v.push(args(&["-t", "nat", "-F", CHAIN]));
        if self.addrtype {
            v.push(args(&["-t", "nat", "-A", CHAIN, "-m", "addrtype", "--dst-type", "LOCAL", "-j", "RETURN"]));
        } else {
            for ip in &self.local {
                v.push(args(&["-t", "nat", "-A", CHAIN, "-d", &format!("{ip}/32"), "-j", "RETURN"]));
            }
        }
        for x in &self.exclude {
            v.push(args(&["-t", "nat", "-A", CHAIN, "-d", &x.to_string(), "-j", "RETURN"]));
        }
        let port = self.port.to_string();
        for p in &self.skip_ports {
            v.push(args(&["-t", "nat", "-A", CHAIN, "-p", "tcp", "--dport", &p.to_string(), "-j", "RETURN"]));
        }
        for d in &self.dst {
            v.push(args(&["-t", "nat", "-A", CHAIN, "-p", "tcp", "-d", &d.to_string(), "-j", "REDIRECT", "--to-ports", &port]));
        }
        v.push(self.nat_jump("-I"));
        // filter ACCEPT chain: let the redirected SYNs past syn_flood
        v.push(args(&["-t", "filter", "-N", IN_CHAIN]));
        v.push(args(&["-t", "filter", "-F", IN_CHAIN]));
        v.push(args(&["-t", "filter", "-A", IN_CHAIN, "-i", &self.lan, "-p", "tcp", "--dport", &port, "-j", "ACCEPT"]));
        v.push(self.in_jump("-I"));
        v
    }

    /// Exits 0 iff both jumps are in place (one command each).
    pub fn check_cmds(&self) -> Vec<Vec<String>> {
        vec![self.nat_jump("-C"), self.in_jump("-C")]
    }
}

pub fn list_cmd() -> Vec<String> {
    args(&["-t", "nat", "-S", "PREROUTING"])
}

pub fn list_cmd_filter() -> Vec<String> {
    args(&["-t", "filter", "-S", "INPUT"])
}

/// Idempotent removal given the current nat PREROUTING and filter INPUT
/// listings.
pub fn cleanup_cmds(nat_listing: &str, filter_listing: &str) -> Vec<Vec<String>> {
    let mut v = stale_jumps(nat_listing, "nat", "PREROUTING", CHAIN);
    v.extend(stale_jumps(filter_listing, "filter", "INPUT", IN_CHAIN));
    v.push(args(&["-t", "nat", "-F", CHAIN]));
    v.push(args(&["-t", "nat", "-X", CHAIN]));
    v.push(args(&["-t", "filter", "-F", IN_CHAIN]));
    v.push(args(&["-t", "filter", "-X", IN_CHAIN]));
    v
}

/// Install steps whose failure is expected and harmless: `-N` of a chain
/// that exists, `-D` of a jump that is already gone.
pub fn tolerated(cmd: &[String]) -> bool {
    matches!(cmd.get(2).map(String::as_str), Some("-N") | Some("-D"))
}

/// A jump rule `-t <table> <op> <base> [1] <extra...> -j <target>`.
fn jump_cmd(op: &str, table: &str, base: &str, extra: &[&str], target: &str) -> Vec<String> {
    let mut v = args(&["-t", table, op, base]);
    if op == "-I" {
        v.push("1".into());
    }
    v.extend(extra.iter().map(|s| s.to_string()));
    v.extend(args(&["-j", target]));
    v
}

/// `-D` for every `<base>` rule in `listing` (a `-S <base>` dump) that jumps
/// to `target`.
fn stale_jumps(listing: &str, table: &str, base: &str, target: &str) -> Vec<Vec<String>> {
    listing
        .lines()
        .filter_map(|l| {
            let t = split_rule(l);
            let ours = t.len() > 2 && t[0] == "-A" && t[1] == base && t.windows(2).any(|w| w[0] == "-j" && w[1] == target);
            ours.then(|| {
                let mut c = args(&["-t", table, "-D"]);
                c.extend(t[1..].iter().cloned());
                c
            })
        })
        .collect()
}

/// Run `bin [-w] args...` with its stdin on /dev/null, bounded by `timeout`:
/// a child still alive at the deadline is killed and reported as a
/// failure, so a stuck iptables `-w` can never wedge startup or shutdown.
/// Returns stdout on success, a readable message otherwise.
fn run_timed(bin: &str, wait: bool, a: &[String], timeout: std::time::Duration) -> Result<String, String> {
    use std::process::{Command, Stdio};
    let mut cmd = Command::new(bin);
    if wait {
        cmd.arg("-w");
    }
    let mut child = cmd
        .args(a)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("{bin}: {e}"))?;
    let deadline = std::time::Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if std::time::Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!("`{bin} {}` timed out after {}s", a.join(" "), timeout.as_secs_f32()));
                }
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            Err(e) => return Err(format!("{bin}: {e}")),
        }
    };
    let mut out = String::new();
    let mut err = String::new();
    if let Some(mut o) = child.stdout.take() {
        let _ = o.read_to_string(&mut out);
    }
    if let Some(mut e) = child.stderr.take() {
        let _ = e.read_to_string(&mut err);
    }
    if status.success() {
        Ok(out)
    } else {
        Err(format!("`{bin} {}` failed: {}", a.join(" "), err.trim()))
    }
}

/// Split one `iptables -S` line into arguments: double quotes group (a
/// comment with spaces), backslash escapes inside them.
fn split_rule(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let (mut quoted, mut esc, mut have) = (false, false, false);
    for ch in line.chars() {
        if esc {
            cur.push(ch);
            esc = false;
            continue;
        }
        match ch {
            '\\' if quoted => esc = true,
            '"' => {
                quoted = !quoted;
                have = true;
            }
            c if c.is_whitespace() && !quoted => {
                if have || !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                    have = false;
                }
            }
            c => cur.push(c),
        }
    }
    if have || !cur.is_empty() {
        out.push(cur);
    }
    out
}

// ------------------------------------------------------------ forwarding ---

impl AsRef<Stats> for Stats {
    fn as_ref(&self) -> &Stats {
        self
    }
}

impl AsRef<Stats> for Shared {
    fn as_ref(&self) -> &Stats {
        &self.stats
    }
}

pub struct Pair {
    a: TcpStream,
    b: TcpStream,
    aborted: AtomicBool,
}

impl Pair {
    /// Abort both sides, once: zero linger so the final close sends RST,
    /// and shut the receive halves, which wakes a thread blocked in read()
    /// without sending anything. (SHUT_WR here would send a FIN first, and
    /// the peer could take the truncated stream for a complete one.)
    fn abort(&self, st: &Stats) {
        if self.aborted.swap(true, Relaxed) {
            return;
        }
        Stats::bump(&st.tcpo_reset);
        for s in [&self.a, &self.b] {
            set_linger0(s);
            let _ = s.shutdown(Shutdown::Read);
        }
    }

    /// Force a reset on both sockets without touching the counter — used by
    /// the shutdown registry, where `abort` has already (or will)
    /// account the reset, or where the process is going down anyway.
    fn reset_both(&self) {
        self.aborted.store(true, Relaxed);
        for s in [&self.a, &self.b] {
            set_linger0(s);
            let _ = s.shutdown(Shutdown::Read);
        }
    }
}

/// Registry of the live connection pairs: on process exit the client's
/// rules come down and every in-flight pair must end with RST, not FIN, so
/// neither endpoint mistakes a cut connection for a complete transfer.
#[derive(Default)]
pub struct Reg {
    pairs: std::sync::Mutex<std::collections::HashMap<u64, std::sync::Weak<Pair>>>,
    next: AtomicU64,
}

impl Reg {
    fn add(&self, p: &Arc<Pair>) -> u64 {
        let id = self.next.fetch_add(1, Relaxed);
        self.pairs.lock().unwrap().insert(id, Arc::downgrade(p));
        id
    }
    fn remove(&self, id: u64) {
        self.pairs.lock().unwrap().remove(&id);
    }
    /// Reset every registered pair; wakes their threads so forward() returns.
    /// Returns how many pairs were live.
    pub fn reset_all(&self) -> usize {
        let live: Vec<_> = {
            let mut g = self.pairs.lock().unwrap();
            let v: Vec<_> = g.values().filter_map(std::sync::Weak::upgrade).collect();
            g.clear();
            v
        };
        let n = live.len();
        for p in live {
            p.reset_both();
        }
        n
    }
}

/// Copy bytes both ways between `a` (the side the connection came from)
/// and `b` (the side towards its destination) until both directions are
/// done; a->b counts as tcpo_up_bytes, b->a as tcpo_down_bytes. EOF on one
/// side is passed on as shutdown(SHUT_WR) to the other; a read or write
/// error resets both. Runs a->b on a new thread and b->a on the caller's,
/// closes both sockets on return and reports whether the pair was reset.
pub fn forward<S: AsRef<Stats> + Send + Sync + 'static>(a: TcpStream, b: TcpStream, st: Arc<S>) -> bool {
    forward_reg(a, b, st, None)
}

pub fn forward_reg<S: AsRef<Stats> + Send + Sync + 'static>(a: TcpStream, b: TcpStream, st: Arc<S>, reg: Option<Arc<Reg>>) -> bool {
    for s in [&a, &b] {
        let _ = s.set_read_timeout(None);
        let _ = s.set_write_timeout(Some(WRITE_POLL));
    }
    let p = Arc::new(Pair { a, b, aborted: AtomicBool::new(false) });
    let id = reg.as_ref().map(|r| r.add(&p));
    let (p2, st2) = (p.clone(), st.clone());
    let up = std::thread::Builder::new().name("tcpo_up".into()).stack_size(STACK).spawn(move || {
        let s: &Stats = (*st2).as_ref();
        pump(&p2.a, &p2.b, &p2, &s.tcpo_up_bytes, s)
    });
    let s: &Stats = (*st).as_ref();
    match up {
        Ok(h) => {
            pump(&p.b, &p.a, &p, &s.tcpo_down_bytes, s);
            let _ = h.join();
        }
        Err(e) => {
            log_warn!("tcp offload: spawn: {e}");
            p.abort(s);
        }
    }
    if let (Some(r), Some(id)) = (&reg, id) {
        r.remove(id);
    }
    p.aborted.load(Relaxed)
    // the last Arc<Pair> drops here: both sockets close (RST if aborted)
}

/// One direction, src -> dst, until EOF (passed on) or an error (abort).
/// Each iteration polls `src` for data and `dst` for a far-side failure, so
/// a reset on the side we only write to is noticed even when `src` is idle
/// (e.g., a half-closed pair whose other end then resets).
fn pump(src: &TcpStream, dst: &TcpStream, p: &Pair, bytes: &AtomicU64, st: &Stats) {
    let mut buf = vec![0u8; FWD_BUF];
    while !p.aborted.load(Relaxed) {
        let mut fds = [
            libc::pollfd { fd: src.as_raw_fd(), events: libc::POLLIN, revents: 0 },
            libc::pollfd { fd: dst.as_raw_fd(), events: 0, revents: 0 },
        ];
        let r = unsafe { libc::poll(fds.as_mut_ptr(), 2, 1000) };
        if r < 0 {
            if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                continue;
            }
            break;
        }
        if p.aborted.load(Relaxed) {
            break;
        }
        // the write-only side failed (reset / hangup) — nothing more to send it
        if fds[1].revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0 {
            break;
        }
        if fds[0].revents == 0 {
            continue; // poll timeout: keepalive handles a silently dead peer
        }
        let n = match (&*src).read(&mut buf) {
            Ok(0) => {
                // EOF: a clean FIN is passed on; a reset (TCP state CLOSE,
                // e.g. its error already drained by the writer) aborts instead
                if !p.aborted.load(Relaxed) {
                    if peer_fin_not_reset(src) {
                        let _ = dst.shutdown(Shutdown::Write);
                        return;
                    }
                    break;
                }
                return;
            }
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
            Err(_) => break,
        };
        if write_all(dst, &buf[..n], src, p, bytes).is_err() {
            break;
        }
    }
    p.abort(st);
}

/// Run `f` (a bind) again while the address is in use, for up to `wait`:
/// a restart right after the old process was told to stop can find its
/// listener still open while it removes its iptables rules (failing with
/// "Address in use" until cleanup completes).
pub(crate) fn retry_in_use<T>(mut f: impl FnMut() -> io::Result<T>, wait: Duration) -> io::Result<T> {
    let deadline = std::time::Instant::now() + wait;
    let mut logged = false;
    loop {
        match f() {
            Err(e) if e.kind() == io::ErrorKind::AddrInUse && std::time::Instant::now() < deadline => {
                if !logged {
                    log_warn!("tcp offload: {e}; retrying for up to {} s", wait.as_secs());
                    logged = true;
                }
                std::thread::sleep(Duration::from_millis(200));
            }
            r => return r,
        }
    }
}

/// After `read` returned 0 on `s`: true if the socket closed by an orderly
/// FIN, false if it was reset. A reset leaves the connection in TCP state
/// CLOSE (7); a peer FIN we have not answered leaves it in CLOSE_WAIT (8).
#[cfg(target_os = "linux")]
pub(crate) fn peer_fin_not_reset(s: &TcpStream) -> bool {
    const TCP_CLOSE: u8 = 7;
    let mut info: libc::tcp_info = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::tcp_info>() as libc::socklen_t;
    let r = unsafe {
        libc::getsockopt(s.as_raw_fd(), libc::IPPROTO_TCP, libc::TCP_INFO, &mut info as *mut _ as *mut libc::c_void, &mut len)
    };
    // on error, assume a clean close (the conservative, data-preserving side)
    r != 0 || info.tcpi_state != TCP_CLOSE
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn peer_fin_not_reset(_s: &TcpStream) -> bool {
    true
}

/// write_all over a socket with SO_SNDTIMEO = WRITE_POLL: while the send
/// buffer stays full, look at the abort flag and at the source's pending
/// error (a reset that arrived while this thread was not reading it).
fn write_all(dst: &TcpStream, mut b: &[u8], src: &TcpStream, p: &Pair, bytes: &AtomicU64) -> io::Result<()> {
    while !b.is_empty() {
        match (&*dst).write(b) {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(n) => {
                Stats::add(bytes, n as u64);
                b = &b[n..];
            }
            Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::Interrupted) => {
                if p.aborted.load(Relaxed) {
                    return Err(e);
                }
                if let Ok(Some(e)) = src.take_error() {
                    return Err(e);
                }
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

pub(crate) fn set_linger0(s: &TcpStream) {
    let l = libc::linger { l_onoff: 1, l_linger: 0 };
    unsafe {
        libc::setsockopt(
            s.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_LINGER,
            &l as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::linger>() as libc::socklen_t,
        );
    }
}

/// Abortive close: the peer gets RST, not FIN.
fn reset(s: TcpStream) {
    set_linger0(&s);
    drop(s);
}

// ------------------------------------------------------------- runtime ---

#[cfg(target_os = "linux")]
pub use self::linux::{start, Offload};

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use std::net::{SocketAddr, TcpListener};
    use std::os::fd::{FromRawFd, OwnedFd, RawFd};
    use std::sync::atomic::AtomicUsize;
    use std::sync::{Mutex, TryLockError};
    use std::time::Instant;

    use crate::cfg::{Role, TcpoMode};
    use crate::stream::{StreamCfg, Streams};
    use crate::util::os_random;
    use crate::{log_debug, log_info};

    const RULE_CHECK: Duration = Duration::from_secs(10);
    const HDR_TIMEOUT: Duration = Duration::from_secs(5);
    /// After resetting live pairs at exit: long enough for a blocked
    /// writer to wake (WRITE_POLL), the long-haul RST to cross the tunnel, and
    /// one challenge-ACK round trip (~300 ms on a long-RTT path) if the RST
    /// landed out of window.
    const RESET_GRACE: Duration = Duration::from_millis(800);
    const SA_LEN: libc::socklen_t = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;

    static BUF_WARNED: AtomicBool = AtomicBool::new(false);
    static CC_WARNED: AtomicBool = AtomicBool::new(false);

    /// Per-role runtime shared by the accept loop and the connection threads.
    struct Ctx {
        sh: Arc<Shared>,
        reg: Arc<Reg>,
        acl: Acl,         // server only; empty on a client
        notsent: usize,   // long-haul TCP_NOTSENT_LOWAT, 0 = leave default
        live: Arc<AtomicUsize>,
        max: usize,       // effective cap for this role
        role: Role,
        streams: Option<Arc<Streams>>, // stream mode: accepted connections go here
    }

    /// A running offload. Threads run for the life of the process;
    /// `cleanup()` resets in-flight pairs and takes the client's rules down.
    pub struct Offload {
        keeper: Option<Arc<Keeper>>,
        reg: Arc<Reg>,
        streams: Option<Arc<Streams>>,
    }

    impl Offload {
        /// Reset every in-flight pair (so neither endpoint sees a clean EOF),
        /// then remove the client's iptables rules and stop reinstalling
        /// them. Idempotent.
        ///
        /// The far endpoint of a pair is reached only through the tunnel: the
        /// long-haul RST this end emits is a tun packet that this process's
        /// own engine must still carry across. So when pairs were live, wait a
        /// short grace (engine still running) before the caller tears the
        /// process down, or the far side would see nothing and hang.
        pub fn cleanup(&self) {
            // stream mode: each stream's RST is a record the engine must carry
            let live = self.reg.reset_all() + self.streams.as_ref().map_or(0, |s| s.reset_all());
            if live > 0 {
                std::thread::sleep(RESET_GRACE);
            }
            if let Some(k) = &self.keeper {
                k.cleanup();
            }
        }
    }

    /// Start the role's listener (and on a client the iptables rules).
    /// Fails with a readable reason; the caller exits 1 rather than run
    /// without the offload it was asked for.
    pub fn start(cfg: &Config, sh: Arc<Shared>) -> io::Result<Offload> {
        match cfg.role {
            Role::Client => start_client(cfg, sh),
            Role::Server => start_server(cfg, sh),
        }
    }

    /// Each pair needs 4 fds (two sockets, each cloned once by the kernel is
    /// not counted; add handshake slack). A stream needs its one local socket.
    const FDS_PER_CONN: usize = 4;
    const FDS_PER_STREAM: usize = 1;
    const FD_HEADROOM: usize = 64;

    fn start_client(cfg: &Config, sh: Arc<Shared>) -> io::Result<Offload> {
        let stream = cfg.tcp_offload_mode == TcpoMode::Stream;
        // Raise the fd limit and clamp the effective cap to what it allows
        let per = if stream { FDS_PER_STREAM } else { FDS_PER_CONN };
        let want = cfg.tcp_offload_max.saturating_mul(per).saturating_add(FD_HEADROOM);
        let (soft, hard, max) = raise_nofile(want, cfg.tcp_offload_max, per);
        log_info!("tcp offload: RLIMIT_NOFILE soft={soft} hard={hard}; effective max={max} (requested {})", cfg.tcp_offload_max);
        // listen before the rules go in: every intercepted SYN finds it. In
        // stream mode the accepted sockets inherit tcp_offload_local_buf (and
        // the window scale their SYN-ACK announces) from the listener.
        let addr = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, cfg.tcp_offload_port);
        let bufs = stream.then_some(cfg.tcp_offload_local_buf);
        let lst = Listener::bind(addr, &cfg.tcp_offload_lan, bufs, true).map_err(|e| ctx(e, format!("listen {addr} on {}", cfg.tcp_offload_lan)))?;
        let streams = match stream {
            true => Some(Streams::attach(&sh, StreamCfg::from_config(cfg, Acl::default(), max)).map_err(|e| ctx(e, "stream layer"))?),
            false => None,
        };
        let ipt = Ipt::probe(&cfg.tcp_offload_iptables).map_err(other)?;
        // Without -m addrtype, protect local destinations with per-IP RETURN
        let mut rules = Rules::from_cfg(cfg);
        if rules.addrtype && !ipt.has_addrtype() {
            log_warn!("tcp offload: iptables -m addrtype unavailable; using a RETURN per local address");
            rules.addrtype = false;
        }
        if !rules.addrtype {
            rules.local = all_local_ipv4();
        }
        let used_addrtype = rules.addrtype;
        let k = Arc::new(Keeper {
            ipt,
            rules: Mutex::new(rules),
            lst: lst.clone(),
            tun: cfg.tun_name.clone(),
            removed: Mutex::new(false),
            sh: sh.clone(),
        });
        if let Err(e) = k.install() {
            k.remove();
            if let Some(s) = &streams {
                s.stop();
            }
            return Err(other(e));
        }
        Stats::set(&sh.stats.tcpo_rules, 1);
        let rt = Arc::new(Ctx {
            sh: sh.clone(),
            reg: Arc::new(Reg::default()),
            acl: Acl::default(),
            notsent: cfg.tcp_offload_notsent.min(cfg.tcp_offload_buf),
            live: Arc::new(AtomicUsize::new(0)),
            max,
            role: Role::Client,
            streams: streams.clone(),
        });
        let reg = rt.reg.clone();
        let (k2, ctx2) = (k.clone(), rt.clone());
        let spawned = std::thread::Builder::new()
            .name("tcpo_rules".into())
            .spawn(move || k2.watch())
            .and_then(|_| std::thread::Builder::new().name("tcpo_accept".into()).spawn(move || accept_loop(ctx2, lst)));
        if let Err(e) = spawned {
            k.cleanup();
            return Err(ctx(e, "spawn"));
        }
        let list = |v: &[Cidr]| v.iter().map(|c| c.to_string()).collect::<Vec<_>>().join(",");
        if stream {
            log_info!(
                "tcp offload: client, stream mode, tcp from {} to {} (except local{}{}) skip-ports {:?} -> :{} -> stream records over the tunnel (iptables {}{}, addrtype {}, win {}, mem {}, local buf {}, max {})",
                cfg.tcp_offload_lan,
                list(&cfg.tcp_offload_dst),
                if cfg.tcp_offload_exclude.is_empty() { "" } else { "," },
                list(&cfg.tcp_offload_exclude),
                cfg.tcp_offload_skip_ports,
                cfg.tcp_offload_port,
                cfg.tcp_offload_iptables,
                if k.ipt.wait { " -w" } else { "" },
                used_addrtype,
                cfg.tcp_offload_win,
                cfg.tcp_offload_mem,
                cfg.tcp_offload_local_buf,
                max
            );
            return Ok(Offload { keeper: Some(k), reg, streams });
        }
        log_info!(
            "tcp offload: client, tcp from {} to {} (except local{}{}) skip-ports {:?} -> :{} -> {} over {} (iptables {}{}, addrtype {}, buf {}, notsent {}, cc {}, max {})",
            cfg.tcp_offload_lan,
            list(&cfg.tcp_offload_dst),
            if cfg.tcp_offload_exclude.is_empty() { "" } else { "," },
            list(&cfg.tcp_offload_exclude),
            cfg.tcp_offload_skip_ports,
            cfg.tcp_offload_port,
            cfg.tcp_offload_peer.map(|p| p.to_string()).unwrap_or_default(),
            cfg.tun_name,
            cfg.tcp_offload_iptables,
            if k.ipt.wait { " -w" } else { "" },
            used_addrtype,
            cfg.tcp_offload_buf,
            rt.notsent,
            if cfg.tcp_offload_cc.is_empty() { "default" } else { &cfg.tcp_offload_cc },
            max
        );
        Ok(Offload { keeper: Some(k), reg, streams: None })
    }

    fn start_server(cfg: &Config, sh: Arc<Shared>) -> io::Result<Offload> {
        let addr = match cfg.tcp_offload_listen {
            SocketAddr::V4(a) => a,
            a => return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("tcp_offload_listen {a}: IPv4 only"))),
        };
        // A server terminates both ends of every client pair, so it hits
        // the cap first — default to twice the client's
        let max = if cfg.tcp_offload_max_server > 0 { cfg.tcp_offload_max_server } else { cfg.tcp_offload_max.saturating_mul(2) };
        let stream = cfg.tcp_offload_mode == TcpoMode::Stream;
        let per = if stream { FDS_PER_STREAM } else { FDS_PER_CONN };
        let want = max.saturating_mul(per).saturating_add(FD_HEADROOM);
        let (soft, hard, max) = raise_nofile(want, max, per);
        // Destination ACL: tun addresses are allowed (the test target
        // lives on the tun); the server's other addresses and reserved ranges
        // are denied unless the allow-list overrides them.
        let (local, tun) = local_ipv4(&cfg.tun_name);
        let acl = Acl { allow: cfg.tcp_offload_allow.clone(), tun, local };
        if stream {
            // no listener: OPEN records arrive through the engine
            let allow = acl.allow.iter().map(|c| c.to_string()).collect::<Vec<_>>();
            let streams = Streams::attach(&sh, StreamCfg::from_config(cfg, acl, max)).map_err(|e| ctx(e, "stream layer"))?;
            log_info!(
                "tcp offload: server, stream mode (RLIMIT_NOFILE soft={soft} hard={hard}, win {}, mem {}, local buf {}, max {max}, allow {allow:?})",
                cfg.tcp_offload_win,
                cfg.tcp_offload_mem,
                cfg.tcp_offload_local_buf
            );
            return Ok(Offload { keeper: None, reg: Arc::new(Reg::default()), streams: Some(streams) });
        }
        // buffers before listen(): accepted sockets inherit them, and the
        // window scale their SYN-ACK announces follows from them
        let lst = Listener::bind(addr, &cfg.tun_name, Some(cfg.tcp_offload_buf), false).map_err(|e| ctx(e, format!("listen {addr} on {}", cfg.tun_name)))?;
        let rt = Arc::new(Ctx {
            sh: sh.clone(),
            reg: Arc::new(Reg::default()),
            acl,
            notsent: cfg.tcp_offload_notsent.min(cfg.tcp_offload_buf),
            live: Arc::new(AtomicUsize::new(0)),
            max,
            role: Role::Server,
            streams: None,
        });
        let reg = rt.reg.clone();
        std::thread::Builder::new()
            .name("tcpo_accept".into())
            .spawn(move || accept_loop(rt, lst))
            .map_err(|e| ctx(e, "spawn"))?;
        log_info!(
            "tcp offload: server, listening {} on {} (RLIMIT_NOFILE soft={soft} hard={hard}, buf {}, notsent {}, cc {}, max {}, allow {:?})",
            addr,
            cfg.tun_name,
            cfg.tcp_offload_buf,
            cfg.tcp_offload_notsent.min(cfg.tcp_offload_buf),
            if cfg.tcp_offload_cc.is_empty() { "default" } else { &cfg.tcp_offload_cc },
            max,
            cfg.tcp_offload_allow.iter().map(|c| c.to_string()).collect::<Vec<_>>()
        );
        Ok(Offload { keeper: None, reg, streams: None })
    }

    /// One of `max` slots, held from accept until the pair is done (handshake
    /// included, so slow destinations cannot pile up threads).
    struct Slot(Arc<AtomicUsize>);

    impl Slot {
        fn take(live: &Arc<AtomicUsize>, max: usize) -> Option<Slot> {
            if live.fetch_add(1, Relaxed) >= max {
                live.fetch_sub(1, Relaxed);
                return None;
            }
            Some(Slot(live.clone()))
        }
    }

    impl Drop for Slot {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Relaxed);
        }
    }

    fn accept_loop(ctx: Arc<Ctx>, lst: Arc<Listener>) {
        loop {
            let (s, from) = match lst.accept() {
                Ok(Some(x)) => x,
                Ok(None) => continue, // poll timeout / transient
                Err(e) => {
                    // EMFILE / ENOBUFS and the like: back off, don't spin
                    log_warn!("tcp offload: accept: {e}");
                    std::thread::sleep(Duration::from_millis(100));
                    continue;
                }
            };
            Stats::bump(&ctx.sh.stats.tcpo_accept);
            // stream mode: no thread per connection; the stream layer
            // enforces the caps and resets what it refuses
            if let Some(st) = &ctx.streams {
                stream_conn(&ctx.sh, st, s);
                continue;
            }
            let Some(slot) = Slot::take(&ctx.live, ctx.max) else {
                Stats::bump(&ctx.sh.stats.tcpo_refused);
                log_debug!("tcp offload: {from}: {} connections already, refused", ctx.max);
                refuse(s, ctx.role);
                continue;
            };
            let c2 = ctx.clone();
            let spawned = std::thread::Builder::new().name("tcpo_conn".into()).stack_size(STACK).spawn(move || {
                let _slot = slot;
                match c2.role {
                    Role::Client => client_conn(&c2, s),
                    Role::Server => server_conn(&c2, s, from),
                }
            });
            if let Err(e) = spawned {
                // the closure, with the stream and the slot, is dropped
                log_warn!("tcp offload: spawn: {e}");
                Stats::bump(&ctx.sh.stats.tcpo_refused);
            }
        }
    }

    /// Over the cap: a client resets the LAN connection; a server answers
    /// ST_FULL (a fresh socket's send buffer takes the byte at once).
    fn refuse(s: TcpStream, role: Role) {
        match role {
            Role::Client => reset(s),
            Role::Server => {
                let _ = s.set_nonblocking(true);
                let _ = (&s).write(&[ST_FULL]);
                reset(s);
            }
        }
    }

    fn client_conn(ctx: &Arc<Ctx>, lan: TcpStream) {
        let sh = &ctx.sh;
        let src = match lan.peer_addr() {
            Ok(SocketAddr::V4(a)) => a,
            _ => SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0),
        };
        let dst = match original_dst(&lan) {
            // a connection made to the listener itself has no NAT mapping
            Ok(d) if lan.local_addr().ok() != Some(SocketAddr::V4(d)) => d,
            r => {
                log_debug!("tcp offload: {src}: no original destination ({:?})", r.err());
                Stats::bump(&sh.stats.tcpo_open_fail);
                reset(lan);
                return;
            }
        };
        sh.note_offloaded_tcp(*src.ip(), *dst.ip());
        tune_endpoint(&lan);
        match open_long_haul(&sh.cfg, ctx.notsent, src, dst) {
            Ok(wan) => {
                Stats::bump(&sh.stats.tcpo_open_ok);
                Stats::bump(&sh.stats.tcpo_active);
                log_debug!("tcp offload: {src} -> {dst} open");
                let aborted = forward_reg(lan, wan, sh.clone(), Some(ctx.reg.clone()));
                Stats::sub(&sh.stats.tcpo_active, 1);
                log_debug!("tcp offload: {src} -> {dst} {}", if aborted { "reset" } else { "closed" });
            }
            Err(e) => {
                log_debug!("tcp offload: {src} -> {dst}: {e}");
                Stats::bump(&sh.stats.tcpo_open_fail);
                reset(lan); // never pass the LAN host a clean EOF on failure
            }
        }
    }

    /// Stream mode: hand an intercepted connection to the stream layer.
    fn stream_conn(sh: &Shared, st: &Streams, lan: TcpStream) {
        let src = match lan.peer_addr() {
            Ok(SocketAddr::V4(a)) => a,
            _ => SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0),
        };
        let dst = match original_dst(&lan) {
            // a connection made to the listener itself has no NAT mapping
            Ok(d) if lan.local_addr().ok() != Some(SocketAddr::V4(d)) => d,
            r => {
                log_debug!("tcp offload: {src}: no original destination ({:?})", r.err());
                Stats::bump(&sh.stats.tcpo_open_fail);
                reset(lan);
                return;
            }
        };
        sh.note_offloaded_tcp(*src.ip(), *dst.ip());
        tune_endpoint(&lan);
        st.open(lan, src, dst);
    }

    /// Connect the long haul through the tunnel and ask the server for
    /// `dst`. Ok only once the server has connected the destination. Every
    /// failure path resets the long-haul socket, never FINs it.
    fn open_long_haul(c: &Config, notsent: usize, src: SocketAddrV4, dst: SocketAddrV4) -> io::Result<TcpStream> {
        let peer = match c.tcp_offload_peer {
            Some(SocketAddr::V4(p)) => p,
            _ => return Err(io::Error::new(io::ErrorKind::InvalidInput, "tcp_offload_peer: IPv4 only")),
        };
        let fd = tcp_socket()?;
        let raw = fd.as_raw_fd();
        // before connect(): the SYN fixes the window scale
        set_bufs(raw, c.tcp_offload_buf);
        set_int(raw, libc::IPPROTO_TCP, libc::TCP_NODELAY, 1)?;
        set_cc(raw, &c.tcp_offload_cc);
        set_notsent(raw, notsent);
        set_keepalive(raw)?;
        // the long haul must ride the tunnel, never the default route
        set_bytes(raw, libc::SOL_SOCKET, libc::SO_BINDTODEVICE, c.tun_name.as_bytes())
            .map_err(|e| ctx(e, format!("SO_BINDTODEVICE({})", c.tun_name)))?;
        connect_timeout(raw, peer, Duration::from_millis(c.tcp_offload_connect_ms)).map_err(|e| ctx(e, format!("connect {peer}")))?;
        let s = TcpStream::from(fd);
        let handshake = || -> io::Result<()> {
            let mut nonce = [0u8; 8];
            os_random(&mut nonce);
            (&s).write_all(&Hdr { dst, src, nonce }.encode(&c.key))?;
            // the LAN side's first bytes wait in its kernel buffer meanwhile
            s.set_read_timeout(Some(Duration::from_millis(c.tcp_offload_connect_ms + 5000)))?;
            let mut st = [0u8; 1];
            (&s).read_exact(&mut st).map_err(|e| ctx(e, "status"))?;
            if st[0] != ST_OK {
                return Err(io::Error::new(io::ErrorKind::Other, format!("server status {}", st[0])));
            }
            Ok(())
        };
        match handshake() {
            Ok(()) => Ok(s),
            Err(e) => {
                reset(s);
                Err(e)
            }
        }
    }

    fn server_conn(ctx: &Arc<Ctx>, wan: TcpStream, from: SocketAddr) {
        let sh = &ctx.sh;
        let c = &sh.cfg;
        let mut b = [0u8; HDR_LEN];
        let hdr = wan
            .set_read_timeout(Some(HDR_TIMEOUT))
            .and_then(|_| (&wan).read_exact(&mut b))
            .map_err(|e| e.to_string())
            .and_then(|_| Hdr::decode(&b, &c.key).map_err(String::from));
        let hdr = match hdr {
            Ok(h) => h,
            Err(e) => {
                log_debug!("tcp offload: {from}: header: {e}");
                Stats::bump(&sh.stats.tcpo_open_fail);
                let _ = (&wan).write(&[ST_BAD_HDR]);
                return;
            }
        };
        // Refuse destinations the policy forbids (loopback, link-local
        // metadata, the server's own addresses, reserved ranges)
        if ctx.acl.denied(*hdr.dst.ip()) {
            log_debug!("tcp offload: {} -> {} denied by policy", hdr.src, hdr.dst);
            Stats::bump(&sh.stats.tcpo_open_fail);
            let _ = (&wan).write(&[ST_DENY]);
            return;
        }
        // the long haul's sending half on this end carries the downloads
        let _ = wan.set_nodelay(true);
        set_cc(wan.as_raw_fd(), &c.tcp_offload_cc);
        set_notsent(wan.as_raw_fd(), ctx.notsent);
        let _ = set_keepalive(wan.as_raw_fd());
        let to = Duration::from_millis(c.tcp_offload_connect_ms);
        let dst = match TcpStream::connect_timeout(&SocketAddr::V4(hdr.dst), to) {
            Ok(s) => s,
            Err(e) => {
                let st = if e.kind() == io::ErrorKind::ConnectionRefused { ST_REFUSED } else { ST_UNREACH };
                log_debug!("tcp offload: {} -> {}: {e}", hdr.src, hdr.dst);
                Stats::bump(&sh.stats.tcpo_open_fail);
                let _ = (&wan).write(&[st]);
                return;
            }
        };
        tune_endpoint(&dst);
        if let Err(e) = (&wan).write_all(&[ST_OK]) {
            log_debug!("tcp offload: {} -> {}: status: {e}", hdr.src, hdr.dst);
            Stats::bump(&sh.stats.tcpo_open_fail);
            reset(dst); // the destination gets a reset, not a clean EOF
            return;
        }
        Stats::bump(&sh.stats.tcpo_open_ok);
        Stats::bump(&sh.stats.tcpo_active);
        log_debug!("tcp offload: {} -> {} open", hdr.src, hdr.dst);
        let aborted = forward_reg(wan, dst, sh.clone(), Some(ctx.reg.clone()));
        Stats::sub(&sh.stats.tcpo_active, 1);
        log_debug!("tcp offload: {} -> {} {}", hdr.src, hdr.dst, if aborted { "reset" } else { "closed" });
    }

    // ---------------------------------------------------------- iptables ---

    /// iptables call wall-clock limit: `-w` on 1.4.21 blocks forever
    /// while another holder has the xtables lock.
    const IPT_TIMEOUT: Duration = Duration::from_secs(10);

    /// Runs the iptables executable, with `-w` when it takes it.
    struct Ipt {
        bin: String,
        wait: bool,
    }

    impl Ipt {
        fn probe(bin: &str) -> Result<Ipt, String> {
            for wait in [true, false] {
                let ipt = Ipt { bin: bin.to_string(), wait };
                match ipt.run(&list_cmd()) {
                    Ok(_) => return Ok(ipt),
                    Err(e) if !wait => return Err(e),
                    Err(_) => {}
                }
            }
            unreachable!()
        }

        /// True if `-m addrtype` loads (OpenWrt without iptables-mod-extra fails).
        fn has_addrtype(&self) -> bool {
            self.run(&args(&["-m", "addrtype", "--help"])).is_ok()
        }

        /// stdout on success, a readable error otherwise. Each call is bounded
        /// by IPT_TIMEOUT.
        fn run(&self, a: &[String]) -> Result<String, String> {
            run_timed(&self.bin, self.wait, a, IPT_TIMEOUT)
        }
    }

    /// Owns the client's rules: install, the periodic check, removal.
    struct Keeper {
        ipt: Ipt,
        rules: Mutex<Rules>, // local addresses may change in the addrtype fallback
        lst: Arc<Listener>,  // rebuilt when the LAN ifindex changes
        tun: String,
        removed: Mutex<bool>, // set by cleanup(): never install again
        sh: Arc<Shared>,
    }

    impl Keeper {
        fn install(&self) -> Result<(), String> {
            let nat = self.ipt.run(&list_cmd())?;
            let filt = self.ipt.run(&list_cmd_filter())?;
            let cmds = {
                let mut r = self.rules.lock().unwrap();
                // Per-IP fallback: refresh the local addresses each install
                if !r.addrtype {
                    r.local = all_local_ipv4();
                }
                r.install_cmds(&nat, &filt)
            };
            for cmd in cmds {
                if let Err(e) = self.ipt.run(&cmd) {
                    if !tolerated(&cmd) {
                        return Err(e);
                    }
                }
            }
            Ok(())
        }

        /// Best effort; also rolls back a partial install.
        fn remove(&self) {
            let nat = self.ipt.run(&list_cmd()).unwrap_or_default();
            let filt = self.ipt.run(&list_cmd_filter()).unwrap_or_default();
            for cmd in cleanup_cmds(&nat, &filt) {
                let _ = self.ipt.run(&cmd);
            }
        }

        /// True if both jumps are still in place.
        fn present(&self) -> bool {
            let cmds = self.rules.lock().unwrap().check_cmds();
            cmds.iter().all(|c| self.ipt.run(c).is_ok())
        }

        /// Addresses the fallback RETURN rules should cover right now; empty
        /// when addrtype is in use (then the fallback is irrelevant).
        fn local_changed(&self) -> bool {
            let r = self.rules.lock().unwrap();
            !r.addrtype && r.local != all_local_ipv4()
        }

        fn cleanup(&self) {
            // bounded wait: the panic hook may run on the watcher itself
            let t0 = Instant::now();
            let mut guard = loop {
                match self.removed.try_lock() {
                    Ok(g) => break Some(g),
                    Err(TryLockError::Poisoned(p)) => break Some(p.into_inner()),
                    Err(TryLockError::WouldBlock) if t0.elapsed() < Duration::from_secs(3) => {
                        std::thread::sleep(Duration::from_millis(10))
                    }
                    Err(TryLockError::WouldBlock) => break None,
                }
            };
            let do_remove = match guard.as_mut() {
                Some(g) if **g => false,
                Some(g) => {
                    **g = true;
                    true
                }
                None => true, // lock contended past the deadline: remove anyway
            };
            drop(guard); // never hold the lock across remove()/logging
            if do_remove {
                self.remove();
                Stats::set(&self.sh.stats.tcpo_rules, 0);
                log_info!("tcp offload: iptables rules removed");
            }
        }

        /// A firewall reload may flush the tables and a bridge rebuild may
        /// move the LAN ifindex: every RULE_CHECK, rebuild the listener if
        /// the ifindex changed, refresh the per-IP fallback if the
        /// router's addresses changed, and reinstall the rules if a jump
        /// is gone. Logs happen outside the `removed` lock.
        fn watch(&self) {
            loop {
                std::thread::sleep(RULE_CHECK);
                {
                    let removed = match self.removed.lock() {
                        Ok(g) => g,
                        Err(p) => p.into_inner(),
                    };
                    if *removed {
                        return;
                    }
                }
                match self.lst.maybe_rebuild() {
                    Ok(true) => log_warn!("tcp offload: LAN ifindex changed; listener rebuilt"),
                    Ok(false) => {}
                    Err(e) => log_warn!("tcp offload: rebuilding the LAN listener: {e}"),
                }
                let need = !self.present() || self.local_changed();
                if !need {
                    Stats::set(&self.sh.stats.tcpo_rules, 1);
                    continue;
                }
                Stats::set(&self.sh.stats.tcpo_rules, 0);
                match self.install() {
                    Ok(()) => {
                        Stats::set(&self.sh.stats.tcpo_rules, 1);
                        Stats::bump(&self.sh.stats.tcpo_rules_fix);
                        log_warn!("tcp offload: rules were gone or stale; reinstalled");
                    }
                    Err(e) => {
                        self.remove();
                        log_warn!("tcp offload: reinstalling rules: {e}");
                    }
                }
            }
        }
    }

    /// The accept listener, rebuildable so a LAN bridge that is torn down and
    /// recreated (new ifindex) does not leave us bound to a dead device.
    struct Listener {
        inner: Mutex<TcpListener>,
        addr: SocketAddrV4,
        dev: String,
        bufs: Option<usize>,
        track: bool, // client: follow the LAN ifindex; server (tun): fixed
        ifindex: std::sync::atomic::AtomicU32,
    }

    impl Listener {
        fn bind(addr: SocketAddrV4, dev: &str, bufs: Option<usize>, track: bool) -> io::Result<Arc<Listener>> {
            let l = super::retry_in_use(|| listen(addr, dev, bufs), Duration::from_secs(10))?;
            l.set_nonblocking(true)?;
            let idx = if track { nametoindex(dev) } else { 0 };
            Ok(Arc::new(Listener {
                inner: Mutex::new(l),
                addr,
                dev: dev.to_string(),
                bufs,
                track,
                ifindex: std::sync::atomic::AtomicU32::new(idx),
            }))
        }

        /// Poll the current listener briefly, then accept one connection.
        /// `Ok(None)` on a timeout or a benign race with a rebuild.
        fn accept(&self) -> io::Result<Option<(TcpStream, SocketAddr)>> {
            let fd = self.inner.lock().unwrap().as_raw_fd();
            let mut p = libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
            let r = unsafe { libc::poll(&mut p, 1, 500) };
            if r <= 0 {
                return Ok(None); // timeout, EINTR
            }
            match self.inner.lock().unwrap().accept() {
                Ok(x) => Ok(Some(x)),
                Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted) => Ok(None),
                Err(e) => Err(e),
            }
        }

        /// Rebuild if the tracked device's ifindex changed; returns whether
        /// it did.
        fn maybe_rebuild(&self) -> io::Result<bool> {
            if !self.track {
                return Ok(false);
            }
            let cur = nametoindex(&self.dev);
            if cur == 0 || cur == self.ifindex.load(Relaxed) {
                return Ok(false);
            }
            let l = listen(self.addr, &self.dev, self.bufs)?;
            l.set_nonblocking(true)?;
            *self.inner.lock().unwrap() = l;
            self.ifindex.store(cur, Relaxed);
            Ok(true)
        }
    }

    fn nametoindex(dev: &str) -> u32 {
        match std::ffi::CString::new(dev) {
            Ok(c) => unsafe { libc::if_nametoindex(c.as_ptr()) },
            Err(_) => 0,
        }
    }

    // ----------------------------------------------------------- sockets ---

    fn ctx(e: io::Error, what: impl std::fmt::Display) -> io::Error {
        io::Error::new(e.kind(), format!("{what}: {e}"))
    }

    fn other(e: String) -> io::Error {
        io::Error::new(io::ErrorKind::Other, e)
    }

    fn tcp_socket() -> io::Result<OwnedFd> {
        let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }

    fn set_bytes(fd: RawFd, level: libc::c_int, opt: libc::c_int, v: &[u8]) -> io::Result<()> {
        let r = unsafe { libc::setsockopt(fd, level, opt, v.as_ptr() as *const libc::c_void, v.len() as libc::socklen_t) };
        if r < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn set_int(fd: RawFd, level: libc::c_int, opt: libc::c_int, v: libc::c_int) -> io::Result<()> {
        set_bytes(fd, level, opt, &v.to_ne_bytes())
    }

    /// SO_{SND,RCV}BUFFORCE (beyond net.core.[rw]mem_max, needs
    /// CAP_NET_ADMIN), else the plain options (capped by those sysctls).
    fn set_bufs(fd: RawFd, n: usize) {
        let n = n as libc::c_int;
        for (force, plain) in [(libc::SO_SNDBUFFORCE, libc::SO_SNDBUF), (libc::SO_RCVBUFFORCE, libc::SO_RCVBUF)] {
            if let Err(e) = set_int(fd, libc::SOL_SOCKET, force, n) {
                if !BUF_WARNED.swap(true, Relaxed) {
                    log_warn!("tcp offload: SO_SNDBUFFORCE/SO_RCVBUFFORCE: {e}; plain SO_SNDBUF/SO_RCVBUF instead");
                }
                let _ = set_int(fd, libc::SOL_SOCKET, plain, n);
            }
        }
    }

    fn set_cc(fd: RawFd, cc: &str) {
        if cc.is_empty() {
            return;
        }
        if let Err(e) = set_bytes(fd, libc::IPPROTO_TCP, libc::TCP_CONGESTION, cc.as_bytes()) {
            if !CC_WARNED.swap(true, Relaxed) {
                log_warn!("tcp offload: TCP_CONGESTION {cc}: {e}; the system default stays");
            }
        }
    }

    fn set_keepalive(fd: RawFd) -> io::Result<()> {
        set_int(fd, libc::SOL_SOCKET, libc::SO_KEEPALIVE, 1)?;
        set_int(fd, libc::IPPROTO_TCP, libc::TCP_KEEPIDLE, 60)?;
        set_int(fd, libc::IPPROTO_TCP, libc::TCP_KEEPINTVL, 10)?;
        set_int(fd, libc::IPPROTO_TCP, libc::TCP_KEEPCNT, 6)
    }

    /// Cap the long haul's not-yet-sent queue: without it a burst of
    /// connections can leave hundreds of MB queued in the router's socket
    /// buffers. Linux 3.12+; a quiet no-op on older kernels (e.g. 3.10).
    static NOTSENT_WARNED: AtomicBool = AtomicBool::new(false);
    fn set_notsent(fd: RawFd, n: usize) {
        if n == 0 {
            return;
        }
        if let Err(e) = set_int(fd, libc::IPPROTO_TCP, libc::TCP_NOTSENT_LOWAT, n as libc::c_int) {
            if !NOTSENT_WARNED.swap(true, Relaxed) {
                log_warn!("tcp offload: TCP_NOTSENT_LOWAT: {e}; leaving the default");
            }
        }
    }

    /// Raise RLIMIT_NOFILE toward the hard limit and return the soft and
    /// hard values plus the connection cap the limit actually allows (`per`
    /// fds per connection).
    fn raise_nofile(want_fds: usize, max: usize, per: usize) -> (u64, u64, usize) {
        let mut rl = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
        if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut rl) } != 0 {
            log_warn!("tcp offload: getrlimit(NOFILE): {}", io::Error::last_os_error());
            return (0, 0, max);
        }
        let hard = rl.rlim_max;
        let target = (want_fds as u64 + FD_HEADROOM as u64).min(hard).max(rl.rlim_cur);
        if target > rl.rlim_cur {
            let nl = libc::rlimit { rlim_cur: target, rlim_max: rl.rlim_max };
            if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &nl) } != 0 {
                log_warn!("tcp offload: setrlimit(NOFILE, {target}): {}", io::Error::last_os_error());
            } else {
                rl.rlim_cur = target;
            }
        }
        // what the soft limit allows, minus headroom, over the fds per pair
        let allowed = (rl.rlim_cur as usize).saturating_sub(FD_HEADROOM) / per.max(1);
        let eff = max.min(allowed.max(1));
        if eff < max {
            log_warn!("tcp offload: fd limit {} caps connections to {eff} (wanted {max})", rl.rlim_cur);
        }
        (rl.rlim_cur, hard, eff)
    }

    /// Every IPv4 address on this host, tun included: what `-m addrtype
    /// --dst-type LOCAL` matches, so the per-IP fallback covers the same set.
    fn all_local_ipv4() -> Vec<Ipv4Addr> {
        let (mut v, t) = local_ipv4("");
        v.extend(t);
        v
    }

    /// The host's IPv4 addresses, split into (non-tun, on the tun device).
    fn local_ipv4(tun: &str) -> (Vec<Ipv4Addr>, Vec<Ipv4Addr>) {
        let (mut other, mut on_tun) = (Vec::new(), Vec::new());
        let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
        if unsafe { libc::getifaddrs(&mut head) } != 0 {
            log_warn!("tcp offload: getifaddrs: {}", io::Error::last_os_error());
            return (other, on_tun);
        }
        let mut cur = head;
        while !cur.is_null() {
            let ifa = unsafe { &*cur };
            cur = ifa.ifa_next;
            if ifa.ifa_addr.is_null() {
                continue;
            }
            let sa = unsafe { &*ifa.ifa_addr };
            if sa.sa_family != libc::AF_INET as libc::sa_family_t {
                continue;
            }
            let sin = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in) };
            let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
            let name = unsafe { std::ffi::CStr::from_ptr(ifa.ifa_name) }.to_string_lossy();
            if name == tun {
                on_tun.push(ip);
            } else {
                other.push(ip);
            }
        }
        unsafe { libc::freeifaddrs(head) };
        (other, on_tun)
    }

    /// The LAN / destination side: no Nagle, keepalive, autotuned buffers.
    fn tune_endpoint(s: &TcpStream) {
        let _ = s.set_nodelay(true);
        let _ = set_keepalive(s.as_raw_fd());
    }

    fn sockaddr_in(a: SocketAddrV4) -> libc::sockaddr_in {
        let mut sa: libc::sockaddr_in = unsafe { std::mem::zeroed() };
        sa.sin_family = libc::AF_INET as libc::sa_family_t;
        sa.sin_port = a.port().to_be();
        sa.sin_addr = libc::in_addr { s_addr: u32::from(*a.ip()).to_be() };
        sa
    }

    fn listen(addr: SocketAddrV4, dev: &str, bufs: Option<usize>) -> io::Result<TcpListener> {
        let fd = tcp_socket()?;
        let raw = fd.as_raw_fd();
        set_int(raw, libc::SOL_SOCKET, libc::SO_REUSEADDR, 1)?;
        if let Some(n) = bufs {
            set_bufs(raw, n);
        }
        set_bytes(raw, libc::SOL_SOCKET, libc::SO_BINDTODEVICE, dev.as_bytes()).map_err(|e| ctx(e, format!("SO_BINDTODEVICE({dev})")))?;
        let sa = sockaddr_in(addr);
        unsafe {
            if libc::bind(raw, &sa as *const _ as *const libc::sockaddr, SA_LEN) < 0 || libc::listen(raw, 1024) < 0 {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(TcpListener::from(fd))
    }

    fn original_dst(s: &TcpStream) -> io::Result<SocketAddrV4> {
        let mut sa: libc::sockaddr_in = unsafe { std::mem::zeroed() };
        let mut len = SA_LEN;
        let r = unsafe {
            libc::getsockopt(s.as_raw_fd(), libc::SOL_IP, libc::SO_ORIGINAL_DST, &mut sa as *mut _ as *mut libc::c_void, &mut len)
        };
        if r < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(SocketAddrV4::new(Ipv4Addr::from(u32::from_be(sa.sin_addr.s_addr)), u16::from_be(sa.sin_port)))
    }

    /// Non-blocking connect + poll; the socket is blocking again on success.
    fn connect_timeout(fd: RawFd, to: SocketAddrV4, t: Duration) -> io::Result<()> {
        let sa = sockaddr_in(to);
        unsafe {
            let fl = libc::fcntl(fd, libc::F_GETFL);
            if fl < 0 || libc::fcntl(fd, libc::F_SETFL, fl | libc::O_NONBLOCK) < 0 {
                return Err(io::Error::last_os_error());
            }
            if libc::connect(fd, &sa as *const _ as *const libc::sockaddr, SA_LEN) < 0 {
                let e = io::Error::last_os_error();
                if e.raw_os_error() != Some(libc::EINPROGRESS) {
                    return Err(e);
                }
                let deadline = Instant::now() + t;
                loop {
                    let left = deadline.saturating_duration_since(Instant::now());
                    if left.is_zero() {
                        return Err(io::ErrorKind::TimedOut.into());
                    }
                    let mut p = libc::pollfd { fd, events: libc::POLLOUT, revents: 0 };
                    let ms = (left.as_millis().min(i32::MAX as u128) as libc::c_int).max(1);
                    let n = libc::poll(&mut p, 1, ms);
                    if n > 0 {
                        break;
                    }
                    if n < 0 {
                        let e = io::Error::last_os_error();
                        if e.kind() != io::ErrorKind::Interrupted {
                            return Err(e);
                        }
                    }
                }
                let mut err: libc::c_int = 0;
                let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
                if libc::getsockopt(fd, libc::SOL_SOCKET, libc::SO_ERROR, &mut err as *mut _ as *mut libc::c_void, &mut len) < 0 {
                    return Err(io::Error::last_os_error());
                }
                if err != 0 {
                    return Err(io::Error::from_raw_os_error(err));
                }
            }
            if libc::fcntl(fd, libc::F_SETFL, fl) < 0 {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::util::Rng;
    use std::net::TcpListener;
    use std::thread::{self, JoinHandle};
    use std::time::Instant;

    const KEY: [u8; 16] = [7; 16];

    #[test]
    fn a_listener_waits_for_the_old_one_to_close() {
        // the old process still listens (removing its iptables rules) when
        // the new one starts: the bind waits for the port, not exits
        let old = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = old.local_addr().unwrap().port();
        let t0 = Instant::now();
        let h = thread::spawn(move || {
            thread::sleep(Duration::from_millis(500));
            drop(old);
        });
        let l = retry_in_use(|| TcpListener::bind(("127.0.0.1", port)), Duration::from_secs(5)).expect("bound once the old listener closed");
        assert!(t0.elapsed() >= Duration::from_millis(400));
        h.join().unwrap();
        drop(l);
        // other errors and a port that stays taken still fail
        let held = TcpListener::bind("127.0.0.1:0").unwrap();
        let p2 = held.local_addr().unwrap().port();
        let t0 = Instant::now();
        let e = retry_in_use(|| TcpListener::bind(("127.0.0.1", p2)), Duration::from_millis(600)).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::AddrInUse);
        assert!(t0.elapsed() < Duration::from_secs(2));
        let e = retry_in_use(|| TcpListener::bind(("256.0.0.1", 1)), Duration::from_secs(5)).unwrap_err();
        assert_ne!(e.kind(), io::ErrorKind::AddrInUse);
    }

    fn hdr() -> Hdr {
        Hdr { dst: "10.90.0.1:9495".parse().unwrap(), src: "192.168.1.20:51000".parse().unwrap(), nonce: [1, 2, 3, 4, 5, 6, 7, 8] }
    }

    #[test]
    fn header_roundtrip_and_tamper() {
        let h = hdr();
        let b = h.encode(&KEY);
        assert_eq!(&b[0..4], b"MPTO");
        assert_eq!((b[4], b[5]), (1, 4));
        assert_eq!(&b[6..8], &9495u16.to_be_bytes());
        assert_eq!(&b[8..12], &[10, 90, 0, 1]);
        assert_eq!(&b[12..16], &[192, 168, 1, 20]);
        assert_eq!(&b[16..18], &51000u16.to_be_bytes());
        assert_eq!(&b[18..26], &h.nonce);
        assert_eq!(u64::from_be_bytes(b[26..34].try_into().unwrap()), siphash24(&KEY, &b[..26]));
        assert_eq!(Hdr::decode(&b, &KEY), Ok(h));
        // any changed byte is rejected; past the fixed fields it is the MAC
        for i in 0..HDR_LEN {
            let mut t = b;
            t[i] ^= 0x01;
            let r = Hdr::decode(&t, &KEY);
            assert!(r.is_err(), "byte {i}");
            if i >= 6 {
                assert_eq!(r, Err("bad MAC"), "byte {i}");
            }
        }
        let mut k2 = KEY;
        k2[15] ^= 0x80;
        assert_eq!(Hdr::decode(&b, &k2), Err("bad MAC"));
    }

    #[test]
    fn header_rejects_bad_fields() {
        // wrong fields under a valid MAC: the field checks reject on their own
        let remac = |mut b: [u8; HDR_LEN]| {
            let t = siphash24(&KEY, &b[..26]);
            b[26..34].copy_from_slice(&t.to_be_bytes());
            b
        };
        let b = hdr().encode(&KEY);
        let mut m = b;
        m[0] = b'X';
        assert_eq!(Hdr::decode(&remac(m), &KEY), Err("bad magic"));
        let mut v = b;
        v[4] = 2;
        assert_eq!(Hdr::decode(&remac(v), &KEY), Err("bad version"));
        let mut f = b;
        f[5] = 6;
        assert_eq!(Hdr::decode(&remac(f), &KEY), Err("bad address family"));
    }

    fn rules() -> Rules {
        Rules {
            lan: "br-lan".into(),
            dst: vec![Cidr::parse("10.90.0.0/24").unwrap(), Cidr::parse("172.16.0.0/12").unwrap()],
            exclude: vec![Cidr::parse("10.90.0.5").unwrap(), Cidr::parse("10.90.0.128/25").unwrap()],
            skip_ports: vec![22, 23, 53],
            port: 9480,
            addrtype: true,
            local: Vec::new(),
        }
    }

    fn lines(v: &[Vec<String>]) -> Vec<String> {
        v.iter().map(|c| c.join(" ")).collect()
    }

    #[test]
    fn iptables_install_check_cleanup() {
        let clean = "-P PREROUTING ACCEPT\n";
        let cleanf = "-P INPUT ACCEPT\n";
        assert_eq!(list_cmd().join(" "), "-t nat -S PREROUTING");
        assert_eq!(list_cmd_filter().join(" "), "-t filter -S INPUT");
        assert_eq!(
            lines(&rules().install_cmds(clean, cleanf)),
            [
                "-t nat -N MPF_TCPO",
                "-t nat -F MPF_TCPO",
                "-t nat -A MPF_TCPO -m addrtype --dst-type LOCAL -j RETURN",
                "-t nat -A MPF_TCPO -d 10.90.0.5/32 -j RETURN",
                "-t nat -A MPF_TCPO -d 10.90.0.128/25 -j RETURN",
                "-t nat -A MPF_TCPO -p tcp --dport 22 -j RETURN",
                "-t nat -A MPF_TCPO -p tcp --dport 23 -j RETURN",
                "-t nat -A MPF_TCPO -p tcp --dport 53 -j RETURN",
                "-t nat -A MPF_TCPO -p tcp -d 10.90.0.0/24 -j REDIRECT --to-ports 9480",
                "-t nat -A MPF_TCPO -p tcp -d 172.16.0.0/12 -j REDIRECT --to-ports 9480",
                "-t nat -I PREROUTING 1 -i br-lan -p tcp -j MPF_TCPO",
                "-t filter -N MPF_TCPO_IN",
                "-t filter -F MPF_TCPO_IN",
                "-t filter -A MPF_TCPO_IN -i br-lan -p tcp --dport 9480 -j ACCEPT",
                "-t filter -I INPUT 1 -j MPF_TCPO_IN",
            ]
        );
        assert_eq!(
            lines(&rules().check_cmds()),
            ["-t nat -C PREROUTING -i br-lan -p tcp -j MPF_TCPO", "-t filter -C INPUT -j MPF_TCPO_IN"]
        );
        assert_eq!(
            lines(&cleanup_cmds(clean, cleanf)),
            ["-t nat -F MPF_TCPO", "-t nat -X MPF_TCPO", "-t filter -F MPF_TCPO_IN", "-t filter -X MPF_TCPO_IN"]
        );
        // only -N (chain exists) and -D (already gone) may fail
        assert!(rules().install_cmds(clean, cleanf).iter().filter(|c| tolerated(c)).count() == 2);
    }

    #[test]
    fn iptables_addrtype_fallback_per_ip() {
        // Without -m addrtype, one RETURN per local address
        let mut r = rules();
        r.addrtype = false;
        r.local = vec![Ipv4Addr::new(192, 168, 1, 1), Ipv4Addr::new(10, 0, 0, 1)];
        let got = lines(&r.install_cmds("-P PREROUTING ACCEPT\n", "-P INPUT ACCEPT\n"));
        assert!(!got.iter().any(|l| l.contains("addrtype")), "no addrtype match in fallback");
        assert!(got.contains(&"-t nat -A MPF_TCPO -d 192.168.1.1/32 -j RETURN".to_string()));
        assert!(got.contains(&"-t nat -A MPF_TCPO -d 10.0.0.1/32 -j RETURN".to_string()));
    }

    #[test]
    fn iptables_stale_jumps_only_ours() {
        let nat = "-P PREROUTING ACCEPT\n\
            -A PREROUTING -i br-lan -p tcp -j MPF_TCPO\n\
            -A PREROUTING -m addrtype --dst-type LOCAL -j DOCKER\n\
            -A PREROUTING -i eth1 -p tcp -j MPF_TCPO\n\
            -A PREROUTING -p tcp -j MPF_TCPO_OLD\n\
            -A PREROUTING -i br-lan -p tcp -m comment --comment \"to -j MPF_TCPO\" -j REDIRECT --to-ports 1\n\
            -A PREROUTING -i br-lan -p tcp -m comment --comment \"mpf \\\"offload\\\"\" -j MPF_TCPO\n\
            -A MPF_TCPO -m addrtype --dst-type LOCAL -j RETURN\n";
        let filt = "-P INPUT ACCEPT\n\
            -A INPUT -j MPF_TCPO_IN\n\
            -A INPUT -p tcp -j fw3\n";
        let del = cleanup_cmds(nat, filt);
        // 2 nat jumps + 1 nat comment jump + 1 filter jump + 4 flush/delete
        assert_eq!(del.len(), 8);
        assert_eq!(del[0].join(" "), "-t nat -D PREROUTING -i br-lan -p tcp -j MPF_TCPO");
        assert_eq!(del[1].join(" "), "-t nat -D PREROUTING -i eth1 -p tcp -j MPF_TCPO");
        let quoted: Vec<&str> = del[2].iter().map(String::as_str).collect();
        assert_eq!(
            quoted,
            ["-t", "nat", "-D", "PREROUTING", "-i", "br-lan", "-p", "tcp", "-m", "comment", "--comment", "mpf \"offload\"", "-j", "MPF_TCPO"]
        );
        assert_eq!(del[3].join(" "), "-t filter -D INPUT -j MPF_TCPO_IN");
        assert_eq!(
            lines(&del[4..]),
            ["-t nat -F MPF_TCPO", "-t nat -X MPF_TCPO", "-t filter -F MPF_TCPO_IN", "-t filter -X MPF_TCPO_IN"]
        );
        // an install first removes the same stale jumps, then rebuilds
        let inst = rules().install_cmds(nat, filt);
        assert_eq!(inst[..4], del[..4]);
        assert_eq!(inst[4].join(" "), "-t nat -N MPF_TCPO");
        assert_eq!(inst.last().unwrap().join(" "), "-t filter -I INPUT 1 -j MPF_TCPO_IN");
    }

    #[test]
    fn run_timed_kills_a_stuck_command() {
        // A command that outlives the timeout is killed and reported, not
        // waited on forever. `sleep 10` with a 300 ms budget returns promptly.
        let t0 = Instant::now();
        let r = run_timed("/bin/sh", false, &["-c".into(), "sleep 10".into()], Duration::from_millis(300));
        assert!(t0.elapsed() < Duration::from_secs(3), "did not time out promptly");
        let e = r.unwrap_err();
        assert!(e.contains("timed out"), "{e}");
        // a quick command still succeeds and returns its stdout
        let ok = run_timed("/bin/sh", false, &["-c".into(), "printf hello".into()], Duration::from_secs(5)).unwrap();
        assert_eq!(ok, "hello");
        // a failing command surfaces its stderr
        let err = run_timed("/bin/sh", false, &["-c".into(), "echo boom >&2; exit 3".into()], Duration::from_secs(5)).unwrap_err();
        assert!(err.contains("boom"), "{err}");
    }

    #[test]
    fn acl_denies_reserved_and_local() {
        let acl = Acl {
            allow: vec![Cidr::parse("10.20.0.0/16").unwrap()],
            tun: vec![Ipv4Addr::new(10, 90, 0, 1)],
            local: vec![Ipv4Addr::new(10, 0, 2, 1), Ipv4Addr::new(192, 168, 0, 2)],
        };
        // reserved ranges
        for ip in ["0.0.0.1", "127.0.0.1", "169.254.169.254", "224.0.0.1", "240.0.0.1"] {
            assert!(acl.denied(ip.parse().unwrap()), "{ip} must be denied");
        }
        // the server's own non-tun addresses
        assert!(acl.denied("10.0.2.1".parse().unwrap()));
        assert!(acl.denied("192.168.0.2".parse().unwrap()));
        // tun address and ordinary destinations pass
        assert!(!acl.denied("10.90.0.1".parse().unwrap()));
        assert!(!acl.denied("10.0.2.2".parse().unwrap()));
        assert!(!acl.denied("8.8.8.8".parse().unwrap()));
        // the allow-list overrides a deny (even a reserved one)
        let acl2 = Acl { allow: vec![Cidr::parse("127.0.0.1/32").unwrap()], tun: vec![], local: vec![] };
        assert!(!acl2.denied("127.0.0.1".parse().unwrap()));
        assert!(acl2.denied("127.0.0.2".parse().unwrap()));
    }

    // forwarding: client <-> [a  forward  b] <-> server, on loopback

    fn set_buf(fd: i32, opt: libc::c_int, n: libc::c_int) {
        let r = unsafe {
            libc::setsockopt(fd, libc::SOL_SOCKET, opt, &n as *const _ as *const libc::c_void, std::mem::size_of::<libc::c_int>() as libc::socklen_t)
        };
        assert_eq!(r, 0);
    }

    /// Connected loopback pair; `rcvbuf` sizes the accepted side's receive
    /// buffer (set on the listener, so the SYN-ACK window follows it).
    fn tcp_pair_buf(rcvbuf: Option<libc::c_int>) -> (TcpStream, TcpStream) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        if let Some(n) = rcvbuf {
            set_buf(l.as_raw_fd(), libc::SO_RCVBUF, n);
        }
        let c = TcpStream::connect(l.local_addr().unwrap()).unwrap();
        let (s, _) = l.accept().unwrap();
        (c, s)
    }

    fn tcp_pair() -> (TcpStream, TcpStream) {
        tcp_pair_buf(None)
    }

    fn rig() -> (TcpStream, TcpStream, Arc<Stats>, JoinHandle<bool>) {
        let (client, a) = tcp_pair();
        let (b, server) = tcp_pair();
        let st = Arc::new(Stats::default());
        let s2 = st.clone();
        (client, server, st, thread::spawn(move || forward(a, b, s2)))
    }

    fn random(n: usize, seed: u64) -> Vec<u8> {
        let mut r = Rng::new(seed);
        (0..n).map(|_| r.next_u64() as u8).collect()
    }

    /// Send `data` then half-close, on a dup of the socket (the original
    /// stays open for reading).
    fn sender(s: &TcpStream, data: Vec<u8>) -> JoinHandle<()> {
        let s = s.try_clone().unwrap();
        thread::spawn(move || {
            (&s).write_all(&data).unwrap();
            s.shutdown(Shutdown::Write).unwrap();
        })
    }

    fn receiver(s: TcpStream) -> JoinHandle<Vec<u8>> {
        thread::spawn(move || {
            let mut v = Vec::new();
            (&s).read_to_end(&mut v).unwrap();
            v
        })
    }

    #[test]
    fn forward_8mb_each_way() {
        let (client, server, st, fw) = rig();
        let (up, down) = (random(8 << 20, 1), random(8 << 20, 2));
        let w1 = sender(&client, up.clone());
        let w2 = sender(&server, down.clone());
        let (r1, r2) = (receiver(server), receiver(client));
        assert!(r1.join().unwrap() == up, "upload differs");
        assert!(r2.join().unwrap() == down, "download differs");
        w1.join().unwrap();
        w2.join().unwrap();
        assert!(!fw.join().unwrap(), "pair was reset");
        assert_eq!(Stats::get(&st.tcpo_up_bytes), 8 << 20);
        assert_eq!(Stats::get(&st.tcpo_down_bytes), 8 << 20);
        assert_eq!(Stats::get(&st.tcpo_reset), 0);
    }

    #[test]
    fn forward_half_close_keeps_other_direction() {
        let (client, server, st, fw) = rig();
        let (up, down) = (random(1 << 20, 3), random(4 << 20, 4));
        let w1 = sender(&client, up.clone());
        // the server sees the whole upload and its EOF before sending anything
        let mut got = Vec::new();
        (&server).read_to_end(&mut got).unwrap();
        assert!(got == up, "upload differs");
        w1.join().unwrap();
        let w2 = sender(&server, down.clone());
        let mut got = Vec::new();
        (&client).read_to_end(&mut got).unwrap();
        assert!(got == down, "download after half-close differs");
        w2.join().unwrap();
        assert!(!fw.join().unwrap(), "pair was reset");
        assert_eq!(Stats::get(&st.tcpo_up_bytes), 1 << 20);
        assert_eq!(Stats::get(&st.tcpo_down_bytes), 4 << 20);
    }

    /// Read `s` until it fails; it must fail with a reset (not EOF) by `by`.
    fn expect_reset(s: &TcpStream, by: Instant) {
        // macOS refuses socket options (EINVAL) once the reset has landed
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
    fn forward_passes_reset_within_1s() {
        for from_client in [true, false] {
            let (client, server, st, fw) = rig();
            (&client).write_all(b"ping").unwrap();
            (&server).read_exact(&mut [0u8; 4]).unwrap();
            let (gone, other) = if from_client { (client, server) } else { (server, client) };
            let t0 = Instant::now();
            reset(gone);
            expect_reset(&other, t0 + Duration::from_secs(1));
            assert!(fw.join().unwrap(), "pair not reset");
            assert_eq!(Stats::get(&st.tcpo_reset), 1);
        }
    }

    #[test]
    fn forward_passes_reset_while_blocked_writing() {
        // The server reads nothing, so the forwarder sits in write(b) with
        // the rest of the upload queued in a; a reset of the client must make
        // it abort within 1 s all the same. a's receive buffer is large so
        // its window stays open and the client's RST is in window (a RST
        // sent into a zero window is dropped by TCP itself).
        let (client, a) = tcp_pair_buf(Some(4 << 20));
        let (b, server) = tcp_pair_buf(Some(64 << 10));
        set_buf(b.as_raw_fd(), libc::SO_SNDBUF, 64 << 10);
        let st = Arc::new(Stats::default());
        let s2 = st.clone();
        let fw = thread::spawn(move || forward(a, b, s2));
        (&client).write_all(&vec![0x5au8; 1 << 20]).unwrap();
        thread::sleep(Duration::from_millis(300));
        let fwd = Stats::get(&st.tcpo_up_bytes);
        assert!(fwd > 0 && fwd < 1 << 20, "forwarder not blocked ({fwd} bytes through)");
        let t0 = Instant::now();
        reset(client);
        while !fw.is_finished() {
            assert!(t0.elapsed() < Duration::from_secs(1), "the blocked forwarder missed the reset");
            thread::sleep(Duration::from_millis(10));
        }
        assert!(fw.join().unwrap(), "pair not reset");
        assert_eq!(Stats::get(&st.tcpo_reset), 1);
        expect_reset(&server, Instant::now() + Duration::from_secs(1));
    }
}
