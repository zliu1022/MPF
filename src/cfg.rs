// Configuration: hand-rolled key=value file + CLI overrides (no dependencies).
//
//   role=client|server
//   listen=0.0.0.0:9494            # server bind
//   peer=203.0.113.10:9494         # client: default peer for every link
//   link=eth0,weight=1             # interface name; optional src=, peer=
//   link=wlan0,weight=1
//   key=<32 hex chars>             # or key=plain:<passphrase> (default: plain:mpf)
//   tcp_offload=1                  # split TCP (src/offload.rs); off by default
//   tcp_offload_mode=stream        # long haul as our own byte stream (src/stream.rs)
//   quic_fallback=0                # client: let QUIC Initials to offloaded destinations through (src/quicfb.rs); on by default
//   udp_lost_pass=0                # UDP waits behind every hole again, as TCP does (lost holes only; tunnels always wait); on by default
//
// Any key can also be given on the CLI as --key=value (e.g. --flush-ms=4).

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use crate::siphash::derive_key;
use crate::util::parse_hex;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Client,
    Server,
}

/// How the long haul of an offloaded TCP connection is carried.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TcpoMode {
    /// one kernel TCP connection per offloaded connection, over the tun
    Kernel,
    /// stream records in DATA frames (src/stream.rs): no long-haul TCP
    Stream,
}

#[derive(Debug, Clone, PartialEq)]
pub struct LinkCfg {
    pub name: String,             // interface name (SO_BINDTODEVICE on Linux)
    pub src: Option<IpAddr>,      // optional source address
    pub peer: Option<SocketAddr>, // per-link peer override (sim uses this)
    pub weight: f64,              // accepted for conf compatibility; shares follow measured BDP
}

impl LinkCfg {
    fn parse(v: &str) -> Result<LinkCfg, String> {
        let mut it = v.split(',');
        let name = it.next().unwrap_or("").trim().to_string();
        if name.is_empty() {
            return Err("link needs a name".into());
        }
        let mut l = LinkCfg { name, src: None, peer: None, weight: 1.0 };
        for part in it {
            let (k, val) = part.split_once('=').ok_or_else(|| format!("bad link option `{part}`"))?;
            match k.trim() {
                "src" => l.src = Some(val.trim().parse().map_err(|e| format!("link src: {e}"))?),
                "peer" => l.peer = Some(val.trim().parse().map_err(|e| format!("link peer: {e}"))?),
                "weight" => l.weight = val.trim().parse().map_err(|e| format!("link weight: {e}"))?,
                o => return Err(format!("unknown link option `{o}`")),
            }
        }
        Ok(l)
    }
}

/// IPv4 network `a.b.c.d/n` (no `/n` = /32). Host bits are masked off, as
/// iptables does, so the rule text is canonical.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cidr {
    pub addr: Ipv4Addr,
    pub len: u8,
}

impl Cidr {
    pub fn parse(v: &str) -> Result<Cidr, String> {
        let v = v.trim();
        let (a, n) = match v.split_once('/') {
            Some((a, n)) => {
                // digits only: u8::from_str would also take "+8"
                if n.is_empty() || n.len() > 2 || !n.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(format!("bad prefix length in `{v}`"));
                }
                (a, n.parse::<u8>().map_err(|e| format!("`{v}`: {e}"))?)
            }
            None => (v, 32),
        };
        if n > 32 {
            return Err(format!("prefix length of `{v}` must be 0..32"));
        }
        let ip: Ipv4Addr = a.parse().map_err(|_| format!("bad IPv4 address in `{v}`"))?;
        let mask = if n == 0 { 0 } else { u32::MAX << (32 - n) };
        Ok(Cidr { addr: Ipv4Addr::from(u32::from(ip) & mask), len: n })
    }

    /// Comma-separated list; blank items are skipped (an empty value is an
    /// empty list).
    pub fn parse_list(v: &str) -> Result<Vec<Cidr>, String> {
        v.split(',').map(str::trim).filter(|s| !s.is_empty()).map(Cidr::parse).collect()
    }

    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        let mask = if self.len == 0 { 0 } else { u32::MAX << (32 - self.len) };
        u32::from(ip) & mask == u32::from(self.addr)
    }
}

impl fmt::Display for Cidr {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.len)
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Config {
    pub role: Role,
    pub listen: SocketAddr,
    pub peer: Option<SocketAddr>,
    pub links: Vec<LinkCfg>,
    pub key: [u8; 16],

    // framing / FEC
    pub wire_max: usize,  // max UDP payload of a DATA/REPAIR frame (inner MSS is clamped to fit)
    pub direct_max: usize, // packets above this size never ride DIRECT
    pub fec_group: usize, // G: consecutive DATA per FEC group
    pub flush_ms: u64,    // a partial group closes after this long without new DATA
    pub group_age_ms: u64, // a partial group closes once its first DATA is this old and nothing waits to be sent (0 = off)
    pub fec_enabled: bool, // false = ARQ only (no REPAIR)
    pub stream_repair_pct: u64, // groups of TCP-offload stream records only get REPAIR once the loss estimate reaches this % (0 = always, 100 = never)
    pub dup_direct: bool, // duplicate DIRECT/ACK frames on the second-best link
    pub flows_per_link: usize, // UDP 5-tuples a client link spreads its frames over

    // receiver
    pub hold_ms: u64,   // hole hold cap; 0 = 1 RTT
    pub pass_wait_ms: u64, // udp_lost_pass: a packet goes past a lost hole only after waiting this long (its FEC group's REPAIR); default 30
    pub udp_lost_pass: bool, // UDP (not tunnels) goes past holes every link has passed (classify::passes_lost_holes); on by default
    pub arq_fec_wait: bool, // a hole in a FEC group with REPAIR is re-sent only once the REPAIR had time to fill it (TxState::fec_pending); on by default
    pub split_oversize: bool, // a packet over inner_max goes as two halves, each in an FEC group, to a peer that joins them (wire::FEAT_SPLIT); on by default
    pub fifo_follow: bool, // with fifo_drain: Startup paces at least FOLLOW_GAIN times the FIFO's arrivals while a queue waits and the path has room; on by default
    pub fifo_drain: bool, // a fresh link's Startup drains a waiting FIFO burst past its pacing (Ctrl::path_has_room); on by default
    pub fifo_fat_drop: bool, // the FIFO's drops take the oldest packet of the flow holding the most bytes, not the head; on by default
    pub fifo_drain_pct: u64, // that drain's pace and cwnd at most this % of the link's own (0 = unbounded)
    pub loss_prior_pm: u64, // FEC loss before a link's first loss sample, per mille (Ctrl::fec_loss; 0 = none)
    pub giveup_ms: u64, // abandon a hole for ACK purposes; 0 = auto from RTT
    pub decoder_groups: usize,
    pub ack_every: u32, // ACK after this many DATA ...
    pub ack_ms: u64,    // ... or this long, whichever first

    // probing / liveness
    // rate control: the loss response (see ctrl::LossResp)
    pub rate_excess_pct: u64,   // loss above the path's own that lowers the rate (0 = never)
    pub rate_backoff_pct: u64,  // most one such cut takes off
    pub rate_regrow_pct: u64,   // raise per round trip once loss is back to normal
    pub rate_regrow_fast_pct: u64, // ... this much instead until a policer is found (ctrl LO_POLICER_ROUNDS); 0 = off
    pub rate_cover: bool, // cwnd and Startup's pacing carry the path's own loss (ctrl path_cover); on by default
    pub rate_start_floor: bool, // Startup paces at least the initial window (ctrl bw); on by default
    pub rate_start_cover: bool, // a fresh link's Startup covers the loss seen so far (ctrl path_cover); on by default
    pub rate_inflight_rack: bool, // inflight ends at the newest acknowledged frame (ctrl on_acked_sent); on by default
    pub rate_release_rounds: u64, // round trips without a cut after which the limit goes
    pub rate_restart_pct: u64,  // after idle, Startup begins at this % of the last estimate
    pub rate_excess_rounds: u64, // round trips in a row over rate_excess_pct before a cut
    pub rate_excess_avg_pct: u64, // loss above the path's own, averaged over rate_excess_avg_rounds, that lowers the rate too (0 = never)
    pub rate_excess_avg_rounds: u64,
    pub probe_active_ms: u64,
    pub probe_idle_ms: u64,
    pub idle_after_ms: u64,

    // tun
    pub tun_name: String,
    pub mtu: u32,

    pub stats_ms: u64,
    pub log: u8,

    // TCP offload (split TCP, src/offload.rs); everything below is inert
    // unless tcp_offload=1
    pub tcp_offload: bool,
    pub tcp_offload_lan: String,              // client: LAN ingress interface
    pub tcp_offload_dst: Vec<Cidr>,           // client: destinations to intercept
    pub tcp_offload_exclude: Vec<Cidr>,       // client: destinations never intercepted
    pub tcp_offload_port: u16,                // client: local REDIRECT target port
    pub tcp_offload_peer: Option<SocketAddr>, // client: the server's listener, via the tunnel
    pub tcp_offload_listen: SocketAddr,       // server: offload listener
    pub tcp_offload_buf: usize,               // long-haul socket SO_SNDBUF/SO_RCVBUF
    pub tcp_offload_cc: String,               // long-haul TCP_CONGESTION; empty = system default
    pub tcp_offload_max: usize,               // concurrent offloaded connections (client)
    pub tcp_offload_max_server: usize,        // server: cap; 0 = 2 * tcp_offload_max
    pub tcp_offload_connect_ms: u64,          // connect timeout (long haul / destination)
    pub tcp_offload_iptables: String,         // client: iptables executable
    pub tcp_offload_allow: Vec<Cidr>,         // server: destinations allowed past the ACL
    pub tcp_offload_skip_ports: Vec<u16>,     // client: dst ports left on the tunnel (interactive)
    pub tcp_offload_notsent: usize,           // long-haul TCP_NOTSENT_LOWAT; 0 = leave default
    pub tcp_offload_addrtype: bool,           // client: may use iptables -m addrtype (else per-IP RETURN)
    pub tcp_offload_mode: TcpoMode,           // kernel (long-haul TCP) | stream (src/stream.rs)
    pub tcp_offload_win: u32,                 // stream: receive window per stream (bytes)
    pub tcp_offload_mem: usize,               // stream: all stream buffers; above it new connections are reset
    pub tcp_offload_local_buf: usize,         // stream: SO_SNDBUF/SO_RCVBUF of the local sockets at both ends
    pub quic_fallback: bool,                  // client: answer QUIC Initials to offloaded destinations with ICMP port unreachable (src/quicfb.rs)

    /// Bench harness: loopback sockets, no device binding, no fixed ports.
    pub sim: bool,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            role: Role::Client,
            listen: "0.0.0.0:9494".parse().unwrap(),
            peer: None,
            links: Vec::new(),
            key: derive_key("mpf"),
            wire_max: 1400,
            direct_max: 1200,
            fec_group: 32,
            flush_ms: 8,
            group_age_ms: 10,
            fec_enabled: true,
            stream_repair_pct: 10,
            dup_direct: true,
            flows_per_link: 1,
            hold_ms: 0,
            udp_lost_pass: true,
            pass_wait_ms: 30,
            fifo_drain: true,
            fifo_follow: true,
            split_oversize: true,
            arq_fec_wait: true,
            fifo_fat_drop: true,
            fifo_drain_pct: 800,
            loss_prior_pm: 10,
            giveup_ms: 0,
            decoder_groups: 128,
            ack_every: 8,
            ack_ms: 10,
            rate_excess_pct: 15,
            rate_backoff_pct: 30,
            rate_regrow_pct: 4,
            rate_regrow_fast_pct: 25,
            rate_cover: true,
            rate_start_floor: true,
            rate_start_cover: true,
            rate_inflight_rack: true,
            rate_release_rounds: 16,
            rate_restart_pct: 50,
            rate_excess_rounds: 1,
            rate_excess_avg_pct: 4,
            rate_excess_avg_rounds: 4,
            probe_active_ms: 100,
            probe_idle_ms: 8000,
            idle_after_ms: 2500,
            tun_name: "mpf".into(),
            mtu: 1500,
            stats_ms: 5000,
            log: 2,
            tcp_offload: false,
            tcp_offload_lan: String::new(),
            tcp_offload_dst: Vec::new(),
            tcp_offload_exclude: Vec::new(),
            tcp_offload_port: 9480,
            tcp_offload_peer: None,
            tcp_offload_listen: "0.0.0.0:9481".parse().unwrap(),
            tcp_offload_buf: 2 << 20,
            tcp_offload_cc: String::new(),
            tcp_offload_max: 512,
            tcp_offload_max_server: 0,
            tcp_offload_connect_ms: 10_000,
            tcp_offload_iptables: "iptables".into(),
            tcp_offload_allow: Vec::new(),
            tcp_offload_skip_ports: vec![22, 23, 53],
            tcp_offload_notsent: 262_144,
            tcp_offload_addrtype: true,
            tcp_offload_mode: TcpoMode::Kernel,
            tcp_offload_win: 4 << 20,
            tcp_offload_mem: 32 << 20,
            tcp_offload_local_buf: 256 << 10,
            quic_fallback: true,
            sim: false,
        }
    }
}

impl Config {
    pub fn apply_kv(&mut self, k: &str, v: &str) -> Result<(), String> {
        let v = v.trim();
        match k.trim() {
            "role" => {
                self.role = match v {
                    "client" => Role::Client,
                    "server" => Role::Server,
                    o => return Err(format!("bad role `{o}`")),
                }
            }
            "listen" => self.listen = v.parse().map_err(|e| format!("listen: {e}"))?,
            "peer" => self.peer = Some(v.parse().map_err(|e| format!("peer: {e}"))?),
            "link" => self.links.push(LinkCfg::parse(v)?),
            "key" => {
                if let Some(p) = v.strip_prefix("plain:") {
                    self.key = derive_key(p);
                } else {
                    let h = parse_hex(v).ok_or("key must be 32 hex chars or plain:<pass>")?;
                    if h.len() != 16 {
                        return Err("key must be exactly 16 bytes (32 hex chars)".into());
                    }
                    self.key.copy_from_slice(&h);
                }
            }
            "wire_max" => self.wire_max = num(v)? as usize,
            "direct_max" => self.direct_max = num(v)? as usize,
            "fec_group" => self.fec_group = num(v)? as usize,
            "flush_ms" => self.flush_ms = num(v)?,
            "group_age_ms" => self.group_age_ms = num(v)?,
            "fec" => self.fec_enabled = boolv(v)?,
            "stream_repair_pct" => self.stream_repair_pct = num(v)?,
            "dup_direct" => self.dup_direct = boolv(v)?,
            "flows_per_link" => self.flows_per_link = num(v)? as usize,
            "hold_ms" => self.hold_ms = num(v)?,
            "udp_lost_pass" => self.udp_lost_pass = boolv(v)?,
            "pass_wait_ms" => self.pass_wait_ms = num(v)?,
            "fifo_drain" => self.fifo_drain = boolv(v)?,
            "fifo_follow" => self.fifo_follow = boolv(v)?,
            "split_oversize" => self.split_oversize = boolv(v)?,
            "arq_fec_wait" => self.arq_fec_wait = boolv(v)?,
            "fifo_fat_drop" => self.fifo_fat_drop = boolv(v)?,
            "fifo_drain_pct" => self.fifo_drain_pct = num(v)?,
            "loss_prior_pm" => self.loss_prior_pm = num(v)?,
            "giveup_ms" => self.giveup_ms = num(v)?,
            "decoder_groups" => self.decoder_groups = num(v)? as usize,
            "ack_every" => self.ack_every = num(v)? as u32,
            "ack_ms" => self.ack_ms = num(v)?,
            "rate_excess_pct" => self.rate_excess_pct = num(v)?,
            "rate_backoff_pct" => self.rate_backoff_pct = num(v)?,
            "rate_regrow_pct" => self.rate_regrow_pct = num(v)?,
            "rate_regrow_fast_pct" => self.rate_regrow_fast_pct = num(v)?,
            "rate_cover" => self.rate_cover = boolv(v)?,
            "rate_start_floor" => self.rate_start_floor = boolv(v)?,
            "rate_start_cover" => self.rate_start_cover = boolv(v)?,
            "rate_inflight_rack" => self.rate_inflight_rack = boolv(v)?,
            "rate_release_rounds" => self.rate_release_rounds = num(v)?,
            "rate_restart_pct" => self.rate_restart_pct = num(v)?,
            "rate_excess_rounds" => self.rate_excess_rounds = num(v)?,
            "rate_excess_avg_pct" => self.rate_excess_avg_pct = num(v)?,
            "rate_excess_avg_rounds" => self.rate_excess_avg_rounds = num(v)?,
            "probe_active_ms" => self.probe_active_ms = num(v)?,
            "probe_idle_ms" => self.probe_idle_ms = num(v)?,
            "idle_after_ms" => self.idle_after_ms = num(v)?,
            "tun_name" => self.tun_name = v.to_string(),
            "mtu" => self.mtu = num(v)? as u32,
            "stats_ms" => self.stats_ms = num(v)?,
            "log" => self.log = num(v)? as u8,
            "tcp_offload" => self.tcp_offload = boolv(v)?,
            "tcp_offload_lan" => self.tcp_offload_lan = v.to_string(),
            "tcp_offload_dst" => self.tcp_offload_dst = Cidr::parse_list(v)?,
            "tcp_offload_exclude" => self.tcp_offload_exclude = Cidr::parse_list(v)?,
            "tcp_offload_port" => {
                self.tcp_offload_port = v.parse().map_err(|e| format!("tcp_offload_port `{v}`: {e}"))?
            }
            "tcp_offload_peer" => {
                self.tcp_offload_peer = Some(v.parse().map_err(|e| format!("tcp_offload_peer: {e}"))?)
            }
            "tcp_offload_listen" => {
                self.tcp_offload_listen = v.parse().map_err(|e| format!("tcp_offload_listen: {e}"))?
            }
            "tcp_offload_buf" => self.tcp_offload_buf = num(v)? as usize,
            "tcp_offload_cc" => self.tcp_offload_cc = v.to_string(),
            "tcp_offload_max" => self.tcp_offload_max = num(v)? as usize,
            "tcp_offload_max_server" => self.tcp_offload_max_server = num(v)? as usize,
            "tcp_offload_connect_ms" => self.tcp_offload_connect_ms = num(v)?,
            "tcp_offload_iptables" => self.tcp_offload_iptables = v.to_string(),
            "tcp_offload_allow" => self.tcp_offload_allow = Cidr::parse_list(v)?,
            "tcp_offload_skip_ports" => self.tcp_offload_skip_ports = parse_ports(v)?,
            "quic_fallback" => self.quic_fallback = boolv(v)?,
            "tcp_offload_notsent" => self.tcp_offload_notsent = num(v)? as usize,
            "tcp_offload_addrtype" => self.tcp_offload_addrtype = boolv(v)?,
            "tcp_offload_mode" => {
                self.tcp_offload_mode = match v {
                    "kernel" => TcpoMode::Kernel,
                    "stream" => TcpoMode::Stream,
                    o => return Err(format!("tcp_offload_mode `{o}`: kernel or stream")),
                }
            }
            "tcp_offload_win" => {
                self.tcp_offload_win = u32::try_from(num(v)?).map_err(|_| format!("tcp_offload_win `{v}` too large"))?
            }
            "tcp_offload_mem" => self.tcp_offload_mem = num(v)? as usize,
            "tcp_offload_local_buf" => self.tcp_offload_local_buf = num(v)? as usize,
            o => return Err(format!("unknown config key `{o}`")),
        }
        Ok(())
    }

    pub fn parse_text(&mut self, text: &str) -> Result<(), String> {
        let mut replaced_links = false;
        for (ln, raw) in text.lines().enumerate() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let (k, v) = line.split_once('=').ok_or(format!("line {}: expected key=value", ln + 1))?;
            if k.trim() == "link" && !replaced_links {
                self.links.clear();
                replaced_links = true;
            }
            self.apply_kv(k, v).map_err(|e| format!("line {}: {}", ln + 1, e))?;
        }
        Ok(())
    }

    /// Apply --key=value CLI overrides (also accepts --key value pairs).
    pub fn apply_args(&mut self, args: &[String]) -> Result<(), String> {
        let mut replaced_links = false;
        let mut i = 0;
        while i < args.len() {
            let a = &args[i];
            let rest = a.strip_prefix("--").ok_or(format!("unexpected arg `{a}`"))?;
            let (k, v) = if let Some((k, v)) = rest.split_once('=') {
                (k.to_string(), v.to_string())
            } else {
                i += 1;
                let v = args.get(i).ok_or(format!("--{rest} needs a value"))?;
                (rest.to_string(), v.clone())
            };
            let norm = k.replace('-', "_");
            if norm == "link" && !replaced_links {
                self.links.clear();
                replaced_links = true;
            }
            self.apply_kv(&norm, &v)?;
            i += 1;
        }
        Ok(())
    }

    pub fn validate(&self) -> Result<(), String> {
        if !(576..=1472).contains(&self.wire_max) {
            return Err("wire_max must be 576..1472".into());
        }
        if self.role == Role::Client {
            if self.links.is_empty() {
                return Err("client needs at least one link=".into());
            }
            if self.links.len() > crate::wire::MAX_LINKS {
                return Err(format!("at most {} links", crate::wire::MAX_LINKS));
            }
            for l in &self.links {
                if l.peer.is_none() && self.peer.is_none() {
                    return Err(format!("link {} has no peer and no global peer=", l.name));
                }
            }
        }
        if !(1..=16).contains(&self.flows_per_link) {
            return Err("flows_per_link must be 1..16".into());
        }
        if self.loss_prior_pm > 300 {
            return Err("loss_prior_pm must be 0..300".into());
        }
        if self.stream_repair_pct > 100 {
            return Err("stream_repair_pct must be 0..100".into());
        }
        if self.rate_excess_pct > 100 || !(1..=90).contains(&self.rate_backoff_pct) || !(1..=100).contains(&self.rate_regrow_pct) || !(1..=10_000).contains(&self.rate_release_rounds) || !(1..=100).contains(&self.rate_restart_pct) || !(1..=16).contains(&self.rate_excess_rounds) || self.rate_excess_avg_pct > 100 || !(1..=64).contains(&self.rate_excess_avg_rounds) {
            return Err("rate_excess_pct must be 0..100, rate_backoff_pct 1..90, rate_regrow_pct 1..100, rate_release_rounds 1..10000, rate_restart_pct 1..100, rate_excess_rounds 1..16, rate_excess_avg_pct 0..100, rate_excess_avg_rounds 1..64".into());
        }
        if !(2..=64).contains(&self.fec_group) {
            return Err("fec_group must be 2..64".into());
        }
        if self.direct_max + crate::wire::DIRECT_OVERHEAD > self.wire_max {
            return Err("direct_max too large for wire_max".into());
        }
        if self.ack_every == 0 || self.ack_ms == 0 || self.ack_ms > 100 {
            return Err("ack_every must be >0 and ack_ms 1..100".into());
        }
        if !(576..=9000).contains(&self.mtu) {
            return Err("mtu must be 576..9000".into());
        }
        if self.tun_name.is_empty() || self.tun_name.len() >= 16 {
            return Err("tun_name must be 1..15 chars".into());
        }
        self.validate_offload()
    }

    fn validate_offload(&self) -> Result<(), String> {
        if !(65536..=67108864).contains(&self.tcp_offload_buf) {
            return Err("tcp_offload_buf must be 65536..67108864".into());
        }
        if !self.tcp_offload {
            return Ok(());
        }
        if self.tcp_offload_max == 0 {
            return Err("tcp_offload_max must be > 0".into());
        }
        if !(1..=600_000).contains(&self.tcp_offload_connect_ms) {
            return Err("tcp_offload_connect_ms must be 1..600000".into());
        }
        if self.tcp_offload_notsent > 67108864 {
            return Err("tcp_offload_notsent must be 0..67108864".into());
        }
        if !(65536..=67108864).contains(&self.tcp_offload_win) {
            return Err("tcp_offload_win must be 65536..67108864".into());
        }
        if self.tcp_offload_mem < self.tcp_offload_win as usize || self.tcp_offload_mem > 1 << 30 {
            return Err("tcp_offload_mem must be tcp_offload_win..1073741824".into());
        }
        if !(16384..=67108864).contains(&self.tcp_offload_local_buf) {
            return Err("tcp_offload_local_buf must be 16384..67108864".into());
        }
        let stream = self.tcp_offload_mode == TcpoMode::Stream;
        if self.role == Role::Client {
            // stream mode has no long-haul connection: no peer to name
            if self.tcp_offload_lan.is_empty() || self.tcp_offload_dst.is_empty() || (!stream && self.tcp_offload_peer.is_none()) {
                return Err(if stream {
                    "tcp_offload=1 on a client needs tcp_offload_lan and tcp_offload_dst".into()
                } else {
                    "tcp_offload=1 on a client needs tcp_offload_lan, tcp_offload_dst and tcp_offload_peer".into()
                });
            }
            if self.tcp_offload_lan.len() >= 16 {
                return Err("tcp_offload_lan must be 1..15 chars".into());
            }
            if self.tcp_offload_port == 0 {
                return Err("tcp_offload_port must be > 0".into());
            }
            if !stream && !matches!(self.tcp_offload_peer, Some(SocketAddr::V4(_))) {
                return Err("tcp_offload_peer must be an IPv4 address:port".into());
            }
            if self.tcp_offload_iptables.is_empty() {
                return Err("tcp_offload_iptables must not be empty".into());
            }
            if self.tcp_offload_skip_ports.iter().any(|p| *p == 0) {
                return Err("tcp_offload_skip_ports must be 1..65535".into());
            }
        } else if !stream && !self.tcp_offload_listen.is_ipv4() {
            return Err("tcp_offload_listen must be an IPv4 address:port".into());
        }
        Ok(())
    }

    /// Largest inner IP packet that fits one DATA frame and one REPAIR symbol
    /// ([len u16][packet][pad to 8]) within `wire_max`.
    /// The controller's loss response from the rate_* keys.
    pub fn loss_resp(&self) -> crate::ctrl::LossResp {
        crate::ctrl::LossResp {
            excess: self.rate_excess_pct as f64 / 100.0,
            backoff: self.rate_backoff_pct as f64 / 100.0,
            regrow: self.rate_regrow_pct as f64 / 100.0,
            regrow_fast: self.rate_regrow_fast_pct.min(100) as f64 / 100.0,
            cover: self.rate_cover,
            start_floor: self.rate_start_floor,
            start_cover: self.rate_start_cover,
            rack: self.rate_inflight_rack,
            release: self.rate_release_rounds,
            restart: self.rate_restart_pct as f64 / 100.0,
            rounds: self.rate_excess_rounds as u32,
            avg_excess: self.rate_excess_avg_pct as f64 / 100.0,
            avg_rounds: self.rate_excess_avg_rounds as u32,
        }
    }

    pub fn inner_max(&self) -> usize {
        ((self.wire_max - crate::wire::REPAIR_OVERHEAD) & !7) - 2
    }
}

fn num(v: &str) -> Result<u64, String> {
    v.parse::<u64>().map_err(|e| format!("`{v}`: {e}"))
}

/// Comma-separated TCP port list; blanks skipped.
fn parse_ports(v: &str) -> Result<Vec<u16>, String> {
    v.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.parse::<u16>().map_err(|e| format!("bad port `{s}`: {e}")))
        .collect()
}

fn boolv(v: &str) -> Result<bool, String> {
    match v {
        "1" | "true" | "on" | "yes" => Ok(true),
        "0" | "false" | "off" | "no" => Ok(false),
        o => Err(format!("bad bool `{o}`")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rate_keys_tune_the_loss_response() {
        let base = "role=server\nlisten=0.0.0.0:9494\n";
        let mut c = Config::default();
        c.parse_text(base).unwrap();
        c.validate().unwrap();
        assert_eq!(c.loss_resp(), crate::ctrl::LossResp::default());
        assert_eq!(c.stream_repair_pct, 10);
        let mut c = Config::default();
        c.parse_text(&format!("{base}stream_repair_pct=0\n")).unwrap();
        c.validate().unwrap();
        assert_eq!(c.stream_repair_pct, 0);
        let mut c = Config::default();
        c.parse_text(&format!("{base}rate_excess_pct=25\nrate_backoff_pct=50\nrate_regrow_pct=10\nrate_release_rounds=40\n")).unwrap();
        c.validate().unwrap();
        let lr = c.loss_resp();
        assert_eq!((lr.excess, lr.backoff, lr.regrow, lr.release), (0.25, 0.5, 0.1, 40));
        let mut c = Config::default();
        c.parse_text(&format!("{base}rate_excess_avg_pct=6\nrate_excess_avg_rounds=8\n")).unwrap();
        c.validate().unwrap();
        let lr = c.loss_resp();
        assert_eq!((lr.avg_excess, lr.avg_rounds), (0.06, 8));
        // 0 turns the response off; out-of-range values are refused
        let mut c = Config::default();
        c.parse_text(&format!("{base}rate_excess_pct=0\n")).unwrap();
        c.validate().unwrap();
        for bad in ["rate_excess_pct=101", "rate_backoff_pct=0", "rate_backoff_pct=95", "rate_regrow_pct=0", "rate_release_rounds=0", "rate_excess_avg_pct=101", "rate_excess_avg_rounds=0"] {
            let mut c = Config::default();
            c.parse_text(&format!("{base}{bad}\n")).unwrap();
            assert!(c.validate().is_err(), "{bad}");
        }
    }

    #[test]
    fn parse_client_config() {
        let mut c = Config::default();
        c.parse_text(
            "# comment\n\
             role=client\n\
             peer=203.0.113.10:9494\n\
             link=modem,src=198.51.100.2,weight=3\n\
             link=eth0,weight=4\n\
             key=000102030405060708090a0b0c0d0e0f\n\
             tun_name=mpf\n\
             mtu=1500\n\
             flush_ms=2\n",
        )
        .unwrap();
        assert_eq!(c.role, Role::Client);
        assert_eq!(c.links.len(), 2);
        assert_eq!(c.links[1].weight, 4.0);
        assert_eq!(c.flush_ms, 2);
        assert_eq!(c.key[1], 1);
        c.validate().unwrap();
        // inner packet + len prefix, padded to 8, plus REPAIR framing fits wire_max
        let t = (c.inner_max() + 2 + 7) & !7;
        assert!(t + crate::wire::REPAIR_OVERHEAD <= c.wire_max);
        assert!(c.inner_max() + crate::wire::DATA_OVERHEAD <= c.wire_max);
    }

    #[test]
    fn cli_overrides() {
        let mut c = Config::default();
        c.apply_args(&["--role=server".into(), "--listen".into(), "0.0.0.0:7777".into()]).unwrap();
        assert_eq!(c.role, Role::Server);
        assert_eq!(c.listen.port(), 7777);
        c.validate().unwrap();
    }

    #[test]
    fn rejects_bad() {
        let mut c = Config::default();
        assert!(c.parse_text("bogus=1").is_err());
        assert!(c.apply_kv("key", "zz").is_err());
        c.role = Role::Client;
        c.links.clear();
        assert!(c.validate().is_err());
    }

    #[test]
    fn cidr_parse() {
        let c = Cidr::parse("10.90.0.0/24").unwrap();
        assert_eq!((c.addr, c.len), (Ipv4Addr::new(10, 90, 0, 0), 24));
        assert_eq!(c.to_string(), "10.90.0.0/24");
        assert_eq!(Cidr::parse("0.0.0.0/0").unwrap().to_string(), "0.0.0.0/0");
        assert_eq!(Cidr::parse("1.2.3.4/32").unwrap().to_string(), "1.2.3.4/32");
        assert_eq!(Cidr::parse("1.2.3.4").unwrap().to_string(), "1.2.3.4/32");
        // host bits are masked like iptables does
        assert_eq!(Cidr::parse("10.0.2.5/24").unwrap().to_string(), "10.0.2.0/24");
        assert!(Cidr::parse("0.0.0.0/0").unwrap().contains(Ipv4Addr::new(8, 8, 8, 8)));
        assert!(c.contains(Ipv4Addr::new(10, 90, 0, 1)));
        assert!(!c.contains(Ipv4Addr::new(10, 90, 1, 1)));
        for bad in ["1.2.3.4/33", "1.2.3", "a.b.c.d", "1.2.3.4/", "1.2.3.4/+8", "1.2.3.4/-1", "1.2.3.4/x", "", "/8"] {
            assert!(Cidr::parse(bad).is_err(), "{bad}");
        }
        assert_eq!(Cidr::parse_list("10.0.0.0/8, 192.168.0.0/16").unwrap().len(), 2);
        assert!(Cidr::parse_list("").unwrap().is_empty());
        assert!(Cidr::parse_list("10.0.0.0/8,bogus").is_err());
    }

    #[test]
    fn offload_config() {
        let base = "role=client\npeer=203.0.113.10:9494\nlink=eth0\n";
        let full = "tcp_offload=1\ntcp_offload_lan=br-lan\ntcp_offload_dst=10.90.0.0/24\ntcp_offload_peer=10.90.0.1:9481\n";
        // defaults: off, and an existing conf without the keys still passes
        let mut c = Config::default();
        c.parse_text(base).unwrap();
        c.validate().unwrap();
        assert!(!c.tcp_offload);
        assert_eq!(c.tcp_offload_port, 9480);
        assert_eq!(c.tcp_offload_listen, "0.0.0.0:9481".parse().unwrap());
        assert_eq!(c.tcp_offload_buf, 2097152);
        assert_eq!(c.tcp_offload_max, 512);
        assert_eq!(c.tcp_offload_connect_ms, 10000);
        assert_eq!(c.tcp_offload_iptables, "iptables");
        assert!(c.tcp_offload_cc.is_empty() && c.tcp_offload_exclude.is_empty());

        let mut c = Config::default();
        c.parse_text(&format!("{base}{full}tcp_offload_exclude=10.90.0.5,10.90.0.128/25\n")).unwrap();
        c.validate().unwrap();
        assert!(c.tcp_offload);
        assert_eq!(c.tcp_offload_dst[0].to_string(), "10.90.0.0/24");
        assert_eq!(c.tcp_offload_exclude.len(), 2);

        // a client with offload on needs lan, dst and peer
        for drop in ["tcp_offload_lan", "tcp_offload_dst", "tcp_offload_peer"] {
            let text: String = full.lines().filter(|l| !l.starts_with(&format!("{drop}="))).map(|l| format!("{l}\n")).collect();
            let mut c = Config::default();
            c.parse_text(&format!("{base}{text}")).unwrap();
            assert!(c.validate().is_err(), "missing {drop}");
        }
        // ... a server does not
        let mut c = Config::default();
        c.parse_text("role=server\ntcp_offload=1\n").unwrap();
        c.validate().unwrap();

        // buffer range 64 KiB .. 64 MiB
        for (v, ok) in [("65535", false), ("65536", true), ("67108864", true), ("67108865", false)] {
            let mut c = Config::default();
            c.parse_text(&format!("{base}{full}tcp_offload_buf={v}\n")).unwrap();
            assert_eq!(c.validate().is_ok(), ok, "buf {v}");
        }
        let mut c = Config::default();
        c.parse_text(&format!("{base}{full}tcp_offload_connect_ms=0\n")).unwrap();
        assert!(c.validate().is_err());
        // new hardening keys: defaults and parsing
        let mut c = Config::default();
        c.parse_text(&format!("{base}{full}")).unwrap();
        c.validate().unwrap();
        assert_eq!(c.tcp_offload_skip_ports, vec![22, 23, 53]);
        assert_eq!(c.tcp_offload_notsent, 262_144);
        assert_eq!(c.tcp_offload_max_server, 0);
        assert!(c.tcp_offload_allow.is_empty());
        assert!(c.tcp_offload_addrtype);
        let mut c = Config::default();
        c.parse_text(&format!(
            "{base}{full}tcp_offload_skip_ports=22, 443,53\ntcp_offload_allow=10.90.0.1/32\ntcp_offload_notsent=131072\ntcp_offload_addrtype=0\ntcp_offload_max_server=1024\n"
        ))
        .unwrap();
        c.validate().unwrap();
        assert_eq!(c.tcp_offload_skip_ports, vec![22, 443, 53]);
        assert_eq!(c.tcp_offload_allow.len(), 1);
        assert_eq!(c.tcp_offload_notsent, 131072);
        assert!(!c.tcp_offload_addrtype);
        assert_eq!(c.tcp_offload_max_server, 1024);
        // notsent above 64 MiB is rejected; port 0 and bad port rejected
        let mut c = Config::default();
        c.parse_text(&format!("{base}{full}tcp_offload_notsent=67108865\n")).unwrap();
        assert!(c.validate().is_err());
        // notsent larger than a small buffer is allowed (clamped at runtime)
        let mut c = Config::default();
        c.parse_text(&format!("{base}{full}tcp_offload_buf=65536\ntcp_offload_notsent=262144\n")).unwrap();
        c.validate().unwrap();
        assert!(Config::default().apply_kv("tcp_offload_skip_ports", "22,0").is_ok());
        let mut c = Config::default();
        c.parse_text(&format!("{base}{full}tcp_offload_skip_ports=22,0\n")).unwrap();
        assert!(c.validate().is_err());
        assert!(Config::default().apply_kv("tcp_offload_skip_ports", "22,bogus").is_err());
        assert!(Config::default().apply_kv("tcp_offload_allow", "10.0.0.0/33").is_err());

        // stream mode: defaults, ranges, and a client needs no tcp_offload_peer
        let mut c = Config::default();
        c.parse_text(&format!("{base}{full}")).unwrap();
        assert_eq!(c.tcp_offload_mode, TcpoMode::Kernel);
        assert_eq!((c.tcp_offload_win, c.tcp_offload_mem, c.tcp_offload_local_buf), (4194304, 33554432, 262144));
        let nopeer: String = full.lines().filter(|l| !l.starts_with("tcp_offload_peer=")).map(|l| format!("{l}\n")).collect();
        let mut c = Config::default();
        c.parse_text(&format!("{base}{nopeer}tcp_offload_mode=stream\n")).unwrap();
        c.validate().unwrap();
        assert_eq!(c.tcp_offload_mode, TcpoMode::Stream);
        let mut c = Config::default();
        c.parse_text(&format!("{base}{nopeer}tcp_offload_mode=kernel\n")).unwrap();
        assert!(c.validate().is_err(), "kernel mode still needs the peer");
        let mut c = Config::default();
        c.parse_text("role=server\ntcp_offload=1\ntcp_offload_mode=stream\ntcp_offload_win=1048576\ntcp_offload_mem=8388608\ntcp_offload_local_buf=131072\n").unwrap();
        c.validate().unwrap();
        assert_eq!((c.tcp_offload_win, c.tcp_offload_mem, c.tcp_offload_local_buf), (1048576, 8388608, 131072));
        for (kv, ok) in [
            ("tcp_offload_win=65535", false),
            ("tcp_offload_win=67108865", false),
            ("tcp_offload_mem=1048576", false), // below the window
            ("tcp_offload_local_buf=1024", false),
            ("tcp_offload_local_buf=16384", true),
        ] {
            let mut c = Config::default();
            c.parse_text(&format!("{base}{full}tcp_offload_mode=stream\n{kv}\n")).unwrap();
            assert_eq!(c.validate().is_ok(), ok, "{kv}");
        }
        assert!(Config::default().apply_kv("tcp_offload_mode", "tcp").is_err());
        assert!(Config::default().apply_kv("tcp_offload_win", "4294967296").is_err());

        // malformed values are rejected at parse time
        let mut c = Config::default();
        assert!(c.apply_kv("tcp_offload_dst", "10.0.0.0/33").is_err());
        assert!(c.apply_kv("tcp_offload", "2").is_err());
        assert!(c.apply_kv("tcp_offload_port", "70000").is_err());
        assert!(c.apply_kv("tcp_offload_peer", "10.0.0.1").is_err());
    }

    #[test]
    fn default_conf_matches_code_defaults() {
        let mut c = Config::default();
        c.parse_text(include_str!("../conf/default.conf")).unwrap();
        assert_eq!(c, Config::default());
    }

    #[test]
    fn multi_file_link_override() {
        let mut c = Config::default();
        c.parse_text("role=client\npeer=203.0.113.10:9494\nlink=eth0\nlink=wlan0\n").unwrap();
        assert_eq!(c.links.len(), 2);
        // A second config without link= keeps existing links.
        c.parse_text("flush_ms=4\n").unwrap();
        assert_eq!(c.links.len(), 2);
        assert_eq!(c.flush_ms, 4);
        // A later config with link= replaces the entire link group while accumulating within itself.
        c.parse_text("link=eth1\nlink=eth2\nlink=eth3\n").unwrap();
        let names: Vec<&str> = c.links.iter().map(|l| l.name.as_str()).collect();
        assert_eq!(names, vec!["eth1", "eth2", "eth3"]);
    }
}
