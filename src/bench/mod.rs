// Mac simulation bench: two engines in one process joined by a user-space
// netem relay (`impair`), driven by synthetic flows (`flows`: ping, CBR,
// RFC6298-calibrated CUBIC-lite TCP with payload-free pure ACKs). Loopback
// only: no TUN, routes or interfaces are touched.
//
// Budget: S2c runs 20 s (8 s with --quick); a watchdog ends the process
// after 60 s no matter what. Steady state = the last 10 s; ramp speed is
// reported separately (first second at >= 75% of the link rate).
//
// Release gate (docs/data-plane-spec.md §6):
// S2c (single link 40 Mbps @ 300 ms RTT, 1% down loss) >= 20 Mbps steady in
// both directions with ping p95 <= raw + 50 ms, three consecutive runs.

pub mod codec;
pub mod flows;
pub mod impair;
pub mod streams;

use std::sync::Arc;
use std::time::Duration;

use crate::cfg::{Config, LinkCfg, Role};
use crate::engine::Engine;
use crate::stats::Stats;
use crate::tunio::sim_pair;
use crate::util::mono_us;
use flows::{aimd_flow, cbr_flow, dns_flow, ping_flow, HostAgent, SendBuf, CLIENT_IP, NET_IP};
use impair::{ImpairParams, ImpairedLink};

const WATCHDOG_S: u64 = 60;

struct LinkSpec {
    name: &'static str,
    c2s: ImpairParams,
    s2c: ImpairParams,
}

struct Scenario {
    name: &'static str,
    desc: &'static str,
    links: Vec<LinkSpec>,
    dur_s: u64,
    ping_ms: u64,
    up: usize,
    down: usize,
    /// client send buffer per flow in KB (0 = unlimited)
    up_win_kb: u32,
    /// > up_win_kb: the client autosizes its send buffer up to this (macOS)
    up_win_max_kb: u32,
    /// client flows per link (0 = engine default)
    client_flows: usize,
    /// one small bulk packet (600 B UDP) upstream every second — stands in
    /// for an application message sent while the uplink carries only ACKs
    up_probe: bool,
    /// DNS query interval (0 = none); target: priority traffic under bulk load
    /// p95 < raw + 20 ms, p99 < raw + 50 ms
    dns_ms: u64,
    /// ping p95 allowance over the best raw RTT (S2c gate: 50 ms)
    ping_slack_ms: f64,
    /// (link, down at ms, back up at ms): S6 link failure
    kill: Option<(usize, u64, u64)>,
    /// the kill drops only client -> server (the server's frames still
    /// arrive, e.g. asymmetric upstream outage / route change)
    kill_c2s: bool,
    /// > 0: idle scenario, wire budget per link in KiB/min (S8)
    idle_kib_min: f64,
    /// idle scenarios: run the traffic preamble first (a session that has
    /// carried data, then goes quiet for an extended period)
    idle_preamble: bool,
    /// foreign load on link 0 before the flows: (from ms, to ms, c2s kbps, s2c kbps)
    cross: Vec<(u64, u64, u64, u64)>,
    /// the TCP flows start this late (they still end at dur_s)
    flows_at_ms: u64,
    /// > 0: the same flows also run from 0 to this point first (a warm-up
    /// that leaves the controller an estimate, then idle until flows_at_ms)
    warm_ms: u64,
    /// > 0: the warm-up is this many download flows only (download before
    /// upload, while the uplink carries only ACKs)
    warm_down: usize,
    /// at this point link 0 changes to this rate both ways (Mbps)
    rate_at: Option<(u64, f64)>,
    /// (link, step ms, [(c2s Mbps, s2c Mbps)]): the link's rates cycle
    /// through these pairs, one step each (a cellular modem)
    swing: Option<(usize, u64, &'static [(f64, f64)])>,
    /// flows_at_ms: the first 10 s must deliver at least this (Mbps)
    first10_mbps: f64,
    /// steady-state floor per direction (0 = half the link rate, at most 20)
    floor_mbps: f64,
    /// (at ms, for ms, loss per mille): a burst of client -> server loss on link 0
    c2s_burst: Option<(u64, u64, u32)>,
    /// (at ms, for ms, extra ms): link 0's client -> server delay grows by
    /// this much for a while (a queue elsewhere on the path, or egress
    /// queueing at the start of a UDP flood)
    c2s_delay_bump: Option<(u64, u64, f64)>,
    /// > 0: one 1300 B (bulk class) UDP message upstream every this many ms
    /// for the whole run, as iperf3's control messages during a download
    sparse_up_ms: u64,
    /// (at ms, links): from then on the client's sends on these links fail
    /// with EPERM while the server's frames still arrive (e.g. outbound
    /// firewall rule dropping a link)
    send_fail: Option<(u64, Vec<usize>)>,
    /// > 0: TCP offload in stream mode instead of synthetic TCP: this many
    /// verified byte streams each way through the stream layers (streams.rs)
    streams: usize,
    /// stream scenarios: steady floor each way (Mbps)
    stream_floor: f64,
    /// > 0: at this point link 0's policers go (stream scenarios)
    police_off_ms: u64,
    /// (up, Mbps): a constant-rate UDP flow of 1300 B datagrams the whole
    /// run, modeling live video (judged by loss, jitter and goodput)
    video: Option<(bool, f64)>,
    /// the video starts this late (0 = with the run)
    video_at_ms: u64,
    /// the video's source port (0 = 30000; 51820 makes it a WireGuard tunnel's,
    /// delivered in order behind holes as a VPN's TCP needs)
    video_sport: u16,
    /// the video's one-way p95 allowance over the raw delay (0 = 100 ms)
    video_slack_ms: f64,
    /// the video's datagram payload (0 = 1300 B)
    video_bytes: usize,
    /// the one-way quantile judged against the allowance (0 = p95; p99 for
    /// a QUIC-like flow, which takes a datagram this late for lost)
    video_q: f64,
}

fn base() -> Scenario {
    Scenario {
        name: "",
        desc: "",
        links: Vec::new(),
        dur_s: 20,
        ping_ms: 50,
        up: 0,
        down: 0,
        up_win_kb: 0,
        up_win_max_kb: 0,
        client_flows: 0,
        up_probe: false,
        dns_ms: 0,
        ping_slack_ms: 50.0,
        kill: None,
        kill_c2s: false,
        idle_kib_min: 0.0,
        idle_preamble: false,
        cross: Vec::new(),
        flows_at_ms: 0,
        warm_ms: 0,
        warm_down: 0,
        rate_at: None,
        swing: None,
        first10_mbps: 1.0,
        floor_mbps: 0.0,
        c2s_burst: None,
        c2s_delay_bump: None,
        sparse_up_ms: 0,
        send_fail: None,
        streams: 0,
        stream_floor: 0.0,
        police_off_ms: 0,
        video: None,
        video_at_ms: 0,
        video_sport: 0,
        video_slack_ms: 0.0,
        video_bytes: 0,
        video_q: 0.0,
    }
}

fn link_q(name: &'static str, delay_ms: f64, mbps: f64, loss_pct_c2s: f64, loss_pct_s2c: f64, queue_ms: f64) -> LinkSpec {
    link_qp(name, delay_ms, mbps, loss_pct_c2s, loss_pct_s2c, queue_ms, 0.0)
}

/// The link with a policer on each direction (Mbps, bucket KiB).
fn policed(mut l: LinkSpec, mbps: f64, kb: f64) -> LinkSpec {
    for p in [&mut l.c2s, &mut l.s2c] {
        p.police_kbps = mbps * 1000.0;
        p.police_kb = kb;
    }
    l
}

fn link_j(name: &'static str, delay_ms: f64, jitter_ms: f64, mbps: f64, loss_pct_c2s: f64, loss_pct_s2c: f64, queue_ms: f64) -> LinkSpec {
    let mut l = link_q(name, delay_ms, mbps, loss_pct_c2s, loss_pct_s2c, queue_ms);
    l.c2s.jitter_ms = jitter_ms;
    l.s2c.jitter_ms = jitter_ms;
    l
}

/// `flow_mbps`: per-UDP-flow policer on the path (0 = none).
fn link_qp(
    name: &'static str,
    delay_ms: f64,
    mbps: f64,
    loss_pct_c2s: f64,
    loss_pct_s2c: f64,
    queue_ms: f64,
    flow_mbps: f64,
) -> LinkSpec {
    let mk = |loss_pct: f64| ImpairParams {
        delay_ms,
        jitter_ms: 0.4,
        loss_pm: (loss_pct * 10.0) as u32,
        rate_kbps: mbps * 1000.0,
        queue_ms,
        flow_kbps: flow_mbps * 1000.0,
        police_kbps: 0.0,
        police_kb: 0.0,
    };
    LinkSpec { name, c2s: mk(loss_pct_c2s), s2c: mk(loss_pct_s2c) }
}

fn scenarios() -> Vec<Scenario> {
    vec![Scenario {
        name: "S2c_single_300rtt",
        desc: "1 link 40 Mbps @300ms RTT, 0.3% up / 1% down loss, 4 up + 4 down TCP, ping 50 ms",
        links: vec![link_q("eth0", 150.0, 40.0, 0.3, 1.0, 300.0)],
        dur_s: 20,
        ping_ms: 50,
        up: 4,
        down: 4,
        up_win_kb: 0,
        up_win_max_kb: 0,
        client_flows: 0,
        up_probe: false,
        ..base()
    },
    Scenario {
        name: "S2u_upload_win128k",
        desc: "S2c link, 1 upload TCP flow with a 128 KB client send buffer (macOS default), ping 50 ms",
        links: vec![link_q("eth0", 150.0, 40.0, 0.3, 1.0, 300.0)],
        dur_s: 20,
        ping_ms: 50,
        up: 1,
        down: 0,
        up_win_kb: 128,
        up_win_max_kb: 0,
        client_flows: 0,
        up_probe: false,
        ..base()
    },
    Scenario {
        name: "S2a_upload_autotune",
        desc: "S2c link, 1 upload TCP flow: send buffer 128 KB autosizing to 2 MB (macOS), receiver window autotuned (Linux)",
        links: vec![link_q("eth0", 150.0, 40.0, 0.3, 1.0, 300.0)],
        dur_s: 20,
        ping_ms: 50,
        up: 1,
        down: 0,
        up_win_kb: 128,
        up_win_max_kb: 2048,
        client_flows: 0,
        up_probe: false,
        ..base()
    },
    Scenario {
        name: "S2p_per_flow_cap",
        desc: "S2c link with every UDP flow policed to 3 Mbps; 1 upload TCP flow (autosizing client), 8 client flows per link",
        links: vec![link_qp("eth0", 150.0, 40.0, 0.3, 1.0, 300.0, 3.0)],
        dur_s: 20,
        ping_ms: 50,
        up: 1,
        down: 0,
        up_win_kb: 128,
        up_win_max_kb: 2048,
        client_flows: 8,
        up_probe: false,
        ..base()
    },
    Scenario {
        name: "S2p1_per_flow_cap_single",
        desc: "as S2p but the client uses a single UDP flow per link (reproduces the cap)",
        links: vec![link_qp("eth0", 150.0, 40.0, 0.3, 1.0, 300.0, 3.0)],
        dur_s: 20,
        ping_ms: 50,
        up: 1,
        down: 0,
        up_win_kb: 128,
        up_win_max_kb: 2048,
        client_flows: 1,
        up_probe: false,
        ..base()
    },
    Scenario {
        name: "S2l_download_loss5",
        desc: "S2c link with 5% down loss, 4 download TCP flows only",
        links: vec![link_q("eth0", 150.0, 40.0, 0.3, 5.0, 300.0)],
        dur_s: 20,
        ping_ms: 50,
        up: 0,
        down: 4,
        up_win_kb: 0,
        up_win_max_kb: 0,
        client_flows: 0,
        up_probe: false,
        ..base()
    },
    Scenario {
        name: "S2v_download_policed",
        desc: "8 Mbps @300ms RTT with a 5 ms queue (a policer: overload is dropped, not queued), 1% loss, 4 download TCP flows",
        links: vec![link_q("eth0", 150.0, 8.0, 0.3, 1.0, 5.0)],
        dur_s: 20,
        ping_ms: 50,
        up: 0,
        down: 4,
        up_win_kb: 0,
        up_win_max_kb: 0,
        client_flows: 0,
        up_probe: false,
        ..base()
    },
    Scenario {
        name: "S2e_download_loss8",
        desc: "device-like downlink: 20 Mbps @290ms RTT, 8% down / 0.1% up loss, 1 download TCP flow",
        links: vec![link_q("eth0", 145.0, 20.0, 0.1, 8.0, 300.0)],
        down: 1,
        ..base()
    },
    Scenario {
        name: "S2r_download_after_foreign_load",
        desc: "S2e link right after the session starts: 7 s of foreign download then 7 s of foreign upload at 120% of the link fill it (another tunnel on the same line), then 1 download TCP flow",
        links: vec![link_q("eth0", 145.0, 20.0, 0.1, 8.0, 300.0)],
        dur_s: 28,
        down: 1,
        cross: vec![(0, 7_000, 0, 24_000), (7_000, 14_000, 24_000, 0)],
        flows_at_ms: 14_000,
        ..base()
    },
    Scenario {
        name: "S2d_download_then_message",
        desc: "fresh session, 4 download TCP flows only; one 600 B bulk message upstream per second",
        links: vec![link_q("eth0", 150.0, 40.0, 0.3, 1.0, 300.0)],
        dur_s: 20,
        ping_ms: 50,
        up: 0,
        down: 4,
        up_win_kb: 0,
        up_win_max_kb: 0,
        client_flows: 0,
        up_probe: true,
        ..base()
    },
    Scenario {
        name: "S1_idle_latency",
        desc: "2 links (300 / 200 ms RTT, 3 ms jitter on the shorter), no load: ping p95 <= best link + 10 ms",
        links: vec![link_q("eth0", 150.0, 40.0, 0.0, 0.0, 300.0), link_j("lte", 100.0, 3.0, 20.0, 0.0, 0.0, 300.0)],
        dur_s: 12,
        ping_slack_ms: 10.0,
        ..base()
    },
    Scenario {
        name: "S6_link_failure",
        desc: "2 links (300 / 200 ms RTT, 20 Mbps each), 1 up + 1 down TCP, ping 50 ms; the 200 ms link dies at 8 s and returns at 14 s",
        links: vec![link_q("eth0", 150.0, 20.0, 0.3, 0.3, 300.0), link_q("lte", 100.0, 20.0, 0.3, 0.3, 300.0)],
        dur_s: 20,
        up: 1,
        down: 1,
        kill: Some((1, 8_000, 14_000)),
        ..base()
    },
    Scenario {
        name: "S6c_upstream_blackhole",
        desc: "S6 links and flows; at 8 s the 200 ms link silently loses everything client -> server while the server's frames still arrive (as for hours on the device), back at 24 s",
        links: vec![link_q("eth0", 150.0, 20.0, 0.3, 0.3, 300.0), link_q("lte", 100.0, 20.0, 0.3, 0.3, 300.0)],
        dur_s: 30,
        up: 1,
        down: 1,
        kill: Some((1, 8_000, 24_000)),
        kill_c2s: true,
        ..base()
    },
    Scenario {
        name: "S6s_link_skew",
        desc: "2 links of very different delay (one way 50 / 300 ms, 20 Mbps each, 0.3% loss), 1 up + 1 down TCP: the slow link's packets must not be skipped and delivered late (hole hold vs ARQ turnaround)",
        links: vec![link_q("eth0", 50.0, 20.0, 0.3, 0.3, 300.0), link_q("sat", 300.0, 20.0, 0.3, 0.3, 300.0)],
        dur_s: 20,
        up: 1,
        down: 1,
        floor_mbps: 10.0,
        ..base()
    },
    Scenario {
        name: "S8_idle_traffic",
        desc: "S2c link, no traffic at all: idle wire overhead per link <= 10 KiB/min",
        links: vec![link_q("eth0", 150.0, 40.0, 0.3, 1.0, 300.0)],
        dur_s: 30,
        ping_ms: 0,
        idle_kib_min: 10.0,
        ..base()
    },
    Scenario {
        name: "S8b_idle_after_traffic",
        desc: "two links (one way 150 / 180 ms, as eth0 + modem on the device), the iperf3-like preamble (two 600 B messages), then nothing: wire bytes per link <= 10 KiB/min from 5 s on",
        links: vec![link_q("eth0", 150.0, 40.0, 0.3, 1.0, 300.0), link_q("modem", 180.0, 20.0, 0.3, 1.0, 300.0)],
        dur_s: 30,
        ping_ms: 0,
        idle_kib_min: 10.0,
        idle_preamble: true,
        ..base()
    },
    Scenario {
        name: "S2q_deep_queue_loaded",
        desc: "one 20 Mbps link, 290 ms RTT, a 3 s bottleneck queue (cellular bufferbloat) filled by 16 Mbps of foreign load each way from 3 s to 11 s, 4 up + 4 down TCP: the link stays in use, nothing is judged half-open, the flows recover",
        links: vec![link_q("eth0", 145.0, 20.0, 0.3, 1.0, 3000.0)],
        dur_s: 25,
        up: 4,
        down: 4,
        cross: vec![(3_000, 11_000, 16_000, 16_000)],
        ..base()
    },
    Scenario {
        name: "S2i_idle_then_slower",
        desc: "one link, 290 ms RTT: 4 up TCP for 8 s at 40 Mbps, then idle while the link drops to 15 Mbps, then 4 up TCP again at 30 s (a stale high estimate must not over-pace into a slower path)",
        links: vec![link_q("eth0", 145.0, 40.0, 0.3, 1.0, 300.0)],
        dur_s: 42,
        up: 4,
        warm_ms: 8_000,
        rate_at: Some((10_000, 15.0)),
        flows_at_ms: 30_000,
        first10_mbps: 7.0,
        ..base()
    },
    Scenario {
        name: "S2b_burst_loss_upload",
        desc: "one 20 Mbps link, 290 ms RTT, 4 up TCP; at 8 s the uplink loses 40% for 0.5 s (a loss burst must recover promptly without cascading hole skips)",
        links: vec![link_q("eth0", 145.0, 20.0, 0.3, 1.0, 300.0)],
        dur_s: 20,
        up: 4,
        c2s_burst: Some((8_000, 500, 400)),
        ..base()
    },
    Scenario {
        name: "S8c_idle_lossy_probes",
        desc: "two links idle after the preamble, link 1 losing 60% client -> server: consecutive lost probes while idle must not judge it half-open, idle traffic per link <= 10 KiB/min",
        links: vec![link_q("eth0", 150.0, 40.0, 0.3, 1.0, 300.0), link_q("modem", 180.0, 20.0, 60.0, 1.0, 300.0)],
        dur_s: 55,
        ping_ms: 0,
        idle_kib_min: 10.0,
        idle_preamble: true,
        ..base()
    },
    Scenario {
        name: "S2j_sparse_bulk_then_upload",
        desc: "one 40 Mbps link, 290 ms RTT: 4 up TCP for 8 s, then idle with one 1300 B bulk message upstream every 6 s, then 4 up TCP again at 30 s (sparse messages must not decay the rate seed before bulk traffic resumes)",
        links: vec![link_q("eth0", 145.0, 40.0, 0.3, 1.0, 300.0)],
        dur_s: 42,
        up: 4,
        warm_ms: 8_000,
        flows_at_ms: 30_000,
        sparse_up_ms: 6_000,
        first10_mbps: 15.0,
        ..base()
    },
    Scenario {
        name: "S6f_send_errors",
        desc: "3 links (eth0 290 ms RTT 40 Mbps; two modems 200 / 220 ms RTT, 20 Mbps); at 2 s the client's sends on both modems start failing with EPERM (the server's frames still arrive) while the session is idle, 1 up + 1 down TCP from 8 s",
        links: vec![
            link_q("eth0", 145.0, 40.0, 0.3, 1.0, 300.0),
            link_q("modem", 100.0, 20.0, 0.3, 0.3, 300.0),
            link_q("modem2", 110.0, 20.0, 0.3, 0.3, 300.0),
        ],
        dur_s: 22,
        ping_ms: 0,
        up: 1,
        down: 1,
        flows_at_ms: 8_000,
        send_fail: Some((2_000, vec![1, 2])),
        first10_mbps: 10.0,
        ..base()
    },
    Scenario {
        name: "S2z_upload_after_download",
        desc: "one 40 Mbps link, 290 ms RTT, a fresh session: 4 down TCP for 8 s (the uplink carries only their ACKs), idle 4 s, then 4 up TCP (first upload after a download must ramp promptly)",
        links: vec![link_q("eth0", 145.0, 40.0, 0.3, 1.0, 300.0)],
        dur_s: 24,
        up: 4,
        warm_ms: 8_000,
        warm_down: 4,
        flows_at_ms: 12_000,
        first10_mbps: 20.0,
        ..base()
    },
    Scenario {
        name: "S2s_stream_300rtt",
        desc: "S2c link (40 Mbps, 300 ms RTT, 0.3% up / 1% down loss), TCP offload in stream mode: 4 up + 4 down streams of verified bytes, ping 50 ms",
        links: vec![link_q("eth0", 150.0, 40.0, 0.3, 1.0, 300.0)],
        streams: 4,
        stream_floor: 30.0,
        ..base()
    },
    Scenario {
        name: "S2t_stream_loss8",
        desc: "S2s with 8% down loss (0.3% up): 4 up + 4 down streams of verified bytes, ping 50 ms",
        links: vec![link_q("eth0", 150.0, 40.0, 0.3, 8.0, 300.0)],
        streams: 4,
        stream_floor: 25.0,
        ..base()
    },
    Scenario {
        name: "S2w_stream_shallow",
        desc: "S2s with a 30 ms bottleneck queue: Startup's overshoot drops hundreds of records at once and the data plane gives up on them; the stream layer must recover without stalling",
        links: vec![link_q("eth0", 150.0, 40.0, 0.3, 1.0, 30.0)],
        streams: 4,
        stream_floor: 25.0,
        ..base()
    },
    Scenario {
        name: "S2x_stream_policer",
        desc: "TCP offload in stream mode, 4 up + 4 down streams over a 100 Mbps line policed to 60 Mbps each way (1 MiB bucket: bursts pass at line rate, the sustained excess is dropped), 290 ms RTT, 1 s queue",
        links: vec![policed(link_q("eth0", 145.0, 100.0, 0.1, 0.1, 1000.0), 60.0, 1024.0)],
        streams: 4,
        stream_floor: 45.0,
        ..base()
    },
    Scenario {
        name: "S10u_video_up",
        desc: "S2c link (40 Mbps, 300 ms RTT, 0.3% up / 1% down loss): an 8 Mbps UDP video up next to 4 up TCP, ping 50 ms: the video keeps its rate with little loss and delay (live video backhaul)",
        links: vec![link_q("eth0", 150.0, 40.0, 0.3, 1.0, 300.0)],
        up: 4,
        video: Some((true, 8.0)),
        ..base()
    },
    Scenario {
        name: "S10d_video_down",
        desc: "S2c link: an 8 Mbps UDP video down next to 4 down TCP, ping 50 ms",
        links: vec![link_q("eth0", 150.0, 40.0, 0.3, 1.0, 300.0)],
        down: 4,
        video: Some((false, 8.0)),
        ..base()
    },
    Scenario {
        name: "S10a_udp_alone",
        desc: "S2c link: 25 Mbps UDP up alone (no TCP), ping 50 ms: a constant-rate flow below the link rate passes whole",
        links: vec![link_q("eth0", 150.0, 40.0, 0.3, 1.0, 300.0)],
        video: Some((true, 25.0)),
        ..base()
    },
    Scenario {
        name: "S10i_udp_after_idle",
        desc: "S2c link: 4 down TCP for 8 s, idle, then 31 Mbps UDP up from 20 s: the idle restart must not drop the first seconds",
        links: vec![link_q("eth0", 150.0, 40.0, 0.3, 1.0, 300.0)],
        dur_s: 30,
        warm_ms: 8_000,
        warm_down: 4,
        video: Some((true, 31.0)),
        video_at_ms: 20_000,
        ..base()
    },
    Scenario {
        name: "S10o_udp_overload_after_idle",
        desc: "S10i with 60 Mbps of UDP into the 40 Mbps link: the tunnel must reach the link rate within a few seconds without stalling Startup prematurely",
        links: vec![link_q("eth0", 150.0, 40.0, 0.3, 1.0, 300.0)],
        dur_s: 30,
        warm_ms: 8_000,
        warm_down: 4,
        video: Some((true, 60.0)),
        video_at_ms: 20_000,
        ..base()
    },
    Scenario {
        name: "S10b_udp_overload_delay_bump",
        desc: "S10o, and the uplink's delay grows 60 ms for the first second of the UDP: transient delay bump during Startup must not trap the tunnel at a low rate",
        links: vec![link_q("eth0", 150.0, 40.0, 0.3, 1.0, 300.0)],
        dur_s: 30,
        warm_ms: 8_000,
        warm_down: 4,
        video: Some((true, 60.0)),
        video_at_ms: 20_000,
        c2s_delay_bump: Some((20_000, 1_000, 60.0)),
        ..base()
    },
    Scenario {
        name: "S10w_tunnel_down_lossy",
        desc: "a 3 Mbps flow on a WireGuard port down a link losing 2.5% (a VPN's TCP in slow start sends this slowly): what follows a hole waits for its REPAIR in order, and that wait must stay short, one-way p95 <= raw + 30 ms",
        links: vec![link_q("eth0", 145.0, 40.0, 0.3, 2.5, 300.0)],
        video: Some((false, 3.0)),
        video_sport: 51820,
        video_slack_ms: 30.0,
        ..base()
    },
    Scenario {
        name: "S10x_big_udp_down_lossy",
        desc: "20 Mbps of 1440-byte UDP payloads (QUIC once its path-MTU probe found 1440 through the tun's 1500) down a link losing 2.5%: oversize packets split into two FEC-protected halves so one-way p99 <= raw + 75 ms (FEC repair instead of a full ARQ round trip)",
        links: vec![link_q("eth0", 145.0, 40.0, 0.3, 2.5, 300.0)],
        video: Some((false, 20.0)),
        video_sport: 4433,
        video_slack_ms: 75.0,
        video_bytes: 1440,
        video_q: 0.99,
        ..base()
    },
    Scenario {
        name: "S10y_udp_down_lossy",
        desc: "S10x with 1300-byte payloads (QUIC below the tunnel's inner_max): the reference a split packet's halves are held to",
        links: vec![link_q("eth0", 145.0, 40.0, 0.3, 2.5, 300.0)],
        video: Some((false, 20.0)),
        video_sport: 4433,
        video_slack_ms: 75.0,
        video_q: 0.99,
        ..base()
    },
    Scenario {
        name: "S10l_video_up_lossy",
        desc: "S10u with 5% loss each way",
        links: vec![link_q("eth0", 150.0, 40.0, 5.0, 5.0, 300.0)],
        up: 4,
        video: Some((true, 8.0)),
        ..base()
    },
    Scenario {
        name: "S2g_stream_policer_lifted",
        desc: "S2x, but the policers go at 12 s and the 100 Mbps line is free: the estimate must climb back, not stay at 60 for a fixed time (the path's rate moves both ways)",
        links: vec![policed(link_q("eth0", 145.0, 100.0, 0.1, 0.1, 1000.0), 60.0, 1024.0)],
        dur_s: 30,
        streams: 4,
        stream_floor: 70.0,
        police_off_ms: 12_000,
        ..base()
    },
    Scenario {
        name: "S2h_stream_loss12",
        desc: "S2s with 12% random loss each way: random loss alone must not cut the estimate (lo_kbps stays 0)",
        links: vec![link_q("eth0", 150.0, 40.0, 12.0, 12.0, 300.0)],
        streams: 4,
        stream_floor: 20.0,
        ..base()
    },
    Scenario {
        name: "S2y_stream_quiet",
        desc: "S2s without ping: only stream records cross the tunnel, nothing passes the tun",
        links: vec![link_q("eth0", 150.0, 40.0, 0.3, 1.0, 300.0)],
        ping_ms: 0,
        streams: 4,
        stream_floor: 30.0,
        ..base()
    },
    Scenario {
        name: "S6u_lossy_stream_upload",
        desc: "one high-loss uplink (145 ms one way, 36 Mbps, 5% loss client -> server, 0.3% back, 100 ms buffer), TCP offload in stream mode, 4 up + 4 down streams: ARQ must find every hole in flight, not only the 64 above cum",
        links: vec![link_q("eth0", 145.0, 36.0, 5.0, 0.3, 100.0)],
        streams: 4,
        stream_floor: 25.0,
        ..base()
    },
    Scenario {
        name: "S6m_multipath_stream",
        desc: "two healthy links of different delay (eth0 145 ms one way, 50 Mbps, 0.1% up / 8% down loss; modem 100 ms, 20 Mbps, 0.3%), TCP offload in stream mode, 4 up + 4 down streams: the second link must add capacity, not spurious retransmissions",
        links: vec![link_q("eth0", 145.0, 50.0, 0.1, 8.0, 300.0), link_q("modem", 100.0, 20.0, 0.3, 0.3, 300.0)],
        streams: 4,
        stream_floor: 45.0,
        ..base()
    },
    Scenario {
        name: "S6v_swinging_modem",
        desc: "eth0 (145 ms one way, 36 Mbps, 0.1% up / 0.3% down loss) beside a modem of the same delay whose rate swings every second (up 8-24, down 4-14 Mbps) behind a 3 s buffer, 4 up + 4 down streams: the modem must add capacity, never queue for seconds and hold the streams back",
        links: vec![link_q("eth0", 145.0, 36.0, 0.1, 0.3, 300.0), link_q("modem", 145.0, 14.0, 0.3, 0.3, 3000.0)],
        swing: Some((1, 1_000, &[(14.0, 8.0), (24.0, 14.0), (8.0, 4.0), (18.0, 10.0), (10.0, 6.0), (22.0, 12.0), (12.0, 5.0), (16.0, 9.0)])),
        streams: 4,
        stream_floor: 36.0,
        ..base()
    },
    Scenario {
        name: "S9_loaded_interactive",
        desc: "S2c load (4 up + 4 down TCP) plus a DNS query every 100 ms: DNS p95 <= raw + 20, p99 <= raw + 50 ms",
        links: vec![link_q("eth0", 150.0, 40.0, 0.3, 1.0, 300.0)],
        up: 4,
        down: 4,
        dns_ms: 100,
        ..base()
    }]
}

struct Check {
    what: String,
    pass: bool,
    detail: String,
}

fn snap(s: &Stats) -> std::collections::HashMap<String, u64> {
    // parse our own flat JSON counters
    let j = s.json(true);
    j.trim_matches(|c| c == '{' || c == '}')
        .split(',')
        .filter_map(|kv| {
            let (k, v) = kv.split_once(':')?;
            Some((k.trim_matches('"').to_string(), v.parse().ok()?))
        })
        .collect()
}

fn rate_mbps(samples: &[(u64, u64, u64)], from_ms: u64, to_ms: u64, up: bool) -> f64 {
    let pick = |t: u64| {
        samples
            .iter()
            .min_by_key(|s| s.0.abs_diff(t))
            .map(|s| (s.0, if up { s.1 } else { s.2 }))
            .unwrap_or((t, 0))
    };
    let (t0, b0) = pick(from_ms);
    let (t1, b1) = pick(to_ms);
    if t1 <= t0 {
        return 0.0;
    }
    (b1.saturating_sub(b0)) as f64 * 8.0 / ((t1 - t0) as f64 * 1000.0)
}

/// BENCH_CONF="k=v;k=v": config lines for both engines (A/B runs of a
/// knob with one binary, e.g. BENCH_CONF="rate_excess_pct=0;stream_repair=1")
pub(crate) fn bench_conf(c: &mut Config) {
    if let Ok(v) = std::env::var("BENCH_CONF") {
        c.parse_text(&v.replace(';', "\n")).expect("BENCH_CONF");
    }
}

fn run_scenario(sc: &Scenario, quick: bool, report: &mut String) -> bool {
    let dur_s = if quick { 8 } else { sc.dur_s };
    let steady_s = if dur_s >= 20 { 10 } else { (dur_s / 2).max(4) };
    // BENCH_LOG=2: the engines' info lines on stderr (default warnings only)
    crate::logx::set_level(std::env::var("BENCH_LOG").ok().and_then(|v| v.parse().ok()).unwrap_or(1));

    // server engine
    let mut scfg = Config::default();
    scfg.role = Role::Server;
    scfg.listen = "127.0.0.1:0".parse().unwrap();
    scfg.sim = true;
    scfg.stats_ms = 0;
    bench_conf(&mut scfg);
    let (sport, shost) = sim_pair(16384);
    let server = match Engine::start(scfg, Arc::new(sport)) {
        Ok(e) => e,
        Err(e) => {
            report.push_str(&format!("server start failed: {e}\n"));
            return false;
        }
    };
    let saddr = server.sh.local_addr().unwrap();

    let mut relays = Vec::new();
    for (i, ls) in sc.links.iter().enumerate() {
        relays.push(ImpairedLink::spawn(saddr, ls.c2s, ls.s2c, 0xC0FFEE + i as u64).expect("relay"));
    }

    let mut ccfg = Config::default();
    ccfg.role = Role::Client;
    ccfg.sim = true;
    ccfg.stats_ms = 0;
    bench_conf(&mut ccfg);
    if sc.client_flows > 0 {
        ccfg.flows_per_link = sc.client_flows;
    }
    for (i, ls) in sc.links.iter().enumerate() {
        ccfg.links.push(LinkCfg { name: ls.name.into(), src: None, peer: Some(relays[i].client_facing), weight: 1.0 });
    }
    let (cport, chost) = sim_pair(16384);
    let client = Engine::start(ccfg, Arc::new(cport)).expect("client start");
    let cagent = HostAgent::spawn(chost, false);
    let sagent = HostAgent::spawn(shost, true);

    let t_hs = mono_us();
    while mono_us() < t_hs + 3_000_000 && !(client.sh.established.load(std::sync::atomic::Ordering::Relaxed)
        && server.sh.established.load(std::sync::atomic::Ordering::Relaxed))
    {
        std::thread::sleep(Duration::from_millis(5));
    }
    let hs_ms = (mono_us() - t_hs) / 1000;
    let est = client.sh.established.load(std::sync::atomic::Ordering::Relaxed);
    let c0 = snap(&client.sh.stats);
    let s0 = snap(&server.sh.stats);

    let raw_rtt_ms = sc.links.iter().map(|l| l.c2s.delay_ms + l.s2c.delay_ms).fold(f64::MAX, f64::min);
    let init_rtt_ms = raw_rtt_ms;
    // synthetic TCP segments carry 1200 B of payload
    let pk = |kb: u32| (kb as f64 * 1024.0 / 1200.0).floor();
    let up_win = if sc.up_win_kb == 0 {
        SendBuf::UNLIMITED
    } else {
        SendBuf { init_pkts: pk(sc.up_win_kb), max_pkts: pk(sc.up_win_kb.max(sc.up_win_max_kb)) }
    };
    // iperf3-like preamble: interactive traffic for a second, then one
    // small bulk control message each way, then the measured flows. A
    // fresh session's first ACKs race the first DATA here: reports sent before
    // any DATA must not poison min_rtt with near-zero samples.
    let idle = sc.idle_kib_min > 0.0;
    let ping = (sc.ping_ms > 0).then(|| ping_flow(&cagent, sc.ping_ms));
    if !idle || sc.idle_preamble {
        std::thread::sleep(Duration::from_millis(1000));
        let ctl = |agent: &HostAgent, from: [u8; 4], to: [u8; 4]| {
            let mut pay = vec![0x5au8; 600];
            // seq 0: the CBR sink counts it but it is no flow's (0x5a5a5a5a
            // made every later flow look 100% lost)
            pay[..4].copy_from_slice(&0u32.to_le_bytes());
            pay[4..12].copy_from_slice(&mono_us().to_le_bytes());
            let _ = agent.inject.try_send(crate::classify::testpkt::ipv4(17, from, to, &crate::classify::testpkt::udp(30001, 9, &pay)));
        };
        ctl(&cagent, CLIENT_IP, NET_IP);
        std::thread::sleep(Duration::from_millis(60));
        ctl(&sagent, NET_IP, CLIENT_IP);
        std::thread::sleep(Duration::from_millis(400));
    }
    let t0 = mono_us();
    let dns = (sc.dns_ms > 0).then(|| dns_flow(&cagent, sc.dns_ms));
    // S8: idle wire bytes per link from 5 s on (handshake and the first
    // probes settled); S6: bytes the revived link carries
    let mut idle_mark: Option<(u64, Vec<u64>)> = None;
    let mut revive_mark: Option<u64> = None;
    let mut killed = false;
    let mut c2s_saved = None;
    let upmsg = if sc.up_probe { Some(cbr_flow(&cagent, (628.0 * 8.0) / 1e6, 600, CLIENT_IP, NET_IP, 30000)) } else { None };
    let _sparse = (sc.sparse_up_ms > 0).then(|| cbr_flow(&cagent, (1328.0 * 8.0) / (sc.sparse_up_ms as f64 * 1000.0), 1300, CLIENT_IP, NET_IP, 30000));
    let vport = if sc.video_sport == 0 { 30000 } else { sc.video_sport };
    let vbytes = if sc.video_bytes == 0 { 1300 } else { sc.video_bytes };
    let start_video = || sc.video.map(|(up, mbps)| if up { cbr_flow(&cagent, mbps, vbytes, CLIENT_IP, NET_IP, vport) } else { cbr_flow(&sagent, mbps, vbytes, NET_IP, CLIENT_IP, vport) });
    let mut _video = if sc.video_at_ms == 0 { start_video() } else { None };
    // the video's receiver, and its (received, highest seq) when the steady window began
    let video_rx = |up: bool| if up { &sagent } else { &cagent };
    let mut video_mark: Option<(u64, u32)> = None;
    let flow_us = (dur_s * 1000).saturating_sub(sc.flows_at_ms) * 1000;
    let start_flows = || {
        let ups: Vec<_> =
            (0..sc.up).map(|i| aimd_flow(&cagent, 5000 + i as u16, flow_us, CLIENT_IP, NET_IP, init_rtt_ms, up_win)).collect();
        let downs: Vec<_> = (0..sc.down)
            .map(|i| aimd_flow(&sagent, 5050 + i as u16, flow_us, NET_IP, CLIENT_IP, init_rtt_ms, SendBuf::UNLIMITED))
            .collect();
        (ups, downs)
    };
    let (mut ups, mut downs) = if sc.flows_at_ms == 0 { start_flows() } else { (Vec::new(), Vec::new()) };
    let _warm: Vec<_> = if sc.warm_ms > 0 {
        let (wu, wd) = if sc.warm_down > 0 { (0, sc.warm_down) } else { (sc.up, sc.down) };
        let ups = (0..wu).map(|i| aimd_flow(&cagent, 5020 + i as u16, sc.warm_ms * 1000, CLIENT_IP, NET_IP, init_rtt_ms, up_win));
        let downs = (0..wd).map(|i| aimd_flow(&sagent, 5070 + i as u16, sc.warm_ms * 1000, NET_IP, CLIENT_IP, init_rtt_ms, SendBuf::UNLIMITED));
        ups.chain(downs).collect()
    } else {
        Vec::new()
    };
    let mut rate_changed = false;
    let mut burst_saved: Option<ImpairParams> = None;
    let mut burst_done = false;
    let mut bump_saved: Option<ImpairParams> = None;
    let mut bump_done = false;
    let mut flows_started = sc.flows_at_ms == 0;

    let mut samples: Vec<(u64, u64, u64)> = Vec::new();
    let mut trace = String::new();
    let mut next_trace = 0u64;
    let mut ping_full: Option<crate::util::Hist> = None;
    // per-second counter deltas (sender: data_tx retx bulk_q_drop; receiver:
    // hole_skip giveup data_dup_drop fec_recovered late_deliver)
    let dkeys = ["data_tx", "retx", "bulk_q_drop", "hole_skip", "giveup", "data_dup_drop", "fec_recovered", "late_deliver"];
    let (mut cprev, mut sprev) = (snap(&client.sh.stats), snap(&server.sh.stats));
    loop {
        let t_ms = (mono_us() - t0) / 1000;
        let up_b: u64 = sagent.state.aimd_delivered().iter().map(|x| x.1).sum();
        let dn_b: u64 = cagent.state.aimd_delivered().iter().map(|x| x.1).sum();
        samples.push((t_ms, up_b, dn_b));
        if t_ms >= next_trace {
            next_trace += 1000;
            let r = |up| rate_mbps(&samples, t_ms.saturating_sub(1000), t_ms, up);
            let q: Vec<String> = relays
                .iter()
                .map(|l| {
                    let (a, b) = l.ctl.take_backlog();
                    format!("{}/{}", a / 1000, b / 1000)
                })
                .collect();
            let (cnow, snow) = (snap(&client.sh.stats), snap(&server.sh.stats));
            let dl = |a: &std::collections::HashMap<String, u64>, b: &std::collections::HashMap<String, u64>| {
                dkeys
                    .iter()
                    .map(|k| b.get(*k).copied().unwrap_or(0).saturating_sub(a.get(*k).copied().unwrap_or(0)).to_string())
                    .collect::<Vec<_>>()
                    .join("/")
            };
            trace.push_str(&format!(
                "t={:>2}s up {:5.1} dn {:5.1} linkq(ms c2s/s2c) {} | C {} | S {} | dC {} | dS {}\n",
                t_ms / 1000,
                r(true),
                r(false),
                q.join(" "),
                client.sh.gauges(),
                server.sh.gauges(),
                dl(&cprev, &cnow),
                dl(&sprev, &snow)
            ));
            cprev = cnow;
            sprev = snow;
        }
        if let Some((at, dur, pm)) = sc.c2s_burst {
            if burst_saved.is_none() && !burst_done && t_ms >= at {
                let c = relays[0].ctl.c2s();
                burst_saved = Some(c);
                relays[0].ctl.set_c2s(ImpairParams { loss_pm: pm, ..c });
            }
            if !burst_done && t_ms >= at + dur {
                if let Some(c) = burst_saved.take() {
                    relays[0].ctl.set_c2s(c);
                    burst_done = true;
                }
            }
        }
        if let Some((at, dur, extra)) = sc.c2s_delay_bump {
            if bump_saved.is_none() && !bump_done && t_ms >= at {
                let c = relays[0].ctl.c2s();
                bump_saved = Some(c);
                relays[0].ctl.set_c2s(ImpairParams { delay_ms: c.delay_ms + extra, ..c });
            }
            if !bump_done && t_ms >= at + dur {
                if let Some(c) = bump_saved.take() {
                    relays[0].ctl.set_c2s(c);
                    bump_done = true;
                }
            }
        }
        if let Some((at, mbps)) = sc.rate_at {
            if !rate_changed && t_ms >= at {
                let c = relays[0].ctl.c2s();
                relays[0].ctl.set_c2s(ImpairParams { rate_kbps: mbps * 1000.0, ..c });
                let d = relays[0].ctl.s2c();
                relays[0].ctl.set_s2c(ImpairParams { rate_kbps: mbps * 1000.0, ..d });
                rate_changed = true;
            }
        }
        if let Some((li, step, rates)) = sc.swing {
            let (up, down) = rates[(t_ms / step) as usize % rates.len()];
            let c = relays[li].ctl.c2s();
            if c.rate_kbps != up * 1000.0 {
                relays[li].ctl.set_c2s(ImpairParams { rate_kbps: up * 1000.0, ..c });
                let d = relays[li].ctl.s2c();
                relays[li].ctl.set_s2c(ImpairParams { rate_kbps: down * 1000.0, ..d });
            }
        }
        if _video.is_none() && sc.video.is_some() && t_ms >= sc.video_at_ms {
            _video = start_video();
        }
        if !flows_started && t_ms >= sc.flows_at_ms {
            (ups, downs) = start_flows();
            flows_started = true;
        }
        if let Some((at, ls)) = &sc.send_fail {
            if t_ms >= *at {
                for &i in ls {
                    client.sh.links[i].sim_send_fail.store(true, std::sync::atomic::Ordering::Relaxed);
                }
            }
        }
        let cross = sc.cross.iter().find(|c| t_ms >= c.0 && t_ms < c.1).map_or((0, 0), |c| (c.2, c.3));
        relays[0].ctl.set_cross(cross.0, cross.1);
        if let Some((li, down_ms, up_ms)) = sc.kill {
            if !killed && t_ms >= down_ms && t_ms < up_ms {
                if sc.kill_c2s {
                    let p = relays[li].ctl.c2s();
                    c2s_saved = Some(p);
                    relays[li].ctl.set_c2s(ImpairParams { loss_pm: 1000, ..p });
                } else {
                    relays[li].ctl.kill();
                }
                killed = true;
            }
            if killed && t_ms >= up_ms {
                match c2s_saved.take() {
                    Some(p) => relays[li].ctl.set_c2s(p),
                    None => relays[li].ctl.revive(),
                }
                killed = false;
            }
            if revive_mark.is_none() && t_ms >= up_ms + 2000 {
                revive_mark = Some(relays[li].ctl.wire_bytes());
            }
        }
        if idle && idle_mark.is_none() && t_ms >= 5000 {
            idle_mark = Some((t_ms, relays.iter().map(|l| l.ctl.wire_bytes()).collect()));
        }
        if ping_full.is_none() && t_ms >= (dur_s - steady_s) * 1000 {
            // split ping stats: whole run vs steady window
            let mut p = cagent.state.ping.lock().unwrap();
            ping_full = p.rtt.replace(crate::util::Hist::new());
            cagent.state.dns.lock().unwrap().rtt.replace(crate::util::Hist::new());
            if let Some((up, _)) = sc.video {
                let mut c = video_rx(up).state.cbr.lock().unwrap();
                video_mark = Some((c.recv, c.max_seq));
                c.owd = Some(crate::util::Hist::new());
            }
        }
        if t_ms >= dur_s * 1000 {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let up_rep: Vec<_> = ups.into_iter().map(|f| f.join()).collect();
    let dn_rep: Vec<_> = downs.into_iter().map(|f| f.join()).collect();
    if let Some(p) = ping {
        p.stop();
    }
    if let Some(d) = dns {
        d.stop();
    }
    if let Some(u) = upmsg {
        u.stop();
    }
    let end_ms = samples.last().map(|s| s.0).unwrap_or(0);
    let c1 = snap(&client.sh.stats);
    let s1 = snap(&server.sh.stats);
    let d = |a: &std::collections::HashMap<String, u64>, b: &std::collections::HashMap<String, u64>, k: &str| {
        b.get(k).copied().unwrap_or(0).saturating_sub(a.get(k).copied().unwrap_or(0))
    };

    let up_avg = rate_mbps(&samples, 0, end_ms, true);
    let dn_avg = rate_mbps(&samples, 0, end_ms, false);
    let up_st = rate_mbps(&samples, end_ms.saturating_sub(steady_s * 1000), end_ms, true);
    let dn_st = rate_mbps(&samples, end_ms.saturating_sub(steady_s * 1000), end_ms, false);
    // first 1 s window at >= 75% of the link rate
    // a rate change makes the new rate the one to judge by
    let link_mbps = match sc.rate_at {
        Some((_, mbps)) => mbps,
        None => sc.links.iter().map(|l| l.s2c.rate_kbps / 1000.0).sum::<f64>(),
    };
    let ramp = |up: bool| {
        (1..=end_ms / 1000)
            .find(|s| rate_mbps(&samples, (s - 1) * 1000, s * 1000, up) >= 0.75 * link_mbps)
            .map(|s| format!("{s}s"))
            .unwrap_or_else(|| "never".into())
    };
    let owd_up = {
        let p = sagent.state.ping.lock().unwrap();
        let h = p.rtt.as_ref().unwrap();
        (h.quantile_us(0.5), h.quantile_us(0.95))
    };
    let (p50, p95, p99, sent, recv, full95) = {
        let p = cagent.state.ping.lock().unwrap();
        let h = p.rtt.as_ref().unwrap();
        let mut all = ping_full.clone().unwrap_or_else(crate::util::Hist::new);
        all.merge(h);
        (h.quantile_us(0.5), h.quantile_us(0.95), h.quantile_us(0.99), p.sent, p.recv, all.quantile_us(0.95))
    };
    let wire = d(&c0, &c1, "wire_tx_bytes") + d(&s0, &s1, "wire_tx_bytes");
    let useful = d(&c0, &c1, "tun_tx_bytes") + d(&s0, &s1, "tun_tx_bytes");
    let overhead = if useful > 0 { wire as f64 / useful as f64 } else { 0.0 };

    let ms = |us: u64| us as f64 / 1000.0;
    let mut checks = vec![Check { what: "session established".into(), pass: est, detail: format!("{hs_ms} ms") }];
    if sc.up_probe {
        let c = sagent.state.cbr.lock().unwrap();
        let h = c.owd.as_ref().unwrap();
        let owd_raw = sc.links.iter().map(|l| l.c2s.delay_ms).fold(f64::MAX, f64::min);
        checks.push(Check {
            what: "every upstream message delivered, none stalled > 1 s".into(),
            pass: c.recv >= (dur_s - 2) && h.max_us() <= 1_000_000,
            detail: format!(
                "{} received, p50 {:.0} / max {:.0} ms (raw {:.0})",
                c.recv,
                h.quantile_us(0.5) as f64 / 1000.0,
                h.max_us() as f64 / 1000.0,
                owd_raw
            ),
        });
    }
    if sc.up_win_max_kb > sc.up_win_kb {
        // autosizing client: should end up limited by the link, not the buffer
        checks.push(Check {
            what: format!("steady up (last {steady_s}s) >= 20 Mbps with an autosizing client"),
            pass: up_st >= 20.0,
            detail: format!("{up_st:.1}"),
        });
    } else if sc.up_win_kb > 0 {
        // a window-limited flow can do at most win/RTT; the tunnel should
        // get it close to that ceiling at the raw RTT
        let ceil = sc.up_win_kb as f64 * 1024.0 * 8.0 / (raw_rtt_ms * 1000.0) * sc.up as f64;
        checks.push(Check {
            what: format!("steady up (last {steady_s}s) >= 85% of window ceiling {ceil:.1} Mbps"),
            pass: up_st >= 0.85 * ceil,
            detail: format!("{up_st:.1} ({:.0}%)", 100.0 * up_st / ceil),
        });
    } else if let Some((li, down_ms, up_ms)) = sc.kill {
        // Link-failure recovery: the tunnel carries on over the surviving link,
        // interactive traffic is back within 3 s, and the returning link is
        // used again
        let gap = cagent.state.ping.lock().unwrap().max_gap_us;
        checks.push(Check { what: "longest ping gap <= 3 s".into(), pass: gap <= 3_000_000, detail: format!("{:.2} s", gap as f64 / 1e6) });
        let (u, d) = (rate_mbps(&samples, down_ms + 3000, up_ms, true), rate_mbps(&samples, down_ms + 3000, up_ms, false));
        checks.push(Check {
            what: format!("link {li} down: up and down each >= 5 Mbps from 3 s after the failure"),
            pass: u >= 5.0 && d >= 5.0,
            detail: format!("up {u:.1} / down {d:.1}"),
        });
        let back = relays[li].ctl.wire_bytes().saturating_sub(revive_mark.unwrap_or(u64::MAX));
        checks.push(Check {
            what: format!("link {li} back: carries >= 1 MB from 2 s after its return"),
            pass: back >= 1_000_000,
            detail: format!("{:.1} MB", back as f64 / 1e6),
        });
    } else {
        // S2c gate: 20 Mbps on its 40 Mbps link; slower links: half their rate
        let floor = if sc.floor_mbps > 0.0 { sc.floor_mbps } else { (0.5 * link_mbps).min(20.0) };
        if sc.down > 0 {
            checks.push(Check { what: format!("steady down (last {steady_s}s) >= {floor:.0} Mbps"), pass: dn_st >= floor, detail: format!("{dn_st:.1}") });
        }
        if sc.up > 0 {
            checks.push(Check { what: format!("steady up (last {steady_s}s) >= {floor:.0} Mbps"), pass: up_st >= floor, detail: format!("{up_st:.1}") });
        }
    }
    if sc.flows_at_ms > 0 {
        let (u, d) = (rate_mbps(&samples, sc.flows_at_ms, sc.flows_at_ms + 10_000, true), rate_mbps(&samples, sc.flows_at_ms, sc.flows_at_ms + 10_000, false));
        checks.push(Check {
            what: format!("first 10 s of the flows deliver >= {:.0} Mbps", sc.first10_mbps),
            pass: (sc.up == 0 || u >= sc.first10_mbps) && (sc.down == 0 || d >= sc.first10_mbps),
            detail: format!("up {u:.1} / down {d:.1}"),
        });
    }
    if sc.ping_ms > 0 && sc.kill.is_none() {
        checks.push(Check {
            what: format!("ping p95 (last {steady_s}s) <= raw + {:.0} ms", sc.ping_slack_ms),
            pass: ms(p95) <= raw_rtt_ms + sc.ping_slack_ms,
            detail: format!("{:.0} (raw {:.0}; whole run {:.0})", ms(p95), raw_rtt_ms, ms(full95)),
        });
    }
    if let Some((up, mbps)) = sc.video {
        let c = video_rx(up).state.cbr.lock().unwrap();
        let (r0, s0) = video_mark.unwrap_or((0, 0));
        let sent = c.max_seq.saturating_sub(s0) as f64;
        let got = c.recv.saturating_sub(r0) as f64;
        let loss = if sent > 0.0 { (1.0 - got / sent).max(0.0) * 100.0 } else { 100.0 };
        let h = c.owd.as_ref().unwrap();
        let raw = sc.links.iter().map(|l| if up { l.c2s.delay_ms } else { l.s2c.delay_ms }).fold(f64::MAX, f64::min);
        let q = if sc.video_q > 0.0 { sc.video_q } else { 0.95 };
        let (o50, o95, oq, omax) = (ms(h.quantile_us(0.5)), ms(h.quantile_us(0.95)), ms(h.quantile_us(q)), ms(h.max_us()));
        let slack = if sc.video_slack_ms > 0.0 { sc.video_slack_ms } else { 100.0 };
        let qn = format!("p{:.0}", q * 100.0);
        checks.push(Check {
            what: format!("UDP {mbps:.0} Mbps {} (last {steady_s}s): loss <= 1%, one-way {qn} <= raw + {slack:.0} ms", if up { "up" } else { "down" }),
            pass: loss <= 1.0 && oq <= raw + slack,
            detail: if q == 0.95 {
                format!("loss {loss:.2}%, one-way p50/p95/max {o50:.0}/{o95:.0}/{omax:.0} ms (raw {raw:.0})")
            } else {
                format!("loss {loss:.2}%, one-way p50/p95/{qn}/max {o50:.0}/{o95:.0}/{oq:.0}/{omax:.0} ms (raw {raw:.0})")
            },
        });
    }
    if sc.dns_ms > 0 {
        let d = cagent.state.dns.lock().unwrap();
        let h = d.rtt.as_ref().unwrap();
        let (d95, d99) = (ms(h.quantile_us(0.95)), ms(h.quantile_us(0.99)));
        checks.push(Check {
            what: format!("DNS under load (last {steady_s}s): p95 <= raw + 20, p99 <= raw + 50 ms"),
            pass: d95 <= raw_rtt_ms + 20.0 && d99 <= raw_rtt_ms + 50.0,
            detail: format!("p95 {d95:.0} / p99 {d99:.0} (raw {raw_rtt_ms:.0}; {}/{} answered)", d.recv, d.sent),
        });
    }
    if let Some((t_mark, b0)) = &idle_mark {
        let mins = end_ms.saturating_sub(*t_mark) as f64 / 60_000.0;
        let rates: Vec<f64> = relays.iter().zip(b0).map(|(l, b)| (l.ctl.wire_bytes() - b) as f64 / 1024.0 / mins).collect();
        checks.push(Check {
            what: format!("idle wire traffic <= {:.0} KiB/min per link", sc.idle_kib_min),
            pass: rates.iter().all(|r| *r <= sc.idle_kib_min),
            detail: rates.iter().map(|r| format!("{r:.1}")).collect::<Vec<_>>().join(" / ") + " KiB/min",
        });
    }
    // no fault injected: no link may be judged half-open (an answer queued
    // behind bulk load is not a link fault).
    if sc.kill.is_none() && sc.send_fail.is_none() {
        let h = c1.get("half_open").copied().unwrap_or(0).saturating_sub(c0.get("half_open").copied().unwrap_or(0));
        checks.push(Check { what: "no link judged half-open without a fault".into(), pass: h == 0, detail: format!("{h}") });
    }
    let all = checks.iter().all(|c| c.pass);

    report.push_str(&format!("## {} — {}\n\n", sc.name, sc.desc));
    report.push_str(&format!("duration {dur_s}s, steady window last {steady_s}s\n\n"));
    report.push_str("| metric | up | down |\n|---|---|---|\n");
    report.push_str(&format!("| goodput avg (Mbps) | {up_avg:.1} | {dn_avg:.1} |\n"));
    report.push_str(&format!("| goodput steady (Mbps) | {up_st:.1} | {dn_st:.1} |\n"));
    report.push_str(&format!("| time to 75% of link rate | {} | {} |\n", ramp(true), ramp(false)));
    let tcp = |r: &[flows::AimdReport]| {
        let retx: u64 = r.iter().map(|x| x.retx).sum();
        let le: u64 = r.iter().map(|x| x.loss_events).sum();
        let mut rtts: Vec<f64> = r.iter().map(|x| x.rtt_ms_p50).collect();
        rtts.sort_by(|a, b| a.partial_cmp(b).unwrap());
        (retx, le, rtts.get(rtts.len() / 2).copied().unwrap_or(0.0))
    };
    let (ur, ul, urtt) = tcp(&up_rep);
    let (dr, dl, drtt) = tcp(&dn_rep);
    report.push_str(&format!("| TCP retx / loss events | {ur} / {ul} | {dr} / {dl} |\n"));
    report.push_str(&format!("| TCP rtt p50 (ms) | {urtt:.0} | {drtt:.0} |\n\n"));
    report.push_str(&format!(
        "ping (last {steady_s}s) p50/p95/p99 {:.0}/{:.0}/{:.0} ms, {}/{} answered, c2s one-way p50/p95 {:.0}/{:.0} (whole run) | overhead {:.3} (wire/useful)\n\n",
        ms(p50),
        ms(p95),
        ms(p99),
        recv,
        sent,
        ms(owd_up.0),
        ms(owd_up.1),
        overhead
    ));
    let keys = [
        "data_tx", "retx", "repair_tx", "groups_tx", "ack_tx", "direct_tx", "bulk_q_drop", "fec_recovered", "fec_fail",
        "hole_skip", "late_deliver", "giveup", "data_dup_drop", "epoch_drop", "send_err", "retx_late", "retx_fill_n",
    ];
    // ARQ turnaround seen by each receiver: mean / max ms from the packet
    // behind a hole arriving to the retransmission filling it
    let fill = |a: &std::collections::HashMap<String, u64>, b: &std::collections::HashMap<String, u64>| {
        let n = d(a, b, "retx_fill_n");
        let mean = if n > 0 { d(a, b, "retx_fill_us") as f64 / n as f64 / 1000.0 } else { 0.0 };
        format!("retx_fill mean/max {:.0}/{:.0} ms", mean, b.get("retx_fill_max_us").copied().unwrap_or(0) as f64 / 1000.0)
    };
    report.push_str(&format!("client {}; server {}\n\n", fill(&c0, &c1), fill(&s0, &s1)));
    let row = |a: &std::collections::HashMap<String, u64>, b: &std::collections::HashMap<String, u64>| {
        keys.iter().map(|k| format!("{k}={}", d(a, b, k))).collect::<Vec<_>>().join(" ")
    };
    report.push_str(&format!("client: {}\n\nserver: {}\n\n", row(&c0, &c1), row(&s0, &s1)));
    for (i, r) in relays.iter().enumerate() {
        let (pc, ps) = r.ctl.policed();
        let [c, s] = r.ctl.drops();
        report.push_str(&format!(
            "link {i}: {} NAT flows, policed c2s/s2c {pc}/{ps}; c2s fwd/loss/queue/dead {}/{}/{}/{}; s2c fwd/loss/queue/dead {}/{}/{}/{}\n\n",
            r.ctl.flows(),
            c.0,
            c.1,
            c.2,
            c.3,
            s.0,
            s.1,
            s.2,
            s.3
        ));
    }
    for c in &checks {
        report.push_str(&format!("- [{}] {} — {}\n", if c.pass { "PASS" } else { "FAIL" }, c.what, c.detail));
    }
    report.push_str("\n<details><summary>per-second trace</summary>\n\n```\n");
    report.push_str(&trace);
    report.push_str("```\n</details>\n\n");

    cagent.stop();
    sagent.stop();
    client.stop();
    server.stop();
    for r in relays {
        r.stop();
    }
    all
}

pub fn run_bench(filter: Option<&str>, quick: bool, out_dir: Option<&str>) -> i32 {
    std::thread::spawn(|| {
        std::thread::sleep(Duration::from_secs(WATCHDOG_S));
        eprintln!("bench watchdog: exceeded {WATCHDOG_S} s, aborting");
        std::process::exit(4);
    });
    let list: Vec<Scenario> = scenarios().into_iter().filter(|s| filter.map_or(true, |f| s.name.contains(f))).collect();
    if list.is_empty() {
        eprintln!("no scenario matches {filter:?}");
        return 2;
    }
    let mut report = format!("# mpf bench — {} (git {})\n\n", env!("CARGO_PKG_VERSION"), option_env!("MPF_GIT").unwrap_or("dev"));
    let mut ok = true;
    for sc in &list {
        eprintln!("== {} ({}s)", sc.name, if quick { 8 } else { sc.dur_s });
        ok &= if sc.streams > 0 { streams::run(sc, quick, &mut report) } else { run_scenario(sc, quick, &mut report) };
    }
    println!("{report}");
    if let Some(dir) = out_dir {
        let _ = std::fs::create_dir_all(dir);
        let path = format!("{dir}/report.md");
        if std::fs::write(&path, &report).is_ok() {
            eprintln!("report written to {path}");
        }
    }
    if ok {
        0
    } else {
        1
    }
}
