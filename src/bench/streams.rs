// Stream-mode bench (S2s, S2t): the TCP offload's stream layer at both ends
// of the simulated tunnel. The long haul is the stream layer itself, never
// a kernel TCP; the LAN host and the destination are loopback sockets in
// this process, mirroring the client and server local legs in deployment.
// Each flow writes a deterministic byte pattern for the run and half-closes;
// the far end checks every byte and the exact length, then half-closes
// back, so each stream ends with FIN both ways.
//
// Judged: steady throughput each way (last 10 s), ping p95 <= raw + 50 ms
// (ICMP rides DIRECT next to the streams), every byte verified, no stream
// reset, no record dropped by a receiver.

use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use super::flows::{ping_flow, HostAgent};
use super::impair::{ImpairParams, ImpairedLink};
use super::{bench_conf, rate_mbps, snap, Check, Scenario};
use crate::cfg::{Cidr, Config, LinkCfg, Role};
use crate::engine::Engine;
use crate::offload::Acl;
use crate::stream::{StreamCfg, Streams, DATA_HDR};
use crate::tunio::sim_pair;
use crate::util::mono_us;

/// Byte `i` of flow `seed`: 8 bytes of splitmix64 per 8-byte word.
fn pattern(seed: u64, off: u64, buf: &mut [u8]) {
    let mut w = u64::MAX;
    let mut word = 0u64;
    for (k, b) in buf.iter_mut().enumerate() {
        let i = off + k as u64;
        if i >> 3 != w {
            w = i >> 3;
            let mut z = seed.wrapping_add(w.wrapping_mul(0x9e37_79b9_7f4a_7c15));
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            word = z ^ (z >> 31);
        }
        *b = (word >> ((i & 7) * 8)) as u8;
    }
}

#[derive(Default)]
struct FlowState {
    sent: AtomicU64,
    got: AtomicU64,
    eof: AtomicBool,          // the reader saw EOF
    bad: Mutex<Option<String>>, // first mismatch or error
}

/// Write the pattern until `stop`, half-close, then read to EOF (the other
/// end half-closes back once it has seen ours).
fn writer(s: TcpStream, seed: u64, st: Arc<FlowState>, stop: Arc<AtomicBool>) {
    let _ = s.set_write_timeout(Some(Duration::from_millis(100)));
    let mut buf = vec![0u8; 64 << 10];
    let mut off = 0u64;
    while !stop.load(Relaxed) {
        pattern(seed, off, &mut buf);
        let mut b = &buf[..];
        while !b.is_empty() && !stop.load(Relaxed) {
            match (&s).write(b) {
                Ok(n) => {
                    b = &b[n..];
                    off += n as u64;
                    st.sent.store(off, Relaxed);
                }
                Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut | std::io::ErrorKind::Interrupted) => {}
                Err(e) => {
                    *st.bad.lock().unwrap() = Some(format!("write: {e}"));
                    return;
                }
            }
        }
        // a partial block: the next round regenerates from `off`
    }
    let _ = s.shutdown(Shutdown::Write);
    let _ = s.set_read_timeout(Some(Duration::from_secs(15)));
    let _ = (&s).read_to_end(&mut Vec::new());
}

/// Read and check every byte until EOF, then half-close back.
fn reader(s: TcpStream, seed: u64, st: Arc<FlowState>) {
    let _ = s.set_read_timeout(Some(Duration::from_secs(40)));
    let mut buf = vec![0u8; 64 << 10];
    let mut want = vec![0u8; 64 << 10];
    let mut off = 0u64;
    loop {
        match (&s).read(&mut buf) {
            Ok(0) => {
                st.eof.store(true, Relaxed);
                break;
            }
            Ok(n) => {
                pattern(seed, off, &mut want[..n]);
                if buf[..n] != want[..n] {
                    let k = (0..n).find(|&k| buf[k] != want[k]).unwrap_or(0);
                    let mut b = st.bad.lock().unwrap();
                    if b.is_none() {
                        *b = Some(format!("byte {} differs", off + k as u64));
                    }
                }
                off += n as u64;
                st.got.store(off, Relaxed);
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => {
                *st.bad.lock().unwrap() = Some(format!("read after {off} B: {e}"));
                return;
            }
        }
    }
    let _ = s.shutdown(Shutdown::Write);
}

struct Flow {
    up: bool,
    st: Arc<FlowState>,
    threads: Vec<JoinHandle<()>>,
}

/// One offloaded connection through the client's stream layer: the LAN
/// host's socket here, the destination's accepted from `dst` by the
/// server's stream layer connecting it.
fn start_flow(cst: &Streams, up: bool, seed: u64, stop: &Arc<AtomicBool>) -> std::io::Result<Flow> {
    let dst = TcpListener::bind("127.0.0.1:0")?;
    let lan = TcpListener::bind("127.0.0.1:0")?;
    let host = TcpStream::connect(lan.local_addr()?)?;
    let (acc, from) = lan.accept()?;
    let (SocketAddr::V4(src), SocketAddr::V4(d)) = (from, dst.local_addr()?) else {
        return Err(std::io::ErrorKind::InvalidInput.into());
    };
    cst.open(acc, src, d);
    let st = Arc::new(FlowState::default());
    let (st2, stop2) = (st.clone(), stop.clone());
    // the destination side is connected once OPEN has crossed: accept there
    let far = std::thread::spawn(move || {
        let Ok((far, _)) = dst.accept() else {
            *st2.bad.lock().unwrap() = Some("destination never connected".into());
            return;
        };
        if up {
            reader(far, seed, st2)
        } else {
            writer(far, seed, st2, stop2)
        }
    });
    let (st3, stop3) = (st.clone(), stop.clone());
    let near = std::thread::spawn(move || if up { writer(host, seed, st3, stop3) } else { reader(host, seed, st3) });
    Ok(Flow { up, st, threads: vec![far, near] })
}

pub(super) fn run(sc: &Scenario, quick: bool, report: &mut String) -> bool {
    let dur_s = if quick { 8 } else { sc.dur_s };
    let steady_s = if dur_s >= 20 { 10 } else { (dur_s / 2).max(4) };
    crate::logx::set_level(1);

    let mut scfg = Config::default();
    scfg.role = Role::Server;
    scfg.listen = "127.0.0.1:0".parse().unwrap();
    scfg.sim = true;
    scfg.stats_ms = 0;
    bench_conf(&mut scfg);
    let (sport, shost) = sim_pair(16384);
    let server = match Engine::start(scfg.clone(), Arc::new(sport)) {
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
    for (i, ls) in sc.links.iter().enumerate() {
        ccfg.links.push(LinkCfg { name: ls.name.into(), src: None, peer: Some(relays[i].client_facing), weight: 1.0 });
    }
    let (cport, chost) = sim_pair(16384);
    let client = Engine::start(ccfg.clone(), Arc::new(cport)).expect("client start");
    let cagent = HostAgent::spawn(chost, false);
    let sagent = HostAgent::spawn(shost, true);
    // the stream layers, as tcp_offload_mode=stream starts them (defaults),
    // the server allowed to reach the loopback destinations
    let lcfg = |c: &Config| {
        let mut x = StreamCfg::from_config(c, Acl { allow: vec![Cidr::parse("127.0.0.0/8").unwrap()], ..Default::default() }, 512);
        x.rec_data = c.inner_max() - DATA_HDR;
        x
    };
    let cst = Streams::attach(&client.sh, lcfg(&ccfg)).expect("client streams");
    let sst = Streams::attach(&server.sh, lcfg(&scfg)).expect("server streams");

    let t_hs = mono_us();
    while mono_us() < t_hs + 3_000_000 && !(client.sh.established.load(Relaxed) && server.sh.established.load(Relaxed)) {
        std::thread::sleep(Duration::from_millis(5));
    }
    let hs_ms = (mono_us() - t_hs) / 1000;
    let est = client.sh.established.load(Relaxed);
    let c0 = snap(&client.sh.stats);
    let s0 = snap(&server.sh.stats);
    let raw_rtt_ms = sc.links.iter().map(|l| l.c2s.delay_ms + l.s2c.delay_ms).fold(f64::MAX, f64::min);
    let ping = (sc.ping_ms > 0).then(|| ping_flow(&cagent, sc.ping_ms));
    std::thread::sleep(Duration::from_millis(1000));

    let t0 = mono_us();
    let stop = Arc::new(AtomicBool::new(false));
    let mut flows = Vec::new();
    let mut setup_err = None;
    for i in 0..sc.streams {
        for up in [true, false] {
            match start_flow(&cst, up, 0x5eed_0000 + 2 * i as u64 + up as u64, &stop) {
                Ok(f) => flows.push(f),
                Err(e) => setup_err = Some(e.to_string()),
            }
        }
    }
    let sum = |up: bool| flows.iter().filter(|f| f.up == up).map(|f| f.st.got.load(Relaxed)).sum::<u64>();
    let mut samples: Vec<(u64, u64, u64)> = Vec::new();
    let mut trace = String::new();
    let mut next_trace = 0u64;
    let mut ping_full: Option<crate::util::Hist> = None;
    loop {
        let t_ms = (mono_us() - t0) / 1000;
        samples.push((t_ms, sum(true), sum(false)));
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
            let sq = |e: &Engine| e.sh.stats.tcpo_stream_q_bytes.load(Relaxed) / 1024;
            trace.push_str(&format!(
                "t={:>2}s up {:5.1} dn {:5.1} linkq(ms c2s/s2c) {} streamq(KB C/S) {}/{} | C {} | S {}\n",
                t_ms / 1000,
                r(true),
                r(false),
                q.join(" "),
                sq(&client),
                sq(&server),
                client.sh.gauges(),
                server.sh.gauges()
            ));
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
        if sc.police_off_ms > 0 && t_ms >= sc.police_off_ms && relays[0].ctl.s2c().police_kbps > 0.0 {
            let c = relays[0].ctl.c2s();
            relays[0].ctl.set_c2s(ImpairParams { police_kbps: 0.0, ..c });
            let d = relays[0].ctl.s2c();
            relays[0].ctl.set_s2c(ImpairParams { police_kbps: 0.0, ..d });
        }
        if ping_full.is_none() && t_ms >= (dur_s - steady_s) * 1000 {
            let mut p = cagent.state.ping.lock().unwrap();
            ping_full = p.rtt.replace(crate::util::Hist::new());
        }
        if t_ms >= dur_s * 1000 {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let end_ms = samples.last().map(|s| s.0).unwrap_or(0);
    let up_st = rate_mbps(&samples, end_ms.saturating_sub(steady_s * 1000), end_ms, true);
    let dn_st = rate_mbps(&samples, end_ms.saturating_sub(steady_s * 1000), end_ms, false);
    let up_avg = rate_mbps(&samples, 0, end_ms, true);
    let dn_avg = rate_mbps(&samples, 0, end_ms, false);
    if let Some(p) = ping {
        p.stop();
    }
    let (p50, p95, p99, sent, recv, full95) = {
        let p = cagent.state.ping.lock().unwrap();
        let h = p.rtt.as_ref().unwrap();
        let mut all = ping_full.clone().unwrap_or_else(crate::util::Hist::new);
        all.merge(h);
        (h.quantile_us(0.5), h.quantile_us(0.95), h.quantile_us(0.99), p.sent, p.recv, all.quantile_us(0.95))
    };
    // the writers stop and half-close; every reader must reach EOF with
    // exactly what was written
    stop.store(true, Relaxed);
    let t_drain = mono_us();
    while mono_us() < t_drain + 10_000_000 && flows.iter().any(|f| !f.st.eof.load(Relaxed) && f.st.bad.lock().unwrap().is_none()) {
        std::thread::sleep(Duration::from_millis(50));
    }
    let drain_ms = (mono_us() - t_drain) / 1000;
    // both ends close their streams (FIN acknowledged both ways)
    while mono_us() < t_drain + 13_000_000
        && (client.sh.stats.tcpo_active.load(Relaxed) > 0 || server.sh.stats.tcpo_active.load(Relaxed) > 0)
    {
        std::thread::sleep(Duration::from_millis(50));
    }
    let c1 = snap(&client.sh.stats);
    let s1 = snap(&server.sh.stats);
    let d = |a: &std::collections::HashMap<String, u64>, b: &std::collections::HashMap<String, u64>, k: &str| {
        b.get(k).copied().unwrap_or(0).saturating_sub(a.get(k).copied().unwrap_or(0))
    };
    let mut verified = 0u64;
    let mut written = 0u64;
    let mut faults = Vec::new();
    if let Some(e) = setup_err {
        faults.push(format!("setup: {e}"));
    }
    for (k, f) in flows.iter().enumerate() {
        let (s, g, eof) = (f.st.sent.load(Relaxed), f.st.got.load(Relaxed), f.st.eof.load(Relaxed));
        written += s;
        verified += g;
        if let Some(b) = f.st.bad.lock().unwrap().clone() {
            faults.push(format!("flow {k} ({}): {b}", if f.up { "up" } else { "down" }));
        } else if !eof || s != g {
            faults.push(format!("flow {k} ({}): {g} of {s} B, eof {eof}", if f.up { "up" } else { "down" }));
        }
    }
    let resets = d(&c0, &c1, "tcpo_reset") + d(&s0, &s1, "tcpo_reset");
    let drops = d(&c0, &c1, "tcpo_stream_drop") + d(&s0, &s1, "tcpo_stream_drop");
    let active = c1.get("tcpo_active").copied().unwrap_or(0) + s1.get("tcpo_active").copied().unwrap_or(0);
    let wire = d(&c0, &c1, "wire_tx_bytes") + d(&s0, &s1, "wire_tx_bytes");
    let useful = d(&c0, &c1, "tcpo_stream_rx_bytes") + d(&s0, &s1, "tcpo_stream_rx_bytes");
    let overhead = if useful > 0 { wire as f64 / useful as f64 } else { 0.0 };

    let ms = |us: u64| us as f64 / 1000.0;
    let floor = sc.stream_floor;
    let mut checks = vec![Check { what: "session established".into(), pass: est, detail: format!("{hs_ms} ms") }];
    checks.push(Check { what: format!("steady up (last {steady_s}s) >= {floor:.0} Mbps"), pass: up_st >= floor, detail: format!("{up_st:.1}") });
    checks.push(Check { what: format!("steady down (last {steady_s}s) >= {floor:.0} Mbps"), pass: dn_st >= floor, detail: format!("{dn_st:.1}") });
    if sc.ping_ms > 0 {
        checks.push(Check {
            what: format!("ping p95 (last {steady_s}s) <= raw + {:.0} ms", sc.ping_slack_ms),
            pass: ms(p95) <= raw_rtt_ms + sc.ping_slack_ms,
            detail: format!("{:.0} (raw {:.0}; whole run {:.0})", ms(p95), raw_rtt_ms, ms(full95)),
        });
    }
    checks.push(Check {
        what: "every byte verified, exact length, EOF, both ends closed cleanly".into(),
        pass: faults.is_empty() && resets == 0 && drops == 0 && active == 0 && !flows.is_empty(),
        detail: format!(
            "{} flows, {:.1} MB verified of {:.1} MB written, drained in {drain_ms} ms; resets {resets}, receiver drops {drops}, still active {active}{}",
            flows.len(),
            verified as f64 / 1e6,
            written as f64 / 1e6,
            if faults.is_empty() { String::new() } else { format!("; {}", faults.join("; ")) }
        ),
    });
    let h = d(&c0, &c1, "half_open");
    checks.push(Check { what: "no link judged half-open without a fault".into(), pass: h == 0, detail: format!("{h}") });
    // stream records never touch the tun: they must count as activity, or
    // the session probes at the idle cadence and keeps a dead uplink alive
    // for ~24 s instead of detecting the fault promptly.
    let probes = (d(&c0, &c1, "probe_tx") + d(&s0, &s1, "probe_tx")) as f64 / (2 * sc.links.len()) as f64 / dur_s as f64;
    checks.push(Check { what: "stream traffic keeps the session active (>= 2 probes/s per link and end)".into(), pass: probes >= 2.0, detail: format!("{probes:.1}/s") });
    let all = checks.iter().all(|c| c.pass);

    report.push_str(&format!("## {} — {}\n\n", sc.name, sc.desc));
    report.push_str(&format!("duration {dur_s}s, steady window last {steady_s}s\n\n"));
    report.push_str("| metric | up | down |\n|---|---|---|\n");
    report.push_str(&format!("| goodput avg (Mbps) | {up_avg:.1} | {dn_avg:.1} |\n"));
    report.push_str(&format!("| goodput steady (Mbps) | {up_st:.1} | {dn_st:.1} |\n\n"));
    report.push_str(&format!(
        "ping (last {steady_s}s) p50/p95/p99 {:.0}/{:.0}/{:.0} ms, {recv}/{sent} answered | overhead {overhead:.3} (wire/stream bytes)\n\n",
        ms(p50),
        ms(p95),
        ms(p99)
    ));
    let keys = [
        "data_tx", "retx", "repair_tx", "ack_tx", "direct_tx", "bulk_q_drop", "fec_recovered", "fec_fail", "hole_skip", "late_deliver",
        "giveup", "data_dup_drop", "send_err", "tcpo_stream_tx_bytes", "tcpo_stream_rx_bytes", "tcpo_stream_retx", "tcpo_stream_drop",
    ];
    let row = |a: &std::collections::HashMap<String, u64>, b: &std::collections::HashMap<String, u64>| {
        keys.iter().map(|k| format!("{k}={}", d(a, b, k))).collect::<Vec<_>>().join(" ")
    };
    report.push_str(&format!("client: {}\n\nserver: {}\n\n", row(&c0, &c1), row(&s0, &s1)));
    for c in &checks {
        report.push_str(&format!("- [{}] {} — {}\n", if c.pass { "PASS" } else { "FAIL" }, c.what, c.detail));
    }
    report.push_str("\n<details><summary>per-second trace</summary>\n\n```\n");
    report.push_str(&trace);
    report.push_str("```\n</details>\n\n");

    cst.stop();
    sst.stop();
    for f in flows {
        for t in f.threads {
            if t.is_finished() {
                let _ = t.join();
            }
        }
    }
    cagent.stop();
    sagent.stop();
    client.stop();
    server.stop();
    for r in relays {
        r.stop();
    }
    all
}

#[cfg(test)]
mod tests {
    use super::pattern;

    #[test]
    fn pattern_is_position_independent() {
        let mut a = vec![0u8; 100];
        pattern(7, 0, &mut a);
        let mut b = vec![0u8; 37];
        pattern(7, 13, &mut b);
        assert_eq!(&a[13..50], &b[..]);
        let mut c = vec![0u8; 100];
        pattern(8, 0, &mut c);
        assert_ne!(a, c);
    }
}
