// MPF — multi-path FEC tunnel.
//
// Exit codes:
//   0  ok
//   1  runtime failure
//   2  bad usage / invalid config
//   3  not implemented in this build
#![allow(dead_code)]

mod bench;
mod cfg;
mod classify;
mod ctrl;
mod engine;
mod logx;
mod mss;
mod offload;
mod quicfb;
mod siphash;
mod stats;
mod stream;
mod tunio;
mod util;
mod wire;

const GIT: &str = match option_env!("MPF_GIT") {
    Some(s) => s,
    None => "unknown",
};

fn usage() -> ! {
    eprintln!(
        "mpf {} — multi-path FEC tunnel\n\
         \n\
         usage:\n\
           mpf version\n\
           mpf check-config FILE [--key=value overrides]   # exit 0 = valid, 2 = invalid\n\
           mpf run --config FILE [--key=value overrides]\n\
           mpf bench [--scenario SUBSTR] [--quick] [--out DIR]\n\
           mpf codec-bench\n",
        env!("CARGO_PKG_VERSION")
    );
    std::process::exit(2);
}

/// Load `--config FILE` then apply remaining `--key=value` overrides, validate.
fn load_config(args: &[String]) -> Result<cfg::Config, String> {
    let mut c = cfg::Config::default();
    let mut rest: Vec<String> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--config" || args[i].starts_with("--config=") {
            let path = if let Some(p) = args[i].strip_prefix("--config=") {
                p.to_string()
            } else {
                i += 1;
                args.get(i).cloned().ok_or("--config needs a path")?
            };
            let text = std::fs::read_to_string(&path).map_err(|e| format!("config {path}: {e}"))?;
            c.parse_text(&text).map_err(|e| format!("config {path}: {e}"))?;
        } else {
            rest.push(args[i].clone());
        }
        i += 1;
    }
    c.apply_args(&rest).map_err(|e| format!("args: {e}"))?;
    c.validate().map_err(|e| format!("config invalid: {e}"))?;
    Ok(c)
}

fn cmd_check_config(args: &[String]) -> i32 {
    // `check-config FILE` is sugar for `--config FILE`
    let mut a: Vec<String> = Vec::new();
    let mut it = args.iter();
    if let Some(first) = it.next() {
        if !first.starts_with("--") {
            a.push("--config".into());
        }
        a.push(first.clone());
    }
    a.extend(it.cloned());
    match load_config(&a) {
        Ok(c) => {
            println!(
                "ok role={:?} links={} wire_max={} protocol=v{} tun={} mtu={} tcp_offload={}",
                c.role,
                c.links.len(),
                c.wire_max,
                wire::WIRE_VER,
                c.tun_name,
                c.mtu,
                c.tcp_offload as u8
            );
            0
        }
        Err(e) => {
            eprintln!("{e}");
            2
        }
    }
}

fn cmd_run(args: &[String]) -> i32 {
    let c = match load_config(args) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("{e}");
            return 2;
        }
    };
    logx::set_level(c.log);
    run_tun(c)
}

#[cfg(target_os = "linux")]
fn run_tun(c: cfg::Config) -> i32 {
    let tun = match tunio::linux::LinuxTun::open(&c.tun_name) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("tun {}: {e}", c.tun_name);
            return 1;
        }
    };
    if let Err(e) = tunio::linux::set_mtu_up(&tun.name, c.mtu) {
        log_warn!("tun {} mtu {} / up: {e}", tun.name, c.mtu);
    }
    log_info!(
        "mpf {} (protocol v{}) git {} role={:?} tun={} mtu={} links={} inner_max={}",
        env!("CARGO_PKG_VERSION"),
        wire::WIRE_VER,
        GIT,
        c.role,
        tun.name,
        c.mtu,
        c.links.len(),
        c.inner_max()
    );
    let stats_ms = c.stats_ms;
    let eng = match engine::Engine::start(c, std::sync::Arc::new(tun)) {
        Ok(e) => e,
        Err(e) => {
            eprintln!("engine start: {e}");
            return 1;
        }
    };
    if eng.sh.cfg.tcp_offload {
        // F5: the signal handlers go in before offload::start installs any
        // rules, so a signal during installation still triggers cleanup.
        install_signal_handlers();
        // asked for and not available is an error, never a silent fallback
        return match offload::start(&eng.sh.cfg, eng.sh.clone()) {
            Ok(off) => run_offload(&eng, std::sync::Arc::new(off), stats_ms),
            Err(e) => {
                eprintln!("tcp offload: {e}");
                1
            }
        };
    }
    // SIGTERM keeps its default action (immediate exit); nothing to flush.
    loop {
        std::thread::sleep(std::time::Duration::from_millis(if stats_ms > 0 { stats_ms } else { 1000 }));
        if stats_ms > 0 {
            println!("{}", eng.sh.stats_line());
        }
    }
}

// tcp_offload=1: the client's iptables rules must not outlive the process.
// SIGTERM/SIGINT/SIGHUP only raise a flag; the main loop removes the rules,
// then restores the default action and re-raises, so the process still dies
// by that signal. A panic removes them in the hook. SIGKILL cannot be caught:
// the next start removes stale rules before installing.
#[cfg(target_os = "linux")]
static GOT_SIGNAL: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(0);

#[cfg(target_os = "linux")]
extern "C" fn on_signal(sig: libc::c_int) {
    // first one wins; the main loop re-raises exactly this signal
    let _ = GOT_SIGNAL.compare_exchange(0, sig, std::sync::atomic::Ordering::SeqCst, std::sync::atomic::Ordering::SeqCst);
}

/// Install the cleanup handler for SIGTERM/SIGINT/SIGHUP, before any rules go
/// in (F5). A signal already set to SIG_IGN (e.g. SIGHUP under `nohup`) is
/// left ignored, so we do not resurrect a disposition the operator silenced.
#[cfg(target_os = "linux")]
fn install_signal_handlers() {
    unsafe {
        for sig in [libc::SIGTERM, libc::SIGINT, libc::SIGHUP] {
            let mut old: libc::sigaction = std::mem::zeroed();
            if libc::sigaction(sig, std::ptr::null(), &mut old) == 0 && old.sa_sigaction == libc::SIG_IGN {
                continue;
            }
            let mut sa: libc::sigaction = std::mem::zeroed();
            sa.sa_sigaction = on_signal as extern "C" fn(libc::c_int) as libc::sighandler_t;
            sa.sa_flags = libc::SA_RESTART;
            libc::sigemptyset(&mut sa.sa_mask);
            if libc::sigaction(sig, &sa, std::ptr::null_mut()) != 0 {
                log_warn!("sigaction({sig}): {}", std::io::Error::last_os_error());
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn run_offload(eng: &engine::Engine, off: std::sync::Arc<offload::Offload>, stats_ms: u64) -> i32 {
    use std::sync::atomic::Ordering::SeqCst;
    use std::time::{Duration, Instant};
    let hook_off = off.clone();
    let prev = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        hook_off.cleanup();
        prev(info);
    }));
    let period = Duration::from_millis(if stats_ms > 0 { stats_ms } else { 1000 });
    let mut next = Instant::now() + period;
    loop {
        std::thread::sleep(next.saturating_duration_since(Instant::now()).min(Duration::from_millis(200)));
        let sig = GOT_SIGNAL.load(SeqCst);
        if sig != 0 {
            off.cleanup();
            unsafe {
                libc::signal(sig, libc::SIG_DFL);
                libc::raise(sig);
            }
            return 128 + sig; // not reached: the default action terminates
        }
        let now = Instant::now();
        if now >= next {
            if stats_ms > 0 {
                println!("{}", eng.sh.stats_line());
            }
            next += period;
            if next < now {
                next = now + period;
            }
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn run_tun(_c: cfg::Config) -> i32 {
    eprintln!("mpf run: TUN is supported on Linux only (use `mpf bench` on this host)");
    1
}

fn cmd_bench(args: &[String]) -> i32 {
    let mut scenario: Option<String> = None;
    let mut quick = false;
    let mut out: Option<String> = Some("bench-results".into());
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--quick" => quick = true,
            "--scenario" => {
                i += 1;
                scenario = args.get(i).cloned();
            }
            s if s.starts_with("--scenario=") => scenario = Some(s["--scenario=".len()..].to_string()),
            "--out" => {
                i += 1;
                out = args.get(i).cloned();
            }
            s if s.starts_with("--out=") => out = Some(s["--out=".len()..].to_string()),
            "--no-out" => out = None,
            o => {
                eprintln!("unknown bench arg `{o}`");
                return 2;
            }
        }
        i += 1;
    }
    bench::run_bench(scenario.as_deref(), quick, out.as_deref())
}

fn main() {
    util::init_clock();
    let args: Vec<String> = std::env::args().skip(1).collect();
    let code = match args.first().map(|s| s.as_str()) {
        Some("version") | Some("--version") => {
            println!("mpf {} (protocol v{}) git {}", env!("CARGO_PKG_VERSION"), wire::WIRE_VER, GIT);
            0
        }
        Some("check-config") => cmd_check_config(&args[1..]),
        Some("run") => cmd_run(&args[1..]),
        Some("bench") => cmd_bench(&args[1..]),
        Some("codec-bench") => bench::codec::run(),
        _ => usage(),
    };
    std::process::exit(code);
}
