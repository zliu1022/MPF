// Small shared utilities: monotonic clock, EWMA, histograms, RNG, hex, rusage.
use std::sync::OnceLock;
use std::time::Instant;

static EPOCH: OnceLock<Instant> = OnceLock::new();

/// Microseconds since process start (monotonic). First call pins the epoch.
pub fn mono_us() -> u64 {
    let e = EPOCH.get_or_init(Instant::now);
    e.elapsed().as_micros() as u64
}

pub fn init_clock() {
    let _ = mono_us();
}

/// Exponentially weighted moving average with fixed-point-free f64 math.
#[derive(Clone, Copy, Debug)]
pub struct Ewma {
    v: f64,
    alpha: f64,
    primed: bool,
}

impl Ewma {
    pub fn new(alpha: f64) -> Self {
        Ewma { v: 0.0, alpha, primed: false }
    }
    pub fn update(&mut self, x: f64) {
        if self.primed {
            self.v += self.alpha * (x - self.v);
        } else {
            self.v = x;
            self.primed = true;
        }
    }
    pub fn get(&self) -> f64 {
        self.v
    }
    pub fn primed(&self) -> bool {
        self.primed
    }
    pub fn reset(&mut self) {
        self.primed = false;
        self.v = 0.0;
    }
    /// Force a primed starting value (e.g. optimistic baseline).
    pub fn prime_with(&mut self, v: f64) {
        self.v = v;
        self.primed = true;
    }
}

/// Latency histogram in microseconds. Fixed buckets, lock-free not needed
/// (each flow owns its own histogram).
#[derive(Clone)]
pub struct Hist {
    // buckets: 0..2ms step 25us (80), 2..20ms step 250us (72),
    // 20..100ms step 1ms (80), 100ms..2s step 25ms (76), overflow
    counts: Vec<u64>,
    total: u64,
    max: u64,
    sum: u64,
}

const B1: u64 = 80;
const B2: u64 = 72;
const B3: u64 = 80;
const B4: u64 = 76;

impl Hist {
    pub fn new() -> Self {
        Hist { counts: vec![0; (B1 + B2 + B3 + B4 + 1) as usize], total: 0, max: 0, sum: 0 }
    }
    fn idx(us: u64) -> usize {
        if us < 2_000 {
            (us / 25) as usize
        } else if us < 20_000 {
            (B1 + (us - 2_000) / 250) as usize
        } else if us < 100_000 {
            (B1 + B2 + (us - 20_000) / 1_000) as usize
        } else if us < 2_000_000 {
            (B1 + B2 + B3 + (us - 100_000) / 25_000) as usize
        } else {
            (B1 + B2 + B3 + B4) as usize
        }
    }
    fn bucket_upper(i: usize) -> u64 {
        let i = i as u64;
        if i < B1 {
            (i + 1) * 25
        } else if i < B1 + B2 {
            2_000 + (i - B1 + 1) * 250
        } else if i < B1 + B2 + B3 {
            20_000 + (i - B1 - B2 + 1) * 1_000
        } else if i < B1 + B2 + B3 + B4 {
            100_000 + (i - B1 - B2 - B3 + 1) * 25_000
        } else {
            u64::MAX
        }
    }
    pub fn add(&mut self, us: u64) {
        self.counts[Self::idx(us)] += 1;
        self.total += 1;
        self.sum += us;
        if us > self.max {
            self.max = us;
        }
    }
    pub fn merge(&mut self, o: &Hist) {
        for (a, b) in self.counts.iter_mut().zip(&o.counts) {
            *a += b;
        }
        self.total += o.total;
        self.sum += o.sum;
        self.max = self.max.max(o.max);
    }
    pub fn count(&self) -> u64 {
        self.total
    }
    pub fn mean_us(&self) -> u64 {
        if self.total == 0 { 0 } else { self.sum / self.total }
    }
    pub fn max_us(&self) -> u64 {
        self.max
    }
    pub fn quantile_us(&self, q: f64) -> u64 {
        if self.total == 0 {
            return 0;
        }
        let target = ((self.total as f64) * q).ceil() as u64;
        let mut acc = 0u64;
        for (i, c) in self.counts.iter().enumerate() {
            acc += c;
            if acc >= target {
                let up = Self::bucket_upper(i);
                return if up == u64::MAX { self.max } else { up.min(self.max) };
            }
        }
        self.max
    }
}

/// xorshift64* — deterministic, seedable, good enough for loss/jitter simulation.
#[derive(Clone)]
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Self {
        Rng(seed.max(1))
    }
    pub fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545F4914F6CDD1D)
    }
    /// uniform in [0,1)
    pub fn next_f64(&mut self) -> f64 {
        (self.next_u64() >> 11) as f64 / (1u64 << 53) as f64
    }
    /// uniform in [0, n)
    pub fn next_below(&mut self, n: u64) -> u64 {
        if n == 0 { 0 } else { self.next_u64() % n }
    }
}

/// Random bytes from the OS (used for session epochs and default keys).
pub fn os_random(buf: &mut [u8]) {
    use std::io::Read;
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        if f.read_exact(buf).is_ok() {
            return;
        }
    }
    // Fallback: time-derived (never expected on target platforms).
    let t = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos() as u64;
    let mut r = Rng::new(t | 1);
    for b in buf.iter_mut() {
        *b = r.next_u64() as u8;
    }
}

pub fn parse_hex(s: &str) -> Option<Vec<u8>> {
    let s = s.trim();
    if s.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let b = s.as_bytes();
    for i in (0..b.len()).step_by(2) {
        let hi = (b[i] as char).to_digit(16)?;
        let lo = (b[i + 1] as char).to_digit(16)?;
        out.push(((hi << 4) | lo) as u8);
    }
    Some(out)
}

/// CPU + memory usage of the current process.
pub struct Rusage {
    pub user_us: u64,
    pub sys_us: u64,
    pub maxrss_bytes: u64,
}

pub fn rusage_self() -> Rusage {
    unsafe {
        let mut ru: libc::rusage = std::mem::zeroed();
        libc::getrusage(libc::RUSAGE_SELF, &mut ru);
        let user_us = ru.ru_utime.tv_sec as u64 * 1_000_000 + ru.ru_utime.tv_usec as u64;
        let sys_us = ru.ru_stime.tv_sec as u64 * 1_000_000 + ru.ru_stime.tv_usec as u64;
        // macOS reports ru_maxrss in bytes; Linux in KiB.
        #[cfg(target_os = "macos")]
        let maxrss_bytes = ru.ru_maxrss as u64;
        #[cfg(not(target_os = "macos"))]
        let maxrss_bytes = ru.ru_maxrss as u64 * 1024;
        Rusage { user_us, sys_us, maxrss_bytes }
    }
}

/// Raise this thread's scheduling class. On macOS the default QoS lets the
/// scheduler park busy loops on efficiency cores, which injects tens of ms
/// of latency into the bench datapath threads. No-op elsewhere.
pub fn boost_thread() {
    #[cfg(target_os = "macos")]
    unsafe {
        libc::pthread_set_qos_class_self_np(libc::qos_class_t::QOS_CLASS_USER_INITIATED, 0);
    }
}

/// Wrapping-aware "a is newer than b" compare for u32 sequence spaces.
pub fn seq_gt(a: u32, b: u32) -> bool {
    a != b && a.wrapping_sub(b) < 0x8000_0000
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hist_quantiles() {
        let mut h = Hist::new();
        for i in 1..=1000u64 {
            h.add(i * 100); // 100us..100ms
        }
        let p50 = h.quantile_us(0.50);
        let p99 = h.quantile_us(0.99);
        assert!((45_000..=55_000).contains(&p50), "p50={p50}");
        assert!((95_000..=102_500).contains(&p99), "p99={p99}");
        assert_eq!(h.count(), 1000);
    }

    #[test]
    fn hex_roundtrip() {
        assert_eq!(parse_hex("00ff10"), Some(vec![0x00, 0xff, 0x10]));
        assert_eq!(parse_hex("0"), None);
        assert_eq!(parse_hex("zz"), None);
    }

    #[test]
    fn seq_wrap() {
        assert!(seq_gt(1, 0));
        assert!(seq_gt(0, u32::MAX));
        assert!(!seq_gt(0, 1));
        assert!(!seq_gt(5, 5));
    }
}
